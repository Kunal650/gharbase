"""Safe file-preview metadata (Wave 12, Task 94 of 10,000).

Header-only parsing with the standard library. Nothing here decodes
an image, renders a PDF, or executes anything: dimensions and format
come from fixed header fields, text is returned capped (plain text for
``textContent`` rendering plus an HTML-escaped twin), and PDF facts
come from bounded pattern scans. When a fact cannot be read safely it
is reported as ``None`` with an honest note instead of guessed.

Deliberate non-features: no thumbnails (that needs an image decoder),
no EXIF beyond orientation (GPS/camera data is never surfaced), no PDF
text extraction (compressed streams are not inflated here).
"""

from __future__ import annotations

import csv
import html
import io
import re
import struct
import zipfile
from typing import BinaryIO, Optional

try:
    from ._zipbound import ZipBoundError, bounded_zip_entry_count
except ImportError:  # standalone module use (copied out of the package)
    from _zipbound import ZipBoundError, bounded_zip_entry_count

__all__ = ["preview_metadata", "TEXT_PREVIEW_CHARS", "HEAD_BYTES",
           "MAX_ARCHIVE_ENTRIES"]

HEAD_BYTES = 256 * 1024          # image headers live far inside this
TEXT_PREVIEW_CHARS = 4000
TEXT_READ_BYTES = 64 * 1024
CSV_PREVIEW_ROWS = 20
CSV_PREVIEW_COLS = 12
CSV_CELL_CHARS = 120
PDF_SCAN_CAP = 512 * 1024  # Audit7 data L7: head+tail windows only
MAX_DIMENSION = 100_000
# Audit17 data-M1: same entry cap as the upload jail's default
# max_zip_entries, enforced before ZipFile materialises entries.
MAX_ARCHIVE_ENTRIES = 1000

_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
# Audit6 L9: bidi controls / zero-width spoofing characters never
# reach the UI (display spoofing via textContent is still spoofing).
# ZWNJ/ZWJ (U+200C/U+200D) are kept: Hindi/Indic text needs them
# for correct conjunct rendering and they cannot reorder text.
# Audit16 data-L6: same set as csv_import.SPOOFING_CHARS_RE
# (U+034F/U+061C/U+180E/tag chars included).
_SPOOF_RE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b\u200e\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u2069\ufeff"
    "\U000e0001\U000e0020-\U000e007f]")
_TEXT_EXTS = {".txt", ".md"}
_ARCHIVE_EXTS = {".zip", ".docx", ".xlsx"}


def _dims(width, height):
    # Fuzz round 15: absurd dimension shapes (None/str/bool/NaN)
    # are no dims, never a TypeError or width=True in JSON.
    if not (isinstance(width, int) and not isinstance(width, bool)
            and isinstance(height, int)
            and not isinstance(height, bool)):
        return None
    if not (1 <= width <= MAX_DIMENSION
            and 1 <= height <= MAX_DIMENSION):
        return None
    return {"width": width, "height": height,
            "megapixels": round(width * height / 1_000_000, 2)}


def _png(head: bytes) -> Optional[dict]:
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 15
    if len(head) < 33 or not head.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    if head[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", head[16:24])
    dims = _dims(width, height)
    if dims is None:
        return None
    color_types = {0: "grayscale", 2: "rgb", 3: "palette",
                   4: "grayscale+alpha", 6: "rgba"}
    return {"format": "png", **dims, "bit_depth": head[24],
            "color": color_types.get(head[25], "unknown"),
            "interlaced": head[28] == 1}


def _jpeg_orientation(head: bytes) -> Optional[int]:
    """EXIF orientation only (1-8); nothing else is read from EXIF."""
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 19
    idx = head.find(b"Exif\x00\x00")
    if idx < 0:
        return None
    tiff = head[idx + 6: idx + 6 + 512]
    if len(tiff) < 8:
        return None
    if tiff[:2] == b"II":
        endian = "<"
    elif tiff[:2] == b"MM":
        endian = ">"
    else:
        return None
    try:
        ifd_off = struct.unpack(endian + "I", tiff[4:8])[0]
        if ifd_off + 2 > len(tiff):
            return None
        count = struct.unpack(
            endian + "H", tiff[ifd_off:ifd_off + 2])[0]
        for i in range(min(count, 64)):
            entry = tiff[ifd_off + 2 + i * 12: ifd_off + 14 + i * 12]
            if len(entry) < 12:
                break
            tag, _typ = struct.unpack(endian + "HH", entry[:4])
            if tag == 0x0112:  # Orientation
                value = struct.unpack(endian + "H", entry[8:10])[0]
                return value if 1 <= value <= 8 else None
    except struct.error:
        return None
    return None


def _jpeg(head: bytes) -> Optional[dict]:
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 15
    if len(head) < 4 or not head.startswith(b"\xff\xd8"):
        return None
    pos = 2
    progressive = False
    while pos + 4 <= len(head):
        if head[pos] != 0xFF:
            return None
        marker = head[pos + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan: header facts are over
            break
        length = struct.unpack(">H", head[pos + 2:pos + 4])[0]
        if length < 2 or pos + 2 + length > len(head) + 2:
            # Segment runs past our head window; dimensions unknown.
            if marker in (0xC0, 0xC1, 0xC2):
                break
            return None
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if length < 8:
                return None
            seg = head[pos + 4: pos + 2 + length]
            height, width = struct.unpack(">HH", seg[1:5])
            dims = _dims(width, height)
            if dims is None:
                return None
            progressive = marker == 0xC2
            result = {"format": "jpeg", **dims,
                      "bit_depth": seg[0],
                      "components": seg[5] if len(seg) > 5 else None,
                      "progressive": progressive}
            orientation = _jpeg_orientation(head)
            if orientation is not None:
                result["exif_orientation"] = orientation
            return result
        pos += 2 + length
    return None


def _gif(head: bytes) -> Optional[dict]:
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 15
    if len(head) < 13 or head[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    width, height = struct.unpack("<HH", head[6:10])
    dims = _dims(width, height)
    if dims is None:
        return None
    return {"format": "gif", **dims,
            "version": head[3:6].decode("ascii")}


def _webp(head: bytes) -> Optional[dict]:
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 15
    if len(head) < 21 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
        return None
    chunk = head[12:16]
    if chunk == b"VP8X" and len(head) >= 30:
        flags = head[20]
        width = int.from_bytes(head[24:27], "little") + 1
        height = int.from_bytes(head[27:30], "little") + 1
        dims = _dims(width, height)
        if dims is None:
            return None
        return {"format": "webp", **dims, "kind": "extended",
                "animated": bool(flags & 0x02),
                "has_alpha": bool(flags & 0x10)}
    if chunk == b"VP8L" and len(head) >= 25 and head[20] == 0x2F:
        bits = int.from_bytes(head[21:25], "little")
        dims = _dims((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
        if dims is None:
            return None
        return {"format": "webp", **dims, "kind": "lossless"}
    if chunk == b"VP8 " and len(head) >= 30 \
            and head[23:26] == b"\x9d\x01\x2a":
        width = struct.unpack("<H", head[26:28])[0] & 0x3FFF
        height = struct.unpack("<H", head[28:30])[0] & 0x3FFF
        dims = _dims(width, height)
        if dims is None:
            return None
        return {"format": "webp", **dims, "kind": "lossy"}
    return None


_IMAGE_PARSERS = {".png": _png, ".jpg": _jpeg, ".jpeg": _jpeg,
                  ".gif": _gif, ".webp": _webp}


def _text_preview(handle: BinaryIO, size: int) -> dict:
    # Fuzz round 19: absurd handle/size shapes preview as empty
    # text, never AttributeError/TypeError out of preview.
    try:
        handle.seek(0)
        raw = handle.read(TEXT_READ_BYTES)
    except Exception:
        raw = b""
    if not isinstance(raw, (bytes, bytearray)):
        raw = b""
    if isinstance(size, bool) or not isinstance(size, int) \
            or size < 0:
        size = len(raw)
    text = bytes(raw).decode("utf-8-sig", errors="replace")
    # Control characters (other than tab/newline) never reach the UI.
    text = "".join(ch for ch in text
                   if ch in "\t\n\r" or ord(ch) >= 0x20)
    text = _SPOOF_RE.sub("", text)
    truncated = len(text) > TEXT_PREVIEW_CHARS or size > len(raw)
    shown = text[:TEXT_PREVIEW_CHARS]
    return {
        "format": "text",
        "text": shown,
        "text_html_escaped": html.escape(shown),
        "truncated": truncated,
        "preview_chars": len(shown),
    }


def _csv_preview(handle: BinaryIO, size: int) -> dict:
    base = _text_preview(handle, size)
    rows = []
    try:
        reader = csv.reader(io.StringIO(base["text"]))
        for row in reader:
            rows.append([cell[:CSV_CELL_CHARS]
                         for cell in row[:CSV_PREVIEW_COLS]])
            if len(rows) >= CSV_PREVIEW_ROWS:
                break
    except csv.Error:
        rows = []
    base.update({"format": "csv", "rows": rows,
                 "rows_shown": len(rows)})
    return base


_PDF_PAGE_RE = re.compile(rb"/Type\s*/Page(?![a-zA-Z])")
_PDF_COUNT_RE = re.compile(rb"/Type\s*/Pages\b[^>]{0,200}?/Count\s+(\d+)")
_PDF_MEDIABOX_RE = re.compile(
    rb"/MediaBox\s*\[\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*\]")


def _pdf_literal(raw: bytes) -> Optional[str]:
    """Decode a PDF literal string body; capped, control-free."""
    if not isinstance(raw, (bytes, bytearray)):
        return None  # fuzz round 15
    out = bytearray()
    i = 0
    while i < len(raw) and len(out) < 200:
        byte = raw[i]
        if byte == 0x5C and i + 1 < len(raw):  # backslash escape
            nxt = raw[i + 1]
            mapping = {ord("n"): 10, ord("r"): 13, ord("t"): 9,
                       ord("("): 40, ord(")"): 41, ord("\\"): 92}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            i += 1
            continue
        out.append(byte)
        i += 1
    if out.startswith(b"\xfe\xff"):
        text = bytes(out[2:]).decode("utf-16-be", errors="replace")
    else:
        text = bytes(out).decode("latin-1", errors="replace")
    text = "".join(ch for ch in text if ord(ch) >= 0x20).strip()
    text = _SPOOF_RE.sub("", text).strip()
    return text or None


def _pdf_preview(handle: BinaryIO, size: int) -> dict:
    # Fuzz round 23: an absurd size (str/None/bool/NaN/negative)
    # or handle crashed raw TypeError/AttributeError; preview
    # metadata is a typed refusal, never a 500 shape.
    if isinstance(size, bool) or not isinstance(size, int) \
            or not (0 <= size <= 10 ** 12) \
            or not callable(getattr(handle, "seek", None)) \
            or not callable(getattr(handle, "read", None)):
        raise ValueError("pdf preview input sahi nahi hai")
    handle.seek(0)
    head = handle.read(1024)
    version = None
    match = re.match(rb"%PDF-(\d{1,4}\.\d{1,4})", head)
    if match:
        version = match.group(1).decode("ascii")
    # Audit7 data L7: scan bounded head+tail windows only (facts
    # are header/trailer data), not the whole 10 MiB per request.
    # Compressed object streams hide page objects: counts stay None.
    window = min(size, PDF_SCAN_CAP)
    handle.seek(0)
    if size <= window:
        data = handle.read(size)
    else:
        half = window // 2
        head_part = handle.read(half)
        handle.seek(size - half)
        data = head_part + b"\n" + handle.read(half)
    page_objects = len(_PDF_PAGE_RE.findall(data))
    declared = None
    count_match = _PDF_COUNT_RE.search(data)
    if count_match and len(count_match.group(1)) <= 6:
        # Audit6 L2: cap digit length before int() -- a crafted
        # /Count with >4,300 digits raised ValueError (500 shape)
        # instead of returning metadata with count unknown.
        value = int(count_match.group(1))
        if 0 < value <= 100_000:
            declared = value
    page_count = declared or (page_objects or None)
    first_page = None
    box = _PDF_MEDIABOX_RE.search(data)
    if box:
        try:
            x0, y0, x1, y1 = (float(v) for v in box.groups())
            width_pt, height_pt = abs(x1 - x0), abs(y1 - y0)
            if 0 < width_pt <= 100_000 and 0 < height_pt <= 100_000:
                first_page = {
                    "width_pt": round(width_pt, 1),
                    "height_pt": round(height_pt, 1),
                    "width_mm": round(width_pt * 25.4 / 72, 1),
                    "height_mm": round(height_pt * 25.4 / 72, 1),
                }
        except (ValueError, OverflowError):
            first_page = None
    info = {}
    for key in (b"Title", b"Author"):
        found = re.search(rb"/" + key + rb"\s*\(([^)]{0,400})\)", data)
        if found:
            value = _pdf_literal(found.group(1))
            if value:
                info[key.decode("ascii").lower()] = value
    return {
        "format": "pdf",
        "pdf_version": version,
        "page_count": page_count,
        "page_count_note": None if page_count else
            "page objects are compressed or unreadable; "
            "count not guessed",
        "first_page": first_page,
        "encrypted": b"/Encrypt" in data,
        **info,
    }


def _archive_preview(handle: BinaryIO, extension: str) -> dict:
    # Fuzz round 19: absurd extension/handle shapes report the
    # honest unreadable-archive note with a bounded safe format.
    fmt = _safe_text(extension, 32).lstrip(".")[:32]
    try:
        # Audit17 data-M1: bound the entry count on the raw
        # stream first -- ZipFile's constructor materialises
        # every central-directory record, and preview had no
        # cap at all. Over-cap archives report the typed
        # unknown-count shape without being materialised.
        try:
            bounded_zip_entry_count(handle, MAX_ARCHIVE_ENTRIES)
        except ZipBoundError as exc:
            if exc.kind == "too_many":
                return {"format": fmt,
                        "entry_count": None,
                        "note": "archive has too many entries "
                                "to preview"}
            raise
        handle.seek(0)
        with zipfile.ZipFile(handle) as archive:
            entries = archive.infolist()
            return {
                "format": fmt,
                "entry_count": len(entries),
                "uncompressed_bytes": sum(e.file_size for e in entries),
            }
    except Exception:
        return {"format": fmt,
                "entry_count": None,
                "note": "archive listing could not be read"}


def _safe_text(value, cap: int = 512) -> str:
    # Fuzz round 10: a poisoned/restored record row must not crash
    # preview or emit unencodable JSON (surrogates, controls, huge).
    if not isinstance(value, str):
        return ""
    # Fuzz round 15: absurd cap shapes clamp to the shipped range
    # instead of crashing the slice.
    if not isinstance(cap, int) or isinstance(cap, bool):
        cap = 512
    cap = max(0, min(cap, 512))
    text = "".join(ch for ch in value
                   if ch not in "\r\n" and ord(ch) >= 0x20
                   and not 0xD800 <= ord(ch) <= 0xDFFF)
    return _SPOOF_RE.sub("", text)[:cap]


def _safe_size(record, handle: BinaryIO) -> int:
    size = getattr(record, "size", None)
    if isinstance(size, int) and not isinstance(size, bool) \
            and 0 <= size <= 10 ** 12:
        return size
    try:
        handle.seek(0, 2)
        actual = handle.tell()
        handle.seek(0)
        return actual if isinstance(actual, int) and actual >= 0 else 0
    except Exception:
        return 0


def preview_metadata(record, handle: BinaryIO) -> dict:
    """Preview facts for one jailed file. ``record`` is a FileRecord;
    ``handle`` an open binary stream positioned anywhere."""
    ext = _safe_text(getattr(record, "extension", ""), 32).lower()
    size = _safe_size(record, handle)
    record_id = getattr(record, "id", None)
    # Audit15 data-L4: FileRecord.id is a 32-hex string
    # (secrets.token_hex(16)); the int-only check reported every
    # real preview id as 0. A well-formed 32-hex id passes
    # through, an int id keeps working, and anything else
    # (poisoned/restored row) still reports 0, never raw.
    if isinstance(record_id, str) and re.fullmatch(
            r"[0-9a-fA-F]{32}", record_id):
        safe_id = record_id
    elif isinstance(record_id, int) \
            and not isinstance(record_id, bool):
        safe_id = record_id
    else:
        safe_id = 0
    base = {
        "id": safe_id,
        "original_name": _safe_text(
            getattr(record, "original_name", "")),
        "extension": ext,
        "content_type": _safe_text(
            getattr(record, "content_type", ""), 128),
        "size": size,
        "created_at": _safe_text(getattr(record, "created_at", ""), 64),
    }
    if ext in _IMAGE_EXTS:
        handle.seek(0)
        head = handle.read(HEAD_BYTES)
        parsed = _IMAGE_PARSERS[ext](head)
        if parsed is None:
            return {**base, "preview_available": False,
                    "kind": "image",
                    "note": "image header could not be read; "
                            "dimensions not guessed"}
        return {**base, "preview_available": True, "kind": "image",
                **parsed}
    if ext in _TEXT_EXTS:
        return {**base, "preview_available": True, "kind": "text",
                **_text_preview(handle, size)}
    if ext == ".csv":
        return {**base, "preview_available": True, "kind": "csv",
                **_csv_preview(handle, size)}
    if ext == ".pdf":
        return {**base, "preview_available": True, "kind": "pdf",
                **_pdf_preview(handle, size)}
    if ext in _ARCHIVE_EXTS:
        return {**base, "preview_available": True, "kind": "archive",
                **_archive_preview(handle, ext)}
    return {**base, "preview_available": False, "kind": "other",
            "note": "no preview for this file type; download it instead"}
