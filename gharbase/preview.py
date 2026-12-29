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
# Audit19 data-L8: same additions as csv_import (deprecated
# format controls, invisible fillers, interlinear annotation,
# shorthand/musical format controls).
_SPOOF_RE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b\u200e\u200f\u202a-\u202e"
    "\u2060-\u2064\u2066-\u2069\ufeff"
    "\u2065\u206a-\u206f\u2800\u3164\uffa0\u115f\u1160"
    "\u17b4\u17b5\ufff9-\ufffb\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a"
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


def _jpeg_orientation(segment: bytes) -> Optional[int]:
    """EXIF orientation only (1-8); nothing else is read from EXIF.

    Audit17 data-L10: ``segment`` is one APP1 segment payload
    (the caller walks JPEG segments); an Exif block planted in
    a COM or other segment is not EXIF and is never read. The
    old whole-head find() reported orientation from anywhere."""
    if not isinstance(segment, (bytes, bytearray)):
        return None  # fuzz round 19
    if not segment.startswith(b"Exif\x00\x00"):
        return None
    tiff = segment[6: 6 + 512]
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
    result = None
    orientation = None
    while pos + 4 <= len(head):
        if head[pos] != 0xFF:
            return result
        marker = head[pos + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan: header facts are over
            break
        length = struct.unpack(">H", head[pos + 2:pos + 4])[0]
        if length < 2 or pos + 2 + length > len(head) + 2:
            # Segment runs past our head window; dimensions unknown
            # unless a frame header already gave them.
            break
        seg = head[pos + 4: pos + 2 + length]
        if marker == 0xE1 and orientation is None:
            # Audit17 data-L10: EXIF lives in APP1 only.
            orientation = _jpeg_orientation(seg)
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if length < 8:
                return None
            height, width = struct.unpack(">HH", seg[1:5])
            dims = _dims(width, height)
            if dims is None:
                return None
            progressive = marker == 0xC2
            result = {"format": "jpeg", **dims,
                      "bit_depth": seg[0],
                      "components": seg[5] if len(seg) > 5 else None,
                      "progressive": progressive}
        pos += 2 + length
    if result is not None and orientation is not None:
        result["exif_orientation"] = orientation
    return result


def _gif(head: bytes) -> Optional[dict]:
    if not isinstance(head, (bytes, bytearray)):
        return None  # fuzz round 15
    if len(head) < 13 or head[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    width, height = struct.unpack("<HH", head[6:10])
    dims = _dims(width, height)
    if dims is None:
        return None
    # Audit19 data-L5: a frame descriptor larger than the
    # logical screen is not the 1x1 image the LSD claims --
    # report no dimensions rather than the canvas lie. (The
    # upload jail refuses such files; this covers pre-fix
    # stored ones. Frames past the head window stay unknown.)
    pos = 13
    if head[10] & 0x80:
        pos += 3 * (2 ** ((head[10] & 0x07) + 1))
    while pos < len(head):
        block = head[pos]
        pos += 1
        if block == 0x3B:
            break
        if block == 0x21:
            pos += 1
        elif block == 0x2C:
            if pos + 9 > len(head):
                break
            frame_w, frame_h = struct.unpack(
                "<HH", head[pos + 4:pos + 8])
            if frame_w > width or frame_h > height:
                return None
            packed = head[pos + 8]
            pos += 9
            if packed & 0x80:
                pos += 3 * (2 ** ((packed & 0x07) + 1))
            pos += 1
        else:
            break
        while pos < len(head):
            size = head[pos]
            pos += 1 + size
            if size == 0:
                break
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
        # Audit19 data-L5: VP8/VP8L/ANMF frame geometry inside
        # the head window must fit the VP8X canvas, else the
        # canvas dimensions are a lie (jail refuses new ones).
        pos = 12
        while pos + 8 <= len(head):
            name = head[pos:pos + 4]
            size = int.from_bytes(head[pos + 4:pos + 8],
                                  "little")
            payload = head[pos + 8:pos + 8 + size]
            frame = None
            if name == b"VP8 " and len(payload) >= 10 \
                    and payload[3:6] == b"\x9d\x01\x2a":
                frame = (struct.unpack("<H", payload[6:8])[0]
                         & 0x3FFF,
                         struct.unpack("<H", payload[8:10])[0]
                         & 0x3FFF)
            elif name == b"VP8L" and len(payload) >= 5 \
                    and payload[0] == 0x2F:
                bits = int.from_bytes(payload[1:5], "little")
                frame = ((bits & 0x3FFF) + 1,
                         ((bits >> 14) & 0x3FFF) + 1)
            elif name == b"ANMF" and len(payload) >= 16:
                frame = (int.from_bytes(payload[6:9], "little")
                         + 1,
                         int.from_bytes(payload[9:12], "little")
                         + 1)
            if frame is not None and (frame[0] > width
                                      or frame[1] > height):
                return None
            if size > len(head):
                break
            pos += 8 + size + (size & 1)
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
        # Audit17 data-L7: CR-only CSV rows preview too.
        reader = csv.reader(io.StringIO(base["text"], newline=""))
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
                       ord("b"): 8, ord("f"): 12,
                       ord("("): 40, ord(")"): 41, ord("\\"): 92}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
            if 0x30 <= nxt <= 0x37:
                # Audit17 data-L10: octal escape \ddd (1-3
                # digits) is a standard PDF string spelling;
                # the old code dropped the backslash and kept
                # the digits (Hello\040World -> Hello040World).
                j = i + 1
                value = 0
                while j < len(raw) and j < i + 4 \
                        and 0x30 <= raw[j] <= 0x37:
                    value = value * 8 + (raw[j] - 0x30)
                    j += 1
                out.append(value & 0xFF)
                i = j
                continue
            if nxt in (0x0D, 0x0A):
                # Line continuation: backslash + EOL vanishes.
                i += 2
                if nxt == 0x0D and i < len(raw) \
                        and raw[i] == 0x0A:
                    i += 1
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


# Audit17 data-L10: preview facts are dictionary data, never
# stream data -- a /Title or /Count spelled inside a content
# stream is page ink, not metadata, and first-match regexes
# reported it as fact. Streams are stripped before every
# metadata search, the trailer /Info object wins for
# title/author and the /Root -> /Pages chain for the count
# when they resolve inside the scan window, and a declared
# count that could not be verified is labelled as such.
# Audit19 data-M2: the old stream-strip regex
# ``(?:<<(?:[^<>]|<<[^>]*>>){0,8192}>>\s*)?stream...endstream``
# backtracked over dict soup (``<<`` x n + ``stream``):
# superlinear inside the 512 KiB window (n=64000 did not
# finish in 30 s). The walk below is one forward pass:
# ``<<``/``>>`` tokens maintain a dict stack, a ``stream``
# keyword (same boundaries as before: no letter before, an
# EOL/space/tab after) strips through the next
# ``endstream`` (or end of window), and a completed dict
# separated from the keyword by whitespace only is stripped
# with it -- its /Title is stream metadata, not document
# info. Balanced dicts of any nesting are stripped, where
# the regex only handled one nesting level / 8192 units:
# strictly more stripping, never less, so no stream fact
# can leak into preview metadata that did not before.
# Token search, endstream search and whitespace gaps all
# move forward only; total work is linear in the window
# (the stack holds at most one entry per ``<<`` token).
_PDF_TOKEN_RE = re.compile(
    rb"<<|>>|(?<![A-Za-z])stream(?=[\r\n \t])")
_PDF_REF_VALUE_RE = rb"\s+(\d{1,10})\s+(\d{1,5})\s+R(?![A-Za-z0-9])"


def _pdf_strip_streams(data: bytes) -> bytes:
    """Stream-stripped copy of the scan window (see above)."""
    if not isinstance(data, (bytes, bytearray)):
        return b""  # fail closed: no facts from absurd input
    data = bytes(data)
    parts = []
    segment = 0        # start of the not-yet-copied span
    pos = 0            # token search position (forward only)
    stack: list[int] = []      # unmatched ``<<`` starts
    last_dict = None   # (start, end) of last completed dict
    while True:
        match = _PDF_TOKEN_RE.search(data, pos)
        if match is None:
            break
        pos = match.end()
        if data[match.start()] == 0x3C:  # "<": a "<<" token
            stack.append(match.start())
            continue
        if data[match.start()] == 0x3E:  # ">": a ">>" token
            if stack:
                last_dict = (stack.pop(), match.end())
            continue
        # ``stream`` keyword: strip keyword..endstream, plus
        # the immediately preceding dict when only whitespace
        # separates it from the keyword (gaps are disjoint
        # across streams, so checking them stays linear).
        strip_start = match.start()
        if last_dict is not None and not data[
                last_dict[1]:match.start()].strip(
                    b" \t\n\r\x0b\x0c"):
            strip_start = last_dict[0]
        if stack and data.find(
                b"endobj", stack[0], match.start()) < 0:
            # Stream inside a still-open dict (dict soup, or
            # a ``<<`` inside a stream-dict string that ate
            # the closing ``>>``): the open dict is stream
            # metadata, strip from its start, fail-closed.
            # An ``endobj`` in between means the unmatched
            # ``<<`` belongs to an earlier object (e.g. in a
            # title string); that object's facts stay. The
            # searched span is disjoint per stream, so this
            # stays linear.
            strip_start = min(strip_start, stack[0])
        end = data.find(b"endstream", match.end())
        strip_end = end + len(b"endstream") if end >= 0 \
            else len(data)
        parts.append(data[segment:strip_start])
        parts.append(b" ")
        segment = pos = strip_end
        stack.clear()
        last_dict = None
    parts.append(data[segment:])
    return b"".join(parts)


def _pdf_name(value):
    """Fuzz round 31 (Task 484): a PDF name/number token is short
    ASCII bytes; anything else (None/int/str/list, regex-shaped
    b".*", 100k digits) is not a name -- helpers judge it absent
    instead of crashing raw or compiling it as a pattern."""
    if not isinstance(value, (bytes, bytearray)) \
            or not 1 <= len(value) <= 32 \
            or not all(33 <= b <= 126 and b not in b"/()<>[]{}/%"
                       for b in bytes(value)):
        return None
    return bytes(value)


def _pdf_data(value):
    if not isinstance(value, (bytes, bytearray)):
        return None
    return bytes(value)


def _pdf_object_body(data: bytes, num: bytes, gen: bytes):
    """Body of indirect object ``num gen`` in the scan window
    (bounded), or None. Last definition wins (incremental
    updates append revised objects).

    Audit19 data-M2: the old loop ran a 64 KiB ``endobj``
    search and a body slice for *every* definition, so
    ``1 0 obj x`` x n with no ``endobj`` was quadratic.
    Only the last definition is ever returned, so keep only
    its end position during the scan and search/slice once.
    """
    data, num, gen = _pdf_data(data), _pdf_name(num), _pdf_name(gen)
    if data is None or num is None or gen is None \
            or not num.isdigit() or not gen.isdigit():
        return None
    pattern = re.compile(
        rb"(?:^|[^\d])" + re.escape(num) + rb"\s+"
        + re.escape(gen) + rb"\s+obj\b")
    last_end = None
    for match in pattern.finditer(data):
        last_end = match.end()
    if last_end is None:
        return None
    end = data.find(b"endobj", last_end, last_end + 65536)
    return data[last_end:end if end >= 0 else last_end + 65536]


def _pdf_objects_scope(data: bytes) -> bytes:
    """Concatenated indirect-object bodies (stream-stripped
    data in, bounded out). Page-count/MediaBox/page-object
    searches run here, not over the whole window: a /Count
    planted in a bare dict outside any object is not the
    page tree (Audit17 data-L10)."""
    data = _pdf_data(data)
    if data is None:
        return b""
    parts = []
    total = 0
    pos = 0
    for match in re.finditer(rb"(?:^|[^\d])\d{1,10}\s+\d{1,5}"
                             rb"\s+obj\b", data):
        if match.start() < pos:
            continue  # inside the previous body
        end = data.find(b"endobj", match.end())
        body = data[match.end():end if end >= 0 else len(data)]
        # Fuzz round 31: one unterminated body must not blow the
        # scope past the scan cap on its own.
        room = PDF_SCAN_CAP + 1024 - total
        if len(body) > room:
            body = body[:max(room, 0)]
        parts.append(body)
        total += len(body)
        pos = (end + 6) if end >= 0 else len(data)
        if total > PDF_SCAN_CAP:
            break
    return b"\n".join(parts)


def _pdf_trailer_ref(data: bytes, key: bytes):
    """(num, gen) of the last /key reference (trailer wins)."""
    data, key = _pdf_data(data), _pdf_name(key)
    if data is None or key is None:
        return None
    refs = re.findall(rb"/" + re.escape(key) + _PDF_REF_VALUE_RE, data)
    return refs[-1] if refs else None


def _pdf_info_string(data: bytes, key: bytes):
    """Title/Author value: literal or hex string (Audit17
    data-L10: <FEFF...> UTF-16BE hex was not parsed at all)."""
    data, key = _pdf_data(data), _pdf_name(key)
    if data is None or key is None:
        return None
    found = re.search(
        rb"/" + re.escape(key)
        + rb"\s*(?:\(((?:\\.|[^()\\]){0,400})\)"
        rb"|<([0-9A-Fa-f\s]{0,800})>)", data)
    if not found:
        return None
    if found.group(1) is not None:
        return _pdf_literal(found.group(1))
    digits = re.sub(rb"\s", b"", found.group(2))
    if len(digits) % 2:
        digits += b"0"
    try:
        return _pdf_literal(bytes.fromhex(digits.decode("ascii")))
    except ValueError:
        return None


def _pdf_preview(handle: BinaryIO, size: int) -> dict:
    # Fuzz round 23: an absurd size (str/None/bool/NaN/negative)
    # or handle crashed raw TypeError/AttributeError; preview
    # metadata is a typed refusal, never a 500 shape.
    if isinstance(size, bool) or not isinstance(size, int) \
            or not (0 <= size <= 10 ** 12) \
            or not callable(getattr(handle, "seek", None)) \
            or not callable(getattr(handle, "read", None)):
        raise ValueError("pdf preview input sahi nahi hai")
    try:
        return _pdf_preview_read(handle, size)
    except (OSError, ValueError):
        # Audit17 data-L14: a closed/unreadable handle previews
        # as honestly unavailable, like the text branch, never
        # a raw "I/O operation on closed file" crash.
        return {"format": "pdf", "preview_available": False,
                "pdf_version": None, "page_count": None,
                "page_count_note": "pdf could not be read; "
                                   "count not guessed",
                "first_page": None, "encrypted": False,
                "note": "pdf preview could not be read"}


def _pdf_preview_read(handle: BinaryIO, size: int) -> dict:
    handle.seek(0)
    head = handle.read(1024)
    if not isinstance(head, (bytes, bytearray)):
        raise ValueError("pdf preview input sahi nahi hai")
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
        tail_part = handle.read(half)
        if not isinstance(head_part, (bytes, bytearray)) \
                or not isinstance(tail_part, (bytes, bytearray)):
            raise ValueError("pdf preview input sahi nahi hai")
        data = bytes(head_part) + b"\n" + bytes(tail_part)
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("pdf preview input sahi nahi hai")
    data = _pdf_strip_streams(bytes(data))
    objects = _pdf_objects_scope(data)
    page_objects = len(_PDF_PAGE_RE.findall(objects))
    declared = None
    count_match = _PDF_COUNT_RE.search(objects)
    if count_match and len(count_match.group(1)) <= 6:
        # Audit6 L2: cap digit length before int() -- a crafted
        # /Count with >4,300 digits raised ValueError (500 shape)
        # instead of returning metadata with count unknown.
        value = int(count_match.group(1))
        if 0 < value <= 100_000:
            declared = value
    # Audit17 data-L10: /Root -> /Pages -> /Count is the page
    # tree's own count; a nested Pages node's declared count
    # (or a planted one) does not override it.
    verified = None
    root_ref = _pdf_trailer_ref(data, b"Root")
    if root_ref is not None:
        catalog = _pdf_object_body(data, *root_ref)
        if catalog is not None:
            pages_ref = _pdf_trailer_ref(catalog, b"Pages")
            pages = (_pdf_object_body(data, *pages_ref)
                     if pages_ref is not None else None)
            if pages is not None:
                count = re.search(rb"/Count\s+(\d{1,6})"
                                  rb"(?![\d])", pages)
                if count and 0 < int(count.group(1)) <= 100_000:
                    verified = int(count.group(1))
    page_count = verified or declared or (page_objects or None)
    if page_count is None:
        page_count_note = ("page objects are compressed or "
                           "unreadable; count not guessed")
    elif verified is None and declared is not None \
            and page_count == declared:
        page_count_note = ("declared page count, not verified "
                           "against the page tree")
    else:
        page_count_note = None
    first_page = None
    box = _PDF_MEDIABOX_RE.search(objects)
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
    # Audit17 data-L10: the trailer /Info object is the
    # document-info dictionary; when it resolves in the
    # window, title/author come from there only, never from
    # an earlier planted dict. Unresolvable (compressed xref)
    # falls back to the stream-stripped first match.
    info_scope = data
    info_ref = _pdf_trailer_ref(data, b"Info")
    if info_ref is not None:
        info_body = _pdf_object_body(data, *info_ref)
        if info_body is not None:
            info_scope = info_body
    info = {}
    for key in (b"Title", b"Author"):
        value = _pdf_info_string(info_scope, key)
        if value:
            info[key.decode("ascii").lower()] = value
    return {
        "format": "pdf",
        "pdf_version": version,
        "page_count": page_count,
        "page_count_note": page_count_note,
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
    if type(value) is not str:
        return ""  # fuzz round 34: evil str __iter__ raised raw
    # Fuzz round 15: absurd cap shapes clamp to the shipped range
    # instead of crashing the slice.
    if type(cap) is not int:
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
        try:
            handle.seek(0)
            head = handle.read(HEAD_BYTES)
        except Exception:
            # Audit17 data-L14: closed/unreadable handle, as
            # the text branch already handled.
            head = b""
        if not isinstance(head, (bytes, bytearray)):
            head = b""
        parsed = _IMAGE_PARSERS[ext](bytes(head))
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
