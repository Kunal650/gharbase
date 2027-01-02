"""GharBase file-storage upload jail (Wave 4, Task 30 of 10,000).

Copy of the Wave 2 Task 13 module with the Wave 3 Task 24 security-audit
findings M2 (storage half) and M3 fixed; Wave 2 itself is untouched:

* M2 -- the global lock is no longer held across upload streaming or
  content validation. It is held only briefly for quota/metadata
  accounting. In-flight uploads/extracts hold *reservations* (bytes +
  count slots) taken under the lock, so concurrent uploads proceed in
  parallel while the per-owner quota stays exact under races: committed
  bytes + reserved bytes never exceed the quota. An operation blocked
  only by other in-flight reservations waits up to
  ``quota_wait_seconds`` (it holds no bytes while waiting); a streaming
  upload that needs to grow its reservation yields (quota error) to an
  older in-flight operation rather than deadlocking against it, so in a
  quota race at least the oldest operation can always finish.
* M3 -- zip extraction is quota'd and cleaned up. Extracted bytes are
  charged to the owner's byte quota, extracted file count to the
  owner's file-count quota, and live extracts are capped per owner
  (``max_owner_extracts``). Every extract is registered in the metadata
  DB with an expiry (``extract_ttl_seconds``, default 24 h); expired
  extracts are swept opportunistically on store/extract, at startup,
  and via ``cleanup_expired_extracts()``. ``delete_extract()`` frees an
  extract early, and deleting a source .zip cascades to its extracts.
  Repeat extraction therefore cannot fill the disk: each repeat is
  charged again until earlier extracts expire or are deleted.

Python standard library only. Implements the upload-jail rules from
Wave 1 Task 5 (security design) section 3.6:

* Uploads live in a jail directory that must not overlap any served /
  static path (checked at construction, both directions).
* Stored filenames are server-generated (``secrets.token_hex(16)`` plus a
  validated extension). The user's original filename is metadata only and
  is never used as a filesystem path, which neutralises traversal names,
  double extensions, null bytes and Windows reserved names.
* Extension allowlist + magic-byte verification. The client-supplied
  Content-Type is never consulted. Script / HTML / SVG content is
  rejected even when renamed to an allowed extension.
* Size quotas per file and per owner (plus a per-owner file-count cap),
  enforced while streaming to disk -- uploads are never loaded whole
  into RAM by this module.
* Path-traversal and zip-slip defences: every resolved path is verified
  to stay inside the jail; symlinks escaping the jail are refused;
  archives are validated (entry names, symlink entries, entry count,
  uncompressed size, compression ratio, dangerous inner extensions)
  before anything is extracted, and extraction only ever happens into a
  fresh server-chosen directory inside the jail. Inner entries get the
  same content checks as direct uploads by extension (image/PDF/OOXML
  magic, text + formula rules for text-shaped and extensionless
  entries) under a total scanned-bytes cap (Audit9 data-L3); unknown
  binary-ish extensions (.bin, .dat) remain extension-only.
* Startup reconciliation (Audit9 data-L5): committed files under
  ``files/`` with no metadata row (crash between replace and DB
  commit, or between row deletion and unlink) are removed once
  older than a 1-hour grace period; registered files are never
  touched.
* Safe serving metadata: validated Content-Type, ``nosniff``,
  ``Content-Security-Policy: sandbox`` and a sanitised
  Content-Disposition (inline for images, attachment for everything
  else). The HTTP layer must serve through these headers and must never
  static-serve the jail directory.
* Owner checks on get / read / list / delete / extract. "Not yours" and
  "does not exist" raise the same error, so file IDs cannot be probed
  across owners (IDOR defence).

Honest limits (also in README.md): no antivirus/malware scanning, no
EXIF stripping yet, a polyglot file that is a valid image *and* carries
appended markup is contained by nosniff + CSP sandbox + image
Content-Type rather than detected, and quota accounting (including
in-flight reservations) is exact within one process (the GharBase MVP
is a single process by design). Extracted bytes double-count against
quota while both the .zip and its extract exist, because both occupy
disk. An upload that loses a quota race may already have streamed some
bytes to a temp file before being rejected; the temp file is removed
and no quota is consumed.
"""

from __future__ import annotations

import binascii
import bz2
import codecs
import contextlib
import io
import lzma
import struct
import zlib
from array import array
from bisect import bisect_left, bisect_right
import hashlib
import math
import os
import posixpath
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
import unicodedata
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterable, Optional, Union
from urllib.parse import quote, unquote

try:
    from ._zipbound import ZipBoundError, bounded_zip_entry_count
    from .csv_import import (FORMULA_LEAD_JUNK, SPOOFING_CHARS_RE,
                             cell_is_formula)
    from .identity import (canonical_owner_id, chmod_sqlite_files,
                           prepare_private_sqlite)
except ImportError:  # standalone module use (copied out of the package)
    from _zipbound import ZipBoundError, bounded_zip_entry_count
    from csv_import import (FORMULA_LEAD_JUNK, SPOOFING_CHARS_RE,
                            cell_is_formula)
    from identity import (canonical_owner_id, chmod_sqlite_files,
                          prepare_private_sqlite)

__all__ = [
    "StorageError",
    "ValidationError",
    "QuotaExceededError",
    "NotFoundError",
    "UnsafeArchiveError",
    "FileRecord",
    "ExtractRecord",
    "ServingInfo",
    "UploadJail",
    "ALLOWED_EXTENSIONS",
]

_CHUNK = 256 * 1024
_OWNER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_FILE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_EXTRACT_ID_RE = re.compile(r"^[0-9a-f]{32}-[0-9a-f]{8}$")
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

# extension -> (content_type, serve_inline)
ALLOWED_EXTENSIONS: dict[str, tuple[str, bool]] = {
    ".png": ("image/png", True),
    ".jpg": ("image/jpeg", True),
    ".jpeg": ("image/jpeg", True),
    ".gif": ("image/gif", True),
    ".webp": ("image/webp", True),
    ".pdf": ("application/pdf", False),
    ".txt": ("text/plain; charset=utf-8", False),
    ".csv": ("text/csv; charset=utf-8", False),
    ".md": ("text/markdown; charset=utf-8", False),
    ".zip": ("application/zip", False),
    ".docx": (
        "application/vnd.openxmlformats-officedocument"
        ".wordprocessingml.document",
        False,
    ),
    ".xlsx": (
        "application/vnd.openxmlformats-officedocument"
        ".spreadsheetml.sheet",
        False,
    ),
}

_TEXT_EXTENSIONS = {".txt", ".csv", ".md"}
_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
# Audit13 data-L12: header dimension caps for image uploads. A
# 69-byte PNG declaring 100000x100000 was accepted and served
# inline; the browser decode is the decompression-bomb sink.
# Caps are generous for real photos/scans (a 100 MP image, a
# 32768px side) and refuse only absurd declared geometry.
# Headers that cannot be parsed stay magic-only (a truncated
# header declares no geometry a decoder can allocate from);
# that is the honest limit of a header-only check.
# Audit19 data-L5: the canvas/logical-screen alone is not the
# allocation geometry -- a GIF frame descriptor or WebP
# VP8/VP8L/ANMF frame larger than its canvas, and a JPEG SOF
# sitting past the 256 KiB head window behind APP padding,
# stored. Frame geometry is judged against the caps AND the
# canvas, and direct/inner validation walks JPEG segments /
# GIF blocks / WebP chunks by seeking (bounded by the per-file
# cap) instead of trusting the head window.
MAX_IMAGE_DIMENSION = 32768
MAX_IMAGE_PIXELS = 100_000_000
_IMAGE_HEAD_BYTES = 256 * 1024
# Audit34 data-L2: PNG compressed ancillary chunks (iCCP,
# zTXt, compressed iTXt) were never size-judged, so a 51 KB
# PNG whose iCCP profile decompresses to 50 MiB stored --
# ~1000x amplification handed to any decoder/previewer that
# expands ancillary chunks, while the zip route refuses a
# 100x ratio bomb. The PNG walk now bounded-decompresses
# those payloads (streaming, output capped, never
# materialised past the cap) and refuses past 1 MiB
# decompressed per chunk / 4 MiB per file in aggregate.
# Real ICC profiles and text chunks sit far below both.
MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES = 1024 * 1024
MAX_PNG_ANCILLARY_TOTAL_DECOMPRESSED_BYTES = 4 * 1024 * 1024
# Dense-shape bound for the same walk: exact aggregate
# judgement is per chunk, so a file of nothing but tiny
# compressed ancillary chunks would pay Python+zlib per
# unit at the file/scanned-inner caps. The PNG spec
# allows one iCCP; 256 compressed ancillary chunks in
# total is far past any real profile/text set, and past
# it the file refuses fail-closed like the other
# density trades.
MAX_PNG_ANCILLARY_CHUNKS = 256
# Audit34 data-L1 dense bound, same shape: APP1 segments
# are scanned for an EXIF thumbnail SOF, so an APP1-dense
# JPEG would pay the scan per unit at the caps. Real
# files carry a handful (EXIF, XMP, XMP extension); past
# 64 APP1 segments the file refuses fail-closed.
MAX_JPEG_APP1_SEGMENTS = 64


def _image_dimensions(extension: str, head: bytes):
    """(width, height) from fixed header fields, or None when
    the header does not declare parseable geometry. Header-only,
    mirroring preview.py; nothing is decoded.

    Fuzz round 24: an absurd head (None/int/str/list) crashed
    len() raw for a real image extension, and declared zero
    geometry returned (0, 0) judged safe. Absurd heads and
    zero geometry are no dimensions (preview.py's _dims agrees:
    1 <= width). _image_dimensions_too_large judges an absurd
    head too large (fail closed); zero/truncated geometry
    declares nothing a decoder can allocate from, so it keeps
    the documented magic-only limit."""
    if not isinstance(head, (bytes, bytearray, memoryview)):
        return None
    head = bytes(head[:_IMAGE_HEAD_BYTES])
    dims = _image_dimensions_raw(extension, head)
    if dims is None or dims[0] < 1 or dims[1] < 1:
        return None
    return dims


def _image_dimensions_raw(extension: str, head: bytes):
    if extension == ".png":
        if len(head) >= 24 and head[12:16] == b"IHDR":
            return (int.from_bytes(head[16:20], "big"),
                    int.from_bytes(head[20:24], "big"))
        return None
    if extension == ".gif":
        if len(head) >= 10:
            return (int.from_bytes(head[6:8], "little"),
                    int.from_bytes(head[8:10], "little"))
        return None
    if extension == ".webp":
        if len(head) < 21:
            return None
        chunk = head[12:16]
        if chunk == b"VP8X" and len(head) >= 30:
            return (int.from_bytes(head[24:27], "little") + 1,
                    int.from_bytes(head[27:30], "little") + 1)
        if chunk == b"VP8L" and len(head) >= 25 \
                and head[20] == 0x2F:
            bits = int.from_bytes(head[21:25], "little")
            return ((bits & 0x3FFF) + 1,
                    ((bits >> 14) & 0x3FFF) + 1)
        if chunk == b"VP8 " and len(head) >= 30 \
                and head[23:26] == b"\x9d\x01\x2a":
            return (int.from_bytes(head[26:28], "little") & 0x3FFF,
                    int.from_bytes(head[28:30], "little") & 0x3FFF)
        return None
    if extension in (".jpg", ".jpeg"):
        pos = 2
        while pos + 4 <= len(head):
            if head[pos] != 0xFF:
                return None
            marker = head[pos + 1]
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            if marker == 0xDA:  # start of scan: no SOF seen
                return None
            length = int.from_bytes(head[pos + 2:pos + 4], "big")
            if length < 2:
                return None
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6,
                          0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE,
                          0xCF):
                if length < 8 or pos + 9 > len(head):
                    return None
                return (int.from_bytes(
                            head[pos + 7:pos + 9], "big"),
                        int.from_bytes(
                            head[pos + 5:pos + 7], "big"))
            pos += 2 + length
        return None
    return None


def _geometry_too_large(width: int, height: int) -> bool:
    return (width > MAX_IMAGE_DIMENSION
            or height > MAX_IMAGE_DIMENSION
            or width * height > MAX_IMAGE_PIXELS)


def _gif_geometries(data: bytes):
    """(canvas, [(frame_w, frame_h), ...]) from GIF block walk
    over ``data`` (Audit19 data-L5). Stops at the trailer, an
    unknown block, or truncation -- frames already seen are
    still judged; a frame past the supplied bytes is the
    caller's stream walk to find."""
    if len(data) < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return None, []
    canvas = (int.from_bytes(data[6:8], "little"),
              int.from_bytes(data[8:10], "little"))
    pos = 13
    if data[10] & 0x80:  # global colour table
        pos += 3 * (2 ** ((data[10] & 0x07) + 1))
    frames = []
    while pos < len(data):
        block = data[pos]
        pos += 1
        if block == 0x3B:  # trailer
            break
        if block == 0x21:  # extension: label + sub-blocks
            pos += 1
        elif block == 0x2C:  # image descriptor
            if pos + 9 > len(data):
                break
            frames.append(
                (int.from_bytes(data[pos + 4:pos + 6], "little"),
                 int.from_bytes(data[pos + 6:pos + 8], "little")))
            packed = data[pos + 8]
            pos += 9
            if packed & 0x80:  # local colour table
                pos += 3 * (2 ** ((packed & 0x07) + 1))
            pos += 1  # LZW minimum code size
        else:
            break  # unknown block: no further geometry trusted
        while pos < len(data):  # data sub-blocks
            size = data[pos]
            pos += 1 + size
            if size == 0:
                break
    return canvas, frames


def _webp_frame_dims(chunk: bytes, payload: bytes):
    """(width, height) declared by one VP8/VP8L/ANMF payload
    head, or None (Audit19 data-L5)."""
    if chunk == b"VP8 " and len(payload) >= 10 \
            and payload[3:6] == b"\x9d\x01\x2a":
        return (int.from_bytes(payload[6:8], "little") & 0x3FFF,
                int.from_bytes(payload[8:10], "little") & 0x3FFF)
    if chunk == b"VP8L" and len(payload) >= 5 \
            and payload[0] == 0x2F:
        bits = int.from_bytes(payload[1:5], "little")
        return ((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1)
    if chunk == b"ANMF" and len(payload) >= 16:
        return (int.from_bytes(payload[6:9], "little") + 1,
                int.from_bytes(payload[9:12], "little") + 1)
    return None


def _webp_geometries(data: bytes):
    """(canvas, [frame dims]) from a WebP chunk walk over
    ``data`` (Audit19 data-L5). A plain VP8/VP8L file's frame
    IS the canvas; a VP8X file's frames must fit its canvas,
    including the sub-frame inside an ANMF chunk."""
    if len(data) < 20 or data[:4] != b"RIFF" \
            or data[8:12] != b"WEBP":
        return None, []
    canvas = None
    frames = []
    pos = 12
    while pos + 8 <= len(data):
        chunk = data[pos:pos + 4]
        size = int.from_bytes(data[pos + 4:pos + 8], "little")
        payload = data[pos + 8:pos + 8 + size]
        if chunk == b"VP8X" and len(payload) >= 10:
            canvas = (int.from_bytes(payload[4:7], "little") + 1,
                      int.from_bytes(payload[7:10], "little") + 1)
        else:
            dims = _webp_frame_dims(chunk, payload)
            if dims is not None:
                frames.append(dims)
            if chunk == b"ANMF" and len(payload) >= 24:
                sub = _webp_frame_dims(payload[16:20],
                                       payload[24:])
                if sub is not None:
                    frames.append(sub)
        if size > len(data):  # truncated chunk: stop, judged above
            break
        pos += 8 + size + (size & 1)
    if canvas is None and frames:
        canvas = frames[0]
    return canvas, frames


def _png_frame_too_large(canvas, frame) -> bool:
    """One APNG fcTL frame (width, height, x, y) against the
    IHDR canvas and the global caps (Audit24 data-L5). The
    APNG spec requires a non-empty frame inside the canvas;
    a frame with no parseable canvas to fit is unjudgeable
    and refuses fail-closed, like the GIF/WebP frame rule."""
    width, height, x_offset, y_offset = frame
    if width < 1 or height < 1 \
            or _geometry_too_large(width, height):
        return True
    return canvas is None or x_offset + width > canvas[0] \
        or y_offset + height > canvas[1]


def _png_geometries(data: bytes):
    """(canvas, [(frame_w, frame_h, x, y)], malformed_fcTL)
    from a PNG chunk walk over ``data`` (Audit24 data-L5:
    the IHDR canvas alone was judged, so an acTL/fcTL frame
    declaring 40,000x40,000 over a 1x1 canvas stored, direct
    and zip-inner, where the GIF twin refused). Every fcTL
    chunk is judged, acTL or not -- fcTL is a reserved APNG
    chunk name, so a non-APNG PNG carrying one is refused
    fail-closed rather than waved through as ancillary.
    A fcTL whose declared length is not the APNG-fixed 26
    bytes is malformed; one truncated by the supplied bytes
    still yields its frame when the geometry fields are
    present (the stream walk judges the whole file either
    way). The walk stops at IEND: bytes after it are the
    documented polyglot-appendage limit, not frames."""
    if len(data) < 8 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None, [], False
    canvas = None
    frames = []
    malformed = False
    pos = 8
    first = True
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        chunk = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + length]
        if chunk == b"IEND":
            break
        if first and chunk == b"IHDR" and length >= 13 \
                and len(payload) >= 13:
            canvas = (int.from_bytes(payload[0:4], "big"),
                      int.from_bytes(payload[4:8], "big"))
        elif chunk == b"fcTL":
            if length != 26:
                malformed = True
            elif len(payload) >= 20:
                frames.append((
                    int.from_bytes(payload[4:8], "big"),
                    int.from_bytes(payload[8:12], "big"),
                    int.from_bytes(payload[12:16], "big"),
                    int.from_bytes(payload[16:20], "big")))
        first = False
        if length > len(data):  # truncated chunk: judged above
            break
        pos += 12 + length
    return canvas, frames, malformed


def _sniffed_image_extension(head: bytes):
    """Raster-image extension by magic bytes, or None
    (Audit34 data-L1: OOXML media judged by sniffed magic,
    not part name). Mirrors _magic_matches' image set."""
    if not isinstance(head, (bytes, bytearray, memoryview)):
        return None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if head.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(head) >= 12 and head[:4] == b"RIFF" \
            and head[8:12] == b"WEBP":
        return ".webp"
    return None


def _image_dimensions_too_large(extension: str,
                                head: bytes) -> bool:
    if extension in (".png", ".gif", ".webp", ".jpg", ".jpeg") \
            and not isinstance(head, (bytes, bytearray, memoryview)):
        return True  # fuzz round 24: absurd head, fail closed
    if not isinstance(head, (bytes, bytearray, memoryview)):
        return False
    data = bytes(head)
    dims = _image_dimensions_raw(
        extension, data[:_IMAGE_HEAD_BYTES])
    if dims is not None and _geometry_too_large(*dims):
        return True
    # Audit19 data-L5: frame geometry inside the supplied bytes,
    # judged against the caps and the canvas it must fit.
    # Audit24 data-L5: PNG/APNG fcTL frames join the rule.
    if extension == ".png":
        canvas, frames, malformed = _png_geometries(data)
        if malformed:
            return True
        return any(_png_frame_too_large(canvas, frame)
                   for frame in frames)
    if extension == ".gif":
        canvas, frames = _gif_geometries(data)
    elif extension == ".webp":
        canvas, frames = _webp_geometries(data)
    else:
        return False
    for width, height in frames:
        if _geometry_too_large(width, height):
            return True
        if canvas is not None and (width > canvas[0]
                                   or height > canvas[1]):
            return True
    return False


# Audit22 data-M1: the geometry walk parses from in-memory
# chunks of this size, refilled only near a chunk end. The old
# walk issued 1-2-byte reads (and seek-skips) per JPEG segment /
# GIF sub-block / WebP chunk; through the zip entry reader each
# tiny read re-fed the decompressor (deflate) or re-read a fresh
# 64 KiB slice (stored), so a 211 KB zip of segment-dense inner
# JPEGs burned ~19 s of CPU. Parsing a buffered chunk makes the
# walk linear in the bytes the caller already capped, at the
# same verdicts: truncation/unknown structure still keeps the
# magic-only limit, and payload skips past EOF still end the
# walk with no declared geometry judged.
_WALK_CHUNK = 256 * 1024
_SOF_MARKERS = frozenset((
    0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA,
    0xCB, 0xCD, 0xCE, 0xCF))
# A run of small ordinary JPEG segments / GIF data
# sub-blocks / WebP chunks that declare no geometry is a
# walk no-op and is the density worst case (2-12
# bytes/unit at the caps: the 40 MiB scanned-inner charge
# admits ~19.5M GIF sub-blocks or ~4.9M JPEG segments /
# WebP chunks, seconds of per-unit Python even buffered).
# Skip such runs in C instead of per-unit Python; larger
# units are sparse enough for the inline loops below.
# Every alternative is fixed-size and told apart by its
# name/size bytes, and the run quantifier is possessive
# (Python 3.11+), so matching stays linear with no
# backtracking blow-up on a near-miss run: a unit that
# matches any alternative consumes exactly its own bytes,
# and a unit that matches none ends the run for the slow
# step, at the same verdicts as the per-unit walk.
#
# JPEG: ordinary length-bearing markers only -- all except
# fill 0xFF, standalone 0x01/0xD0-0xD8, SOS 0xDA and the
# SOF set above -- with length 2-33 (payload 0-31 bytes).
# Audit34 data-L1: APP1 (0xE1) is excluded from the plain
# run -- an EXIF APP1 can embed a thumbnail JPEG whose SOF
# declares its own geometry -- and joins only in the
# no-SOI form below: a small APP1 whose payload contains
# no FF D8 cannot carry a thumbnail stream, so it stays a
# C-speed no-op; any other APP1 takes the slow step, which
# scans the payload for a thumbnail SOF.
_JPEG_SMALL_SEGMENT_RUN = re.compile(
    rb"(?:\xff[\x00\x02-\xbf\xc4\xc8\xcc\xd9\xdb-\xe0\xe2-\xfe](?:"
    + b"|".join(
        rb"\x00\x%02x" % length
        + (b".{%d}" % (length - 2) if length > 3
           else b"." * (length - 2))
        for length in range(2, 34))
    + rb")|\xff\xe1(?:"
    + b"|".join(
        rb"\x00\x%02x" % length
        + (rb"(?:[^\xff]|\xff(?!\xd8)){%d}+" % (length - 2)
           if length > 2 else b"")
        for length in range(2, 34))
    + rb"))++",
    re.DOTALL)
# GIF: data sub-blocks of 1-63 payload bytes. The zero-size
# terminator is not in the run; the walk still sees it and
# moves to the next block.
_GIF_SUBBLOCK_ALTERNATIVES = b"|".join(
    rb"\x%02x" % size
    + (b".{%d}" % size if size > 1 else b".")
    for size in range(1, 64))
_GIF_SUBBLOCK_RUN = re.compile(
    rb"(?:" + _GIF_SUBBLOCK_ALTERNATIVES + rb")++",
    re.DOTALL)
# Audit23 data-M2: Task 527's run-skip covered sub-blocks
# inside one GIF extension/image, but a whole comment
# extension is 5 bytes (21 FE 01 61 00), so extension-dense
# GIFs re-entered the Python block loop per unit (a 132,760 B
# zip of inner comment-extension GIFs took 3.2-3.6 s; a direct
# 8 MB one 4.4-4.7 s). The block run below skips whole inert
# blocks in C: any extension (the walk judges no label, only
# its sub-blocks) and any image descriptor whose frame fits
# the canvas (the canvas itself already passed the geometry
# caps, so a frame inside it cannot exceed them either),
# each followed by small sub-blocks and the zero terminator.
# The size-byte lookahead keeps the 63 sub-block alternatives
# from being tried at every terminator (the empty-extension
# unit is 3 bytes). A block with a sub-block over 63 payload
# bytes, a frame over the canvas, the trailer, or an unknown
# block byte ends the run for the per-block walk below, at
# the same verdicts. Compiled per canvas (bounded cache):
# the descriptor alternatives encode "width/height fit".
_GIF_SMALL_SUBBLOCKS = (
    rb"(?:(?=[\x01-\x3f])(?:"
    + _GIF_SUBBLOCK_ALTERNATIVES + rb"))*+")
_GIF_BLOCK_RUN_CACHE: dict = {}


def _gif_dim_pattern(limit: int) -> bytes:
    """Little-endian 16-bit value at most ``limit``."""
    if limit >= 0xFFFF:
        return rb".."
    high, low = limit >> 8, limit & 0xFF
    if high == 0:
        return rb"[\x00-\x%02x]\x00" % low
    return (rb"(?:.[\x00-\x%02x]|[\x00-\x%02x]\x%02x)"
            % (high - 1, low, high))


def _gif_block_run(canvas) -> re.Pattern:
    run = _GIF_BLOCK_RUN_CACHE.get(canvas)
    if run is not None:
        return run
    width = _gif_dim_pattern(canvas[0])
    height = _gif_dim_pattern(canvas[1])
    extension = rb"\x21." + _GIF_SMALL_SUBBLOCKS + rb"\x00"
    descriptor = (
        rb"\x2c...." + width + height
        + rb"[\x00-\x7f]." + _GIF_SMALL_SUBBLOCKS + rb"\x00")
    # Local colour table: packed flag 0x80 plus size exponent
    # e in the low bits (interlace/sort/reserved bits vary),
    # then 3 * 2**(e+1) table bytes before the LZW byte.
    descriptor_lct = b"|".join(
        rb"\x2c...." + width + height + rb"["
        + b"".join(rb"\x%02x" % (0x80 | (bits << 3) | exp)
                   for bits in range(16))
        + rb"].{%d}." % (3 * (2 ** (exp + 1)))
        + _GIF_SMALL_SUBBLOCKS + rb"\x00"
        for exp in range(8))
    run = re.compile(
        rb"(?:" + extension + rb"|" + descriptor + rb"|"
        + descriptor_lct + rb")++",
        re.DOTALL)
    if len(_GIF_BLOCK_RUN_CACHE) >= 32:
        _GIF_BLOCK_RUN_CACHE.clear()
    _GIF_BLOCK_RUN_CACHE[canvas] = run
    return run


def _webp_size_alternatives(lo: int, hi: int) -> bytes:
    """``size + payload + pad`` alternatives for WebP chunk
    sizes lo..hi (little-endian size, high bytes zero)."""
    return b"|".join(
        rb"\x%02x\x00\x00\x00" % size
        + (b".{%d}" % (size + (size & 1))
           if size + (size & 1) > 1
           else b"." * (size + (size & 1)))
        for size in range(lo, hi + 1))


# WebP: chunks of at most 63 payload bytes that declare no
# geometry the walk judges --
# * any name, size 0-4 (VP8L needs 5 payload bytes, VP8 /
#   VP8X need 10, ANMF needs 16, so nothing is declared);
# * a non-geometry name (not VP8X/VP8 /VP8L/ANMF), any
#   small size;
# * VP8X / VP8 with size 5-9 (too short to declare);
# * VP8 size 10-63 whose frame signature is absent;
# * VP8L size 5-63 whose signature byte is absent;
# * ANMF size 5-15 (too short to declare).
# A geometry-bearing chunk (VP8X/VP8 /VP8L/ANMF with the
# payload and signature to declare) ends the run and is
# judged by the inline/slow steps, canvas state included.
_WEBP_NON_GEOMETRY_NAME = (
    rb"(?:[^VA]...|V[^P]..|VP[^8].|VP8[^XL ]"
    rb"|A[^N]..|AN[^M].|ANM[^F])")
_WEBP_SMALL_CHUNK_RUN = re.compile(
    rb"(?:.{4}(?:"
    + _webp_size_alternatives(0, 4)
    + rb")|"
    + _WEBP_NON_GEOMETRY_NAME
    + rb"(?:"
    + _webp_size_alternatives(5, 63)
    + rb")|VP8X(?:"
    + _webp_size_alternatives(5, 9)
    + rb")|VP8 (?:"
    + _webp_size_alternatives(5, 9)
    + rb")|VP8 (?:"
    + b"|".join(
        rb"\x%02x\x00\x00\x00" % size
        + rb"...(?:[^\x9d]..|\x9d[^\x01].|\x9d\x01[^\x2a])"
        + (b".{%d}" % (size + (size & 1) - 6)
           if size + (size & 1) - 6 > 1
           else b"." * (size + (size & 1) - 6))
        for size in range(10, 64))
    + rb")|VP8L(?:"
    + b"|".join(
        rb"\x%02x\x00\x00\x00" % size
        + rb"[^\x2f]"
        + (b".{%d}" % (size + (size & 1) - 1)
           if size + (size & 1) - 1 > 1
           else b"." * (size + (size & 1) - 1))
        for size in range(5, 64))
    + rb")|ANMF(?:"
    + _webp_size_alternatives(5, 15)
    + rb"))++",
    re.DOTALL)
# Audit23 data-M2 (sibling shape): an ANMF chunk with exactly
# the 16-byte frame header and no sub-chunk is 24 bytes, so
# ANMF-dense WebP re-entered the inline chunk loop per unit
# (~0.9 s at 4.8 MB in the audit probe). Skip runs of ANMF
# chunks whose frame fits the canvas (or, before any VP8X
# canvas, a conservative 10000x10000 bound inside the pixel
# cap) in C. A larger ANMF (sub-chunk to judge), a frame over
# the bound, or any other chunk ends the run for the inline
# loop below, at the same verdicts. Compiled per canvas
# (bounded cache), like the GIF block run.
_WEBP_ANMF_RUN_CACHE: dict = {}


def _webp_dim_pattern(limit: int) -> bytes:
    """Little-endian 24-bit ``dimension - 1`` for a frame
    dimension at most ``limit`` (limit at least 1)."""
    value = limit - 1
    if value >= 0xFFFFFF:
        return rb"..."
    high, rest = value >> 16, value & 0xFFFF
    mid, low = rest >> 8, rest & 0xFF
    if high == 0 and mid == 0:
        return rb"[\x00-\x%02x]\x00\x00" % low
    if high == 0:
        return (rb"(?:.[\x00-\x%02x]\x00"
                rb"|[\x00-\x%02x]\x%02x\x00)"
                % (mid - 1, low, mid))
    return (rb"(?:..[\x00-\x%02x]"
            rb"|.[\x00-\x%02x]\x%02x"
            rb"|[\x00-\x%02x]\x%02x\x%02x)"
            % (high - 1, mid - 1 if mid else 0, high,
               low, mid, high)) if mid else (
        rb"(?:..[\x00-\x%02x]"
        rb"|[\x00-\x%02x]\x00\x%02x)"
        % (high - 1, low, high))


def _webp_anmf_run(canvas) -> re.Pattern:
    run = _WEBP_ANMF_RUN_CACHE.get(canvas)
    if run is not None:
        return run
    if canvas is None:
        width_limit = height_limit = 10000
    else:
        width_limit = max(1, min(canvas[0], MAX_IMAGE_DIMENSION))
        height_limit = max(1, min(canvas[1], MAX_IMAGE_DIMENSION))
    run = re.compile(
        rb"(?:ANMF\x10\x00\x00\x00......"
        + _webp_dim_pattern(width_limit)
        + _webp_dim_pattern(height_limit)
        + rb"....)++",
        re.DOTALL)
    if len(_WEBP_ANMF_RUN_CACHE) >= 32:
        _WEBP_ANMF_RUN_CACHE.clear()
    _WEBP_ANMF_RUN_CACHE[canvas] = run
    return run


# Audit24 data-L5: PNG chunks of at most 63 payload bytes
# that declare no frame geometry the walk judges -- any
# type except fcTL (frame geometry) and IEND (walk end) --
# skip in C like the WebP small-chunk run, so a chunk-dense
# PNG (12-byte empty chunks) does not re-enter the Python
# loop per unit. The first chunk never takes the run: the
# IHDR canvas must be read before any frame is judged, and
# a later IHDR is inert here exactly as in the head walk
# (the documented second-IHDR limit). A fcTL/IEND chunk, a
# larger chunk, or a chunk crossing the buffer end ends
# the run for the per-chunk walk at the same verdicts.
# Audit34 data-L2: compressed ancillary chunks (iCCP/zTXt/
# iTXt) also end the run -- their decompressed size is
# judged per chunk (see MAX_PNG_ANCILLARY_* above), and a
# run-skipped chunk would escape the aggregate cap.
_PNG_SMALL_CHUNK_RUN = re.compile(
    rb"(?:\x00\x00\x00(?:"
    + b"|".join(
        rb"\x%02x(?!(?:fcTL|IEND|iCCP|zTXt|iTXt))...." % size
        + (b".{%d}" % (size + 4) if size + 4 > 1
           else b"." * (size + 4))
        for size in range(0, 64))
    + rb"))++",
    re.DOTALL)
# Audit24 data-L5 (sibling shape): a run of canvas-fitting
# fcTL frames at offset 0,0 (the ordinary full-frame APNG
# shape, 38 bytes a unit) skips in C like the GIF/WebP
# fitting-frame runs. A frame with an offset, a zero or
# over-canvas dimension, or a wrong length ends the run
# for the per-chunk walk at the same verdicts. Compiled
# per canvas (bounded cache), like the GIF block run; the
# canvas already passed the geometry caps, so a fitting
# frame cannot exceed them either.
_PNG_FCTL_RUN_CACHE: dict = {}


def _png_dim_pattern(limit: int) -> bytes:
    """Big-endian 32-bit value in 1..``limit`` (limit at
    most 32768: the canvas passed the dimension cap)."""
    high, low = limit >> 8, limit & 0xFF
    if high == 0:
        return rb"\x00\x00\x00[\x01-\x%02x]" % low
    if high == 1:
        return (rb"\x00\x00(?:\x00[\x01-\xff]"
                rb"|\x01[\x00-\x%02x])" % low)
    return (rb"\x00\x00(?:\x00[\x01-\xff]"
            rb"|[\x01-\x%02x].|\x%02x[\x00-\x%02x])"
            % (high - 1, high, low))


def _png_fctl_run(canvas) -> re.Pattern:
    run = _PNG_FCTL_RUN_CACHE.get(canvas)
    if run is not None:
        return run
    run = re.compile(
        rb"(?:\x00\x00\x00\x1afcTL...."
        + _png_dim_pattern(canvas[0])
        + _png_dim_pattern(canvas[1])
        + rb"\x00\x00\x00\x00\x00\x00\x00\x00..........)++",
        re.DOTALL)
    if len(_PNG_FCTL_RUN_CACHE) >= 32:
        _PNG_FCTL_RUN_CACHE.clear()
    _PNG_FCTL_RUN_CACHE[canvas] = run
    return run


def _png_ancillary_stream(chunk: bytes, piece: bytes):
    """Compressed stream inside one iCCP/zTXt/iTXt payload
    held whole, or None when the header declares nothing
    compressed to judge (malformed header, unknown
    compression method, uncompressed iTXt text). Mirrors
    the streaming header stages in the PNG walk."""
    cut = piece.find(b"\x00")
    if cut < 0 or cut + 2 > len(piece):
        return None
    if chunk == b"iTXt":
        if piece[cut + 1] != 1 or piece[cut + 2] != 0:
            return None
        rest = piece[cut + 3:]
        for _ in range(2):
            cut = rest.find(b"\x00")
            if cut < 0:
                return None
            rest = rest[cut + 1:]
        return rest
    if piece[cut + 1] != 0:
        return None
    return piece[cut + 2:]


def _jpeg_embedded_too_large(payload: bytes, depth: int = 0) -> bool:
    """Audit34 data-L1: geometry of a JPEG stream embedded
    in an APP1 segment (the EXIF thumbnail). The main SOF
    was judged, but a 10x10 main image carrying a
    65535x65535 thumbnail SOF stored. Every SOI in the
    payload is walked segment by segment to its SOF
    (nested APP1s recurse, depth-capped); truncation or
    non-segment bytes end that candidate, as in the main
    walk's magic-only limit. Payload is one segment, so
    at most 65533 bytes -- the scan is linear in it."""
    start = 0
    while True:
        soi = payload.find(b"\xff\xd8", start)
        if soi < 0:
            return False
        pos = soi + 2
        while pos + 4 <= len(payload):
            if payload[pos] != 0xFF:
                break
            marker = payload[pos + 1]
            if marker == 0xFF:  # fill byte
                pos += 1
                continue
            if marker in (0xD8, 0x01) \
                    or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            if marker in (0xDA, 0xD9):  # scan data / EOI
                break
            length = (payload[pos + 2] << 8) | payload[pos + 3]
            if length < 2:
                break
            if marker in _SOF_MARKERS:
                if length >= 7 and pos + 9 <= len(payload) \
                        and _geometry_too_large(
                            (payload[pos + 7] << 8)
                            | payload[pos + 8],
                            (payload[pos + 5] << 8)
                            | payload[pos + 6]):
                    return True
                break
            if marker == 0xE1 and depth < 8 \
                    and _jpeg_embedded_too_large(
                        payload[pos + 4:pos + 2 + length],
                        depth + 1):
                return True
            pos += 2 + length
        start = soi + 2


def _image_stream_too_large(extension: str, handle) -> bool:
    """Geometry walk over a whole image stream (Audit19
    data-L5): JPEG segments to SOF however much APP padding
    precedes it, GIF blocks to every frame descriptor, WebP
    chunks to every frame, PNG chunks to every APNG fcTL
    frame (Audit24 data-L5). Payloads are skipped, never
    loaded whole; the walk is bounded by the file/entry
    size the caller capped. Truncation/unknown structure
    keeps the magic-only limit (no declared geometry to
    allocate)."""
    try:
        handle.seek(0)
        buf = b""
        pos = 0
        eof = False

        def refill(min_avail: int) -> None:
            nonlocal buf, pos, eof
            if len(buf) - pos >= min_avail or eof:
                return
            buf = buf[pos:]
            pos = 0
            while len(buf) < min_avail and not eof:
                chunk = handle.read(
                    max(_WALK_CHUNK, min_avail - len(buf)))
                if not chunk:
                    eof = True
                else:
                    buf += chunk

        def take(count: int) -> bytes:
            nonlocal pos
            refill(count)
            out = buf[pos:pos + count]
            pos += len(out)
            return out

        def skip(count: int) -> bool:
            """Advance ``count`` bytes; False past EOF (the
            next read would fail there anyway, which every
            call site already treats as walk-over). A skip
            past the buffer seeks the handle, so a huge WebP
            chunk payload is not read through; seeking a zip
            entry decompresses through the skipped span,
            bounded by the entry/file caps already enforced."""
            nonlocal buf, pos
            if count <= 0:
                return True
            avail = len(buf) - pos
            if avail >= count:
                pos += count
                return True
            if eof:
                return False
            buf = b""
            pos = 0
            try:
                handle.seek(count - avail, 1)
            except (OSError, ValueError):
                return False
            return True

        if extension in (".jpg", ".jpeg"):
            if take(2) != b"\xff\xd8":
                return False
            app1_segments = 0
            while True:
                run = _JPEG_SMALL_SEGMENT_RUN.match(buf, pos)
                if run is not None:
                    pos = run.end()
                # Fast path: ordinary length-bearing segments
                # wholly inside the buffer, parsed over local
                # aliases (the segment-dense shape). Anything
                # else -- fill bytes, standalone/SOS/SOF
                # markers, a segment crossing the buffer end,
                # truncation -- falls to the slow step below,
                # which handles exactly one such case.
                b, p, end = buf, pos, len(buf)
                while p + 4 <= end:
                    if b[p] != 0xFF:
                        return False
                    marker = b[p + 1]
                    if marker == 0xFF or marker == 0xE1 or (
                            marker < 0xE0 and (
                                marker == 0xDA
                                or marker in _SOF_MARKERS
                                or marker in (0xD8, 0x01)
                                or 0xD0 <= marker <= 0xD7)):
                        # APP1 breaks too (Audit34 data-L1):
                        # its payload is scanned for an EXIF
                        # thumbnail SOF in the slow step.
                        break
                    length = (b[p + 2] << 8) | b[p + 3]
                    if length < 2:
                        return False
                    nxt = p + 2 + length
                    if nxt > end:
                        break
                    p = nxt
                buf, pos = b, p
                if len(buf) - pos < 4:
                    refill(4)
                    if len(buf) - pos < 2:
                        return False
                if buf[pos] != 0xFF:
                    return False
                marker = buf[pos + 1]
                pos += 2
                while marker == 0xFF:  # padding fill bytes
                    if pos >= len(buf):
                        refill(1)
                        if pos >= len(buf):
                            return False
                    marker = buf[pos]
                    pos += 1
                if marker in (0xD8, 0x01) \
                        or 0xD0 <= marker <= 0xD7:
                    continue
                if marker == 0xDA:  # scan data: SOF judged
                    return False
                if len(buf) - pos < 2:
                    refill(2)
                    if len(buf) - pos < 2:
                        return False
                length = (buf[pos] << 8) | buf[pos + 1]
                pos += 2
                if length < 2:
                    return False
                if marker in _SOF_MARKERS:
                    if len(buf) - pos < 5:
                        refill(5)
                        if len(buf) - pos < 5:
                            return False
                    if _geometry_too_large(
                            (buf[pos + 3] << 8) | buf[pos + 4],
                            (buf[pos + 1] << 8) | buf[pos + 2]):
                        return True
                    # Audit34 data-L1: a fitting main SOF no
                    # longer ends the walk -- an APP1 after
                    # it can still carry an oversized EXIF
                    # thumbnail. Fall through to the payload
                    # skip and keep walking to SOS.
                elif marker == 0xE1:
                    # APP1 (EXIF/XMP): scan the payload for
                    # an embedded thumbnail SOF. One segment
                    # is at most 65533 payload bytes.
                    app1_segments += 1
                    if app1_segments > MAX_JPEG_APP1_SEGMENTS:
                        return True
                    if _jpeg_embedded_too_large(
                            take(length - 2)):
                        return True
                    continue
                payload = length - 2
                if pos + payload <= len(buf):
                    pos += payload
                elif not skip(payload):
                    return False
        if extension == ".gif":
            header = take(13)
            if len(header) < 13 or header[:6] not in (
                    b"GIF87a", b"GIF89a"):
                return False
            canvas = (int.from_bytes(header[6:8], "little"),
                      int.from_bytes(header[8:10], "little"))
            if _geometry_too_large(*canvas):
                return True
            if header[10] & 0x80 and not skip(
                    3 * (2 ** ((header[10] & 0x07) + 1))):
                return False
            gif_block_run = _gif_block_run(canvas)
            while True:
                # Audit23 data-M2: whole inert blocks (extension
                # / canvas-fitting descriptor + small sub-blocks
                # + terminator) skip in C; anything else falls
                # to the per-block walk below, one block at a
                # time. A block crossing the buffer end is not
                # consumed by the run; the walk refills/skips it
                # exactly as before.
                if pos < len(buf):
                    run = gif_block_run.match(buf, pos)
                    if run is not None:
                        pos = run.end()
                        continue
                if pos >= len(buf):
                    refill(1)
                    if pos >= len(buf):
                        return False
                block = buf[pos]
                pos += 1
                if block == 0x3B:  # ';' trailer
                    return False
                if block == 0x21:  # '!' extension label
                    if pos >= len(buf):
                        refill(1)
                        if pos >= len(buf):
                            return False
                    pos += 1
                elif block == 0x2C:  # ',' image descriptor
                    desc = take(9)
                    if len(desc) < 9:
                        return False
                    width = desc[4] | (desc[5] << 8)
                    height = desc[6] | (desc[7] << 8)
                    if _geometry_too_large(width, height) \
                            or width > canvas[0] \
                            or height > canvas[1]:
                        return True
                    if desc[8] & 0x80 and not skip(
                            3 * (2 ** ((desc[8] & 0x07) + 1))):
                        return False
                    if pos >= len(buf):
                        refill(1)
                        if pos >= len(buf):
                            return False
                    pos += 1  # LZW minimum code size
                else:
                    return False
                while True:  # data sub-blocks
                    # Audit22 data-M1: small sub-blocks are a
                    # no-op run (skipped in C); larger ones
                    # wholly inside the buffer take the inline
                    # loop. Only a sub-block crossing the
                    # buffer end, the terminator, or EOF falls
                    # to the slow step below, one at a time.
                    run = _GIF_SUBBLOCK_RUN.match(buf, pos)
                    if run is not None:
                        pos = run.end()
                    b, p, end = buf, pos, len(buf)
                    while p < end:
                        size = b[p]
                        if size == 0 or p + 1 + size > end:
                            break
                        p += 1 + size
                    pos = p
                    if pos >= len(buf):
                        refill(1)
                        if pos >= len(buf):
                            return False
                        continue
                    size = buf[pos]
                    pos += 1
                    if size == 0:
                        break
                    # Crossing the buffer end: skip the
                    # payload through the handle, as before.
                    if not skip(size):
                        return False
        if extension == ".webp":
            header = take(12)
            if len(header) < 12 or header[:4] != b"RIFF" \
                    or header[8:12] != b"WEBP":
                return False
            canvas = None
            while True:
                # Audit23 data-M2: header-only ANMF chunks with
                # a canvas-fitting frame skip in C (see
                # _webp_anmf_run); anything else takes the
                # chunk loop below at the same verdicts.
                if buf[pos:pos + 4] == b"ANMF":
                    run = _webp_anmf_run(canvas).match(buf, pos)
                    if run is not None:
                        pos = run.end()
                        continue
                # Audit22 data-M1: small no-geometry chunks
                # are a no-op run (skipped in C); chunks
                # wholly inside the buffer take the inline
                # loop below, geometry judged from payload
                # bytes in place (same fixed offsets
                # _webp_frame_dims reads, no payload slice or
                # take/skip call per chunk). Only a chunk
                # crossing the buffer end or declaring a
                # size of 256+ falls to the slow step, one
                # at a time.
                run = _WEBP_SMALL_CHUNK_RUN.match(buf, pos)
                if run is not None:
                    pos = run.end()
                b, p, end = buf, pos, len(buf)
                while p + 8 <= end:
                    if b[p + 5] | b[p + 6] | b[p + 7]:
                        break  # size >= 256: slow step
                    size = b[p + 4]
                    total = 8 + size + (size & 1)
                    if p + total > end:
                        break
                    if size <= 4:
                        # Too short to declare geometry,
                        # whatever the name (see run comment).
                        p += total
                        continue
                    first = b[p]
                    if first == 0x56:  # 'V': VP8X/VP8 /VP8L
                        if b[p + 1] != 0x50 or b[p + 2] != 0x38:
                            p += total
                            continue
                        kind = b[p + 3]
                        if kind != 0x58 and kind != 0x4C \
                                and kind != 0x20:
                            p += total
                            continue
                    elif first == 0x41:  # 'A': ANMF
                        if b[p + 1] != 0x4E or b[p + 2] != 0x4D \
                                or b[p + 3] != 0x46:
                            p += total
                            continue
                        kind = 0x46
                    else:
                        p += total
                        continue
                    # Geometry-bearing name; payload at p+8.
                    # ``kind`` is the name's last byte, which
                    # tells the four names apart.
                    if kind == 0x58:  # VP8X canvas
                        if size >= 10:
                            canvas = (
                                (b[p + 12] | b[p + 13] << 8
                                 | b[p + 14] << 16) + 1,
                                (b[p + 15] | b[p + 16] << 8
                                 | b[p + 17] << 16) + 1)
                            if _geometry_too_large(*canvas):
                                return True
                        p += total
                        continue
                    dims = None
                    sub_dims = None
                    if kind == 0x20:  # VP8 frame
                        if size >= 10 and b[p + 11] == 0x9D \
                                and b[p + 12] == 0x01 \
                                and b[p + 13] == 0x2A:
                            dims = (
                                (b[p + 14] | b[p + 15] << 8)
                                & 0x3FFF,
                                (b[p + 16] | b[p + 17] << 8)
                                & 0x3FFF)
                    elif kind == 0x4C:  # VP8L frame
                        if b[p + 8] == 0x2F:
                            bits = (b[p + 9] | b[p + 10] << 8
                                    | b[p + 11] << 16
                                    | b[p + 12] << 24)
                            dims = ((bits & 0x3FFF) + 1,
                                    ((bits >> 14) & 0x3FFF) + 1)
                    elif size >= 16:  # ANMF frame
                        dims = (
                            (b[p + 14] | b[p + 15] << 8
                             | b[p + 16] << 16) + 1,
                            (b[p + 17] | b[p + 18] << 8
                             | b[p + 19] << 16) + 1)
                        if size >= 24:
                            # Sub-chunk head at payload+16,
                            # its payload at payload+24; the
                            # slow step judges it from a
                            # 40-byte payload head, so the
                            # sub-payload length it sees is
                            # min(size, 40) - 24.
                            sub_avail = min(size, 40) - 24
                            sub_dims = _webp_frame_dims(
                                b[p + 24:p + 28],
                                b[p + 32:p + 32 + sub_avail])
                    for candidate in (dims, sub_dims):
                        if candidate is None:
                            continue
                        width, height = candidate
                        if _geometry_too_large(width, height):
                            return True
                        if canvas is not None and (
                                width > canvas[0]
                                or height > canvas[1]):
                            return True
                    p += total
                pos = p
                if len(buf) - pos < 8:
                    refill(8)
                    if len(buf) - pos < 8:
                        return False
                    continue
                # Slow step: one chunk crossing the buffer
                # end or declaring size >= 256.
                chunk = buf[pos:pos + 4]
                size = int.from_bytes(
                    buf[pos + 4:pos + 8], "little")
                pos += 8
                if size == 0:
                    # Empty chunk: no payload head, so no
                    # geometry candidate and no canvas (the
                    # VP8X/frame reads all need payload bytes).
                    continue
                # Only the geometry-bearing payload head is
                # read; the rest of the chunk is skipped. ANMF
                # needs its 16-byte header + sub-chunk head.
                payload = take(min(size, 40))
                if chunk == b"VP8X" and len(payload) >= 10:
                    canvas = (
                        int.from_bytes(payload[4:7], "little") + 1,
                        int.from_bytes(payload[7:10], "little") + 1)
                    if _geometry_too_large(*canvas):
                        return True
                else:
                    candidates = []
                    dims = _webp_frame_dims(chunk, payload)
                    if dims is not None:
                        candidates.append(dims)
                    if chunk == b"ANMF" and len(payload) >= 24:
                        sub = _webp_frame_dims(payload[16:20],
                                               payload[24:])
                        if sub is not None:
                            candidates.append(sub)
                    for width, height in candidates:
                        if _geometry_too_large(width, height):
                            return True
                        if canvas is not None and (
                                width > canvas[0]
                                or height > canvas[1]):
                            return True
                if not skip(size - len(payload) + (size & 1)):
                    return False
        if extension == ".png":
            # Audit24 data-L5: bounded chunk walk to every
            # fcTL frame, however much ancillary padding
            # precedes it (the head window alone missed a
            # frame past 512 B inner / 256 KiB direct).
            # Payloads and CRCs are skipped, never loaded;
            # CRCs are not verified -- a bad-CRC fcTL is
            # judged anyway, fail-closed.
            if take(8) != b"\x89PNG\r\n\x1a\n":
                return False
            canvas = None
            first = True
            # Audit34 data-L2 aggregate decompressed
            # ancillary bytes, counted exactly so the
            # many-chunks boundary judges true.
            ancillary_total = 0
            ancillary_chunks = 0

            def png_ancillary(chunk: bytes, length: int):
                """Judge one iCCP/zTXt/iTXt payload (pos is
                at the payload; consumes payload + CRC).
                True = decompressed past a cap, False =
                within caps, None = truncated (walk over,
                as elsewhere). Decompression is streaming
                with capped output: at most cap+1 bytes are
                ever produced, however large the expansion.
                A malformed header/compression method or a
                corrupt zlib stream expands to nothing a
                decoder can use, so it keeps the magic-only
                limit -- but output produced before the
                corruption is still counted."""
                nonlocal ancillary_total, ancillary_chunks
                ancillary_chunks += 1
                if ancillary_chunks > MAX_PNG_ANCILLARY_CHUNKS:
                    return True
                if length <= 1024:
                    # Fast path: the whole payload is one
                    # take, and zlib.decompress materialises
                    # at most ~1032x it (about 1 MiB at this
                    # length bound) -- bounded, exact, and
                    # far cheaper per chunk than a
                    # decompressobj on dense tiny chunks. A
                    # corrupt stream falls through to the
                    # streaming judge below via a rewind of
                    # the taken bytes is not possible, so
                    # count its produced prefix exactly here.
                    piece = take(length)
                    if len(piece) < length:
                        return None
                    stream = _png_ancillary_stream(chunk, piece)
                    if stream is None:
                        return False if skip(4) else None
                    try:
                        produced = len(zlib.decompress(stream))
                    except zlib.error:
                        # Count the produced prefix exactly,
                        # feeding small slices so the error
                        # cannot hide output already made.
                        decompressor = zlib.decompressobj()
                        produced = 0
                        try:
                            for start in range(
                                    0, len(stream), 64):
                                produced += len(
                                    decompressor.decompress(
                                        stream[start:start + 64],
                                        MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES
                                        + 1 - produced))
                                if produced > \
                                        MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES:
                                    break
                        except zlib.error:
                            pass
                    ancillary_total += produced
                    if produced > \
                            MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES \
                            or ancillary_total > \
                            MAX_PNG_ANCILLARY_TOTAL_DECOMPRESSED_BYTES:
                        return True
                    return False if skip(4) else None
                # Header stages: iCCP/zTXt are keyword NUL,
                # method byte, zlib stream. iTXt is keyword
                # NUL, compression flag, method, language
                # NUL, translated keyword NUL, text (zlib
                # only when the flag is 1; uncompressed
                # text is file-size bounded, not judged).
                nuls_left = 1
                stage = "keyword"
                decompressor = None
                produced = 0
                remaining = length
                while remaining > 0:
                    piece = take(min(remaining, _WALK_CHUNK))
                    if not piece:
                        return None
                    remaining -= len(piece)
                    while piece:
                        if decompressor is not None:
                            allowance = min(
                                MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES
                                - produced,
                                MAX_PNG_ANCILLARY_TOTAL_DECOMPRESSED_BYTES
                                - ancillary_total - produced)
                            try:
                                out = decompressor.decompress(
                                    piece, allowance + 1)
                            except zlib.error:
                                ancillary_total += produced
                                return False if skip(
                                    remaining + 4) else None
                            produced += len(out)
                            if produced > \
                                    MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES \
                                    or ancillary_total + produced > \
                                    MAX_PNG_ANCILLARY_TOTAL_DECOMPRESSED_BYTES:
                                return True
                            piece = b""
                        elif stage == "keyword" or (
                                stage == "itxt_tail"
                                and nuls_left > 0):
                            cut = piece.find(b"\x00")
                            if cut < 0:
                                piece = b""
                            else:
                                piece = piece[cut + 1:]
                                if stage == "keyword":
                                    stage = ("itxt_flag"
                                             if chunk == b"iTXt"
                                             else "method")
                                else:
                                    nuls_left -= 1
                                    if nuls_left == 0:
                                        decompressor = \
                                            zlib.decompressobj()
                        elif stage == "itxt_flag":
                            flag, piece = piece[0], piece[1:]
                            if flag == 0:
                                ancillary_total += produced
                                return False if skip(
                                    remaining + 4) else None
                            if flag != 1:
                                return False if skip(
                                    remaining + 4) else None
                            stage = "method"
                        else:  # compression method byte
                            method, piece = piece[0], piece[1:]
                            if method != 0:
                                return False if skip(
                                    remaining + 4) else None
                            if chunk == b"iTXt":
                                stage = "itxt_tail"
                                nuls_left = 2
                            else:
                                decompressor = \
                                    zlib.decompressobj()
                ancillary_total += produced
                return False if skip(4) else None

            while True:
                if not first and pos < len(buf):
                    if canvas is not None and buf[pos:pos + 8] \
                            == b"\x00\x00\x00\x1afcTL":
                        run = _png_fctl_run(canvas).match(buf, pos)
                    else:
                        run = _PNG_SMALL_CHUNK_RUN.match(buf, pos)
                    if run is not None:
                        pos = run.end()
                        continue
                if len(buf) - pos < 8:
                    refill(8)
                    if len(buf) - pos < 8:
                        return False
                length = int.from_bytes(buf[pos:pos + 4], "big")
                chunk = buf[pos + 4:pos + 8]
                pos += 8
                if chunk == b"IEND":
                    return False
                if first and chunk == b"IHDR":
                    payload = take(min(length, 13))
                    if length >= 13 and len(payload) >= 13:
                        canvas = (
                            int.from_bytes(payload[0:4], "big"),
                            int.from_bytes(payload[4:8], "big"))
                        if _geometry_too_large(*canvas):
                            return True
                    if not skip(length - len(payload) + 4):
                        return False
                elif chunk == b"fcTL":
                    if length != 26:
                        return True
                    payload = take(26)
                    if len(payload) < 20:
                        return False  # truncated, no geometry
                    frame = (
                        int.from_bytes(payload[4:8], "big"),
                        int.from_bytes(payload[8:12], "big"),
                        int.from_bytes(payload[12:16], "big"),
                        int.from_bytes(payload[16:20], "big"))
                    if _png_frame_too_large(canvas, frame):
                        return True
                    if len(payload) < 26:
                        return False  # truncated frame, judged
                    if not skip(4):  # CRC
                        return False
                elif chunk in (b"iCCP", b"zTXt", b"iTXt"):
                    verdict = png_ancillary(chunk, length)
                    if verdict is None:
                        return False  # truncated
                    if verdict:
                        return True
                elif not skip(length + 4):
                    return False
                first = False
    except (OSError, ValueError):
        return False
    return False


# Audit9 data-L3: text-shaped inner-zip entries get the same
# text + formula validation as a direct .txt/.md upload, not just
# an extension check. Extensionless entries (README, LICENSE,
# Makefile) are treated as text-shaped too: a formula/HTML/script
# payload must not store-and-extract merely because it dropped
# its extension. Unknown binary-ish extensions (.bin, .dat, ...)
# remain extension-only -- see the honest limits in README.md.
_TEXT_SHAPED_INNER_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".log", ".text",
    ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".toml",
    ".properties", ".rst", ".srt", ".vtt", ".ics", ".vcf", ".eml",
    # Audit38 data-L2: .vcard is the .vcf twin -- a plain
    # text contact card, so it is text-scanned like .vcf
    # rather than refused by extension.
    ".vcard",
}
# Inner entries whose content is scanned (formula / active /
# magic+EOF / OOXML parts, and images -- Audit22 data-M1: the
# geometry walk reads the whole inner image, so it charges its
# full size too, not the old 512-byte magic head) charge their
# size against the scanned-inner-bytes cap (4x the per-file cap).
_ORPHAN_FILE_GRACE_SECONDS = 3600  # Audit9 data-L5, like tmp/ sweep

# Inner entries with these extensions make a plain .zip upload unsafe to
# hand to any downstream extractor/server, so the archive is rejected.
# Audit11 data-L1: macro-enabled / legacy Office formats and Windows
# script, shortcut and installer payloads rode through the zip route
# even though direct upload refuses them by allowlist. .pptx/.odt/.rtf
# are refused too: unlike inner .docx/.xlsx they get no part scan, and
# each can carry embedded objects / macros / external content.
_DANGEROUS_INNER_EXTENSIONS = {
    ".html", ".htm", ".xhtml", ".svg", ".xml", ".js", ".mjs", ".php",
    ".phtml", ".py", ".pyc", ".sh", ".bash", ".zsh", ".exe", ".dll",
    ".com", ".bat", ".cmd", ".ps1", ".vbs", ".jar", ".war", ".jsp",
    ".asp", ".aspx", ".rb", ".pl", ".cgi", ".zip", ".tar", ".gz",
    ".7z", ".rar",
    # Macro-enabled and legacy/template Office formats.
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".ppsm",
    ".sldm", ".xlam", ".xla", ".xlsb", ".vsdm", ".doc", ".xls",
    ".ppt", ".dot", ".xlt", ".pot", ".pps", ".vsd", ".accdb",
    ".accde", ".mdb", ".pptx", ".odt", ".ods", ".odp", ".rtf",
    # Script / shortcut / installer / executable payloads.
    ".hta", ".lnk", ".url", ".scf", ".msi", ".msp", ".msm", ".apk",
    ".ipa", ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".scr",
    ".wsf", ".wsh", ".jse", ".vbe", ".reg", ".inf", ".cpl",
    ".gadget", ".application", ".appref-ms", ".xbap", ".psm1",
    ".chm", ".mht", ".mhtml", ".swf", ".xap", ".crx", ".ocx",
    ".sys", ".drv", ".elf", ".run", ".command",
    # Audit13 data-L3: desktop-entry / Java Web Start launchers,
    # ebook/container formats that can carry script or embedded
    # objects (.epub/.xps/.vsdx), native code (.wasm/.so/.dylib),
    # macOS automation (.scpt/.workflow/.action) and Office
    # data-carrier formats with embedded objects (.pub/.one/.msg).
    ".desktop", ".jnlp", ".epub", ".xps", ".vsdx", ".wasm", ".so",
    ".dylib", ".scpt", ".workflow", ".action", ".pub", ".one",
    ".msg",
    # Audit15 data-L3: server-side-include HTML (.shtml, same
    # class as .html) and Apache per-directory config
    # (.htaccess -- the inner-extension extraction maps the
    # dotfile basename to ".htaccess") rode through unscanned;
    # either is active content to a downstream web server.
    ".shtml", ".htaccess",
    # Audit16 data-L12: the rest of that class -- SSI variants
    # (.shtm/.stm), server templates (.cshtml/.vbhtml/.razor/
    # .cfm/.erb/.jspx), ASP.NET handlers (.ashx/.asmx/.axd),
    # IIS/app config (.config, incl. web.config), Python
    # launchers (.pyw/.pyz) and mountable disk images
    # (.iso/.img/.vhd/.vhdx) rode through unscanned. A plain
    # .img disk image in a zip is refused fail-closed like the
    # other mountable types.
    ".shtm", ".stm", ".cshtml", ".vbhtml", ".razor", ".cfm",
    ".erb", ".jspx", ".ashx", ".asmx", ".axd", ".config",
    ".pyw", ".pyz", ".iso", ".img", ".vhd", ".vhdx",
    # Audit19 data-L3: the next set of that class -- pickle-
    # family model/data files (code execution on load:
    # .pkl/.pickle/.joblib/.pt/.pth/.npy/.npz/.h5/.hdf5/.onnx/
    # .gguf), PostScript (.ps/.eps), XSLT (.xsl/.xslt),
    # scriptlets and Windows launchers (.sct/.wsc/.msc/
    # .settingcontent-ms/.search-ms/.library-ms/.terminal/
    # .applescript/.psd1), more script/server languages
    # (.cjs/.php3/.php4/.php5/.phar/.fish/.ksh/.csh/.lua/.tcl/
    # .groovy), nested archives and disk images (.cab/.tgz/
    # .xz/.bz2/.zst/.cpio/.vmdk/.qcow2/.vdi/.ova), metafiles
    # (.emf/.wmf), databases with triggers (.sqlite/.db),
    # bytecode/native modules (.class/.dex/.ko/.efi/.ax),
    # HTML/XML kin (.xht/.dhtml/.kml/.svgz/.rss/.atom/.dtd/
    # .ent -- .xml already refused) and font files (.ttf/.otf,
    # parser-attack surface a downstream extractor hands to
    # the OS font stack; a design-font zip is refused
    # fail-closed like the disk-image trade above).
    ".pkl", ".pickle", ".joblib", ".pt", ".pth", ".npy", ".npz",
    ".h5", ".hdf5", ".onnx", ".gguf", ".ps", ".eps", ".xsl",
    ".xslt", ".sct", ".wsc", ".msc", ".settingcontent-ms",
    ".search-ms", ".library-ms", ".terminal", ".applescript",
    ".psd1", ".cjs", ".php3", ".php4", ".php5", ".phar",
    ".fish", ".ksh", ".csh", ".lua", ".tcl", ".groovy", ".cab",
    ".tgz", ".xz", ".bz2", ".zst", ".cpio", ".vmdk", ".qcow2",
    ".vdi", ".ova", ".emf", ".wmf", ".sqlite", ".db", ".class",
    ".dex", ".ko", ".efi", ".ax", ".xht", ".dhtml", ".kml",
    ".svgz", ".rss", ".atom", ".dtd", ".ent", ".ttf", ".otf",
    # Audit20 data-L4: the next set -- Office data-query /
    # connection files (.iqy/.oqy/.dqy/.odc/.udl/.dsn, a query
    # or connection string a spreadsheet/database tool runs on
    # open), Excel add-in / macro-sheet (.xll/.xlc), automation
    # scripts (.ahk/.au3; .wsc landed with Audit19), Windows
    # app packages (.msix/.appx), a mountable Windows image
    # (.wim; .qcow2/.vdi/.ova landed with Audit19), a macOS
    # web-location shortcut (.webloc, the .url twin) and
    # private-key material (.pem/.key/.p12 -- a shared archive
    # is not the place for a private key, and a Keynote .key
    # presentation is refused fail-closed like the disk-image
    # trade above).
    ".iqy", ".oqy", ".dqy", ".odc", ".udl", ".dsn", ".xll",
    ".xlc", ".ahk", ".au3", ".msix", ".appx", ".wim",
    ".webloc", ".pem", ".key", ".p12",
    # Audit21 data-L4: the next set -- code/package installers
    # (.vsix/.whl/.gem/.nupkg/.egg/.snap/.flatpak/.msixbundle,
    # installable code a downstream tool runs), config/credential
    # carriers (.ovpn, which can embed scripts/keys; .pfx, a
    # PKCS#12 key bundle like .p12 above) and a Windows theme
    # pack (.themepack, can point at remote resources).
    ".vsix", ".whl", ".gem", ".nupkg", ".egg", ".snap",
    ".flatpak", ".msixbundle", ".ovpn", ".pfx", ".themepack",
    # Audit23 data-L1: the next set -- a Windows program-
    # information launcher (.pif), systemd units a downstream
    # host could install and run (.service/.timer/.socket/
    # .mount/.path, ExecStart), credential stores in the
    # refused .p12/.pfx class (.jks/.keystore/.kdbx), a VM
    # descriptor (.ovf; .ova landed with Audit19), database
    # dumps/backups (.sql/.dump/.bak -- a shared archive is
    # not the place for a dump, and .bak also catches the
    # renamed-secret shape x.pem.bak) and env files by
    # suffix (.env, so prod.env / .env.local refuse like the
    # exact .env basename below; every dotted suffix is
    # judged, so x.env.txt refuses too).
    ".pif", ".service", ".timer", ".socket", ".mount", ".path",
    ".jks", ".keystore", ".kdbx", ".ovf", ".sql", ".dump",
    ".bak", ".env",
    # Audit25 data-L2: launchable package twins of the refused
    # .flatpak/.msixbundle/.apk (.flatpakref is a click-to-
    # install reference, .appxbundle/.aab are app bundles),
    # Terraform state/vars (secret-bearing, the backup
    # classifier's .tfstate/.tfvars class), PuTTY/Apple key
    # material (.ppk/.p8/.keytab) and direnv config (.envrc,
    # shell code a downstream direnv runs on cd).
    ".flatpakref", ".appxbundle", ".aab", ".tfstate",
    ".tfvars", ".ppk", ".p8", ".keytab", ".envrc",
    # Audit34 data-L3: the next twins of the refused
    # classes -- ODF templates/flat XML (.ott/.ots/.otp/
    # .otg/.fodt; .odt/.ods/.odp refused above), iWork
    # bundles (.pages/.numbers; .key refused), comic/nested
    # archives (.cbz/.cbr), import-executes packages
    # (.blend/.unitypackage), Android packages (.aar/
    # .apks/.xapk; .apk refused), ebooks (.mobi/.azw3;
    # .epub refused), VM images (.qcow/.box; .qcow2/.ova
    # refused), .sqlite3 (.sqlite/.db refused), mail
    # stores (.pst/.ost; .msg refused), and build/source
    # execution files (.ts/.tsx/.jsx/.go/.rs/.java/.kt/
    # .swift/.cs/.tf/.hcl/.nix/.bzl/.mk/.cmake/.gradle;
    # .js/.py/.sh refused). Build/source archives are
    # refused fail-closed like the script twins -- a
    # shared zip is a document/photo archive here, not a
    # source tarball (the basename twins are in
    # _DANGEROUS_INNER_NAMES below). .ts also names an
    # MPEG transport stream; it is refused like the
    # disk-image trade above.
    ".ott", ".ots", ".otp", ".otg", ".fodt", ".pages",
    ".numbers", ".cbz", ".cbr", ".blend", ".unitypackage",
    ".aar", ".apks", ".xapk", ".mobi", ".azw3", ".qcow",
    ".box", ".sqlite3", ".pst", ".ost", ".ts", ".tsx",
    ".jsx", ".go", ".rs", ".java", ".kt", ".swift", ".cs",
    ".tf", ".hcl", ".nix", ".bzl", ".mk", ".cmake",
    ".gradle",
    # Audit35 data-L2: the next twins -- notebook code
    # cells (.ipynb), web fonts (.woff/.woff2/.eot;
    # .ttf/.otf refused above), flat-ODF (.fods/.fodp/
    # .fodg/.fodc; .fodt refused), ebook/comic containers
    # (.fb2/.cba/.cb7), installable packages (.xpi/.mar/
    # .apkm/.tipa/.wgt), model files (.ckpt/.tflite/
    # .mlmodel/.pb), nested archives (.br/.lz4/.z/.lzma),
    # mail stores (.mbox/.dbx), macOS automation
    # (.alias/.tool/.automator), source twins (.pyi/.pyx/
    # .jl/.r/.ex/.erl/.clj/.hs/.cpp/.c/.m/.pm/.vb/.fs/
    # .scala), layered-image project files (.xcf/.kra)
    # and disk images (.sparseimage/.hdd). The
    # execution-by-position basenames/paths are in
    # _DANGEROUS_INNER_NAMES / _is_dangerous_inner_name.
    ".ipynb", ".woff", ".woff2", ".eot", ".fods", ".fodp",
    ".fodg", ".fodc", ".fb2", ".cba", ".cb7", ".xpi",
    ".mar", ".apkm", ".tipa", ".wgt", ".ckpt", ".tflite",
    ".mlmodel", ".pb", ".br", ".lz4", ".z", ".lzma",
    ".mbox", ".dbx", ".alias", ".tool", ".automator",
    ".pyi", ".pyx", ".jl", ".r", ".ex", ".erl", ".clj",
    ".hs", ".cpp", ".c", ".m", ".pm", ".vb", ".fs",
    ".scala", ".xcf", ".kra", ".sparseimage", ".hdd",
    # Audit37 data-L2 (+ Audit36 data-L1 .duckdb/.crt):
    # the next set -- shell/editor script twins (.nu/
    # .elv/.xsh, .vim/.el/.scm/.rkt/.lisp,
    # .code-workspace), build/project files a downstream
    # tool executes or imports (.kts/.ninja/.gemspec/
    # .rake/.ru/.podspec/.sbt/.sc/.csproj/.fsproj/.props/
    # .targets/.sln/.pbproj/.pbxproj/.pro), credential
    # stores (.ldb/.jsonlz4/.keys/.gpg/.asc/.pgp/
    # .keyring/.kwl/.keychain-db/.keychain), launch/
    # remote-session/systemd units (.plist/.mobileconfig/
    # .provisionprofile/.mobileprovision/.shortcut/
    # .alfredworkflow/.kmmacros/.inetloc/.appinstaller/
    # .msu/.mst/.ppkg/.esd/.air/.ear/.ica/.rdp/.vnc/
    # .remmina/.directory/.kdelnk/.target/.slice/.scope/
    # .nspawn/.link/.netdev/.network/.rules/.policy/
    # .pkla/.cron), script/template/source twins (.awk/
    # .sed/.jq/.exp/.luac/.moon/.cljs/.cljc/.hrl/.lhs/
    # .cabal/.mm/.h/.hpp/.cc/.cxx/.cu/.bas/.frm/.cls/
    # .ascx/.asa/.asax/.master/.jspf/.tag/.gsp/.cfc/
    # .rhtml/.haml/.slim/.ejs/.njk/.jinja2/.j2/.liquid/
    # .twig/.tpl/.inc/.module/.theme/.wsgi/.pxd/.rpy/
    # .rpyc/.wat/.sol/.vy/.dhall/.jsonnet/.libsonnet/
    # .cue/.star/.gd/.tscn/.tres/.uproject/.uplugin/
    # .unity/.prefab/.sb3/.aia/.beam/.ez/.ml/.re) and
    # data-leak containers a shared archive is not the
    # place for (captures/dumps .har/.pcap/.pcapng/.cap/
    # .etl/.evtx/.dmp/.mdmp/.hprof/.jfr/.heapsnapshot/
    # .cpuprofile/.pdb, data/model files .bson/.dbf/
    # .arrow/.feather/.orc/.mat/.rds/.rdata/.sav/.dta/
    # .sas7bdat/.safetensors/.engine/.mlpackage/.duckdb,
    # OOXML templates .dotx/.xltx/.potx/.ppsx/.sldx/.thmx
    # -- unscanned like .pptx above, so an inner macro/
    # DDE template refuses rather than storing, ebook/
    # archive twins .azw/.kfx/.lit/.cbt/.arj/.lzh/.ace/
    # .pak/.wad/.pk3/.kmz/.torrent/.metalink, mail/
    # contact stores .emlx/.tnef/.ldif/.abbu/.contact,
    # certificate/signature material .crt/.cer/.p7b/
    # .p7s/.crl/.csr/.spc/.sst/.sig/.minisig/.age,
    # design/project files .psd/.ai/.indd/.sketch/.xd/
    # .fig/.max/.c4d/.skp/.gcode/.nc/.drawio/.xmind and
    # package/disk twins .mpkg/.xip/.sparsebundle/.cdr/
    # .nrg/.mdf). Each is refused fail-closed like the
    # sets above; the basename/path twins are in
    # _DANGEROUS_INNER_NAMES / _is_dangerous_inner_name.
    ".nu", ".elv", ".xsh", ".vim", ".el", ".scm", ".rkt",
    ".lisp", ".code-workspace", ".kts", ".ninja",
    ".gemspec", ".rake", ".ru", ".podspec", ".sbt",
    ".sc", ".csproj", ".fsproj", ".props", ".targets",
    ".sln", ".pbproj", ".pbxproj", ".pro", ".ldb",
    ".jsonlz4", ".keys", ".gpg", ".asc", ".pgp",
    ".keyring", ".kwl", ".keychain-db", ".keychain",
    ".plist", ".mobileconfig", ".provisionprofile",
    ".mobileprovision", ".shortcut", ".alfredworkflow",
    ".kmmacros", ".inetloc", ".appinstaller", ".msu",
    ".mst", ".ppkg", ".esd", ".air", ".ear", ".ica",
    ".rdp", ".vnc", ".remmina", ".directory", ".kdelnk",
    ".target", ".slice", ".scope", ".nspawn", ".link",
    ".netdev", ".network", ".rules", ".policy", ".pkla",
    ".cron", ".awk", ".sed", ".jq", ".exp", ".luac",
    ".moon", ".cljs", ".cljc", ".hrl", ".lhs", ".cabal",
    ".mm", ".h", ".hpp", ".cc", ".cxx", ".cu", ".bas",
    ".frm", ".cls", ".ascx", ".asa", ".asax", ".master",
    ".jspf", ".tag", ".gsp", ".cfc", ".rhtml", ".haml",
    ".slim", ".ejs", ".njk", ".jinja2", ".j2", ".liquid",
    ".twig", ".tpl", ".inc", ".module", ".theme",
    ".wsgi", ".pxd", ".rpy", ".rpyc", ".wat", ".sol",
    ".vy", ".dhall", ".jsonnet", ".libsonnet", ".cue",
    ".star", ".gd", ".tscn", ".tres", ".uproject",
    ".uplugin", ".unity", ".prefab", ".sb3", ".aia",
    ".beam", ".ez", ".ml", ".re", ".har", ".pcap",
    ".pcapng", ".cap", ".etl", ".evtx", ".dmp", ".mdmp",
    ".hprof", ".jfr", ".heapsnapshot", ".cpuprofile",
    ".pdb", ".bson", ".dbf", ".arrow", ".feather",
    ".orc", ".mat", ".rds", ".rdata", ".sav", ".dta",
    ".sas7bdat", ".safetensors", ".engine",
    ".mlpackage", ".duckdb", ".dotx", ".xltx", ".potx",
    ".ppsx", ".sldx", ".thmx", ".azw", ".kfx", ".lit",
    ".cbt", ".arj", ".lzh", ".ace", ".pak", ".wad",
    ".pk3", ".kmz", ".torrent", ".metalink", ".emlx",
    ".tnef", ".ldif", ".abbu", ".contact", ".crt",
    ".cer", ".p7b", ".p7s", ".crl", ".csr", ".spc",
    ".sst", ".sig", ".minisig", ".age", ".psd", ".ai",
    ".indd", ".sketch", ".xd", ".fig", ".max", ".c4d",
    ".skp", ".gcode", ".nc", ".drawio", ".xmind",
    ".mpkg", ".xip", ".sparsebundle", ".cdr", ".nrg",
    ".mdf",
    # Audit38 data-L2: the next-next set (494/594 stored
    # on v125) -- source/script twins (.vue/.svelte/
    # .astro/.mdx/.mts/.cts/.coffee/.cson/.org/.lean/
    # .agda/.coq/.sv/.vhdl...), build/package/VM/disk
    # twins (.lock/.lockb/.crate/.pex/.shiv/.vbox/.vmx/
    # .clickonce/.vsto/.nuspec/.wxs...), data/model/
    # design containers (.parquet/.avro/.msgpack/.cbor/
    # .proto/.thrift/.capnp/.fbx/.gltf/.glb/.usd/.stl/
    # .dwg/.dxf/.step...), credential stores (.kdb/
    # .kbx/.der/.krb5cc/.ccache) and office/template
    # twins (.wpd/.wps/.odg/.oxps/.sxw/.stc...). Each
    # refused fail-closed like the sets above; the
    # basename/path twins are in _DANGEROUS_INNER_NAMES
    # / _is_dangerous_inner_name. Generic .bin stays
    # extension-only by design (a plain binary container
    # is a legitimate archive member; OOXML .bin parts
    # are judged in _validate_ooxml_parts).
    ".3mf", ".7z2", ".a", ".abc", ".agda", ".amf", ".anim", ".apex",
    ".appxmanifest", ".appxsym", ".appxupload", ".asset", ".astro",
    ".automount", ".avro", ".azw4", ".brd", ".bsp", ".bundle", ".c4d2",
    ".capnp", ".cb72", ".cbor", ".ccache", ".ccd", ".cdf", ".cdx",
    ".cir", ".clickonce", ".coffee", ".compose", ".consul",
    ".controller", ".coq", ".crate", ".cson", ".cts", ".daa", ".dae",
    ".data", ".db-shm", ".db-wal", ".debug", ".delta", ".deployment",
    ".der", ".device", ".dockerfile", ".drl", ".dsse", ".dsym", ".dwg",
    ".dwp", ".dxf", ".eappx", ".eappxbundle", ".fb22", ".fbs", ".fbx",
    ".flatbuf", ".flatpakrepo", ".fox", ".gbr", ".gerber", ".gitlab-ci",
    ".glb", ".gltf", ".gp", ".h52", ".hip", ".hipnc", ".ical", ".idr",
    ".idx", ".ifc", ".iges", ".igs", ".iml", ".jsonl", ".kak", ".kar",
    ".kbx", ".kdb", ".kicad_pcb", ".kicad_sch", ".krb5cc", ".la",
    ".lance", ".launch", ".lean", ".lib", ".lo", ".lock", ".lockb",
    ".lockfile", ".m2", ".ma", ".magma", ".makeself", ".manifest",
    ".map", ".mb", ".mdx", ".meta", ".msgpack", ".msixsym",
    ".msixupload", ".mts", ".mtsx", ".nb", ".net", ".nomad", ".nsp",
    ".nuspec", ".nvram", ".nwd", ".o", ".obb", ".obj", ".oci", ".odg",
    ".olb", ".org", ".oxps", ".p122", ".p7b2", ".p7s2", ".p82", ".pa",
    ".pack", ".par", ".parquet", ".perf", ".pex", ".ply", ".por",
    ".ppim", ".prefs", ".proto", ".qmd", ".qsf", ".rar5", ".rasi",
    ".res", ".rmd", ".ron", ".rvt", ".sage", ".sar", ".sas7bdat2",
    ".sat", ".sch", ".sdc", ".sdi", ".shar", ".shiv", ".sigstore",
    ".slsa", ".snupkg", ".sp", ".sqlite3-wal", ".stc", ".step", ".sti",
    ".stl", ".stp", ".stw", ".sub", ".sublime-build", ".sublime-project",
    ".sublime-settings", ".sublime-workspace", ".sv", ".svelte", ".svh",
    ".swap", ".swm", ".sxc", ".sxd", ".sxi", ".sxw", ".sym", ".thrift",
    ".tlb", ".tlz", ".toast", ".trace", ".txz", ".ucf", ".uif", ".uop",
    ".uos", ".uot", ".usd", ".usda", ".usdc", ".usdz", ".vbox", ".vcd",
    ".vhdl", ".vmsd", ".vmx", ".vpk", ".vrml", ".vsixmanifest", ".vsto",
    ".vue", ".wimboot", ".wixproj", ".wl", ".wpd", ".wps", ".wrl",
    ".wxs", ".x3d", ".x_t", ".xci", ".xdc", ".xln", ".xpt",
}
# Audit16 data-L1/L12: config files refused by full basename,
# whatever their pseudo-extension: Apache/PHP per-directory
# config, IIS web.config (also caught by .config above) and
# .env (secret-bearing app config; a benign .env in a shared
# archive is refused rather than stored-and-extracted).
# Audit23 data-L1 adds credentials.json (secret carrier by
# exact basename; suffixed spellings are judged in
# _is_dangerous_inner_name below).
# Audit25 data-L2: the next secret basenames stored and
# extracted verbatim (id_ed25519/id_ecdsa/id_dsa, .netrc,
# .npmrc, .pypirc, kubeconfig, secrets.yaml, .envrc) --
# the same files backup's secret classifier
# (backup.is_secret_restore_path) excludes from a plain
# backup. The set below mirrors that classifier's secret
# basenames so a shared zip is not a softer ride than a
# backup; keep the two in step when either grows. Editor
# copies (.bak/~/old/.txt of a key core) judge by core,
# like backup. Legit neighbours stay: notes.txt,
# credentials.txt, other/config, other/hosts.yml, and
# config.json (a generic dukaan-pack
# config shape; backup excludes GharBase's own config.json
# because it holds the server secret, not because every
# config.json is one). (id_*.pub was
# already refused via the .pub segment, Audit13, and
# stays refused -- no new exception is carved out.)
_DANGEROUS_INNER_NAMES = {
    ".htaccess", ".env", ".user.ini", "web.config",
    "credentials.json",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "id_ed25519_sk", "id_ecdsa_sk", "id_xmss",
    ".netrc", ".npmrc", ".pypirc", ".envrc",
    ".git-credentials", "kubeconfig", ".htpasswd",
    "service-account.json", "service_account.json",
    "service-account-key.json", "service_account_key.json",
    "private.der", "private-key.json", "private_key.json",
    "secret.json", "secrets.json", "secrets.yaml",
    "secrets.yml", "credentials", "credentials.yaml",
    "credentials.yml", "credentials.toml", "deploy_key",
    "ssh_key", "cookies.txt", "session.json",
    "api-keys.json", "api_keys.json", "vault.yml",
    "vault.yaml", "token.txt", "passwords.txt", "auth.json",
    "wp-config.php", "terraform.tfstate", ".vault-token",
    ".authinfo", "wallet.dat", "seed.txt",
    "seed-phrase.txt", "recovery-codes.txt",
    "recovery_codes.txt", "logins.json", "key4.db",
    "login data", "private_key", "private-key",
    "application_default_credentials.json", "secring.gpg",
    "wireguard.conf", "key.der", "secret.der",
    "private-key.der", "private_key.der",
    # Audit34 data-L3: build/CI files refused by basename
    # like .htaccess -- each is instructions a downstream
    # build/CI/container tool executes on import/open
    # (make/docker/npm/cmake/CI/vagrant/bundler/rake/
    # foreman/cargo/composer), and several are
    # extensionless or text-shaped, so the extension set
    # alone never judged them. Decided explicitly:
    # refused, consistent with the .js/.py/.sh source
    # twins; a source archive is not a supported upload.
    "makefile", "dockerfile", "package.json",
    "cmakelists.txt", "jenkinsfile", "vagrantfile",
    "gemfile", "rakefile", "procfile", ".gitlab-ci.yml",
    "cargo.toml", "composer.json",
    # Audit35 data-L2: execution-by-position basenames --
    # shell/editor startup files a downstream shell or
    # editor runs on open (.bashrc/.zshrc/.profile/
    # .bash_profile/.vimrc/.tmux.conf, plus the
    # .zshenv/.zprofile/.bash_login startup twins), git
    # config a downstream git operation executes
    # (.gitconfig fsmonitor, .gitmodules, .gitattributes
    # filter drivers), CI/build instructions
    # (azure-pipelines, .pre-commit-config, justfile,
    # Taskfile, Earthfile, PKGBUILD, flake/shell.nix,
    # snapcraft) and credential/identity files
    # (authorized_keys, known_hosts, .devcontainer.json;
    # the path-shaped .husky/, .github/workflows/,
    # .circleci/, .vscode/tasks.json,
    # .devcontainer/devcontainer.json and
    # .docker/config.json shapes are judged in
    # _is_dangerous_inner_name). A dotfiles/source
    # archive is refused fail-closed like the build
    # basenames above.
    ".bashrc", ".zshrc", ".profile", ".bash_profile",
    ".vimrc", ".tmux.conf", ".zshenv", ".zprofile",
    ".bash_login", ".gitconfig", ".gitmodules",
    ".gitattributes", "azure-pipelines.yml",
    "azure-pipelines.yaml", ".pre-commit-config.yaml",
    ".pre-commit-config.yml", "justfile", ".justfile",
    "taskfile.yml", "taskfile.yaml", "earthfile",
    "pkgbuild", "flake.nix", "shell.nix",
    "snapcraft.yaml", "snapcraft.yml", "authorized_keys",
    "known_hosts", ".devcontainer.json",
    # Audit37 data-L2 (+ Audit36 data-L1 .bash_aliases/
    # .travis.yml/Fastfile): the next execution-by-
    # position basenames -- shell startup/logout twins
    # (.cshrc/.tcshrc/.kshrc/.xonshrc/.ashrc/.mkshrc/
    # .login/.logout/.bash_logout/.zlogin/.zlogout/
    # .bash_aliases, R startup .rprofile/.renviron),
    # editor startup (.emacs/.spacemacs/.gvimrc/
    # .ideavimrc/.nanorc/.exrc), mail/forward/session
    # config a downstream tool runs or trusts
    # (.forward/.procmailrc/.fetchmailrc/.muttrc/
    # .mailrc/.offlineimaprc/.mbsyncrc/.msmtprc/.curlrc/
    # .wgetrc/.rhosts/.shosts/hosts.equiv/.xprofile/
    # .xinitrc/.xsession/.xresources/.pam_environment),
    # CI/build instructions (action.yml/.yaml,
    # .cirrus.yml, codefresh/wercker/shippable/.build/
    # .appveyor/.travis/.goreleaser/.lefthook/lefthook
    # yml, docker-compose/compose/containerfile,
    # GNU/BSDmakefile, Kbuild, SConstruct/SConscript,
    # wscript, Tupfile, BUILD/WORKSPACE/MODULE bazel
    # files, .bazelrc, build.ninja, meson.build, CMake
    # presets, pyproject.toml, setup.cfg, Pipfile,
    # environment.yml, .condarc, deno/bunfig/yarn/pnpm
    # config, go.mod/go.work, rust-toolchain,
    # .sdkmanrc/.java-version/.go-version, mise/devbox
    # config, Ruby Fastfile/Berksfile/Guardfile/Capfile/
    # Thorfile/Dangerfile/Appfile/Matchfile/Cartfile,
    # build/plugins.sbt, Directory.Build.props/targets,
    # local/key/keystore/gradle.properties, ansible.cfg,
    # netlify/vercel/fly/render/serverless deploy config,
    # project.godot), credential/history stores
    # (secrets.toml/.ini/.cfg/.conf/.properties, .boto,
    # .s3cfg, rclone.conf, .terraformrc,
    # credentials.tfrc.json, talosconfig, .pgpass,
    # .my.cnf, .mylogin.cnf, shell/tool history files,
    # .viminfo, key_datas, browser Local State/Cookies/
    # Web Data, wallet.json, winmail.dat) and cron
    # tables (crontab/.crontab/anacrontab). The
    # path-shaped twins (.config/nushell, .vscode/
    # .zed settings, .forgejo/.gitea workflows,
    # .buildkite, .cargo/config, .aws/*, hook dirs,
    # app credential dirs) are judged in
    # _is_dangerous_inner_name. notes.txt and generic
    # config.json/settings.json/tasks.json elsewhere
    # stay ordinary.
    ".cshrc", ".tcshrc", ".kshrc", ".xonshrc", ".ashrc",
    ".mkshrc", ".login", ".logout", ".bash_logout",
    ".zlogin", ".zlogout", ".bash_aliases",
    ".rprofile", ".renviron", ".emacs", ".spacemacs",
    ".gvimrc", ".ideavimrc", ".nanorc", ".exrc",
    ".forward", ".procmailrc", ".fetchmailrc",
    ".muttrc", ".mailrc", ".offlineimaprc", ".mbsyncrc",
    ".msmtprc", ".curlrc", ".wgetrc", ".rhosts",
    ".shosts", "hosts.equiv", ".xprofile", ".xinitrc",
    ".xsession", ".xresources", ".pam_environment",
    "action.yml", "action.yaml", ".cirrus.yml",
    "codefresh.yml", "wercker.yml", "shippable.yml",
    ".build.yml", ".appveyor.yml", ".travis.yml",
    "docker-compose.yml", "compose.yml", "compose.yaml",
    "docker-compose.override.yml", "containerfile",
    "gnumakefile", "bsdmakefile", "kbuild",
    "sconstruct", "sconscript", "wscript", "tupfile",
    "build", "build.bazel", "workspace",
    "workspace.bazel", "module.bazel", ".bazelrc",
    "build.ninja", "meson.build", "cmakepresets.json",
    "cmakeuserpresets.json", "pyproject.toml",
    "setup.cfg", "pipfile", "environment.yml",
    ".condarc", "deno.json", "deno.jsonc",
    "bunfig.toml", ".yarnrc.yml", ".yarnrc",
    "pnpm-workspace.yaml", "go.mod", "go.work",
    ".go-version", "rust-toolchain.toml",
    "rust-toolchain", ".sdkmanrc", ".java-version",
    ".mise.toml", "mise.toml", "devbox.json",
    ".goreleaser.yml", "fastfile", "berksfile",
    "guardfile", "capfile", "thorfile", "dangerfile",
    "appfile", "matchfile", "cartfile", "build.sbt",
    "plugins.sbt", "directory.build.props",
    "directory.build.targets", "local.properties",
    "key.properties", "keystore.properties",
    "gradle.properties", ".lefthook.yml",
    "lefthook.yml", "ansible.cfg", ".ansible.cfg",
    "netlify.toml", "vercel.json", "fly.toml",
    "render.yaml", "serverless.yml", "project.godot",
    "secrets.toml", "secrets.ini", "secrets.cfg",
    "secrets.conf", "secrets.properties", ".boto",
    ".s3cfg", "rclone.conf", ".terraformrc",
    "credentials.tfrc.json", "talosconfig", ".pgpass",
    ".my.cnf", ".mylogin.cnf", ".bash_history",
    ".zsh_history", ".python_history",
    ".node_repl_history", ".mysql_history",
    ".psql_history", ".viminfo", "key_datas",
    "local state", "cookies", "web data", "wallet.json",
    "winmail.dat", "crontab", ".crontab", "anacrontab",
    # Audit38 data-L2: the next-next execution-by-
    # position basenames -- shell/term startup
    # (.inputrc/.screenrc/.direnvrc/.xdefaults...),
    # editor/IDE (.classpath/.project), CI/build
    # (bitbucket-pipelines/.drone/dependabot/renovate/
    # codeowners, lockfiles by extension above, tool
    # configs tsconfig/angular/nx/turbo/lerna/biome,
    # requirements/constraints, ansible/playbook/site/
    # hosts/inventory, helm chart/kustomization/values,
    # fastlane gym/scan/snap/deliver/plugin files) and
    # credential stores (.credentials.json, browser
    # Bookmarks/History like Cookies/Web Data above,
    # krb5cc_1000/.k5login/.k5users, random_seed).
    # Generic config.json/settings.json/tasks.json
    # elsewhere stay ordinary; the path-shaped twins
    # are in _is_dangerous_inner_name.
    ".aider.conf.yml", ".asoundrc", ".babelrc", ".biome.json", ".ci.yml",
    ".classpath", ".claude.json", ".clisprc", ".containerignore",
    ".credentials.json", ".databrickscfg", ".dircolors", ".direnvrc",
    ".dockerignore", ".drone.yml", ".editrc", ".erlang-version",
    ".eslintrc.json", ".flake8", ".ghci", ".gitattributes.txt",
    ".gitleaks.toml", ".guile", ".huskyrc.json", ".inputrc", ".k5login",
    ".k5users", ".lefthook.yaml", ".lesskey", ".lintstagedrc.json",
    ".mailmap", ".node-version", ".nvmrc", ".ocamlinit", ".octaverc",
    ".php-version", ".pnpmrc", ".pre-commit-hooks.yaml",
    ".prettierrc.json", ".project", ".python-version", ".racketrc",
    ".releaserc.json", ".renovaterc.json", ".ruby-version", ".ruff.toml",
    ".sagerc", ".sbclrc", ".screenrc", ".semgrep.yml", ".snyk",
    ".tool-versions", ".tox.ini", ".trufflehog.yml", ".woodpecker.yml",
    ".xdefaults", ".xmodmap", ".yarnrc.yaml", "angular.json",
    "ansible.yml", "biome.json", "bitbucket-pipelines.yml", "bookmarks",
    "chart.yaml", "ci.yml", "codeowners", "compose.override.yml",
    "constraints.txt", "databrickscfg", "deliverfile", "dependabot.yaml",
    "dependabot.yml", "devspace.yaml", "direnvrc", "garden.yml",
    "go.sum", "gymfile", "helmfile.yaml", "history", "hosts.ini",
    "inventory.ini", "jsconfig.json", "krb5.conf", "krb5cc_1000",
    "kustomization.yaml", "lerna.json", "linode-cli",
    "matchfile.private", "mypy.ini", "nx.json", "oci-layout",
    "package-lock.json", "package.resolved", "packages.lock.json",
    "pipeline.yml", "playbook.yml", "pluginfile", "pnpm-lock.yaml",
    "pnpm-workspace.yml", "pytest.ini", "random_seed", "renovate.json",
    "requirements-dev.txt", "requirements.txt", "rprofile.site",
    "ruff.toml", "scanfile", "setup.cfg.txt", "site.yml",
    "skaffold.yaml", "snapfile", "starship.toml", "tiltfile", "tox.ini",
    "tsconfig.json", "turbo.json", "vagrantfile.local", "values.yaml",
    "vultr-cli.yaml",
}
# Renamed spellings of the SSH key basenames refuse by
# prefix, like id_rsa since Audit23 (id_ed25519_old,
# id_ecdsa-2); a name merely containing one later
# (my_id_ed25519.txt) is ordinary.
_DANGEROUS_INNER_KEY_PREFIXES = (
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "id_xmss")
_INNER_EDITOR_SUFFIXES = (
    ".bak", ".orig", ".save", ".old", ".backup", ".swp",
    ".swo", ".tmp", "~")
_INNER_TXT_SECRET_CORES = frozenset({
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "id_ed25519_sk", "id_ecdsa_sk", "id_xmss",
    "private_key", "private-key", "deploy_key", "ssh_key",
    "kubeconfig",
    ".netrc", ".npmrc", ".pypirc", ".vault-token",
    ".authinfo", "wallet.dat",
})


def _inner_editor_cores(name: str) -> list:
    """[name, name-minus-editor-suffix, ...] candidates,
    mirroring backup._editor_cores (Audit25 data-L2)."""
    cores = [name]
    core = name
    while True:
        stripped = None
        for suffix in _INNER_EDITOR_SUFFIXES:
            if core.endswith(suffix) and len(core) > len(suffix):
                stripped = core[:-len(suffix)]
                break
        if stripped is None:
            match = re.search(r"\.(?:tmp[0-9]+|sw[a-p])\Z", core)
            if match and match.start() > 0:
                stripped = core[:match.start()]
        if not stripped:
            break
        core = stripped
        cores.append(core)
    for candidate in list(cores):
        if candidate.endswith(".txt") \
                and candidate[:-4] in _INNER_TXT_SECRET_CORES:
            cores.append(candidate[:-4])
    return cores


# Audit38 data-L2: .config/<app>/ directories whose
# members are execution/credential config by position
# (see _is_dangerous_inner_name).
_INNER_CONFIG_APP_DIRS = frozenset({
    "alacritty", "aliyun", "anthropic", "atom", "atuin",
    "broot", "bspwm", "code", "containers", "cursor",
    "direnv", "discord", "doctl", "element", "far2l",
    "fly", "gcloud", "gh-dash", "ghc", "ghostty",
    "gitui", "google-chrome", "chromium", "hcloud",
    "helix", "helm", "heroku", "hypr", "i3", "kak",
    "keepassxc", "kitty", "lapce", "lazygit", "mailgun",
    "mc", "micro", "mise", "netlify", "nnn", "obsidian",
    "oci", "pipewire", "polybar", "pulse", "r", "railway",
    "ranger", "render", "rofi", "salesforce", "scaleway",
    "sendgrid", "sfdx", "slack", "snowflake", "stripe",
    "sublime-text", "supabase", "sway", "sxhkd", "twilio",
    "vifm", "wezterm", "yazi", "zed", "zoxide",
})


def _is_dangerous_inner_name(path_lower: str) -> bool:
    """Secret-carrier / launchable inner entry, judged on
    the whole lowercased entry path (Audit23 data-L1,
    Audit25 data-L2). Basename shapes above, plus the
    path-shaped stores whose parent dir is part of the
    secret shape (.aws/credentials, .kube/config,
    .git/config -- the same basename elsewhere is
    ordinary), any file under .git/hooks/ (a downstream
    git operation in the extracted tree would run it),
    and anything under .ssh/ or .gnupg/."""
    if not isinstance(path_lower, str):
        return True  # fail closed, as the other scan judges
    parts = [part for part in path_lower.split("/") if part]
    if not parts:
        return False
    basename = parts[-1]
    cores = _inner_editor_cores(basename)
    if any(core in _DANGEROUS_INNER_NAMES for core in cores):
        return True
    if basename.startswith(_DANGEROUS_INNER_KEY_PREFIXES):
        return True
    if basename.startswith("credentials.json.") \
            or basename.startswith(".env"):
        return True
    # Audit38 data-L2: Dockerfile.dev/.prod and
    # Containerfile.dev build instructions by prefix,
    # and a Kerberos credential cache by prefix.
    if basename.startswith(("dockerfile.", "containerfile.",
                            "krb5cc_")):
        return True
    if basename.startswith("firebase-adminsdk-") \
            and any(core.endswith(".json") for core in cores):
        return True
    part_cores = [_inner_editor_cores(part) for part in parts]
    if any(core in (".ssh", ".gnupg")
           for pc in part_cores for core in pc):
        return True
    # .git/hooks/<anything>: executable hook by position.
    if any(parts[i] == ".git" and parts[i + 1] == "hooks"
           for i in range(len(parts) - 2)):
        return True
    # Audit35 data-L2: the path-shaped twins -- any file
    # under .husky/ (git hooks by position, like
    # .git/hooks/), and a workflow definition under
    # .github/workflows/ (only .yml/.yaml runs there; a
    # README in that directory stays ordinary).
    # Audit37 data-L2: the next path twins -- any file
    # under .githooks/ or .git-hooks/ (hooks by
    # position), .buildkite/ (pipeline/hooks), cron.d/
    # or environment.d/ (scheduled/session config),
    # .aws/ (credential store by position, Audit36
    # data-L1 .aws/config included), .password-store/
    # or a keystore/ directory, and a workflow
    # definition under .forgejo/workflows/ or
    # .gitea/workflows/ like the .github twin.
    if any(core in (".husky", ".githooks", ".git-hooks",
                    ".buildkite", "cron.d",
                    "environment.d", ".aws",
                    ".password-store", "keystore",
                    # Audit38 data-L2: any file under a
                    # credential/CI/editor app directory
                    # by position -- .git/ whole (hooks,
                    # info/, objects/, lfs/), .claude/
                    # .codex/.cursor credential stores,
                    # .kube/.minikube/.docker/.azure and
                    # kin, CI dirs (.circleci/.travis/
                    # .woodpecker/.gitlab/.azuredevops/
                    # concourse/fastlane...) and editor
                    # state (.atom/.eclipse/.settings/
                    # .obsidian). A generic config.json
                    # elsewhere stays ordinary.
                    ".git", ".claude", ".codex", ".cursor",
                    ".kube", ".minikube", ".docker",
                    ".azure", ".aliyun", ".oci", ".krb5",
                    ".continue", ".cabal", ".stack",
                    ".dbt", ".snowflake", ".supabase",
                    ".sfdx", ".circleci", ".travis",
                    ".woodpecker", ".gitlab", ".gitlab-ci",
                    ".azuredevops", ".bamboo-specs",
                    ".builds", ".sourcehut", ".changeset",
                    ".dependabot", ".atom", ".eclipse",
                    ".settings", ".obsidian", ".pam.d",
                    "concourse", "fastlane")
           for pc in part_cores[:-1] for core in pc):
        return True
    # Audit38 data-L2: app config under .config/<app>/ --
    # the user-profile editor paths (.config/Code/User/
    # settings|tasks|launch.json, the .vscode twin),
    # terminal/WM configs (kitty/alacritty/ghostty/
    # hypr/sway/i3...), browser profile stores
    # (google-chrome/chromium History/Bookmarks) and
    # cloud/CLI credential dirs (gcloud/helm/heroku/
    # stripe...). .config/a.txt and other ordinary
    # .config members stay allowed.
    if any(parts[i] == ".config"
           and parts[i + 1] in _INNER_CONFIG_APP_DIRS
           for i in range(len(parts) - 2)):
        return True
    if any(any(host in part_cores[i] for host in
               (".github", ".forgejo", ".gitea"))
           and "workflows" in part_cores[i + 1]
           for i in range(len(parts) - 2)) and any(
               core.endswith((".yml", ".yaml"))
               for core in cores):
        return True
    parent = part_cores[-2] if len(parts) >= 2 else []
    grandparent = part_cores[-3] if len(parts) >= 3 else []

    def _under(parents, names) -> bool:
        return any(p in parents for p in parent) \
            and any(c in names for c in cores)

    if _under({".git", ".kube", "git", ".talos", "msmtp",
               "ssh", ".cabal"},
              {"config"}):
        return True
    if _under({".azure"},
              {"accesstokens.json", "azureprofile.json"}):
        return True
    if _under({".m2"}, {"settings.xml"}):
        return True
    if _under({"gh"}, {"hosts.yml", "hosts.yaml"}):
        return True
    # Audit35 data-L2: CI/editor/container config by
    # parent directory -- the same basename elsewhere
    # (a generic config.json, tasks.json) stays ordinary.
    # Audit37 data-L2: the next parent twins -- editor
    # settings/tasks/launch/extensions under .vscode/
    # .zed/ (a generic settings.json elsewhere stays
    # ordinary), helix languages.toml, fleet run.json,
    # aerc accounts.conf, cargo config, mise config,
    # dbt profiles, and the app credential dirs (mc,
    # docker, snowflake, configstore, glab-cli, tea,
    # signal, solana, sops age keys, bitwarden,
    # electrum wallets) plus a named git hook under a
    # plain hooks/ directory.
    if _under({".circleci"}, {"config.yml", "config.yaml"}):
        return True
    if _under({".vscode"}, {"tasks.json", "settings.json",
                            "launch.json",
                            "extensions.json", "argv.json",
                            "keybindings.json"}):
        return True
    if _under({".zed", "zed"},
              {"tasks.json", "settings.json"}):
        return True
    if _under({"helix"}, {"languages.toml"}):
        return True
    if _under({".fleet"}, {"run.json"}):
        return True
    if _under({"aerc"}, {"accounts.conf"}):
        return True
    if _under({".cargo"}, {"config", "config.toml",
                           "credentials",
                           "credentials.toml"}):
        return True
    if _under({"mise"}, {"config.toml"}):
        return True
    if _under({"dbt", ".dbt"},
              {"profiles.yml", "profiles.yaml"}):
        return True
    if _under({".mc", ".docker", "signal"},
              {"config.json"}):
        return True
    if _under({"docker"}, {"config.json"}) and any(
            g == ".config" for g in grandparent):
        return True
    if _under({".snowflake"}, {"connections.toml"}):
        return True
    if _under({"configstore"}, {"firebase-tools.json"}):
        return True
    if _under({"glab-cli", "tea"},
              {"config.yml", "config.yaml"}):
        return True
    if _under({".solana", "solana"}, {"id.json"}):
        return True
    if _under({"age"}, {"keys.txt"}):
        return True
    if _under({"bitwarden"}, {"data.json"}):
        return True
    if _under({"wallets"}, {"default_wallet"}):
        return True
    if _under({"hooks"}, {
            "pre-commit", "commit-msg", "pre-push",
            "post-commit", "prepare-commit-msg",
            "applypatch-msg", "pre-rebase",
            "post-checkout", "post-merge", "pre-auto-gc",
            "post-rewrite", "fsmonitor-watchman",
            "environment"}):
        return True
    if _under({".devcontainer"}, {"devcontainer.json"}):
        return True
    if any(p == "gcloud" for p in parent) \
            and any(g == ".config" for g in grandparent) \
            and any(c in ("credentials.db",
                          "application_default_credentials.json")
                    for c in cores):
        return True
    return False

# Active-content signatures that must never pass as a text file, however
# the file was renamed. Checked case-insensitively over the whole text.
_ACTIVE_TEXT_MARKERS = (
    "<!doctype html",
    "<html",
    "<script",
    "<svg",
    "<?php",
    "<%",
    # Audit25 data-L1: bogus comments. In HTML content
    # <![CDATA[...]]> and <?...> are bogus comments ending
    # at the first ">", whatever quotes sit inside, so a
    # handler quoted after that ">" is a real element
    # downstream while the quote-aware tag walk swallows
    # it. Refuse the openers like <?php already was
    # (a <?xml prolog in a text upload is refused
    # fail-closed, as a <script> code sample already is).
    # "<!foo" bogus declarations are judged in
    # _text_has_active (<!-- comments stay allowed).
    "<![",
    "<?",
)
_BOGUS_DECL_RE = re.compile(r"<!(?!--)")
# Audit11 data-L4: active HTML shapes beyond full documents/scripts --
# embedding/form/media elements, event-handler attributes inside a
# tag, and javascript:/vbscript:/data:text/html link targets. Plain
# markdown stays allowed: <details>/<video>/<audio>/<img>/<a> without
# a handler, https links, and prose/code mentions of words such as
# "onerror" or "javascript:" outside a tag/link target are not active
# shapes. (A literal <script>/<iframe> spelled out in a code block is
# still refused, as <script> always was: the scan is content-based.)
_ACTIVE_TEXT_TAGS = {
    "iframe", "object", "embed", "form", "base", "meta", "link",
    "style", "math", "frame", "frameset", "applet", "isindex",
    "annotation-xml", "mglyph", "malignmark",
    # Audit25 data-L1: RCDATA (title/textarea) and raw-text
    # (noscript with scripting on, xmp, noembed, noframes)
    # elements end at their close tag regardless of quotes,
    # so <title><a title='</title><img onerror=...>'>
    # stored: the quote-aware walk swallowed the handler
    # inside the quoted value, a downstream HTML tokenizer
    # ends the title at </title> and the img is real.
    # Refuse the openers like iframe/style already are;
    # a title/textarea in a text upload is refused
    # fail-closed rather than context-tracked.
    "title", "textarea", "noscript", "xmp", "noembed",
    "noframes",
}
_ACTIVE_TAG_START_RE = re.compile(r"<([a-z][a-z0-9-]*)\b")
# Audit13 data-L2: generic on* handler refusal. The enumerative
# allowlist missed newer handlers (onanimationcancel, onscrollend,
# onbeforeinput, ...); any on<letters>= attribute inside a tag is
# refused fail-closed (a custom attribute literally named e.g.
# onion= is refused too -- rename it; quoted values are stripped
# before this check, so alt="onerror=x" stays allowed).
# Audit20 data-L1: a slash is also an attribute separator to
# the HTML tokeniser -- after a quoted value (src="x"/onerror=)
# or a boolean attribute (open/ontoggle=) the "/" enters the
# self-closing state and a non-">" reconsumes in
# before-attribute-name, so the handler is a real attribute.
# Slashes after the tag name (the Audit13 shape, generalised
# to //), after a quoted value and after a boolean attribute
# name therefore separate too. A slash inside an unquoted
# value (src=photo/onerror=x, where the value itself carries
# the slash) is not a separator: the boolean-attribute
# alternative requires the name before the slash not to be
# preceded by "=", "/" or a word character, so a value token
# never matches it.
_ACTIVE_HANDLER_RE = re.compile(
    r"(?:[\s\"']|[\"']/+|^<[a-z][a-z0-9-]*/+"
    r"|(?<![\w=/-])[a-z][a-z0-9-]*/+)on[a-z][a-z0-9]*\s*=")
# Audit15 data-L6: <a ping="https://..."> makes the browser POST
# a beacon to the ping target on click -- tracking / SSRF-shaped
# active content with no handler or script. A ping= attribute
# inside any tag is refused like a handler (quoted values are
# stripped before this check, so alt="ping=x" and prose ping=
# outside a tag stay allowed; a valueless ping attribute beacons
# nowhere and stays allowed).
_ACTIVE_PING_RE = re.compile(
    r"(?:[\s\"']|[\"']/+|^<[a-z][a-z0-9-]*/+"
    r"|(?<![\w=/-])[a-z][a-z0-9-]*/+)ping\s*=")
# Audit24 data-L1: the regexes above still missed slash runs
# in other tokeniser-valid separator positions --
# <p //onclick=...>, <details/open/ontoggle=...>,
# <p a=b //onclick=...>, <img /src=x /onerror=...> stored,
# direct and zip-inner. Rather than grow the separator
# alternation shape by shape, a tag carrying a slash also
# goes through the attribute tokeniser below, which walks
# attributes the way the HTML tokeniser does: whitespace
# and "/" runs separate attributes in before-attribute-name
# state (a "/" not followed by ">" reconsumes there), a
# boolean attribute ends at the next separator, and an
# unquoted value swallows slashes (src=photo/onerror=x is
# one value, not a handler). The regexes stay as the fast
# path and for their legacy fail-closed shapes (a quote
# directly before on...=); the tokeniser only adds
# refusals, never removes one. It runs only on slow-judged
# tags that carry a slash and an on/ping substring, so
# inert slash tags still skip in the run pattern above.
_HANDLER_NAME_RE = re.compile(r"on[a-z][a-z0-9]*\Z")
_TAG_WS = " \t\n\f\r"


def _tag_slash_active_attr(tag: str, want_handler: bool,
                           want_ping: bool) -> bool:
    """Handler/ping attribute in one lowercased tag whose
    quoted values are already stripped, judged by HTML
    attribute tokenisation (Audit24 data-L1). A valueless
    handler/ping stays allowed, as with the regexes: the
    attribute must carry an "=" to fire."""
    if not isinstance(tag, str):
        return True  # fail closed, as the other scan judges
    size = len(tag)
    pos = 1  # past "<"
    while pos < size and (tag[pos].isascii()
                          and (tag[pos].isalnum()
                               or tag[pos] == "-")):
        pos += 1  # tag name
    while pos < size:
        while pos < size and tag[pos] in _TAG_WS + "/":
            pos += 1  # before-attribute-name separators
        if pos >= size:
            return False
        start = pos
        if tag[pos] == "=":
            pos += 1  # "=" before a name is a name character
        while pos < size and tag[pos] not in _TAG_WS + "/=>":
            pos += 1
        name = tag[start:pos]
        if not name:
            pos += 1  # stray ">": progress guard
            continue
        end = pos
        while end < size and tag[end] in _TAG_WS:
            end += 1  # after-attribute-name whitespace
        if end >= size or tag[end] != "=":
            pos = end  # boolean attribute; separators next
            continue
        if want_ping and name == "ping":
            return True
        if want_handler and _HANDLER_NAME_RE.match(name):
            return True
        end += 1  # past "="
        while end < size and tag[end] in _TAG_WS:
            end += 1  # before-attribute-value whitespace
        if end < size and tag[end] in "\"'":
            close = tag.find(tag[end], end + 1)
            pos = size if close < 0 else close + 1
        else:
            # Unquoted value: slashes are value text, the
            # value ends at whitespace or the tag end.
            while end < size and tag[end] not in _TAG_WS + ">":
                end += 1
            pos = end
    return False
# Audit14 data-L2: browsers strip tab/CR/LF inside a URL scheme,
# so java<TAB>script: (literal, or an entity tab after decoding)
# still runs. Scheme words below allow those controls between
# letters and before the colon; a space is not stripped by
# browsers and ends a markdown destination, so it is not allowed
# inside the scheme word and prose stays allowed.
def _scheme_pattern(word: str) -> str:
    # Fuzz round 18 (Task 432): absurd words crashed join raw or
    # built unbounded/surrogate patterns. Audit25 data-L3:
    # handler schemes carry a hyphen (ms-word, search-ms);
    # letters and single inner hyphens only. Audit38 data-L3:
    # tn3270 carries digits after its first letter, as URL
    # schemes generally may.
    if not isinstance(word, str) or not word.isascii() \
            or not (1 <= len(word) <= 32) \
            or not word[0].isalpha() \
            or not word.replace("-", "").isalnum() \
            or word.startswith("-") or word.endswith("-") \
            or "--" in word:
        raise ValidationError("scheme word is invalid")
    return r"[\t\r\n]*".join(re.escape(char) for char in word)


def _trie_pattern(words, token_fn, sep):
    """Letter-trie regex fragment for a word set (Audit38
    data-L3): the handler-scheme set grew past a hundred
    words, and a flat alternation of tab-joined spellings
    made every scheme pattern (text, entity-token, OOXML
    bulk, PDF safe-string) pay for each word at each
    position. Shared prefixes match once here; ``token_fn``
    spells one character at a given depth and ``sep`` sits
    between characters. Works for str and bytes patterns.
    A word that is a prefix of a longer word (file /
    filesystem) makes the longer tail optional, so the
    caller's following colon decides."""
    joiner = b"|" if isinstance(sep, bytes) else "|"
    open_group = b"(?:" if isinstance(sep, bytes) else "(?:"
    close_group = b")" if isinstance(sep, bytes) else ")"
    optional = b")?" if isinstance(sep, bytes) else ")?"

    def build(suffixes, depth):
        groups: dict = {}
        terminal = False
        for suffix in suffixes:
            if not suffix:
                terminal = True
            else:
                groups.setdefault(suffix[0], []).append(
                    suffix[1:])
        alternatives = []
        for char in sorted(groups):
            rests = groups[char]
            pattern = token_fn(char, depth)
            if any(rests):
                tail = sep + build(rests, depth + 1)
                if "" in rests:
                    tail = open_group + tail + optional
                pattern = pattern + tail
            alternatives.append(pattern)
        if len(alternatives) == 1:
            return alternatives[0]
        return open_group + joiner.join(alternatives) \
            + close_group

    return build(list(words), 0)


# Audit25 data-L3: dangerous protocol-handler schemes.
# Click-only link targets with OS handler schemes stored
# in every surface (markdown link and HTML href in txt,
# docx hyperlink relationship): ms-word:ofe|u|<remote doc>
# opens a remote document in Word (ms-excel/ms-powerpoint
# and the other Office URI twins likewise), search-ms:/
# shell:/mshta: reach Windows shell handlers, and file:
# reaches local/UNC paths. Refused wherever the
# javascript:/vbscript:/data:text/html scheme rule runs
# (text attr/markdown/entity passes, _active_url_scheme
# for OOXML/PDF/srcset/formula targets); https/mailto/
# tel/relative and other ordinary schemes stay allowed.
# This is a named set, not an allowlist: an unlisted
# handler scheme still stores -- click-required and
# browsers prompt, the Low calibration.
# Audit38 data-L3: the next handler set stored on every
# surface (98/98: markdown link, docx hyperlink rel, xlsx
# HYPERLINK, PDF /URI) -- the ms-* diagnostic/settings/
# app family (ms-msdt and ms-cxh are the Follina-class
# diagnostic launchers), install/intent schemes
# (apt/snap/flatpak/market/intent/android-app), browser-
# internal schemes (jar/mhtml/view-source/filesystem/
# chrome-extension), remote-access schemes (smb/nfs/afp/
# ssh/telnet/rdp/vnc/ldap) and the app-handler class
# (steam/vscode/cursor/obsidian/slack/zoommtg...). The
# shared set below is judged on all four surfaces;
# https/mailto/tel and relative targets stay allowed.
_HANDLER_SCHEMES = (
    "ms-word", "ms-excel", "ms-powerpoint", "ms-visio",
    "ms-access", "ms-project", "ms-publisher", "mshta",
    "search-ms", "shell", "file",
    "ms-msdt", "ms-cxh", "ms-cxh-full", "ms-settings",
    "ms-windows-store", "ms-photos", "ms-teams",
    "ms-outlook", "ms-onenote", "ms-infopath", "ms-spd",
    "ms-lync", "ms-sip", "ms-call", "ms-chat", "ms-people",
    "ms-drive", "ms-officeapp", "ms-whiteboard",
    "ms-meetnow",
    "callto", "skype", "zoommtg", "zoomus", "steam",
    "vscode", "vscode-insiders", "cursor", "idea",
    "jetbrains", "obsidian", "notion", "slack", "discord",
    "tg", "whatsapp", "sgnl", "facetime",
    "jar", "mhtml", "view-source", "blob", "filesystem",
    "chrome", "chrome-extension", "moz-extension",
    "safari-extension", "about", "res", "feed",
    "apt", "snap", "flatpak", "appstream",
    "gnome-software", "itms", "itmss", "macappstore",
    "market", "intent", "android-app",
    "fb", "instagram", "twitter", "spotify", "magnet",
    "bitcoin", "ethereum", "ipfs", "ipns", "dat", "ssb",
    "gemini", "gopher", "finger", "dict", "ldap", "ldaps",
    "smb", "nfs", "afp", "dav", "davs", "sftp", "ssh",
    "telnet", "tn3270", "rdp", "vnc", "pcast", "itpc",
    "zune", "x-apple-data-detectors", "com-apple-finder",
    "x-mac-help", "help", "man", "info",
)
_DANGEROUS_SCHEMES = ("javascript", "vbscript") \
    + _HANDLER_SCHEMES
# First letters a dangerous scheme (or data:) can start
# with, for the substring gates that must not enumerate
# the set word by word (Audit38 data-L3).
_SCHEME_FIRST_LETTERS = "".join(sorted(
    {word[0] for word in _DANGEROUS_SCHEMES} | {"d"}))
_SCHEME_FIRST_RE = re.compile(
    "[" + _SCHEME_FIRST_LETTERS + "]")
_SCHEME_FIRST_BOTH_CASES = "".join(
    letter + letter.upper()
    for letter in _SCHEME_FIRST_LETTERS)
# A dangerous scheme word spelled contiguously (the
# compacted/lowered windows the gates below scan).
# Merge v127: the long-s spelling (java\u017fcript) must
# gate too -- the pre-trie gate matched "java"/"vb".
_DANGEROUS_WORD_RE = re.compile(_trie_pattern(
    _DANGEROUS_SCHEMES,
    lambda char, depth: "[s\u017f]" if char == "s"
    else re.escape(char), ""))
_JS_SCHEME = _trie_pattern(
    _DANGEROUS_SCHEMES,
    lambda char, depth: re.escape(char), r"[\t\r\n]*") \
    + r"[\t\r\n]*"
# Audit33 data-L1: the dangerous data: rule named exactly
# data:text/html, so a click/navigation target carrying a
# script-bearing document under another MIME type stored
# everywhere its text/html twin refused (PDF /URI, OOXML
# <a href>/hyperlink rel/HYPERLINK field/formula, txt/md
# markdown link): navigating to a data:image/svg+xml or
# data:application/xhtml+xml document runs its script,
# and application/xml / text/xml / text/xhtml documents
# can carry XHTML/SVG script the same way. The named set
# below is judged wherever the text/html rule ran, with
# one carve-out: image/svg+xml is an ordinary image
# source, so image-context uses (img src/srcset/poster,
# style url(), OOXML image/use/feImage href, a markdown
# image embed) keep it allowed exactly as before, while
# the non-image document types refuse there too, like
# text/html always did. Tab/CR/LF may sit between the
# letters and around the colon, slash and plus, as
# browsers strip them from the URL before parsing it.
_ACTIVE_DOC_MIMES = (
    "text/html", "image/svg+xml", "application/xhtml+xml",
    "text/xhtml", "application/xml", "text/xml")
_IMAGE_CONTEXT_DOC_MIMES = tuple(
    mime for mime in _ACTIVE_DOC_MIMES
    if mime != "image/svg+xml")


def _data_doc_scheme(mimes, space: bool = False) -> str:
    """data:<active-document MIME> pattern fragment.
    ``space`` also allows a literal space around the
    colon, slash and plus: a MIME parser trims HTTP
    whitespace there, so href="data: image/svg+xml"
    navigates to the SVG document. Markdown/autolink
    destinations keep the tab-only form -- a space ends
    the destination, so it is not that URL there."""
    sep = r"[ \t\r\n]*" if space else r"[\t\r\n]*"
    alternatives = []
    for mime in mimes:
        type_word, subtype = mime.split("/", 1)
        parts = [_scheme_pattern(type_word),
                 sep + r"/" + sep]
        for index, piece in enumerate(subtype.split("+")):
            if index:
                parts.append(sep + r"\+" + sep)
            parts.append(_scheme_pattern(piece))
        alternatives.append("".join(parts))
    return (_scheme_pattern("data") + r"[\t\r\n]*:"
            + sep + r"(?:"
            + "|".join(alternatives) + r")")


_DATA_DOC_SCHEME = _data_doc_scheme(_ACTIVE_DOC_MIMES)
_DATA_DOC_SCHEME_NO_SVG = _data_doc_scheme(
    _IMAGE_CONTEXT_DOC_MIMES)
_DATA_SVG_SCHEME = _data_doc_scheme(("image/svg+xml",))
_DATA_DOC_SCHEME_SPACE = _data_doc_scheme(
    _ACTIVE_DOC_MIMES, space=True)
_DATA_DOC_SCHEME_NO_SVG_SPACE = _data_doc_scheme(
    _IMAGE_CONTEXT_DOC_MIMES, space=True)
# Markdown-link scheme gate words (Audit38 data-L3):
# javascript/vbscript bare, data:<active MIME> and every
# handler scheme with its colon, trie-searched as one.
_MD_SCHEME_GATE_RE = re.compile(
    _trie_pattern(
        ("javascript", "vbscript")
        + tuple("data:" + mime for mime in _ACTIVE_DOC_MIMES)
        + tuple(word + ":" for word in _HANDLER_SCHEMES),
        lambda char, depth: "[s\u017f]" if char == "s"
        else re.escape(char), ""))
# Backwards-compatible name: the full active-document set.
_DATA_HTML_SCHEME = _DATA_DOC_SCHEME
# Audit16 data-L3: browsers strip leading C0-control-or-space
# from a URL (WHATWG), and an entity spelling (&#1;javascript:)
# keeps the source plain ASCII past the forbidden-control scan.
# The decoded C0 controls are normalised to space in
# _html_decode_for_scan, and the leading run before a scheme
# below accepts the whole C0-or-space range either way. The
# anchors (href=, ](, [ref]:, <) keep prose mentions allowed.
_URL_LEAD = r"[\x00-\x20]*"
# Audit18 data-L1: the URL-bearing attribute vocabulary was only
# href/src/action/formaction/xlink:href, so legacy background= /
# dynsrc= / lowsrc=, srcset=, poster=, cite= and kin carrying a
# javascript:/vbscript:/data:text/html target stored as text.
# Every attribute a browser (incl. legacy engines) resolves as a
# URL is judged by the same scheme rule; an https/relative/data:
# image target on any of them stays allowed. ``data``/``code``/
# ``classid`` etc. sit on already-refused object/applet tags, but
# the attribute alone is refused fail-closed wherever it appears.
_ACTIVE_URL_ATTRS = (
    r"(?:href|src|action|formaction|xlink:href|background|dynsrc"
    r"|lowsrc|srcset|imagesrcset|poster|cite|longdesc|manifest"
    r"|data|code|codebase|archive|classid|profile|usemap)")
# Audit33 data-L1: split by context. Navigation/link
# attributes (href/action/formaction and kin; the tags
# whose href/src loads a document -- iframe/object/embed/
# form/base/link/style/frame -- are refused by name, and
# <svg>/<script> by marker) refuse every active-document
# MIME, image/svg+xml included. Image/media-source
# attributes (src on the surviving img/video/audio/
# source/track/input vocabulary, background/dynsrc/
# lowsrc/poster/srcset) keep data:image/svg+xml allowed
# and refuse the non-image document types.
_ACTIVE_NAV_ATTRS = (
    r"(?:href|action|formaction|xlink:href|cite|longdesc"
    r"|manifest|data|code|codebase|archive|classid|profile"
    r"|usemap)")
_ACTIVE_IMAGE_ATTRS = (
    r"(?:src|background|dynsrc|lowsrc|srcset|imagesrcset"
    r"|poster)")
_ACTIVE_ATTR_SCHEME_RE = re.compile(
    r"\b" + _ACTIVE_URL_ATTRS + r"\s*=\s*[\"']?"
    + _URL_LEAD + _JS_SCHEME + r"\s*:"
    r"|\b" + _ACTIVE_NAV_ATTRS + r"\s*=\s*[\"']?"
    + _URL_LEAD + _DATA_DOC_SCHEME_SPACE
    + r"|\b" + _ACTIVE_IMAGE_ATTRS + r"\s*=\s*[\"']?"
    + _URL_LEAD + _DATA_DOC_SCHEME_NO_SVG_SPACE,
    re.IGNORECASE)
# Audit18 data-L1 (cont.): a srcset value is a candidate LIST --
# the scheme rule above only judges the first candidate, so
# srcset="a.png 1x, javascript:..." stored. Every comma-split
# candidate's URL token is judged. Likewise an inline style=
# value: url(javascript:...) / url(data:text/html...) and the
# legacy-IE expression(...) script form refuse, while ordinary
# style="color:..." and url(https://...)/url(data:image/...)
# stay allowed. CSS comments and backslash escapes inside the
# style value are normalised before judging (url(\6aavascript:)
# is the same target to a CSS parser).
_SRCSET_ATTR_RE = re.compile(
    r"\b(?:srcset|imagesrcset)\s*=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s>]*))", re.IGNORECASE)
_STYLE_ATTR_RE = re.compile(
    r"\bstyle\s*=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s>]*))", re.IGNORECASE)
# Audit33 data-L1: a style url() is an image context
# (background/cursor/content), so data:image/svg+xml
# stays allowed there; the non-image document types
# refuse like text/html always did.
_STYLE_URL_ACTIVE_RE = re.compile(
    r"url\s*\(\s*[\"']?" + _URL_LEAD + _JS_SCHEME + r"\s*:"
    r"|url\s*\(\s*[\"']?" + _URL_LEAD
    + _DATA_DOC_SCHEME_NO_SVG_SPACE,
    re.IGNORECASE)
_STYLE_EXPRESSION_RE = re.compile(r"expression\s*\(", re.IGNORECASE)
# Audit19 data-L2: the legacy-CSS script shapes beside
# expression() -- IE behavior: (HTC script component) and
# -moz-binding (XBL binding) in a style value. Judged on the
# CSS-unescaped, comment-stripped value like expression(), so
# behav/**/ior: and \62ehavior: spellings land here too. An
# ordinary property merely containing the word (a custom
# --behavior: variable, content:"behavior:") -- the anchor
# requires a declaration boundary before the property name.
_STYLE_LEGACY_SCRIPT_RE = re.compile(
    r"(?:^|[;{\s])behavior\s*:|(?:^|[;{\s])-moz-binding\s*:")
# Audit20 data-M1: the old comment-strip regex (/\*.*?\*/,
# DOTALL) rescanned to end-of-value from every unterminated
# /* -- quadratic (one 16 KiB style tag ~2 s). The linear
# strip below keeps the regex semantics exactly: leftmost /*,
# earliest */ after it, remove, repeat after the removal; an
# unterminated /* (no */ anywhere after it, so no later /*
# can close either) keeps the rest of the value.
def _css_strip_comments(value: str) -> str:
    if "/*" not in value:
        return value
    parts = []
    pos = 0
    while True:
        start = value.find("/*", pos)
        if start < 0:
            parts.append(value[pos:])
            break
        end = value.find("*/", start + 2)
        if end < 0:
            parts.append(value[pos:])
            break
        parts.append(value[pos:start])
        pos = end + 2
    return "".join(parts)
_CSS_ESCAPE_RE = re.compile(
    r"\\([0-9a-fA-F]{1,6})[ \t\r\n\f]?|\\(.)", re.DOTALL)


def _css_unescape_for_scan(value: str) -> str:
    """Decode CSS backslash escapes for the style scan only.

    Fuzz round 31 (Task 484): absurd non-text shapes crashed raw
    in the escape regex; they unescape to empty (the judges
    themselves already fail closed on non-text). Surrogates are
    dropped so the scan text stays encodable."""
    if not isinstance(value, str):
        return ""
    value = value.encode("utf-8", "ignore").decode("utf-8")
    def repl(match):
        if match.group(1) is not None:
            code = int(match.group(1), 16)
            if code == 0 or code > 0x10FFFF \
                    or 0xD800 <= code <= 0xDFFF:
                return "\ufffd"
            return chr(code)
        char = match.group(2)
        return " " if char in "\r\n\f" else char
    return _CSS_ESCAPE_RE.sub(repl, value)


# Audit21 data-M1: built once, not per judged URL -- the old
# _active_url_scheme rebuilt this 33-character string with a
# chr() generator on every call, which dominated srcset scans.
_C0_SPACE = "".join(chr(c) for c in range(0x21))


def _style_value_has_active(value: str) -> bool:
    """Active url()/expression() inside one style= value."""
    if not isinstance(value, str):
        return True  # fail closed, as the other scan judges
    # Audit21 data-M1: ordinary style values (color:red) paid
    # comment-strip + CSS-unescape (encode/decode + escape-regex
    # sub) + casefold + three regex searches per tag, so a
    # style-dense text upload scanned at a fraction of a MB/s.
    # With no backslash and no comment opener there is nothing
    # to unescape or strip, and for ASCII text casefold is
    # lower(); a value carrying none of the four trigger words
    # cannot match any of the three rules. Anything else takes
    # the original path unchanged (non-ASCII included: dropping
    # a lone surrogate there can join a trigger word).
    if "\\" not in value and "/*" not in value \
            and value.isascii():
        cleaned = value.lower()
        if "expression" not in cleaned \
                and "behavior" not in cleaned \
                and "-moz-binding" not in cleaned \
                and "url" not in cleaned:
            return False
        return bool(_STYLE_EXPRESSION_RE.search(cleaned)
                    or _STYLE_LEGACY_SCRIPT_RE.search(cleaned)
                    or _STYLE_URL_ACTIVE_RE.search(cleaned))
    cleaned = _css_unescape_for_scan(
        _css_strip_comments(value)).casefold()
    return bool(_STYLE_EXPRESSION_RE.search(cleaned)
                or _STYLE_LEGACY_SCRIPT_RE.search(cleaned)
                or _STYLE_URL_ACTIVE_RE.search(cleaned))


def _srcset_value_has_active(value: str) -> bool:
    """Any srcset candidate carrying an active scheme."""
    if not isinstance(value, str):
        return True  # fail closed
    # Audit21 data-M1: scheme-prefix gate. An active candidate
    # must spell javascript:/vbscript:/data:text/html (tab/CR/LF
    # may sit between the letters), so its first letter is
    # j/v/d however cased; a value with none of those letters
    # anywhere -- the ordinary a.png/b.png candidate list --
    # needs no per-candidate split or scheme judging at all.
    if not any(letter in value for letter in _SCHEME_FIRST_BOTH_CASES):
        return False
    for candidate in value.split(","):
        token = candidate.strip().split()
        if not token:
            continue
        target = token[0].strip("\"'")
        # Same gate per candidate: skip the scheme judge unless
        # the first character it would keep (leading C0/space
        # and tab/CR/LF are stripped/removed there) can start
        # an active scheme. d.png still reaches the judge,
        # which now refuses it at the second character.
        lead = target.lstrip(_C0_SPACE)
        # Audit33 data-L1: srcset is an image context.
        if lead and lead[0] in _SCHEME_FIRST_BOTH_CASES \
                and _active_url_scheme(
                    target, image_context=True):
            return True
    return False


def _tag_style_srcset_has_active(compact: str) -> bool:
    """style=/srcset= active shapes in one compacted tag."""
    # Audit21 data-M1: substring gates before each attribute
    # regex -- a srcset-only tag paid a style-attribute regex
    # scan (and vice versa) for every tag in the upload. The
    # compacted tag is lowercased by the caller, and the
    # attribute names are literal in both patterns, so absence
    # of the name proves the pattern cannot match.
    if "style" in compact:
        for match in _STYLE_ATTR_RE.finditer(compact):
            value = next(g for g in match.groups()
                         if g is not None)
            if _style_value_has_active(value):
                return True
    if "srcset" in compact:
        for match in _SRCSET_ATTR_RE.finditer(compact):
            value = next(g for g in match.groups()
                         if g is not None)
            if _srcset_value_has_active(value):
                return True
    return False

# Audit33 data-L1/L2: inline-link and reference-definition
# targets refuse every active-document MIME, and the
# autolink alternative -- which judged only the dangerous
# schemes, so <data:text/html,...> stored while its
# [x](data:text/html,...) twin refused -- judges the
# data: document set too. A reference definition refuses
# fail-closed even for image/svg+xml: the definition
# alone does not say whether a link or an image use
# consumes it, and the use may sit in another scan
# window. An inline image embed ![alt](data:image/
# svg+xml,...) is an image context and stays allowed;
# _md_link_has_active below makes that one distinction,
# which the flat regex cannot (the label sits between
# the "!" and the "](" anchor).
_ACTIVE_MD_LINK_RE = re.compile(
    r"\]\(" + _URL_LEAD + r"<?" + _URL_LEAD + _JS_SCHEME + r"\s*:"
    r"|\]\(" + _URL_LEAD + r"<?" + _URL_LEAD + _DATA_DOC_SCHEME
    + r"|^[ \t]{0,3}\[[^\]\n]{0,200}\]:" + _URL_LEAD + r"<?"
    + _URL_LEAD + _JS_SCHEME + r"\s*:"
    r"|^[ \t]{0,3}\[[^\]\n]{0,200}\]:" + _URL_LEAD + r"<?"
    + _URL_LEAD + _DATA_DOC_SCHEME
    + r"|<" + _URL_LEAD + _JS_SCHEME + r"\s*:"
    + r"|<" + _URL_LEAD + _DATA_DOC_SCHEME, re.MULTILINE)
_DATA_SVG_SCHEME_RE = re.compile(_DATA_SVG_SCHEME,
                                 re.IGNORECASE)
# Bracket/bang/backslash tokens in a markdown label,
# literal or character-reference spelled (the entity
# pass judges the raw spelling, so its image-embed
# check must read the same tokens the decoder would).
_MD_LABEL_TOKEN_RE = re.compile(
    r"\\|!|\[|\]|&(?:#0*+(?:91|93|33|92)(?![0-9]);?"
    r"|#[xX]0*+(?:5[bB]|5[dD]|21|5[cC])"
    r"(?![0-9A-Fa-f]);?)")
_MD_LABEL_SCAN_CHARS = 8192
# Audit35 data-M1: the first backward chunk; it grows x4
# up to the bound above, so a short label is judged from
# a short token list instead of the whole 8192-char
# window every embed used to pay for.
_MD_LABEL_FIRST_CHUNK = 32
# Last character an entity-spelled label token can end
# with ("&#91;" / "&#x5b" and twins); used to prove no
# entity token crosses a chunk edge (see below).
_MD_ENTITY_END_CHARS = "0123456789bBdDcC;"
# Characters that can open or be a label token other
# than "!": a label holding none of them holds no
# nested/escaped/entity bracket token at all.
_MD_LABEL_TOKEN_CHAR_RE = re.compile(r"[\[\]\\&]")


def _md_image_embed(window: str, close_pos: int) -> bool:
    """The "]" at ``close_pos`` closes a ![label] image
    embed (Audit33 data-L1). Bounded backward token scan
    with bracket balancing; an opening bracket outside
    the bound, or none at all, is not provably an image
    and the caller refuses fail-closed.

    Audit35 data-M1: tokenising the full 8192-char bound
    for every embed made dense short embeds cost ~15
    us/B (46 s for 2.6 MB). The scan now tokenises a
    short chunk ending at ``close_pos`` and walks it
    backwards, stopping at the matching "["; the chunk
    grows x4 only while the verdict is not yet provable
    inside it, and the last chunk is exactly the old
    bounded window, so every verdict is unchanged and
    the 8192 fail-closed bound is not raised.

    A chunk verdict is provable when the matching "["
    is found and the tokens the verdict reads -- the
    bracket balance inside the label, the contiguous
    backslash runs that decide escaping, and the "!"
    directly before the "[" -- are all settled inside
    the chunk. Tokenising from the chunk edge cannot
    invent a token (an entity token's spelling holds
    no literal token character and no second "&", so a
    token starting inside the chunk is a token of the
    full window too) and can only miss a token that
    starts before the edge: such a token ends before
    the matching "[" (its spelling cannot contain that
    "["), so it can matter only as the "!" or as part
    of a backslash run directly before a token the
    verdict reads. That is possible only when the run
    reaches the first chunk token and the character
    before it could end an entity spelling; every
    other shape is settled, and the unsettled shapes
    grow the chunk instead of guessing."""
    bound = max(0, close_pos - _MD_LABEL_SCAN_CHARS)
    if 0 <= close_pos <= len(window):
        # Common shape, settled in C: the last literal
        # "[" in the bound with a token-free label after
        # it is the matching bracket (no nested, escaped
        # or entity bracket can sit in such a label, and
        # a "!" inside it changes no balance). It is an
        # embed exactly when an unescaped "!" directly
        # precedes it inside the bound; a preceding
        # character that could end an entity backslash
        # or bang, or a literal backslash, is left to
        # the chunk scan below.
        pos = window.rfind("[", bound, close_pos)
        if pos >= 0 and _MD_LABEL_TOKEN_CHAR_RE.search(
                window, pos + 1, close_pos) is None:
            if pos == bound:
                return False
            prev = window[pos - 1]
            if prev == "!":
                if pos - 1 == bound:
                    return True
                before = window[pos - 2]
                if before != "\\" and before not in \
                        _MD_ENTITY_END_CHARS:
                    return True
            elif prev != "\\" and prev not in \
                    _MD_ENTITY_END_CHARS:
                return False
    size = _MD_LABEL_FIRST_CHUNK
    while True:
        start = max(bound, close_pos - size)
        whole = start == bound
        tokens = []
        for match in _MD_LABEL_TOKEN_RE.finditer(
                window, start, close_pos):
            text = match.group(0)
            if text in ("\\", "!", "[", "]"):
                kind = text
            else:
                digits = text[2:].rstrip(";")
                code = int(digits[1:], 16) \
                    if digits[:1] in ("x", "X") \
                    else int(digits, 10)
                kind = chr(code)
            tokens.append(
                (kind, match.start(), match.end()))

        def escaped(index: int):
            """Odd contiguous backslashes before a token:
            True/False, or None when the run reaches the
            chunk edge and a backslash token crossing it
            could still flip the parity."""
            count = 0
            pos = tokens[index][1]
            index -= 1
            while index >= 0 \
                    and tokens[index][0] == "\\" \
                    and tokens[index][2] == pos:
                count += 1
                pos = tokens[index][1]
                index -= 1
            if index < 0 and not whole and (
                    pos == start
                    or window[pos - 1]
                    in _MD_ENTITY_END_CHARS):
                return None
            return count % 2 == 1

        depth = 0
        verdict = None
        for index in range(len(tokens) - 1, -1, -1):
            kind = tokens[index][0]
            if kind not in ("[", "]"):
                continue
            esc = escaped(index)
            if esc is None:
                break
            if esc:
                continue
            if kind == "]":
                depth += 1
            elif depth:
                depth -= 1
            else:
                # The opening bracket: an image embed
                # only when an unescaped "!" directly
                # precedes it.
                if index == 0:
                    if whole:
                        verdict = False
                    elif tokens[0][1] > start and window[
                            tokens[0][1] - 1] not in \
                            _MD_ENTITY_END_CHARS + "!":
                        # No literal "!" (it would be a
                        # chunk token) and no entity "!"
                        # can end here, so none precedes.
                        verdict = False
                    # Else a "!" crossing the edge could
                    # precede it: grow the chunk.
                elif tokens[index - 1][0] != "!" \
                        or tokens[index - 1][2] \
                        != tokens[index][1]:
                    verdict = False
                else:
                    esc = escaped(index - 1)
                    if esc is not None:
                        verdict = not esc
                break
        if verdict is not None:
            return verdict
        if whole:
            # The old bounded window, tokenised whole:
            # no matching "[" inside it is fail-closed.
            return False
        size *= 4


def _md_link_has_active(window: str) -> bool:
    """_ACTIVE_MD_LINK_RE verdict with the markdown
    image-embed carve-out for data:image/svg+xml."""
    for match in _ACTIVE_MD_LINK_RE.finditer(window):
        if match.group(0).startswith("](") \
                and _DATA_SVG_SCHEME_RE.search(
                    match.group(0)) \
                and _md_image_embed(window, match.start()):
            continue
        return True
    return False
# One tag is scanned quote-aware up to this many characters; the
# chunk-overlap tail matches it so a tag split across chunks is
# still seen whole. A tag not closing within the window while
# more text follows refuses fail-closed (Audit17 data-L1).
_MAX_ACTIVE_TAG_CHARS = 16384

# Unicode category Cc is exactly U+0000-U+001F and U+007F-U+009F.
# Tab/CR/LF/FF are the only Cc characters allowed in a text upload, so
# the forbidden set is a fixed range: one C-speed regex scan replaces
# the old per-character unicodedata.category() walk (Task 53; that walk
# made text uploads run at ~1 MB/s in the Task 47 load smoke).
_FORBIDDEN_CONTROL_RE = re.compile(
    "[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")

# Audit6 L3: active-content markers inside OOXML/PDF. Entry-name
# fragments (casefolded) that mean embedded objects / ActiveX /
# external data links, however the document was produced.
_OOXML_ACTIVE_FRAGMENTS = (
    "vbaproject", "/embeddings/", "embeddings/", "/activex/",
    "activex/", "oleobject", "externallinks/", "/externallinks",
    "attachedtemplate",
    # Audit11 data-L3: external-data parts. connections/queryTables
    # refresh from outside databases/files; a pivotCache definition
    # can carry an external connection/consolidation that cannot be
    # told from an internal pivot by entry name, so pivotCache parts
    # are refused fail-closed like externalLinks. macrosheets are
    # Excel 4.0 macro sheets; afchunk is an altChunk HTML import.
    "querytables/", "/querytables", "pivotcache/", "/pivotcache",
    "macrosheets/", "/macrosheets", "afchunk",
    # Audit13 data-M2: ribbon customisation (macro callbacks),
    # web-extension task panes (external add-ins) and pivot
    # tables (bound to a pivot cache that may refresh from an
    # external source) are refused fail-closed by part name;
    # renamed parts are caught by the element scan in
    # _ooxml_xml_has_active (customUI / webextension /
    # pivotTableDefinition elements, wherever they sit).
    "customui/", "/customui", "webextensions/", "/webextensions",
    "pivottables/", "/pivottables",
)
# Relationship types that may legitimately be external; every other
# TargetMode="External" rel (attached template, OLE object, linked
# image/package, external workbook link) is refused.
_OOXML_EXTERNAL_OK = ("/hyperlink",)
# Audit13 data-M1: the package-root relationships part is
# "_rels/.rels" -- the old [^/]+\.rels shape never matched it,
# so root rels (where an external attachedTemplate / office
# document target lives) would have gone unscanned once the
# entry-name check stopped refusing dotfiles.
_RELS_ENTRY_RE = re.compile(r"(^|/)_rels/(?:\.rels|[^/]+\.rels)$")
# Audit11 data-M1: a namespace-prefixed tag (<r:Relationship>,
# valid XML for the relationships namespace, resolved by Word /
# Excel parsers) evaded the unprefixed-only walk. The prefix is
# optional in both the tag and attribute spellings; the
# lookbehind keeps a longer attribute name ending in Type /
# TargetMode from matching.
# Audit12 data-M1: an XML namespace prefix is an NCName, whose
# NameChars include U+00B7 and combining marks (U+0300..) that
# [\w.-] excludes -- <r\u00b7x:Relationship> is well-formed XML
# Word/Excel resolve, and it evaded the Audit11 walk. A prefix
# cannot contain whitespace, <, >, /, = or quotes (those end the
# name), so the class below accepts every valid NCName prefix
# (and a few invalid spellings, refused fail-closed) without
# ever crossing a tag/attribute boundary.
_XML_PREFIX = r"[^\s<>/=:'\"]+"
_REL_START_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?Relationship\b", re.IGNORECASE)
_REL_ATTR_RE = re.compile(
    r"""(?<![\w.-])(?:""" + _XML_PREFIX +
    r""":)?(Type|TargetMode|Target)\s*=\s*["']([^"']*)["']""",
    re.IGNORECASE)
_MAX_RELS_BYTES = 256 * 1024
# Audit9 data-M4: the old <Relationship\b[^>]*> findall was
# quadratic on unclosed fragments (205 KB crafted .docx = 57 s).
# Tags are now walked with a bounded, quote-aware scan: a tag
# that does not close within the window refuses the document
# (never silently skipped), and total rels bytes scanned per
# archive are capped like inner CSV/text.
_MAX_REL_TAG_BYTES = 4096
_MAX_RELS_TOTAL_BYTES = 1024 * 1024
# Audit11 data-L3: sheet/document XML bodies are scanned for DDE
# formulas and remote field instructions, in formula/field context
# only -- the same words in ordinary document/cell text stay
# allowed. Total XML bytes scanned per top-level upload are capped
# (shared across inner .docx/.xlsx in a .zip, so many small inner
# documents cannot amplify the scan); past the cap the document is
# refused, never scan-skipped.
# Audit13 data-M2: the scan used to be keyed to conventional part
# paths (word/*.xml, xl/worksheets/*.xml, ...), but OPC part URIs
# need not sit there -- a DDE field in custom/main.xml (declared
# the main part in [Content_Types].xml) or a formula in
# xl/custom/sheet1.xml was accepted unscanned. Every *.xml part
# is now scanned under the same budget, wherever it sits; that
# includes sharedStrings/styles/theme/[Content_Types].xml, whose
# ordinary content carries no formula/field tags, so legitimate
# packages still pass (a large sharedStrings part now counts
# against the 16 MiB budget and can refuse past it -- fail
# closed, never scan-skipped).
_MAX_OOXML_XML_TOTAL_BYTES = 16 * 1024 * 1024
_OOXML_XML_PART_RE = re.compile(r"\.xml$")
# Audit15 data-M1: that extension gate was the whole scan
# decision, so a part renamed off .xml (xl/worksheets/
# sheet1.dat declared worksheet+xml, word/main.dat carrying a
# DDEAUTO field) was accepted unscanned, and the .rels /
# active-entry checks were name-gated the same way. OPC
# parsers resolve a part by its declared content type in
# [Content_Types].xml and by the relationship type that
# targets it, not by its file name, so the scan now resolves
# both, extension-agnostically:
#   * an active declared content type or relationship type
#     (OLE/ActiveX/VBA/macro/external-link/connections/
#     queryTable/pivot/customUI/webextension/altChunk/
#     attachedTemplate/control...) refuses whatever the part
#     is named;
#   * a part is XML-scanned (_ooxml_xml_has_active plus the
#     external/active relationship check) when ANY signal
#     says XML: .xml/.rels/.vml/.svg name, a declared +xml
#     (or relationships/VML/customXml) content type, a
#     relationship type that targets an XML part, a missing
#     declaration with XML-shaped content, or XML sniffed
#     from the bytes themselves (UTF-8/16/32);
#   * every remaining (binary-declared) part still gets an
#     active-marker scan (refuse-tag / DDE formula / field /
#     external-rel shapes and executable/OLE magic), lenient
#     about unclosed benign shapes so legitimate media --
#     whose bytes may contain stray "<f>" or prose mentions
#     of DDEAUTO -- is not false-refused.
# Every part read for this charges the scanned-XML budget
# above before decompression, binary media included; past
# the cap the document is refused, never scan-skipped. The
# trade is a package with more than 16 MiB of uncompressed
# parts in total (large embedded media) refusing fail-closed
# instead of being waved through unscanned.
# Fragments are matched on the alphanumeric-compacted type,
# so macroEnabled / externalLink / ctrlProps spellings and
# separator variants all land on the same fragment.
_OOXML_ACTIVE_CONTENT_TYPE_FRAGMENTS = (
    "vba", "macro", "oleobject", "embedding", "activex",
    "externallink", "connection", "querytable", "pivotcache",
    "pivottable", "attachedtemplate", "customui",
    "webextension", "altchunk", "afchunk", "ctrlprop",
    "controlprop", "formcontrol", "ddelink", "sheetbinary",
    "binarymain", "ribbon", "taskpane",
)
# Declared types that are active by themselves in a document
# package: an HTML/MHTML part is an altChunk import however
# it is named, and script/executable types have no
# legitimate OOXML part. (image/svg+xml is NOT here: a
# renamed SVG part is XML-scanned like every other +xml
# part, script element included in the refuse vocabulary
# below; a part actually named .svg refuses by segment
# since Audit38 data-L4, like the zip-inner set.)
_OOXML_ACTIVE_CONTENT_TYPES = frozenset({
    "text/html", "application/xhtml+xml", "message/rfc822",
    "text/javascript", "application/javascript",
    "application/x-msdownload", "application/x-executable",
    "application/x-msdos-program",
    # Audit38 data-L4: EMF/WMF metafile parts, refused
    # like the zip-inner .emf/.wmf extensions.
    "image/x-emf", "image/x-wmf",
    "application/x-msmetafile",
})
# Audit38 data-L4: non-XML parts that rode unscanned
# inside OOXML (13/15 stored: media image1.svg/.emf/
# .wmf, word|xl/x.html, altChunk1.html,
# customXml/item1.html, docProps/x.html, generic .bin,
# root x.svg) and extract verbatim from the package,
# while the same extensions refuse as zip-inner/direct
# uploads. Refused by part-name segment like the
# zip-inner set; a renamed SVG/HTML part still meets
# the XML/content-type scans. A generic .bin part
# refuses too, except printerSettings -- the one
# legitimate binary part shape (word/xl
# printerSettings/printerSettings1.bin, declared
# printerSettings type or that basename).
_OOXML_REFUSED_PART_SEGMENTS = frozenset({
    "svg", "svgz", "emf", "wmf", "html", "htm", "xhtml",
    "shtml", "hta", "mht", "mhtml",
})
# Relationship-type tails (compacted) that mean an active
# part, whatever the target is named and whether the target
# is internal or external. "package" is exact: the embedded
# package relationship, not the package/ namespace segment
# every relationship type carries.
_OOXML_ACTIVE_REL_FRAGMENTS = (
    "vba", "macro", "oleobject", "embedding", "activex",
    "attachedtemplate", "externallink", "connection",
    "querytable", "pivotcache", "pivottable", "customui",
    "webextension", "altchunk", "afchunk", "ctrlprop",
    "control", "ddelink", "ribbon", "taskpane",
)
# Relationship tails whose target is legitimately binary
# media/font/settings/certificate data. Every other
# relationship type (worksheet, officeDocument, styles,
# header, chart, customXml, and any unknown/custom type)
# marks its target as an XML part for scanning, fail-closed:
# a custom relationship to a binary part gets the XML scan,
# and only a part no signal calls XML falls to the binary
# marker scan. Hyperlink targets are not package parts.
_OOXML_BINARY_REL_TAILS = frozenset({
    "image", "font", "printersettings", "thumbnail", "media",
    "video", "audio", "certificate", "hyperlink",
})
# Binary-part magic that is never legitimate document media:
# a Windows executable, an ELF binary, an OLE compound file
# (embedded OLE/VBA persistence) or a script shebang,
# whatever content type the part declares.
_OOXML_BINARY_ACTIVE_MAGICS = (
    b"MZ", b"\x7fELF", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"#!",
)
# Opening tags whose text content is a formula (sheet/chart/table/
# defined-name) or a field instruction (Word), plus fldChar field
# boundaries and altChunk imports, plus the Audit13 data-M2 /
# Audit14 data-M2 fail-closed active elements in
# _OOXML_REFUSE_TAGS below. Longer names precede their prefixes
# (oleObjects before oleObject, connections before connection)
# so the \b anchor cannot settle for the shorter spelling.
# Optional namespace prefix.
# Audit26 data-M1: the name vocabulary as data, so the
# walk pattern and the bulk gate below cannot drift apart.
# The walk pattern tried ~60 literal alternatives at every
# "<" in the part, so ordinary paragraph markup
# (<w:p><w:r><w:t>hello</w:t>...) scanned at ~1.4 MB/s and
# a 3,958 B outer zip presenting ~15.2 MiB of inner docx
# XML stored in ~14 s (extract re-paid it). The gate is the
# same vocabulary factored as a letter trie, searched on
# the lowered part: a content tag in the original spelling
# is a gate hit in the lowered spelling (the four
# IGNORECASE-only foldings -- long s, dotted/dotless i,
# Kelvin sign -- bypass the gate and take the original
# scans), so no gate hit proves the walk would find
# nothing. Gate hits take the original walk unchanged.
_OOXML_CONTENT_TAG_NAMES = (
    "instrtext", "fldsimple", "fldchar", "altchunk", "f",
    "formula1", "formula2", "formula", "definedname",
    "calculatedcolumnformula", "totalsrowformula",
    "connectstring", "customui", "webextension",
    "pivottabledefinition", "pivotcachedefinition",
    "attachedtemplate", "oleobjects", "oleobject",
    "activexcontrol", "controls", "control",
    "externalreferences", "externalreference",
    "externallinks", "externallink", "connections",
    "connection", "querytables", "querytable", "mailmerge",
    "ddeitems", "ddeitem", "ddelink", "ocx",
    # Audit15 data-M1: HTML active elements (altChunk import
    # payload / script-bearing SVG image part). No legitimate
    # OOXML XML vocabulary uses these local names; Word's
    # OLE wrapper is <w:object>, already an embedding shape.
    "script", "iframe", "embed", "object", "form", "base",
    "meta",
    # Audit19 data-L1: attribute-carried active shapes judged
    # by _ooxml_attr_shape_has_active, not refused on sight --
    # VML shape href, Word frameset frame src, Excel
    # dataConsolidate dataRef, webPublishItem destinationFile
    # and worksheet hyperlink location. Ordinary https/internal
    # spellings of the same elements stay allowed.
    "hyperlink", "frame", "dataref", "webpublishitem",
    "shapetype", "shape", "roundrect", "rect", "oval",
    "polyline", "line", "curve", "arc", "image", "group",
    "background",
    # Audit20 data-L3: a:hlinkMouseOver is a hover hyperlink
    # action (the click-only hlinkClick stays allowed) and is
    # refused on sight below; w:updateFields is judged on its
    # w:val by _ooxml_attr_shape_has_active (fields refresh on
    # open, the FILENAME/USERNAME disclosure above; an explicit
    # val="false" stays allowed).
    "hlinkmouseover", "updatefields",
)
def _ooxml_name_trie(names) -> str:
    """Letter-trie regex fragment for a name vocabulary
    (Audit26 data-M1 gate): shared prefixes are matched
    once, so a benign tag name fails after its first
    letters instead of trying every alternative."""
    if "" in names:
        rest = [name for name in names if name]
        return "(?:%s)?" % _ooxml_name_trie(rest) if rest else ""
    groups: dict = {}
    for name in names:
        groups.setdefault(name[0], []).append(name[1:])
    parts = [re.escape(char) + _ooxml_name_trie(rest)
             for char, rest in sorted(groups.items())]
    return parts[0] if len(parts) == 1 \
        else "(?:%s)" % "|".join(parts)


# The walk pattern itself is the trie (Audit26 data-M1):
# searching for the next content tag in dense cell markup
# no longer tries every alternative at every "<" either.
# The capture is the matched name in its original case.
_OOXML_CONTENT_TAG_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?("
    + _ooxml_name_trie(_OOXML_CONTENT_TAG_NAMES) + r")\b",
    re.IGNORECASE)


_OOXML_CONTENT_GATE_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?"
    + _ooxml_name_trie(_OOXML_CONTENT_TAG_NAMES) + r"\b")
# Characters re.IGNORECASE folds onto i/s/k beyond ASCII
# case. Audit27 data-M4: one such character (a long s in
# ordinary period text) used to bypass every lowered gate
# and re-arm the original alternation scans over the whole
# part. They are now folded onto the ASCII letter the
# case-insensitive scans match them as, before lowering, so
# the gate text carries a hit exactly where the original
# scan could match: a long-s script tag gates as script and
# takes the original walk (which refuses it), while a long
# s in prose gates as s and ordinary markup stays on the
# fast path. Folding can only add gate hits, never remove
# one the original scan would have matched, so verdicts are
# the original scans' either way.
_OOXML_GATE_FOLDS = (("\u017f", "s"), ("\u0130", "i"),
                     ("\u0131", "i"), ("\u212a", "k"))


def _ooxml_lowered_gate_text(text: str) -> str:
    """Lowered part text for the Audit26 data-M1 gates,
    with the Audit27 data-M4 foldings above applied.
    Per-character replace, not str.translate: the dict
    form walks every character through the mapping and
    cost more than the scans it gates."""
    for char, folded in _OOXML_GATE_FOLDS:
        if char in text:
            text = text.replace(char, folded)
    return text.lower()


# Audit13 data-M2: fail-closed active elements, refused on sight
# in any XML part (see _OOXML_CONTENT_TAG_RE comment above the
# pattern): mailMerge connectString (remote data source),
# customUI (ribbon macro callbacks such as onAction),
# webextension (external add-in pane), pivotTableDefinition /
# pivotCacheDefinition (external-refresh pivot machinery) and
# attachedTemplate. A renamed part cannot dodge these.
# Audit14 data-M2: that vocabulary was narrower than the
# entry-name fragments in _OOXML_ACTIVE_FRAGMENTS, so renaming
# the part dodged the element scan for whole active classes:
# oleObject/oleObjects (embedded OLE, Word <o:OLEObject> and
# Excel worksheet objects), control/controls/activeXControl/ocx
# (form + ActiveX controls; ocx is the ActiveX persistence
# part root), externalLink/externalLinks and workbook
# externalReference/externalReferences (external-workbook
# links), connections/connection and queryTable/queryTables
# (external-data refresh), mailMerge itself (not only its
# connectString child -- a mail-merge main document pulls its
# data source through a relationship) and ddeLink/ddeItem(s)
# (DDE external links). All refused on sight in any XML part,
# fail-closed: a legitimate document carrying one of these
# (form controls, a local mail merge, an external link) is
# refused rather than judged safe by part name. Ordinary
# document/sheet vocabulary (drawing/blip images, sdt content
# controls, tableParts, definedNames) is untouched.
_OOXML_REFUSE_TAGS = frozenset({
    "altchunk", "connectstring", "customui", "webextension",
    "pivottabledefinition", "pivotcachedefinition",
    "attachedtemplate",
    "oleobjects", "oleobject", "activexcontrol", "controls",
    "control", "externalreferences", "externalreference",
    "externallinks", "externallink", "connections",
    "connection", "querytables", "querytable", "mailmerge",
    "ddeitems", "ddeitem", "ddelink", "ocx",
    "script", "iframe", "embed", "object", "form", "base",
    "meta",
    # Audit20 data-L3: hover hyperlink action (see above).
    "hlinkmouseover",
})
_MAX_OOXML_TAG_CHARS = 16384
_MAX_OOXML_CONTENT_CHARS = 65536
_OOXML_CLOSE_RES: dict = {}
_OOXML_ATTR_RE = re.compile(
    r"""([\w:.-]+)\s*=\s*["']([^"']*)["']""")
_FIELD_DDE_RE = re.compile(r"\bDDE(?:AUTO)?\b", re.IGNORECASE)
_FIELD_REMOTE_TARGET_RE = re.compile(
    r"(?:[a-z][a-z0-9+.-]*://|(?:https?|ftp|file|data):|\\\\"
    # Audit17 data-L5: the forward-slash UNC spelling
    # (//server/share) Word also resolves, and a data: include
    # target; the quote/space anchor keeps a local relative
    # path with a doubled slash (folder//file.png) allowed.
    r"|(?:^|[\s\"'])//[\w.-]+/"
    r"|[a-z]:[\\/]|\.\.[\\/]|(?:^|[\s\"'])/(?:[\w.-]+/))",
    re.IGNORECASE)
_FORMULA_ACTIVE_FN_RE = re.compile(
    r"\b(?:DDE(?:AUTO)?|WEBSERVICE|RTD|CALL|REGISTER(?:\.ID)?"
    r"|SQL\.REQUEST|INDIRECT|IMAGE|STOCKHISTORY|TRANSLATE"
    # Audit16 data-L9: the rest of the remote-fetch class --
    # Excel DETECTLANGUAGE and the Sheets IMPORT*/GOOGLEFINANCE
    # family pull remote data at calc/open time like
    # WEBSERVICE. HYPERLINK stays allowed (Audit14 decision:
    # click-only, no fetch on open).
    r"|DETECTLANGUAGE|IMPORTDATA|IMPORTXML|IMPORTHTML"
    r"|IMPORTFEED|IMPORTRANGE|GOOGLEFINANCE"
    # Audit20 data-L3: PY() runs Python in a cloud service and
    # COPILOT() sends cell content to a remote AI service at
    # calc time; FIELDVALUE() refreshes rich-data (stock /
    # geography) values from the service. Same remote class as
    # WEBSERVICE, including _xlfn. spellings (\b after the dot).
    # CELL("filename")/INFO("directory") are judged separately
    # below: only those info types leak the opener's path, so
    # ordinary CELL("width") stays allowed.
    r"|PY|COPILOT|FIELDVALUE)"
    r"\s*\(", re.IGNORECASE)
# Audit27 data-L1: the _formula_has_active fast-path name
# substrings as data, so the dense-formula bulk proof below
# cannot drift from the judge it summarises. "py" as a
# substring only costs the full scan, never a refusal
# (Audit20 data-L3). The call pattern is the same vocabulary
# in call shape (plus the DDEAUTO / REGISTER.ID spellings
# _FORMULA_ACTIVE_FN_RE admits), searched on lowered text:
# with no gate-bypass character present (the bulk proof's
# precondition) a lowered call match is exactly a call the
# case-insensitive judge could refuse on.
_FORMULA_ACTIVE_NAME_SUBSTRINGS = (
    "dde", "webservice", "rtd", "call", "register",
    "sql.request", "indirect", "image", "stockhistory",
    "translate", "detectlanguage", "importdata",
    "importxml", "importhtml", "importfeed", "importrange",
    "googlefinance", "hyperlink", "py", "copilot",
    "fieldvalue", "cell", "info")
_FORMULA_ACTIVE_CALL_RE = re.compile(
    r"\b(?:ddeauto|register\.id|"
    + _ooxml_name_trie(_FORMULA_ACTIVE_NAME_SUBSTRINGS)
    + r")\s*\(")
# Audit15 data-L1: IMAGE(url), STOCKHISTORY(...) and
# TRANSLATE(...) fetch from the network / a remote service at
# calc time, the same remote-fetch class as WEBSERVICE above
# (including _xlfn. spellings, \b after the dot). The names in
# quoted strings / structured references stay data: strings are
# stripped before this regex and a bracketed column carries no
# "(". A user function merely containing a name (MyImage() has
# no word boundary before IMAGE) is untouched.
# Audit14 data-M2: INDIRECT builds its reference from text at
# calc time (INDIRECT("[Book.xlsx]Sheet!A1"), INDIRECT(A1) with
# the external reference sitting in a cell), so no static scan
# of the formula can tell an internal INDIRECT from an external
# one -- refused fail-closed like the other active functions
# above, including the _xlfn.INDIRECT spelling (\b after the
# dot). Ordinary direct references stay allowed.
# Audit13 data-M3: external-workbook bracket spans are judged by
# the linear scan in _formula_has_active, not by a
# \[[^\]]+\.(?:xlsx|...)\] regex -- that pattern retries from
# every "[" and scans to end-of-content looking for "]", so a
# 60k-"[" formula (522-byte .xlsx) took 7.6 s to validate.
# Audit18 data-L2 (adjacent): an Excel HYPERLINK formula is
# click-only for https (Audit14/16 decision), but a literal
# javascript:/vbscript:/data:text/html first argument -- incl.
# &-concatenated literals -- runs on that click, the Word-field
# shape in spreadsheet form. A cell-reference target cannot be
# judged statically and stays allowed.
# Audit20 data-L2: the same scheme assembled statically --
# CHAR(106)&"avascript:...", "java"&CHAR(115)&"cript:...",
# CONCAT("java","script:..."), TEXTJOIN("",TRUE,...),
# UNICHAR(106)&... (and the CONCATENATE twin, _xlfn. spellings
# included) -- is just as statically known, so the first
# argument is evaluated by the bounded static-string parser
# below instead of matching literals only. The parser returns
# the statically known PREFIX and whether it is complete: a
# known active-scheme prefix refuses even when an unknown tail
# follows (CONCAT("javascript:",A1)), while a target that
# starts unknown (HYPERLINK(A1,...), "java"&A1) stays allowed
# -- the cell-reference limit above. Other text functions
# (MID/REPLACE/LET/...) are not evaluated.
_FORMULA_FN_PREFIX = r"(?:_xlfn\._xlws\.|_xlfn\.|_xlws\.)?"
_FORMULA_HYPERLINK_RE = re.compile(
    r"\b" + _FORMULA_FN_PREFIX + r"HYPERLINK\s*\(",
    re.IGNORECASE)
# Audit20 data-L3 (cont.): CELL("filename") and
# INFO("directory") disclose the opener's file path/directory
# at calc time (and leak it if the file is returned); judged
# on the statically evaluated first argument, so the CHAR/
# CONCAT spellings of the info type refuse too.
_FORMULA_CELL_INFO_RE = re.compile(
    r"\b" + _FORMULA_FN_PREFIX + r"(CELL|INFO)\s*\(",
    re.IGNORECASE)
_FORMULA_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
_FORMULA_NUMBER_RE = re.compile(r"\d+(?:\.\d*)?|\.\d+")
_STATIC_DEPTH_CAP = 100


def _skip_formula_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    return pos


def _static_number(text: str, pos: int, depth: int):
    """Statically known arithmetic value (CHAR/UNICHAR code):
    numbers, + - * / % ^ with Excel precedence, parentheses,
    unary sign. Returns (value or None, end). Anything else
    (cell reference, function, ...) is unknown."""
    return _static_sum(text, pos, depth)


def _static_sum(text: str, pos: int, depth: int):
    if depth > _STATIC_DEPTH_CAP:
        return None, pos
    left, pos = _static_product(text, pos, depth + 1)
    if left is None:
        return None, pos
    while True:
        pos = _skip_formula_space(text, pos)
        if pos >= len(text) or text[pos] not in "+-":
            return left, pos
        op = text[pos]
        right, end = _static_product(text, pos + 1, depth + 1)
        if right is None:
            return None, end
        left = left + right if op == "+" else left - right
        pos = end


def _static_product(text: str, pos: int, depth: int):
    if depth > _STATIC_DEPTH_CAP:
        return None, pos
    left, pos = _static_power(text, pos, depth + 1)
    if left is None:
        return None, pos
    while True:
        pos = _skip_formula_space(text, pos)
        if pos >= len(text) or text[pos] not in "*/%":
            return left, pos
        op = text[pos]
        right, end = _static_power(text, pos + 1, depth + 1)
        if right is None:
            return None, end
        try:
            if op == "*":
                left = left * right
            elif op == "/":
                left = left / right
            else:
                left = left % right
        except ArithmeticError:
            return None, end
        if left != left or left in (float("inf"),
                                    float("-inf")):
            return None, end
        pos = end


def _static_power(text: str, pos: int, depth: int):
    if depth > _STATIC_DEPTH_CAP:
        return None, pos
    left, pos = _static_factor(text, pos, depth + 1)
    if left is None:
        return None, pos
    pos = _skip_formula_space(text, pos)
    if pos >= len(text) or text[pos] != "^":
        return left, pos
    right, end = _static_power(text, pos + 1, depth + 1)
    if right is None:
        return None, end
    try:
        value = left ** right
    except (ArithmeticError, OverflowError):
        return None, end
    if not isinstance(value, float) or value != value \
            or value in (float("inf"), float("-inf")):
        return None, end
    return value, end


def _static_factor(text: str, pos: int, depth: int):
    if depth > _STATIC_DEPTH_CAP:
        return None, pos
    pos = _skip_formula_space(text, pos)
    if pos < len(text) and text[pos] in "+-":
        value, end = _static_factor(text, pos + 1, depth + 1)
        if value is None:
            return None, end
        return (-value if text[pos] == "-" else value), end
    if pos < len(text) and text[pos] == "(":
        value, end = _static_sum(text, pos + 1, depth + 1)
        end = _skip_formula_space(text, end)
        if value is None or end >= len(text) \
                or text[end] != ")":
            return None, end
        return value, end + 1
    match = _FORMULA_NUMBER_RE.match(text, pos)
    if match is None:
        return None, pos
    return float(match.group()), match.end()


def _static_string_term(text: str, pos: int, depth: int):
    """One statically known string term. Returns
    (known_prefix, end, complete); complete is False when an
    unknown tail (cell reference, unevaluated function, ...)
    follows the known prefix."""
    if depth > _STATIC_DEPTH_CAP:
        return "", pos, False
    pos = _skip_formula_space(text, pos)
    if pos >= len(text):
        return "", pos, False
    char = text[pos]
    if char == '"':
        parts = []
        i = pos + 1
        while i < len(text):
            if text[i] == '"':
                if text[i + 1:i + 2] == '"':
                    parts.append('"')
                    i += 2
                    continue
                return "".join(parts), i + 1, True
            parts.append(text[i])
            i += 1
        return "".join(parts), i, False  # unclosed literal
    if char == "(":
        value, end, complete = _static_string(
            text, pos + 1, depth + 1)
        end = _skip_formula_space(text, end)
        if complete and end < len(text) and text[end] == ")":
            return value, end + 1, True
        return value, end, False
    if char == "+":
        return _static_string_term(text, pos + 1, depth + 1)
    if char.isdigit() or char == ".":
        match = _FORMULA_NUMBER_RE.match(text, pos)
        if match is not None:
            number = float(match.group())
            shown = str(int(number)) if number == int(number) \
                else repr(number)
            return shown, match.end(), True
        return "", pos, False
    match = _FORMULA_NAME_RE.match(text, pos)
    if match is None:
        return "", pos, False
    name = match.group().upper()
    for prefix in ("_XLFN._XLWS.", "_XLFN.", "_XLWS."):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    end = _skip_formula_space(text, match.end())
    if end >= len(text) or text[end] != "(":
        if name in ("TRUE", "FALSE"):
            return name, match.end(), True
        return "", match.end(), False  # cell ref / name
    args = end + 1
    if name in ("CHAR", "UNICHAR"):
        value, end = _static_number(text, args, depth + 1)
        end = _skip_formula_space(text, end)
        if value is None or end >= len(text) \
                or text[end] != ")":
            return "", end, False
        code = int(value)
        limit = 255 if name == "CHAR" else 0x10FFFF
        if not 1 <= code <= limit \
                or 0xD800 <= code <= 0xDFFF:
            return "", end + 1, False  # reader error value
        return chr(code), end + 1, True
    if name in ("CONCAT", "CONCATENATE"):
        return _static_concat(text, args, depth + 1)
    if name == "TEXTJOIN":
        return _static_textjoin(text, args, depth + 1)
    return "", args, False  # unevaluated function


def _static_string(text: str, pos: int, depth: int):
    """Statically known string expression: terms joined by &.
    Returns (known_prefix, end, complete)."""
    value, end, complete = _static_string_term(
        text, pos, depth)
    while complete:
        nxt = _skip_formula_space(text, end)
        if nxt >= len(text) or text[nxt] != "&":
            return value, end, True
        tail, end, complete = _static_string_term(
            text, nxt + 1, depth)
        value += tail
    return value, end, False


def _static_arg(text: str, pos: int, depth: int):
    """One function argument; an empty argument is the number
    0 to Excel, not the empty string."""
    pos = _skip_formula_space(text, pos)
    if pos < len(text) and text[pos] in ",;)":
        return "0", pos, True
    return _static_string(text, pos, depth)


def _static_concat(text: str, pos: int, depth: int):
    """CONCAT/CONCATENATE argument list from just after "("."""
    parts = []
    while True:
        value, end, complete = _static_arg(text, pos, depth)
        parts.append(value)
        if not complete:
            return "".join(parts), end, False
        end = _skip_formula_space(text, end)
        if end < len(text) and text[end] in ",;":
            pos = end + 1
            continue
        if end < len(text) and text[end] == ")":
            return "".join(parts), end + 1, True
        return "".join(parts), end, False


def _skip_formula_arg(text: str, pos: int) -> int:
    """Offset of the top-level , ; or ) ending the argument
    at ``pos`` (quote- and paren-aware, one forward pass)."""
    depth = 0
    i = pos
    while i < len(text):
        char = text[i]
        if char == '"':
            i += 1
            while i < len(text):
                if text[i] == '"':
                    if text[i + 1:i + 2] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            if depth == 0:
                return i
            depth -= 1
        elif char in ",;" and depth == 0:
            return i
        i += 1
    return i


def _static_textjoin(text: str, pos: int, depth: int):
    """TEXTJOIN(delim, ignore_empty, ...) from just after
    "(". An unknown delimiter still leaves the first joined
    value as the known prefix; an unknown ignore_empty only
    matters when a value is empty."""
    delim, end, delim_complete = _static_arg(
        text, pos, depth)
    end = _skip_formula_arg(text, end)
    if end >= len(text) or text[end] not in ",;":
        return "", end, False
    ignore, end, ignore_complete = _static_arg(
        text, end + 1, depth)
    end = _skip_formula_arg(text, end)
    if end >= len(text) or text[end] not in ",;":
        return "", end, False
    skip_empty = ignore_complete and ignore.upper() \
        in ("TRUE", "1")
    parts: list[str] = []
    pos = end + 1
    while True:
        value, end, complete = _static_arg(text, pos, depth)
        if value == "" and complete:
            if not ignore_complete:
                # Whether this empty value (and its delimiter)
                # is skipped is unknown: stop at the prefix.
                return (delim.join(parts) if delim_complete
                        else (parts[0] if parts else "")), \
                    end, False
            if not skip_empty:
                parts.append(value)
        else:
            parts.append(value)
        if not complete:
            if delim_complete:
                return delim.join(parts), end, False
            return (parts[0] if parts else ""), end, False
        end = _skip_formula_space(text, end)
        if end < len(text) and text[end] in ",;":
            pos = end + 1
            continue
        if end < len(text) and text[end] == ")":
            if delim_complete:
                return delim.join(parts), end + 1, True
            return (parts[0] if parts else ""), end + 1, False
        return (delim.join(parts) if delim_complete
                else (parts[0] if parts else "")), end, False


def _formula_hyperlink_has_active(text: str) -> bool:
    for match in _FORMULA_HYPERLINK_RE.finditer(text):
        target, _end, _complete = _static_string(
            text, match.end(), 0)
        if _active_url_scheme(target):
            return True
    return False


def _formula_cell_info_has_active(text: str) -> bool:
    """CELL("filename") / INFO("directory") (Audit20 data-L3)."""
    for match in _FORMULA_CELL_INFO_RE.finditer(text):
        value, _end, complete = _static_string(
            text, match.end(), 0)
        if not complete:
            continue
        info = value.strip().casefold()
        if match.group(1).upper() == "CELL" \
                and info == "filename":
            return True
        if match.group(1).upper() == "INFO" \
                and info == "directory":
            return True
    return False


_FORMULA_EXTERNAL_BOOK_EXTS = (
    ".xlsx", ".xlsm", ".xlsb", ".xls", ".csv", ".ods")
# Audit14 data-M2: what may sit between an external-book bracket
# span and its "!" -- a sheet name (<= 31 chars in Excel, plus a
# closing quote when the whole reference is quoted, plus the
# tail of a bracketed file name) and nothing that could end the
# reference first (operators, commas, parens). Bounded, so the
# per-span lookahead stays linear in aggregate.
_FORMULA_AFTER_BRACKET_RE = re.compile(
    r"[^!(),;+\-*/^&=<>%]{0,64}!")
# Characters a plain Excel sheet name can never contain; a
# single-quoted '...'! segment carrying one is a path / URL /
# external-book reference, not a sheet name ('a|b'!A1 stays
# allowed -- pipe is not in this set).
_FORMULA_QUOTED_PATH_CHARS = frozenset("/\\:[]")
# PDF active-content dictionary keys (JavaScript / launch actions /
# rich media / embedded files). Plain /OpenAction page navigation
# without these stays allowed, as do click-only /URI link actions
# with a safe target scheme (Audit24 data-L2 judges the scheme)
# and plain /AcroForm fill-in fields.
# Audit11 data-L2: /AA additional-actions (auto open/close/field
# triggers), form submit/import/reset, remote/embedded goto, XFA
# forms, movie/sound/rendition media and hide/OCG-state actions are
# the same active class. /Trans and /Thread are only refused as
# action types (/S/Trans, /S/Thread): a page /Trans transition dict
# and a catalog /Thread article dict are plain document features.
# An /OpenAction that directly runs a URI action is auto-open
# phoning home, unlike a clicked link annotation.
# Audit14 data-L1 (residual): a PDF comment (% to end of line) is
# a token separator exactly like whitespace, so /OpenAction%c\n
# 5 0 R, /S%c\n/URI and 5%c\n0 obj must parse like their spaced
# spellings. The comment body is possessive so a marker spelled
# inside a comment can never be exposed by backtracking.
_PDF_COMMENT = rb"%[^\r\n]*+(?:\r\n|[\r\n]|$)"
# Audit32 data-M2: PDF whitespace is NUL/TAB/LF/FF/CR/SP;
# the separator classes spelled [ \t\n\r\f\v] inverted
# that (VT regular, NUL whitespace), so every NUL-only
# separator spelling -- /OpenAction\x002\x000\x00R, a NUL
# header//S//Next/annot-/URI separator -- stored while
# its TAB/FF twins refused. NUL joins every separator
# class below (literal, simple/segment tiers, hex-string
# whitespace, the #00 escape); VT stays a separator
# fail-closed, as before, so no previously refused
# spelling stores and ordinary PDFs (which carry
# neither byte as a separator) are unchanged.
_PDF_SEP = rb"(?:[ \x00\t\n\r\f\v]|" + _PDF_COMMENT + rb")"
_PDF_SEP_STAR = _PDF_SEP + rb"*"
_PDF_SEP_PLUS = _PDF_SEP + rb"+"
# Audit15 data-L2: a FileAttachment annotation / filespec
# carrying an /EF embedded-file dict is an embedded file even
# without the catalog /EmbeddedFiles name tree, so both names
# refuse like EmbeddedFiles (raw and hex-escaped spellings).
# Fail-closed tradeoff: a producer naming an unrelated resource
# /EF is refused too; ordinary page/link/form PDFs carry
# neither name.
# Audit16 data-L2: the associated-file shapes around that --
# catalog /AF, a /Filespec dict (incl. an external /F target)
# and /AFRelationship -- delivered attachments even with no
# /EF or /EmbeddedFiles word present, so they refuse too.
# Audit17 data-L6: /Collection (portfolio of embedded files),
# /Subtype/3D (embedded 3D annotation) and an /OpenAction that
# runs a /Named action (auto-print etc.) are the same active
# class. A click-only /S/Named link action stays allowed: Named
# refuses only in an OpenAction context (flat shape here, the
# balanced/indirect walk below for nested/indirect shapes).
# Audit19 data-L4: an external stream dict (<< /Length 0
# /F (external.dat) /FFilter /FlateDecode >> stream) makes
# some readers fetch a local/external file. /FFilter and
# /FDecodeParms exist only on external streams and refuse on
# sight; /F with a literal/hex string value is a file
# specification wherever it sits (the annotation /F print-
# flag integer spelling stays allowed). An indirect-ref /F
# with neither filter key is the documented residual.
_PDF_ACTIVE_RE = re.compile(
    rb"/(JavaScript|JS|Launch|RichMedia|EmbeddedFiles?|AA|"
    rb"FileAttachment|EF|AFRelationship|Filespec|AF|Collection|"
    rb"SubmitForm|ImportData|ResetForm|GoToR|GoToE|GoTo3DView|XFA|"
    rb"Movie|Sound|Rendition|Hide|SetOCGState|FFilter|FDecodeParms)"
    rb"(?![A-Za-z0-9])"
    rb"|/F(?![A-Za-z0-9])" + _PDF_SEP_STAR + rb"(?:\(|<(?![<]))"
    rb"|/Subtype" + _PDF_SEP_STAR + rb"/3D(?![A-Za-z0-9])"
    rb"|/S" + _PDF_SEP_STAR + rb"/(Trans|Thread)(?![A-Za-z0-9])"
    rb"|/OpenAction" + _PDF_SEP_STAR
    + rb"<<[^>]{0,4096}?/S" + _PDF_SEP_STAR
    + rb"/(URI|Named)(?![A-Za-z0-9])")
# Audit10 data-M3: PDF name objects may hex-escape any byte as
# #XX (core syntax; readers resolve it), so /Java#53cript and
# /J#53 are the JavaScript/JS keys spelled past the raw scan.
# Audit12 data-L6: match markers with a hex-escape-TOLERANT regex
# instead of normalising the whole window. The old code ran a
# Python lambda + bytes.fromhex for every #XX in every window, so
# a PDF filled with "#41" repeats cost seconds per MB even with
# no marker present. Here every marker byte may be spelled
# literally or as its #XX escape (hex digits either case), the
# whitespace runs and the /OpenAction body accept escaped bytes
# too, and the trailing lookahead also blocks an escaped
# alphanumeric (/JS#41 is the name JSA, not JS) -- exactly the
# shapes whole-window normalisation refused, at C regex speed.
# Fail-closed as before: a literal "#53" in page text can only
# refuse a file whose text already spells a marker.
# Dictionaries inside compressed object streams remain a known
# limit -- this scan never decompresses.
def _pdf_char_pattern(byte: int) -> bytes:
    """One marker byte, literal or as its #XX hex escape."""
    # Fuzz round 18 (Task 432): absurd bytes crashed format raw.
    if isinstance(byte, bool) or not isinstance(byte, int) \
            or not (0 <= byte <= 255):
        raise ValidationError("pdf marker byte is invalid")
    hexpat = "".join(
        char if char.isdigit() else f"[{char}{char.lower()}]"
        for char in f"{byte:02X}")
    return (rb"(?:" + re.escape(bytes([byte]))
            + rb"|#" + hexpat.encode("ascii") + rb")")


def _pdf_word_pattern(word: bytes) -> bytes:
    # Fuzz round 18 (Task 432): non-bytes/empty/huge words crashed
    # or built unbounded patterns.
    if not isinstance(word, (bytes, bytearray)) \
            or not (1 <= len(word) <= 64):
        raise ValidationError("pdf marker word is invalid")
    return b"".join(_pdf_char_pattern(byte) for byte in word)


_PDF_SLASH = _pdf_char_pattern(0x2F)  # /
# Whitespace between tokens, literal, hex-escaped, or a comment
# (Audit14 data-L1: comments separate tokens in escaped shapes
# too, e.g. /Open#41ction%c\n<</S/URI>>).
_PDF_WS = (rb"(?:[ \x00\t\n\r\f\v]|#(?:00|09|0[AaBbCcDd]|20)|"
           + _PDF_COMMENT + rb")*")
# One normalised body byte that is not ">": a literal byte other
# than >/#, a # that starts no valid escape, or a valid escape
# decoding to something other than > (#3E).
_PDF_BODY_UNIT = (rb"(?:[^>#]|#(?![0-9A-Fa-f]{2})"
                  rb"|#(?!3[Ee])[0-9A-Fa-f]{2})")
# Trailing name character: literal alphanumeric, or an escape
# decoding to one (0-9 = 30-39, A-Z = 41-5A, a-z = 61-7A).
_PDF_NOT_ALNUM = (
    rb"(?![A-Za-z0-9]"
    rb"|#(?:3[0-9]|4[1-9A-Fa-f]|5[0-9Aa]|6[1-9A-Fa-f]|7[0-9Aa]))")
_PDF_ACTIVE_ESCAPED_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"JavaScript", b"JS", b"Launch", b"RichMedia", b"AA",
        b"FileAttachment", b"EF", b"AFRelationship",
        b"Filespec", b"AF", b"Collection",
        b"SubmitForm", b"ImportData", b"ResetForm", b"GoToR",
        b"GoToE", b"GoTo3DView", b"XFA", b"Movie", b"Sound",
        b"Rendition", b"Hide", b"SetOCGState", b"FFilter",
        b"FDecodeParms"))
    + rb"|" + _pdf_word_pattern(b"EmbeddedFile")
    + _pdf_char_pattern(0x73) + rb"?"  # optional s, either spelling
    + rb")" + _PDF_NOT_ALNUM
    # Audit17 data-L6 escaped twins: /Subtype/3D and the
    # /OpenAction /Named shape below.
    + rb"|" + _PDF_SLASH + _pdf_word_pattern(b"Subtype") + _PDF_WS
    + _PDF_SLASH + _pdf_word_pattern(b"3D") + _PDF_NOT_ALNUM
    + rb"|" + _PDF_SLASH + _pdf_char_pattern(0x53) + _PDF_WS
    + _PDF_SLASH + rb"(?:"
    + _pdf_word_pattern(b"Trans") + rb"|"
    + _pdf_word_pattern(b"Thread") + rb")" + _PDF_NOT_ALNUM
    + rb"|" + _PDF_SLASH + _pdf_word_pattern(b"OpenAction")
    + _PDF_WS + _pdf_char_pattern(0x3C) + _pdf_char_pattern(0x3C)
    + _PDF_BODY_UNIT + rb"{0,4096}?"
    + _PDF_SLASH + _pdf_char_pattern(0x53) + _PDF_WS
    + _PDF_SLASH + rb"(?:"
    + _pdf_word_pattern(b"URI") + rb"|"
    + _pdf_word_pattern(b"Named") + rb")" + _PDF_NOT_ALNUM
    # Audit19 data-L4 escaped twin: /F (file) with the slash,
    # the F, or the string opener hex-escaped (/F#3C... is
    # /F<... to a reader; the Audit12 equivalence pin caught
    # the literal-opener-only spelling).
    + rb"|" + _PDF_SLASH + _pdf_char_pattern(0x46) + _PDF_NOT_ALNUM
    + _PDF_WS + rb"(?:\(|#28|<(?![<])|#3[Cc](?![<]|#3[Cc]))")
# Overlap tail for chunked PDF scans: a fully hex-escaped longest
# marker (/EmbeddedFiles, 14 bytes) is 42 bytes on disk, and the
# scoped /OpenAction.../S/URI shape spans up to ~230 bytes (x3 when
# hex-escaped). Audit14 data-L1: the tail must also retain an
# /OpenAction / indirect-object dict header whose dict crosses the
# chunk boundary, so it exceeds _PDF_DICT_SPAN_CAP (16384, below):
# a dict starting further back than the tail necessarily exceeds
# the span cap before the boundary and is refused fail-closed as
# oversized, while one starting inside the tail is re-judged whole
# (up to the cap) in the next window.
_PDF_SCAN_TAIL = 32768
# Audit19 data-L4: absurd page geometry is the PDF twin of the
# image-dimension cap -- /MediaBox [0 0 10000000 10000000]
# /UserUnit 1000 stored, and a downstream renderer/printer
# allocates from the declared page size. Caps are generous
# for real pages/posters (20,000 pt = 277 in per side, 100M
# pt^2 area, UserUnit up to 100 for large-format work) and
# the effective size (box x the largest UserUnit in the same
# scan window, a fail-closed over-approximation across pages)
# is judged too. Direct arrays only: an indirect-ref box or
# UserUnit, and dictionaries in compressed object streams,
# remain the documented scan limits.
MAX_PDF_PAGE_POINTS = 20_000
MAX_PDF_PAGE_AREA = 100_000_000
MAX_PDF_USER_UNIT = 100
# Audit33 data-L3: the number pattern capped the digit
# shape (15 integer / 6 fraction digits), so a direct box
# or UserUnit spelled with 16+ integer digits, 7+
# fraction digits, leading zeros past the cap, or a
# trailing-dot real never matched and was never judged,
# while its in-shape twin refused. The pattern now
# accepts every PDF number spelling and _pdf_number_value
# judges it in bounded form, so no digit shape bypasses
# the cap and no absurd digit run reaches float().
_PDF_NUMBER = rb"[+-]?(?:\d+(?:\.\d*)?|\.\d+)"
_PDF_BOX_RE = re.compile(
    rb"/(?:MediaBox|CropBox|TrimBox|BleedBox|ArtBox)"
    rb"(?![A-Za-z0-9])" + _PDF_SEP_STAR + rb"\["
    + _PDF_SEP_STAR + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_STAR + rb"\]")
_PDF_BOX_ESCAPED_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"MediaBox", b"CropBox", b"TrimBox", b"BleedBox",
        b"ArtBox"))
    + rb")" + _PDF_NOT_ALNUM + _PDF_WS + rb"\["
    + _PDF_WS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_SEP_PLUS + rb"(" + _PDF_NUMBER + rb")"
    + _PDF_WS + rb"\]")
_PDF_USER_UNIT_RE = re.compile(
    rb"/UserUnit(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(" + _PDF_NUMBER + rb")")
_PDF_USER_UNIT_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"UserUnit") + _PDF_NOT_ALNUM
    + _PDF_WS + rb"(" + _PDF_NUMBER + rb")")
# Audit34 data-L1: embedded-image geometry. An image
# XObject dict (/Subtype/Image /Width 100000 /Height
# 100000, /SMask and JPXDecode/JBIG2Decode twins included)
# and an inline image (BI /W 100000 /H 100000) stored,
# while a direct/zip-inner image at those dimensions
# refuses against MAX_IMAGE_DIMENSION/MAX_IMAGE_PIXELS.
# /Width//Height and the inline abbreviations /W//H are
# judged wherever they declare a number or an indirect
# reference, literal or hex-escaped: a renderer allocates
# from the declared geometry whatever dict carries it,
# and no legitimate non-image /Width//Height//W//H
# declares a five-figure value. Indirect values resolve
# against number objects in the same scan window; an
# unresolvable reference (object in another window or a
# compressed object stream) refuses fail-closed, like
# the oversized OpenAction dict trade -- generators write
# image dimensions direct, so the legit cost is narrow.
_PDF_IMAGE_DIM_RE = re.compile(
    rb"/(Width|Height|W|H)(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(?:(\d+)" + _PDF_SEP_PLUS + rb"(\d+)" + _PDF_SEP_PLUS
    + rb"R(?![A-Za-z0-9])|(" + _PDF_NUMBER + rb"))")
_PDF_WS_PLUS = (rb"(?:[ \x00\t\n\r\f\v]|#(?:00|09|0[AaBbCcDd]|20)|"
                + _PDF_COMMENT + rb")+")
_PDF_IMAGE_DIM_ESCAPED_RE = re.compile(
    _PDF_SLASH + rb"("
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"Width", b"Height", b"W", b"H"))
    + rb")" + _PDF_NOT_ALNUM + _PDF_WS
    + rb"(?:(\d+)" + _PDF_WS_PLUS + rb"(\d+)" + _PDF_WS_PLUS
    + rb"R(?![A-Za-z0-9])|(" + _PDF_NUMBER + rb"))")
# Dense-shape proof, like the safe-box count above: a
# window whose dimension-name count equals its
# safe-dimension count (every /Width//Height//W//H a
# plain integer of at most four digits, so any pairing
# is inside the pixel cap, and none an indirect
# reference -- the lookahead excludes the ref tail) and
# with no hex escape in a marker position needs no
# per-dimension judgement. Any other shape takes the
# full judge below.
_PDF_IMAGE_DIM_NAME_RE = re.compile(
    rb"/(?:Width|Height|W|H)(?![A-Za-z0-9])")
_PDF_IMAGE_DIM_SAFE_RE = re.compile(
    rb"/(?:Width|Height|W|H)(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"\d{1,4}(?![\d.])(?!" + _PDF_SEP_PLUS + rb"\d+"
    + _PDF_SEP_PLUS + rb"R(?![A-Za-z0-9]))")
# Escaped-spelling twin of the proof: the escaped patterns
# also match the literal spelling, so equal escaped
# name/safe counts prove every dimension in the window
# safe whatever spelling each dict used.
_PDF_IMAGE_DIM_ESCAPED_NAME_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"Width", b"Height", b"W", b"H"))
    + rb")" + _PDF_NOT_ALNUM)
_PDF_IMAGE_DIM_ESCAPED_SAFE_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"Width", b"Height", b"W", b"H"))
    + rb")" + _PDF_NOT_ALNUM + _PDF_WS
    + rb"\d{1,4}(?![\d.])(?!" + _PDF_WS_PLUS + rb"\d+"
    + _PDF_WS_PLUS + rb"R(?![A-Za-z0-9]))")
# Number objects an indirect dimension can resolve to.
_PDF_NUMBER_OBJ_RE = re.compile(
    rb"(?:^|[^\d])(\d+)" + _PDF_SEP_PLUS + rb"(\d+)"
    + _PDF_SEP_PLUS + rb"obj(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(" + _PDF_NUMBER + rb")" + _PDF_SEP_STAR
    + rb"endobj(?![A-Za-z0-9])")
# Audit26 data-M3 (adjacent dense shape): a box whose four
# coordinates are plain integers of at most three digits
# is provably inside every cap at unit 1 (side <= 1998,
# area <= 1998^2), so a window whose box-name count
# equals its safe-box count, with no UserUnit and no #
# escape anywhere, needs no per-box float judgement --
# dense /CropBox[0 0 1 1] dicts were the next-slowest
# PDF shape after the /Next dicts. Any other shape takes
# the original judgement below.
_PDF_BOX_NAME_RE = re.compile(
    rb"/(?:MediaBox|CropBox|TrimBox|BleedBox|ArtBox)"
    rb"(?![A-Za-z0-9])")
# Audit35 data-L3: escaped-spelling twin of the box-name
# anchor (also matches the literal spelling), for the
# unjudged-box fail-closed check in
# _pdf_geometry_too_large.
_PDF_BOX_NAME_ESCAPED_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"MediaBox", b"CropBox", b"TrimBox", b"BleedBox",
        b"ArtBox"))
    + rb")" + _PDF_NOT_ALNUM)
# A direct box array that does not close within this
# many bytes of its "[" is refused fail-closed: a real
# box is four numbers (tens of bytes), so the bound is
# generous, and a coordinate digit run past it can no
# longer evade judgement by never matching whole in any
# scan window. The name-to-"[" separator gap is bounded
# the same way (the _PDF_GAP_CAP trade).
_PDF_BOX_ARRAY_CAP = 8192
_PDF_BOX_GAP_CAP = 4096
_PDF_SAFE_BOX_RE = re.compile(
    rb"/(?:MediaBox|CropBox|TrimBox|BleedBox|ArtBox)"
    rb"(?![A-Za-z0-9])" + _PDF_SEP_STAR + rb"\["
    + _PDF_SEP_STAR + rb"[+-]?\d{1,3}"
    + _PDF_SEP_PLUS + rb"[+-]?\d{1,3}"
    + _PDF_SEP_PLUS + rb"[+-]?\d{1,3}"
    + _PDF_SEP_PLUS + rb"[+-]?\d{1,3}"
    + _PDF_SEP_STAR + rb"\]")
# Audit21 data-M1: gate for the hex-escaped marker/geometry
# regexes, same argument as _PDF_OPENACTION_ESCAPED_PRESENT_RE
# below. Those patterns also match the plain literal spelling
# (already judged by their literal twins), so they only add
# matches when an escape sits in a name slash/letter or in
# the whitespace/value right after a literal marker name --
# each spelled here. A stray #x in every dict no longer pays
# three escaped-regex scans of the whole window. False
# positives only run the escaped scans as before.
_PDF_ESCAPED_MARKER_PRESENT_RE = re.compile(
    rb"/[A-Za-z0-9]*(?:#[0-9A-Fa-f]{2}[A-Za-z0-9]*)+"
    rb"|#2[Ff][A-Za-z0-9#]*"
    rb"|/(?:F|S|Subtype|OpenAction|UserUnit|Width|Height|W|H)"
    rb"(?![A-Za-z0-9])" + _PDF_SEP_STAR + rb"#"
    # Box geometry also allows escaped whitespace inside the
    # array brackets, so any # before the closing ] counts.
    rb"|/(?:MediaBox|CropBox|TrimBox|BleedBox|ArtBox)"
    rb"(?![A-Za-z0-9])[^]]*#")


def _pdf_number_value(raw: bytes) -> float:
    """Bounded value of one _PDF_NUMBER match (Audit33
    data-L3). Leading zeros and fraction digits past the
    judgement precision are dropped before float(), and
    an integer part past 15 significant digits is scaled
    by a capped power of ten, so the result is always
    finite (at most ~1e300) however long the digit run:
    a huge coordinate still exceeds every cap, two huge
    near-equal coordinates subtract like the doubles a
    renderer parses, and inf-inf NaN can never judge a
    box small. Only the first 15 significant integer
    digits and 30 fraction digits are converted, so the
    cost is independent of the digit-run length."""
    if raw.isdigit() and len(raw) <= 15:
        return float(int(raw))
    text = raw.decode("ascii")
    sign = -1.0 if text.startswith("-") else 1.0
    text = text.lstrip("+-")
    integer, _dot, fraction = text.partition(".")
    significant = integer.lstrip("0")
    if len(significant) > 15:
        exponent = min(len(significant) - 15, 285)
        return sign * int(significant[:15]) \
            * 10.0 ** exponent
    return sign * float(
        (significant or "0") + "." + fraction[:30])


def _pdf_image_geometry_too_large(window: bytes,
                                  escaped: bool) -> bool:
    """Absurd declared embedded-image geometry in one
    scan window (Audit34 data-L1; see the regex comment).
    Each /Width//W is paired with the nearest /Height//H
    by position -- an image dict's own height sits closer
    than any neighbouring dict's -- and the pair is judged
    against the image caps; a single side past the
    dimension cap refuses on its own. Linear in the
    window: two regex passes plus a bisect per width."""
    if escaped:
        names = _PDF_IMAGE_DIM_ESCAPED_NAME_RE.subn(
            b"", window)[1]
        if names == _PDF_IMAGE_DIM_ESCAPED_SAFE_RE.subn(
                b"", window)[1]:
            return False
    else:
        names = _PDF_IMAGE_DIM_NAME_RE.subn(b"", window)[1]
        safe = _PDF_IMAGE_DIM_SAFE_RE.subn(b"", window)[1]
        if names == safe:
            return False
        if names == safe + 1 and window.rstrip(
                b" \x00\t\n\r\f").endswith(
                (b"/Width", b"/Height", b"/W", b"/H")):
            # One dimension name cut by the window end,
            # its value not yet in the window: the scan
            # tail re-judges it whole in the next window,
            # and at EOF it declares no value at all.
            return False
    widths: list = []
    heights: list = []
    refs: list = []  # (is_width, pos, obj, gen)
    patterns = [_PDF_IMAGE_DIM_RE]
    if escaped:
        patterns.append(_PDF_IMAGE_DIM_ESCAPED_RE)
    for pattern in patterns:
        for match in pattern.finditer(window):
            key = match.group(1)
            if b"#" in key:  # decode the escaped spelling
                key = re.sub(
                    rb"#([0-9A-Fa-f]{2})",
                    lambda m: bytes(
                        [int(m.group(1), 16)]), key)
            is_width = key in (b"Width", b"W")
            if match.group(4) is not None:
                value = _pdf_number_value(match.group(4))
                if value > MAX_IMAGE_DIMENSION:
                    return True
                if value > 0:
                    (widths if is_width else heights).append(
                        (match.start(), value))
            else:
                refs.append((is_width, match.start(),
                             match.group(2), match.group(3)))
    if refs:
        objects = {}
        for obj, gen, raw in _PDF_NUMBER_OBJ_RE.findall(window):
            objects[(obj, gen)] = _pdf_number_value(raw)
        for is_width, pos, obj, gen in refs:
            value = objects.get((obj, gen))
            if value is None:
                return True  # unresolvable: fail closed
            if value > MAX_IMAGE_DIMENSION:
                return True
            if value > 0:
                (widths if is_width else heights).append(
                    (pos, value))
    if not widths or not heights:
        return False
    if max(value for _pos, value in widths) * max(
            value for _pos, value in heights) \
            <= MAX_IMAGE_PIXELS:
        return False
    if escaped:
        heights.sort()
    height_positions = [pos for pos, _value in heights]
    for pos, width in widths:
        index = bisect_left(height_positions, pos)
        nearest = min(
            (abs(heights[i][0] - pos), i)
            for i in (index - 1, index)
            if 0 <= i < len(heights))[1]
        if width * heights[nearest][1] > MAX_IMAGE_PIXELS:
            return True
    return False


_PDF_BOX_SEP = (rb"(?:[ \x00\t\n\r\f\v]"
                rb"|#(?:00|09|0[AaBbCcDd]|20)|"
                + _PDF_COMMENT + rb")")
_PDF_BOX_ARRAY_CONTENT_RE = re.compile(
    _PDF_BOX_SEP + rb"*(" + _PDF_NUMBER + rb")"
    + _PDF_BOX_SEP + rb"+(" + _PDF_NUMBER + rb")"
    + _PDF_BOX_SEP + rb"+(" + _PDF_NUMBER + rb")"
    + _PDF_BOX_SEP + rb"+(" + _PDF_NUMBER + rb")"
    + _PDF_BOX_SEP + rb"*")


def _pdf_box_too_large(raw, unit: float) -> bool:
    x0, y0, x1, y1 = (_pdf_number_value(value)
                      for value in raw)
    width, height = abs(x1 - x0), abs(y1 - y0)
    return (width > MAX_PDF_PAGE_POINTS
            or height > MAX_PDF_PAGE_POINTS
            or width * height > MAX_PDF_PAGE_AREA
            or width * unit > MAX_PDF_PAGE_POINTS
            or height * unit > MAX_PDF_PAGE_POINTS
            or width * height * unit * unit
            > MAX_PDF_PAGE_AREA)


def _pdf_unjudged_box(window: bytes, escaped: bool,
                      judged_starts, unit: float,
                      final: bool) -> bool:
    """Audit35 data-L3: a box name whose direct array
    the box regex did not judge. A coordinate digit run
    past the scan window (262,144 digits) never matched
    whole in any window, so the absurd box stored while
    its 200,000-digit twin refused. Fail closed at the
    anchor: a name followed (separator gap bounded) by
    "[" whose array does not close within
    _PDF_BOX_ARRAY_CAP, or closes in a shape that is
    not exactly four numbers (indirect refs / names /
    extra tokens inside the array), refuses. A name
    with no direct array (a text mention, an indirect
    whole-box reference -- the documented limit) is
    ignored, and an array cut by the window end defers
    to the overlap tail / next window unless ``final``
    (EOF: the truncated array never closes)."""
    name_re = (_PDF_BOX_NAME_ESCAPED_RE if escaped
               else _PDF_BOX_NAME_RE)
    for match in name_re.finditer(window):
        if match.start() in judged_starts:
            continue
        pos = match.end()
        limit = min(len(window), pos + _PDF_BOX_GAP_CAP)
        bracket = None
        i = pos
        while i < limit:
            byte = window[i]
            if byte in b" \x00\t\n\r\f\v":
                i += 1
            elif byte == 0x25:  # % comment separator
                end = i + 1
                while end < limit and window[end] \
                        not in b"\r\n":
                    end += 1
                i = end
            elif byte == 0x23 and i + 2 < limit \
                    and window[i + 1:i + 3].lower() in (
                        b"00", b"09", b"0a", b"0c", b"0d",
                        b"20"):
                i += 3  # escaped whitespace separator
            elif byte == 0x5B:  # [
                bracket = i
                break
            else:
                break
        if bracket is None:
            if i >= limit and limit < len(window):
                return True  # separator gap past the cap
            continue  # no direct array, or window cut it
        close = window.find(
            b"]", bracket + 1,
            bracket + 1 + _PDF_BOX_ARRAY_CAP)
        if close < 0:
            if final or len(window) - bracket \
                    > _PDF_BOX_ARRAY_CAP:
                return True
            continue  # defer: tail re-judges it whole
        content = _PDF_BOX_ARRAY_CONTENT_RE.fullmatch(
            window[bracket + 1:close])
        if content is None:
            return True  # closed but unjudged shape
        if _pdf_box_too_large(content.groups(), unit):
            return True
    return False


def _pdf_geometry_too_large(window: bytes,
                            final: bool = False) -> bool:
    """Absurd declared page geometry in one scan window
    (Audit19 data-L4, digit shapes Audit33 data-L3,
    unjudged-box anchor Audit35 data-L3), and
    embedded-image geometry (Audit34 data-L1)."""
    has_image_keys = b"Width" in window \
        or b"Height" in window or b"/W" in window \
        or b"/H" in window or b"#" in window
    if b"Box" not in window and b"UserUnit" not in window \
            and not has_image_keys:
        return False
    if b"#" not in window and b"UserUnit" not in window \
            and b"Box" in window and not has_image_keys:
        # Audit26 data-M3 safe-box count proof (above).
        names = _PDF_BOX_NAME_RE.subn(b"", window)[1]
        if names and names == _PDF_SAFE_BOX_RE.subn(
                b"", window)[1]:
            return False
    units = [_pdf_number_value(value) for value in
             _PDF_USER_UNIT_RE.findall(window)]
    # Audit21 data-M1: escaped twins only when an escape is
    # actually present in a marker position (see gate above).
    escaped = b"#" in window and \
        _PDF_ESCAPED_MARKER_PRESENT_RE.search(window)
    if escaped:
        units += [_pdf_number_value(value) for value in
                  _PDF_USER_UNIT_ESCAPED_RE.findall(window)]
    unit = max(units, default=1.0)
    if unit > MAX_PDF_USER_UNIT or unit <= 0:
        return True
    judged = {}
    for match in _PDF_BOX_RE.finditer(window):
        judged[match.start()] = match.groups()
    if escaped:
        for match in _PDF_BOX_ESCAPED_RE.finditer(window):
            judged.setdefault(match.start(), match.groups())
    for raw in judged.values():
        if _pdf_box_too_large(raw, unit):
            return True
    if (b"Box" in window or escaped) and _pdf_unjudged_box(
            window, bool(escaped), judged.keys(), unit,
            final):
        return True
    if has_image_keys and _pdf_image_geometry_too_large(
            window, bool(escaped)):
        return True
    return False
# Audit35 data-L1: PDF Flate stream amplification. No
# stream was decompression-judged, so a content / ICC /
# FontFile2 / Metadata stream decompressing to 50 MiB
# stored in a ~51 KB file (20 x 5 MiB = 100 MiB in
# 103 KB), while the zip ratio and PNG ancillary twins
# refuse. Streams are now bounded-decompressed during
# validation, streaming with capped output (never
# materialised past a cap, never scan-skipped): refuse
# past 16 MiB decompressed per stream / 64 MiB per file
# in aggregate -- generous for real content/font/image
# streams in a 10 MiB upload, in the family of the zip
# uncompressed cap and the PNG ancillary caps, whose
# legit payloads are far smaller. A dense-shape bound
# (16,384 judged streams) keeps per-stream zlib work
# bounded like the PNG ancillary chunk cap.
# The judge is a state machine fed raw chunks beside
# the window scan: it finds stream keywords after a
# dict close, reads /Filter + /Length from the dict
# region, and consumes exactly /Length bytes when the
# length is a direct integer (so a fake endstream
# inside the data cannot resync it past a later bomb).
# Without a direct length it decompresses to the
# first stage's own terminator (zlib end, RunLength
# 128, LZW EOD, ASCII85 ~>, ASCIIHex >) or the
# endstream keyword, whichever comes first.
# Audit37 data-L1 (+ Audit36 data-L2 single
# RunLength): the judge only armed a pipeline when a
# Flate filter was present, so LZW alone (20 MiB in
# 15,845 B), [LZW RunLength], double/triple
# RunLength (~26 MiB in 220 B), an indirect /Filter
# object, [/Crypt/RunLengthDecode], the /RL and /LZW
# abbreviations and escaped spellings all stored
# unjudged. Every filter chain carrying an amplifying
# stage (Flate/LZW/RunLength, abbreviations and
# #XX-escaped spellings included) is now judged:
# LZWDecode is decoded (EarlyChange from direct or
# resolved-indirect DecodeParms), Crypt and image
# filters (DCT/CCITT/JBIG2/JPX, geometry-judged
# elsewhere) pass through as identity for size
# judging, and an indirect /Filter (name or array,
# object before or after the stream) is resolved
# from a bounded cache of simple indirect objects,
# buffering the stream (bounded, file-cap family)
# until it resolves. A filter reference that never
# resolves in the plain file (hidden in a compressed
# object stream, or dangling) is judged under each
# amplifying hypothesis (Flate/RunLength/LZW) and
# refused if any expands past cap -- fail-closed,
# like dictionaries in compressed object streams
# (whose Flate payload is still size-judged here,
# just not content-scanned). Every stage's output is
# capped (16 MiB per stage/stream, 64 MiB of stage
# output per file, chain length bounded), so an
# intermediate expansion a later stage would shrink
# still refuses. Inline-image (BI/ID/EI) data is
# not a stream object and is not judged (its
# geometry is). A corrupt stream expands to nothing
# a renderer can use past the produced prefix, which
# is still counted.
MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES = 16 * 1024 * 1024
MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_PDF_FLATE_STREAMS = 16384
_PDF_STREAM_LOOKBACK = 64 * 1024
# Bounded indirect-object cache / pending-stream
# buffering for indirect /Filter resolution (above):
# simple objects only, and pending bytes in the
# file-cap family (a legit upload is at most the
# 10 MiB per-file cap, so this never refuses one).
MAX_PDF_FILTER_OBJECTS = 16384
MAX_PDF_PENDING_FILTER_BYTES = 16 * 1024 * 1024
MAX_PDF_FILTER_CHAIN = 16
_PDF_AMPLIFYING_NAME_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + b"|".join(_pdf_word_pattern(name) for name in (
        b"FlateDecode", b"LZWDecode", b"RunLengthDecode",
        b"Fl", b"LZW", b"RL"))
    + rb")" + _PDF_NOT_ALNUM)
_PDF_FILTER_NAME_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"Filter")
    + _PDF_NOT_ALNUM)
_PDF_DECODE_PARMS_NAME_RE = re.compile(
    _PDF_SLASH + rb"(?:"
    + _pdf_word_pattern(b"DecodeParms") + rb"|"
    + _pdf_word_pattern(b"DP") + rb")" + _PDF_NOT_ALNUM)
_PDF_EARLY_CHANGE_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"EarlyChange")
    + _PDF_NOT_ALNUM + rb"[^0-9]{0,64}?([0-9]+)")
_PDF_LENGTH_NAME_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"Length")
    + _PDF_NOT_ALNUM)
_PDF_NAME_TOKEN_RE = re.compile(rb"/([^\s<>\[\]{}/%]+)")
_PDF_REF_TOKEN_RE = re.compile(
    rb"(\d{1,10})" + _PDF_SEP_PLUS + rb"(\d{1,10})"
    + _PDF_SEP_PLUS + rb"R(?![A-Za-z0-9])")
_PDF_OBJ_HEADER_RE = re.compile(
    rb"(?:^|[^\d])(\d{1,10})" + _PDF_SEP_PLUS
    + rb"(\d{1,10})" + _PDF_SEP_PLUS
    + rb"obj(?![A-Za-z0-9])")


class _PdfDecodeError(Exception):
    pass


class _PdfFlateTooLarge(Exception):
    pass


def _pdf_skip_sep_bounded(data: bytes, i: int, limit: int) -> int:
    """Skip PDF separators (whitespace, comments,
    escaped whitespace) from i, bounded by limit."""
    while i < limit:
        byte = data[i]
        if byte in b" \x00\t\n\r\f\v":
            i += 1
        elif byte == 0x25:  # % comment
            while i < limit and data[i] not in b"\r\n":
                i += 1
        elif byte == 0x23 and i + 2 < limit \
                and data[i + 1:i + 3].lower() in (
                    b"00", b"09", b"0a", b"0c", b"0d", b"20"):
            i += 3
        else:
            break
    return i


def _pdf_name_value(raw: bytes) -> str:
    """A PDF name token with #XX escapes resolved."""
    return re.sub(
        rb"#([0-9A-Fa-f]{2})",
        lambda m: bytes([int(m.group(1), 16)]),
        raw).decode("latin-1")


class _Ascii85Stage:
    """Streaming ASCII85. Complete groups decode in
    bulk (stride slices + one comprehension + array
    pack): base64.a85decode's per-group Python loop
    made a multi-MiB ASCII85 stream a validation CPU
    sink. A ``z`` zero-group is exactly the group
    ``!!!!!`` in a valid stream (``z`` only sits at a
    group boundary there), so it is expanded before
    grouping; an invalid mid-group ``z`` is counted
    approximately and can only fail closed."""

    _DIGITS = bytes((i - 0x21) % 256 for i in range(256))
    _NEEDS_SWAP = array("I", [1]).tobytes()[0] == 1

    def __init__(self):
        self._group = bytearray()
        self._started = False
        self._ended = False
        self.eof = False
        self.unused = b""

    def feed(self, data: bytes) -> bytes:
        if self._ended:
            self.unused += data
            return b""
        if not self._started:
            stripped = data.lstrip(b" \x00\t\n\r\f\v")
            if stripped.startswith(b"<~"):
                data = stripped[2:]
            elif stripped[:1] == b"<" and len(stripped) < 2:
                return b""  # opener split across slices
            self._started = True
        end = data.find(b"~>")
        if end >= 0:
            self.unused = data[end + 2:]
            data = data[:end]
            self._ended = True
            self.eof = True
        data = bytes(self._group) + data.translate(
            None, b" \x00\t\n\r\f\v").replace(b"z", b"!!!!!")
        self._group.clear()
        whole = len(data) - len(data) % 5
        self._group += data[whole:]
        if not whole:
            return b""
        block = data[:whole]
        if min(block) < 0x21 or max(block) > 0x75:
            raise _PdfDecodeError("ascii85")
        digits = block.translate(self._DIGITS)
        streams = [digits[i::5] for i in range(5)]
        try:
            values = array("I", [
                (((a * 85 + b) * 85 + c) * 85 + d) * 85 + e
                for a, b, c, d, e in zip(*streams)])
        except OverflowError:
            raise _PdfDecodeError("ascii85") from None
        if self._NEEDS_SWAP:
            values.byteswap()
        return values.tobytes()

    def flush(self) -> bytes:
        if len(self._group) < 2:
            self._group.clear()
            return b""
        count = len(self._group)
        group = bytes(self._group) + b"u" * (5 - count)
        self._group.clear()
        if min(group) < 0x21 or max(group) > 0x75:
            raise _PdfDecodeError("ascii85")
        value = 0
        for digit in group:
            value = value * 85 + (digit - 0x21)
        if value > 0xFFFFFFFF:
            raise _PdfDecodeError("ascii85")
        return value.to_bytes(4, "big")[:count - 1]


class _AsciiHexStage:
    """Streaming ASCIIHex, bulk via binascii."""

    def __init__(self):
        self._nibble = b""
        self._ended = False
        self.eof = False
        self.unused = b""

    def feed(self, data: bytes) -> bytes:
        if self._ended:
            self.unused += data
            return b""
        end = data.find(b">")
        if end >= 0:
            self.unused = data[end + 1:]
            data = data[:end]
            self._ended = True
            self.eof = True
        data = self._nibble + data.translate(
            None, b" \x00\t\n\r\f\v")
        if len(data) % 2:
            self._nibble = data[-1:]
            data = data[:-1]
        else:
            self._nibble = b""
        if not data:
            return b""
        try:
            return binascii.unhexlify(data)
        except (binascii.Error, ValueError):
            raise _PdfDecodeError("asciihex") from None

    def flush(self) -> bytes:
        if not self._nibble:
            return b""
        value = binascii.unhexlify(self._nibble + b"0")
        self._nibble = b""
        return value


class _RunLengthStage:
    """Streaming RunLengthDecode, output-capped like
    the zlib stage (a 64 KiB slice can expand 64x, and
    chained stages multiply that, so the cap is
    enforced before materialising past it)."""

    amplifying = True

    def __init__(self):
        self._pending = None  # ("copy", n) / ("repeat", n)
        self._ended = False
        self.produced = 0
        self.eof = False
        self.unused = b""

    def feed(self, data: bytes) -> bytes:
        if self._ended:
            self.unused += data
            return b""
        out = bytearray()
        i = 0
        while i < len(data):
            if self._pending is None:
                length = data[i]
                i += 1
                if length == 128:
                    self._ended = True
                    self.eof = True
                    self.unused = data[i:]
                    break
                if length < 128:
                    self._pending = ("copy", length + 1)
                else:
                    self._pending = ("repeat", 257 - length)
            elif self._pending[0] == "copy":
                take = min(self._pending[1], len(data) - i)
                out += data[i:i + take]
                i += take
                left = self._pending[1] - take
                self._pending = ("copy", left) if left \
                    else None
            else:
                if self.produced + len(out) \
                        + self._pending[1] > \
                        MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES:
                    raise _PdfFlateTooLarge()
                out += bytes([data[i]]) * self._pending[1]
                i += 1
                self._pending = None
        self.produced += len(out)
        if self.produced > \
                MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES:
            raise _PdfFlateTooLarge()
        return bytes(out)

    def flush(self) -> bytes:
        self._pending = None
        return b""


class _LzwStage:
    """Streaming LZWDecode (Audit37 data-L1), output-
    capped like the zlib stage. PDF LZW: MSB-first
    variable-length codes 9-12 bits, 256 clear-table,
    257 EOD, first free entry 258; EarlyChange (from
    DecodeParms, default 1) increases the code width
    one entry earlier than the table strictly needs.
    Dictionary entries are bytes; total copying is
    proportional to the capped output, and the table
    never exceeds 4096 entries."""

    amplifying = True

    def __init__(self, early_change: int = 1):
        self._early = 1 if early_change else 0
        self.produced = 0
        self.eof = False
        self.unused = b""
        self._bit_buffer = 0
        self._bit_count = 0
        self._reset_table()

    def _reset_table(self) -> None:
        self._table = [bytes([i]) for i in range(256)] \
            + [b"", b""]
        self._width = 9
        self._prev = None

    def feed(self, data: bytes) -> bytes:
        if self.eof:
            self.unused += data
            return b""
        out = bytearray()
        index = 0
        while index < len(data) or \
                self._bit_count >= self._width:
            while self._bit_count < self._width \
                    and index < len(data):
                self._bit_buffer = (self._bit_buffer << 8) \
                    | data[index]
                self._bit_count += 8
                index += 1
            if self._bit_count < self._width:
                break
            shift = self._bit_count - self._width
            code = (self._bit_buffer >> shift) \
                & ((1 << self._width) - 1)
            self._bit_buffer &= (1 << shift) - 1 \
                if shift else 0
            self._bit_count = shift
            if code == 256:  # clear-table
                self._reset_table()
                continue
            if code == 257:  # EOD
                self.eof = True
                # Bytes past the byte holding the EOD
                # code's last bit belong to the file.
                spare = self._bit_count // 8
                consumed = index - spare
                self.unused = data[consumed:]
                self._bit_buffer = 0
                self._bit_count = 0
                break
            if self._prev is None:
                if code >= 256:
                    raise _PdfDecodeError("lzw")
                entry = self._table[code]
            elif code < len(self._table):
                entry = self._table[code]
            elif code == len(self._table):
                entry = self._prev + self._prev[:1]
            else:
                raise _PdfDecodeError("lzw")
            if self.produced + len(out) + len(entry) > \
                    MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES:
                raise _PdfFlateTooLarge()
            out += entry
            if self._prev is not None \
                    and len(self._table) < 4096:
                self._table.append(
                    self._prev + entry[:1])
                if len(self._table) >= \
                        (1 << self._width) - self._early \
                        and self._width < 12:
                    self._width += 1
            self._prev = entry
        self.produced += len(out)
        return bytes(out)

    def flush(self) -> bytes:
        return b""


class _IdentityStage:
    """Crypt / image-filter stage judged as identity
    for size: the amplifying stages around it are
    decoded and capped, its own output geometry is
    judged elsewhere (Audit37 data-L1)."""

    def __init__(self):
        self.eof = False
        self.unused = b""

    def feed(self, data: bytes) -> bytes:
        return data

    def flush(self) -> bytes:
        return b""


class _ZlibStage:
    amplifying = True

    def __init__(self):
        self._decomp = zlib.decompressobj()
        self.produced = 0
        self.eof = False
        self.unused = b""

    def feed(self, data: bytes) -> bytes:
        if self.eof:
            self.unused += data
            return b""
        out = bytearray()
        while True:
            allowance = (
                MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES
                + 1 - self.produced - len(out))
            if allowance <= 0:
                raise _PdfFlateTooLarge()
            try:
                piece = self._decomp.decompress(
                    data, allowance)
            except zlib.error:
                raise _PdfDecodeError("flate") from None
            out += piece
            if self._decomp.eof:
                self.eof = True
                self.unused = self._decomp.unused_data
                break
            data = self._decomp.unconsumed_tail
            if not data:
                break
        self.produced += len(out)
        if self.produced > \
                MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES:
            raise _PdfFlateTooLarge()
        return bytes(out)

    def flush(self) -> bytes:
        return self.feed(b"") if not self.eof else b""


_PDF_FILTER_STAGES = {
    "FlateDecode": _ZlibStage, "Fl": _ZlibStage,
    "ASCII85Decode": _Ascii85Stage, "A85": _Ascii85Stage,
    "ASCIIHexDecode": _AsciiHexStage,
    "AHx": _AsciiHexStage,
    "RunLengthDecode": _RunLengthStage,
    "RL": _RunLengthStage,
    "LZWDecode": _LzwStage, "LZW": _LzwStage,
    # Identity for size judging (see _IdentityStage):
    # Crypt (identity by default; an encrypted chain's
    # amplifying stages are still judged on the bytes
    # presented) and the image filters, whose output
    # geometry is capped by the image judge.
    "Crypt": _IdentityStage,
    "DCTDecode": _IdentityStage, "DCT": _IdentityStage,
    "CCITTFaxDecode": _IdentityStage,
    "CCF": _IdentityStage,
    "JBIG2Decode": _IdentityStage,
    "JPXDecode": _IdentityStage,
}
_PDF_AMPLIFYING_FILTERS = frozenset({
    "FlateDecode", "Fl", "LZWDecode", "LZW",
    "RunLengthDecode", "RL"})


def _pdf_make_stage(name: str, early_change: int = 1):
    stage_class = _PDF_FILTER_STAGES.get(name)
    if stage_class is None:
        # Unreachable in an amplifying chain since
        # Audit38 data-L1 (_arm_pipeline refuses an
        # unknown filter there); identity is the
        # harmless fallback for any other caller.
        return _IdentityStage()
    if stage_class is _LzwStage:
        return _LzwStage(early_change)
    return stage_class()


_PDF_WS_INTS = frozenset(b" \x00\t\n\r\f\v")


class _PdfFlateJudge:
    """Streaming bounded-decompress judge (above).
    feed() each raw chunk in order; True = refuse."""

    def __init__(self):
        self._buf = bytearray()
        # seek / stream / skip_end / after_length
        self._state = "seek"
        self._remaining = None
        # Audit38 data-L1: a dict close followed only by
        # gap (whitespace / comment lines) scrolled out
        # of the lookback, so a stream keyword after a
        # >lookback gap is still recognised and judged
        # (see _note_dropped / _consume_seek).
        self._gap_dict_close = False
        self._gap_in_comment = False
        self._gap_pending_gt = False
        self._pipeline = None
        # Amplifying filter names seen in a dict region
        # that scrolled out of the lookback, in order;
        # None = a /Filter declaration scrolled out with
        # no readable name (judged by hypothesis).
        self._pending_chain = []
        self._pending_unknown = False
        # Simple indirect objects (name / name-array /
        # EarlyChange dict / integer) by (number, gen),
        # for indirect /Filter, /DecodeParms and
        # /Length resolution; bounded cache.
        self._objects = {}
        # Streams buffered while their indirect filter
        # resolves: (filters-with-None-placeholders,
        # early_changes, data bytearray).
        self._pending_streams = []
        self._pending_bytes = 0
        self._collecting = None
        self._streams = 0
        self._stream_final = 0
        self._total_final = 0
        self._stream_stage = 0
        self._total_stage = 0

    # -- pipeline -------------------------------------------------
    def _count_stage_output(self, stage, count: int) -> None:
        # Amplifying stages' output counts toward the
        # file aggregate (work bound, as zlib output
        # did); ASCII/identity output is bounded by
        # its input, already counted or file-capped.
        # The per-stream cap is enforced on the final
        # output and inside each amplifying stage, so
        # a chain whose stages each stay in cap is not
        # refused for their sum alone (Audit37 L1).
        if not getattr(stage, "amplifying", False):
            return
        self._stream_stage += count
        self._total_stage += count
        if self._total_stage > \
                MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES:
            raise _PdfFlateTooLarge()

    def _push(self, index: int, data: bytes) -> None:
        if not data:
            return
        stage = self._pipeline[index]
        out = stage.feed(data)
        self._count_stage_output(stage, len(out))
        if index == len(self._pipeline) - 1:
            self._stream_final += len(out)
            self._total_final += len(out)
            if self._stream_final > \
                    MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES \
                    or self._total_final > \
                    MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES:
                raise _PdfFlateTooLarge()
            return
        for start in range(0, len(out), 65536):
            self._push(index + 1, out[start:start + 65536])

    def _push_data(self, data: bytes) -> None:
        for start in range(0, len(data), 65536):
            self._push(0, data[start:start + 65536])

    def _flush_pipeline(self) -> None:
        if not self._pipeline:
            return
        pipeline, self._pipeline = self._pipeline, None
        try:
            for index, stage in enumerate(pipeline):
                out = stage.flush()
                self._count_stage_output(stage, len(out))
                if index == len(pipeline) - 1:
                    self._stream_final += len(out)
                    self._total_final += len(out)
                elif out:
                    # Flush output still owes the later
                    # stages; judge it through them.
                    saved = self._pipeline
                    self._pipeline = pipeline
                    try:
                        for start in range(
                                0, len(out), 8192):
                            self._push(
                                index + 1,
                                out[start:start + 8192])
                    finally:
                        self._pipeline = saved
            if self._stream_final > \
                    MAX_PDF_FLATE_STREAM_DECOMPRESSED_BYTES \
                    or self._total_final > \
                    MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES \
                    or self._total_stage > \
                    MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES:
                raise _PdfFlateTooLarge()
        except _PdfDecodeError:
            pass  # truncated tail: prefix already counted

    # -- dict parsing / indirect resolution -------------------
    def _scan_objects(self, data: bytes) -> None:
        """Cache simple indirect objects (a name, an
        array of names/refs, an integer, an EarlyChange
        dict) for indirect /Filter, /DecodeParms and
        /Length resolution (Audit37 data-L1). Bounded:
        body window and cache size capped; anything
        else (stream dicts, page dicts) is not cached
        and a reference to it stays unresolved, judged
        by hypothesis at finish."""
        if b"obj" not in data:
            return
        for match in _PDF_OBJ_HEADER_RE.finditer(data):
            key = (int(match.group(1)), int(match.group(2)))
            if key not in self._objects and \
                    len(self._objects) >= \
                    MAX_PDF_FILTER_OBJECTS:
                continue
            i = _pdf_skip_sep_bounded(
                data, match.end(), len(data))
            if i >= len(data):
                continue
            window = data[i:i + 1024]
            endobj = window.find(b"endobj")
            if endobj < 0:
                continue
            body = window[:endobj].strip(
                b" \x00\t\n\r\f\v")
            value = None
            if body.startswith(b"/"):
                token = _PDF_NAME_TOKEN_RE.match(body)
                if token and not body[token.end():].strip(
                        b" \x00\t\n\r\f\v"):
                    value = _pdf_name_value(token.group(1))
            elif body.startswith(b"[") and \
                    body.endswith(b"]"):
                value = self._parse_filter_array(
                    body[1:-1])
            elif body.startswith(b"<<"):
                early = _PDF_EARLY_CHANGE_RE.search(body)
                if early:
                    value = ("early",
                             1 if int(early.group(1))
                             else 0)
            elif body.isdigit() and len(body) <= 12:
                value = int(body)
            if value is not None:
                self._objects[key] = value

    @staticmethod
    def _parse_filter_array(content: bytes) -> list:
        """Filter array elements in order: name strings
        and ("ref", number, gen) tuples; an unreadable
        element is a None placeholder."""
        filters = []
        pos = 0
        while pos < len(content):
            pos = _pdf_skip_sep_bounded(
                content, pos, len(content))
            if pos >= len(content) or content[pos] == 0x5D:
                # ] closes the array (Audit38 data-L1:
                # the caller hands over the dict remainder
                # with no 4096 close-bracket cap, so a
                # padded array parses whole).
                break
            if content[pos] == 0x2F:  # /
                token = _PDF_NAME_TOKEN_RE.match(
                    content, pos)
                if not token:
                    filters.append(None)
                    break
                filters.append(
                    _pdf_name_value(token.group(1)))
                pos = token.end()
                continue
            ref = _PDF_REF_TOKEN_RE.match(content, pos)
            if ref:
                filters.append(("ref", int(ref.group(1)),
                                int(ref.group(2))))
                pos = ref.end()
                continue
            filters.append(None)
            break
        return filters

    def _resolve_filters(self, filters, seen=frozenset()):
        """Filter list with indirect references spliced
        in from the object cache; an unresolved
        reference (missing, cyclic, or pointing at a
        non-filter object) is a None placeholder."""
        resolved = []
        for item in filters:
            if isinstance(item, tuple):
                key = (item[1], item[2])
                value = self._objects.get(key)
                if key in seen or value is None:
                    resolved.append(None)
                elif isinstance(value, str):
                    resolved.append(value)
                elif isinstance(value, list):
                    resolved.extend(self._resolve_filters(
                        value, seen | {key}))
                else:
                    resolved.append(None)
            else:
                resolved.append(item)
        return resolved

    def _resolve_early(self, early_raw, count: int):
        """EarlyChange per filter index: 0/1, or None
        when a DecodeParms reference does not resolve
        (judged under both readings at finish)."""
        early = []
        for item in early_raw:
            if isinstance(item, tuple):
                value = self._objects.get(
                    (item[1], item[2]))
                if isinstance(value, tuple) and \
                        value[0] == "early":
                    early.append(value[1])
                else:
                    early.append(None)
            else:
                early.append(item)
        while len(early) < count:
            # A single parms dict covers only the first
            # filter; later LZW stages without parms
            # default to EarlyChange 1 when no parms
            # were declared at all, and are unknown
            # when a short parms list was declared.
            early.append(1 if not early_raw else None)
        return early[:count] if count else early

    def _dict_filters_length(self, region: bytes):
        """(filters, length, early_raw) from a stream
        dict region. filters is None when no /Filter
        is declared, else a list of names / refs /
        None placeholders. length is a direct or
        cache-resolved indirect integer, else None."""
        filters = None
        matches = list(_PDF_FILTER_NAME_RE.finditer(region))
        if matches:
            # Audit38 data-L1: a padded multi-filter array
            # ([/FlateDecode/RunLengthDecode + 5000 spaces])
            # stored because the close-bracket search
            # capped at 4096 and the filters parsed as
            # unreadable. Parse the array from the dict
            # remainder with no close cap (the region is
            # already lookback-bounded; the parser stops
            # at ]). Duplicate /Filter declarations are
            # judged under every declared chain (a
            # renderer may honour either; the RL-then-
            # Flate spelling stored on RL data), returned
            # as ("chains", [chain, ...]) for the
            # buffered judge.
            chains = []
            for match in matches:
                i = _pdf_skip_sep_bounded(
                    region, match.end(), len(region))
                if i < len(region) and region[i] == 0x5B:
                    chain = self._parse_filter_array(
                        region[i + 1:])
                elif i < len(region) and region[i] == 0x2F:
                    token = _PDF_NAME_TOKEN_RE.match(
                        region, i)
                    chain = [_pdf_name_value(
                        token.group(1))] if token else [None]
                else:
                    ref = _PDF_REF_TOKEN_RE.match(region, i)
                    chain = [("ref", int(ref.group(1)),
                              int(ref.group(2)))] \
                        if ref else [None]
                if chain not in chains:
                    chains.append(chain)
            filters = chains[0] if len(chains) == 1 \
                else ("chains", chains)
        early_raw = []
        matches = list(
            _PDF_DECODE_PARMS_NAME_RE.finditer(region))
        if matches:
            i = _pdf_skip_sep_bounded(
                region, matches[-1].end(), len(region))
            if region[i:i + 2] == b"<<":
                # No 4096 cap (Audit38 data-L1 padding
                # twin): search the parms dict whole.
                close = region.find(b">>", i + 2)
                early = _PDF_EARLY_CHANGE_RE.search(
                    region[i:close] if close >= 0
                    else region[i:])
                early_raw = [1 if early is None or
                             int(early.group(1)) else 0]
            elif i < len(region) and region[i] == 0x5B:
                early_raw = self._parse_parms_array(
                    region[i + 1:])
            else:
                ref = _PDF_REF_TOKEN_RE.match(region, i)
                early_raw = [("ref", int(ref.group(1)),
                              int(ref.group(2)))] \
                    if ref else [None]
        length = None
        matches = list(_PDF_LENGTH_NAME_RE.finditer(region))
        if matches:
            i = _pdf_skip_sep_bounded(
                region, matches[-1].end(), len(region))
            ref = _PDF_REF_TOKEN_RE.match(region, i)
            if ref:
                value = self._objects.get(
                    (int(ref.group(1)), int(ref.group(2))))
                if isinstance(value, int):
                    length = value
            else:
                start = i
                while i < len(region) and \
                        0x30 <= region[i] <= 0x39:
                    i += 1
                if i > start:
                    digits = region[start:i]
                    length = int(digits) \
                        if len(digits) <= 12 else 10 ** 12
        return filters, length, early_raw

    @staticmethod
    def _parse_parms_array(content: bytes) -> list:
        """DecodeParms array elements: EarlyChange per
        dict element (default 1), 1 for null, a ref
        tuple for an indirect dict, None unreadable."""
        early = []
        pos = 0
        while pos < len(content):
            pos = _pdf_skip_sep_bounded(
                content, pos, len(content))
            if pos >= len(content) or content[pos] == 0x5D:
                break
            if content[pos:pos + 2] == b"<<":
                close = content.find(b">>", pos)
                if close < 0:
                    early.append(None)
                    break
                found = _PDF_EARLY_CHANGE_RE.search(
                    content[pos:close])
                early.append(1 if found is None or
                             int(found.group(1)) else 0)
                pos = close + 2
            elif content[pos:pos + 4] == b"null":
                early.append(1)
                pos += 4
            else:
                ref = _PDF_REF_TOKEN_RE.match(content, pos)
                if not ref:
                    early.append(None)
                    break
                early.append(("ref", int(ref.group(1)),
                              int(ref.group(2))))
                pos = ref.end()
        return early

    def _arm_pipeline(self, filters, early):
        """Pipeline for a resolved chain, or None when
        no stage can amplify (pure image/ASCII chain,
        geometry-judged elsewhere)."""
        if not any(name in _PDF_AMPLIFYING_FILTERS
                   for name in filters):
            return None
        if len(filters) > MAX_PDF_FILTER_CHAIN:
            raise _PdfFlateTooLarge()
        if any(name not in _PDF_FILTER_STAGES
               for name in filters):
            # Audit38 data-L1: an unknown filter in an
            # amplifying chain fails closed instead of
            # passing through as identity -- the stage
            # a renderer would apply is one the judge
            # cannot decode, so its output size is
            # unjudged. Known identity stages (Crypt,
            # DCT/CCITT/JBIG2/JPX) stay identity.
            raise _PdfFlateTooLarge()
        return [_pdf_make_stage(name, early[index])
                for index, name in enumerate(filters)]

    def _start_stream(self, region: bytes) -> None:
        self._gap_dict_close = False
        self._gap_in_comment = False
        self._gap_pending_gt = False
        filters_raw, length, early_raw = \
            self._dict_filters_length(region)
        self._remaining = length
        self._stream_final = 0
        self._stream_stage = 0
        self._pipeline = None
        self._collecting = None
        if filters_raw is None:
            # No /Filter in the retained dict region:
            # judge the chain that scrolled out of the
            # lookback, if any (see _note_dropped).
            if self._pending_chain:
                filters = list(self._pending_chain)
            elif self._pending_unknown:
                filters = [None]
            else:
                filters = []
        elif isinstance(filters_raw, tuple):
            # Duplicate /Filter chains (Audit38 data-L1):
            # buffered and judged under every chain.
            filters = [None]
        else:
            filters = self._resolve_filters(filters_raw)
        self._pending_chain = []
        self._pending_unknown = False
        early = self._resolve_early(early_raw,
                                     len(filters))
        amplifying = any(
            name in _PDF_AMPLIFYING_FILTERS
            for name in filters)
        if amplifying or None in filters:
            self._streams += 1
            if self._streams > MAX_PDF_FLATE_STREAMS:
                raise _PdfFlateTooLarge()
            unknown_early = any(
                name in ("LZWDecode", "LZW")
                and early[index] is None
                for index, name in enumerate(filters))
            if None in filters or unknown_early:
                # Buffer (bounded) until the indirect
                # filter/parms object has been seen;
                # judged at finish, by hypothesis if it
                # never resolves in the plain file.
                raw = filters_raw if filters_raw                     is not None else filters
                self._collecting = (raw, early_raw,
                                    bytearray())
            else:
                self._pipeline = self._arm_pipeline(
                    filters, early)
        self._state = "stream"

    def _collect(self, data: bytes) -> None:
        if self._pending_bytes + len(data) > \
                MAX_PDF_PENDING_FILTER_BYTES:
            raise _PdfFlateTooLarge()
        self._pending_bytes += len(data)
        self._collecting[2].extend(data)

    def _finish_collecting(self) -> None:
        if self._collecting is not None:
            self._pending_streams.append(self._collecting)
            self._collecting = None

    def _judge_pending(self) -> None:
        """Judge buffered indirect-filter streams now
        that every plain indirect object has been
        seen. An unresolved placeholder is judged
        under each amplifying hypothesis; a variant
        expanding past cap refuses (fail-closed)."""
        pending, self._pending_streams = \
            self._pending_streams, []
        for raw_filters, raw_early, data in pending:
            if isinstance(raw_filters, tuple):
                # Duplicate /Filter chains: judge the
                # buffered data under every declared
                # chain (placeholder-expanded), counting
                # the largest reading once.
                variants = []
                for chain in raw_filters[1]:
                    variants.extend(self._filter_variants(
                        self._resolve_filters(chain)))
                early = self._resolve_early(
                    raw_early,
                    max(len(variant)
                        for variant in variants))
                self._judge_pending_one(
                    variants[0], early, data,
                    variants=variants)
                continue
            filters = self._resolve_filters(raw_filters)
            early = self._resolve_early(
                raw_early, len(filters))
            self._judge_pending_one(filters, early, data)

    @staticmethod
    def _filter_variants(filters):
        """Placeholder-expanded readings of a chain: an
        unresolved filter is judged under each
        amplifying hypothesis."""
        placeholders = [index for index, name
                        in enumerate(filters)
                        if name is None]
        hypotheses = ("FlateDecode", "RunLengthDecode",
                      "LZWDecode")
        if not placeholders:
            return [filters]
        if len(placeholders) == 1:
            return [
                filters[:placeholders[0]] + [name]
                + filters[placeholders[0] + 1:]
                for name in hypotheses]
        return [
            [name if item is None else item
             for item in filters]
            for name in hypotheses]

    def _judge_pending_one(self, filters, early, data,
                           variants=None):
        if variants is None:
            variants = self._filter_variants(filters)
        early_variants = [early]
        if any(name in ("LZWDecode", "LZW")
               and early[index] is None
               for variant in variants
               for index, name in enumerate(variant)):
            early_variants = [
                [value if value is not None else fill
                 for value in early]
                for fill in (1, 0)]
        saved_final = self._total_final
        saved_stage = self._total_stage
        best_final = 0
        best_stage = 0
        for variant in variants:
            for early_variant in early_variants:
                pipeline = self._arm_pipeline(
                    variant, early_variant)
                if pipeline is None:
                    continue
                self._stream_final = 0
                self._stream_stage = 0
                self._total_final = saved_final
                self._total_stage = saved_stage
                self._pipeline = pipeline
                try:
                    self._push_data(bytes(data))
                    self._flush_pipeline()
                except _PdfDecodeError:
                    # Corrupt under this reading: the
                    # produced prefix already counted.
                    self._pipeline = None
                best_final = max(
                    best_final,
                    self._total_final - saved_final)
                best_stage = max(
                    best_stage,
                    self._total_stage - saved_stage)
        self._pipeline = None
        self._total_final = saved_final + best_final
        self._total_stage = saved_stage + best_stage
        if self._total_final > \
                MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES \
                or self._total_stage > \
                MAX_PDF_FLATE_TOTAL_DECOMPRESSED_BYTES:
            raise _PdfFlateTooLarge()

    # -- state machine --------------------------------------------
    def feed(self, chunk: bytes) -> bool:
        if not isinstance(chunk, (bytes, bytearray)):
            return True  # fail closed, as the other judges
        self._buf += chunk
        try:
            self._process(final=False)
        except _PdfFlateTooLarge:
            return True
        return False

    def finish(self) -> bool:
        try:
            self._process(final=True)
            if self._state == "stream":
                if self._collecting is not None:
                    if self._buf:
                        self._collect(bytes(self._buf))
                        self._buf.clear()
                    self._finish_collecting()
                else:
                    self._flush_pipeline()
            if self._buf:
                self._scan_objects(bytes(self._buf))
                self._buf.clear()
            self._judge_pending()
        except _PdfFlateTooLarge:
            return True
        return False

    def _process(self, final: bool) -> None:
        while True:
            if self._state == "stream":
                if not self._consume_stream(final):
                    return
                continue
            if self._state == "skip_end":
                if not self._consume_skip_end(final):
                    return
                continue
            if self._state == "after_length":
                if not self._consume_after_length(final):
                    return
                continue
            if not self._consume_seek(final):
                return

    def _consume_stream(self, final: bool) -> bool:
        """True = state changed, keep processing."""
        if self._remaining is not None:
            if self._remaining == 0:
                self._state = "after_length"
                return True
            if not self._buf:
                if final and self._remaining:
                    # Truncated stream: judge what was
                    # presented, then move on.
                    self._flush_pipeline()
                    self._finish_collecting()
                    self._remaining = None
                    self._state = "seek"
                    return True
                return False
            take = min(len(self._buf), self._remaining)
            data = bytes(self._buf[:take])
            del self._buf[:take]
            self._remaining -= take
            if self._collecting is not None:
                self._collect(data)
            elif self._pipeline is not None:
                try:
                    self._push_data(data)
                except _PdfDecodeError:
                    # Corrupt stream: prefix counted, the
                    # rest of the declared length is
                    # skipped exactly.
                    self._pipeline = None
            if self._remaining == 0:
                # Audit38 data-L1: do not trust the
                # declared Length yet -- a lying small
                # Length (or a duplicate Length whose
                # small value won) stored while the
                # renderer scanned to endstream. The
                # after_length state checks what follows.
                self._state = "after_length"
                return True
            return False
        # No direct length (missing, or an indirect
        # length that had not resolved at stream
        # start): judged to the first stage's own
        # terminator or the endstream keyword. A
        # length-delimited stream above is judged
        # exactly; here a fake endstream inside the
        # data can truncate this stream's judging
        # (the documented no-length limit), but the
        # judge resyncs and later streams still judge.
        if self._pipeline is None and \
                self._collecting is None:
            self._state = "skip_end"
            return True
        if not self._buf:
            if final:
                self._flush_pipeline()
                self._finish_collecting()
                self._state = "seek"
                return True
            return False
        if self._collecting is not None:
            return self._consume_collecting(final)
        first = self._pipeline[0]
        if isinstance(first, (_RunLengthStage,
                              _LzwStage,
                              _IdentityStage)):
            return self._consume_boundary(final)
        # Flate/ASCII first: feed everything, resync
        # on the first stage's terminator (zlib end /
        # ASCII85 ~> / ASCIIHex >) exactly as before,
        # or on a later zlib stage's end via
        # endstream (pre-stage unused bytes are not
        # file bytes).
        data = bytes(self._buf)
        self._buf.clear()
        for start in range(0, len(data), 8192):
            piece = data[start:start + 8192]
            try:
                self._push(0, piece)
            except _PdfDecodeError:
                self._pipeline = None
                self._buf += data[start + len(piece):]
                self._state = "skip_end"
                return True
            rest = data[start + len(piece):]
            if first.eof:
                unused = first.unused
                self._flush_pipeline()
                self._buf = bytearray(unused + rest) \
                    + self._buf
                self._state = "seek"
                return True
            zlib_stages = [
                stage for stage in self._pipeline
                if isinstance(stage, _ZlibStage)]
            if zlib_stages and zlib_stages[0].eof:
                self._flush_pipeline()
                self._buf = bytearray(rest) + self._buf
                self._state = "skip_end"
                return True
        if final:
            self._flush_pipeline()
            self._state = "seek"
            return True
        return False

    def _consume_after_length(self, final: bool) -> bool:
        """Declared Length exhausted (Audit38 data-L1):
        only whitespace then endstream confirms it. Any
        other following bytes mean the Length under-ran
        the real stream, so judging resumes to the
        terminator/endstream with no declared length."""
        data = bytes(self._buf)
        i = 0
        while i < len(data) and data[i] in _PDF_WS_INTS:
            i += 1
        rest = data[i:]
        if rest.startswith(b"endstream"):
            del self._buf[:i + len(b"endstream")]
            self._flush_pipeline()
            self._finish_collecting()
            self._state = "seek"
            return True
        if not rest or (len(rest) < len(b"endstream")
                        and b"endstream".startswith(rest)):
            if final:
                self._buf.clear()
                self._flush_pipeline()
                self._finish_collecting()
                self._state = "seek"
                return True
            # Wait for the rest of a split endstream;
            # drop the whitespace so padding cannot grow
            # the buffer without bound.
            del self._buf[:i]
            return False
        self._remaining = None
        self._state = "stream" if (
            self._pipeline is not None
            or self._collecting is not None) else "skip_end"
        return True

    def _consume_boundary(self, final: bool) -> bool:
        """No-length RunLength/LZW/identity-first
        stream: feed up to the endstream keyword
        (keeping a split-keyword tail), or resync
        earlier on a stage terminator."""
        data = bytes(self._buf)
        index = data.find(b"endstream")
        if index >= 0:
            feed_data = data[:index]
            after = data[index + len(b"endstream"):]
        elif final:
            feed_data = data
            after = b""
        else:
            if len(data) <= 16:
                return False
            feed_data = data[:-16]
            after = None
        self._buf.clear()
        for start in range(0, len(feed_data), 8192):
            piece = feed_data[start:start + 8192]
            try:
                self._push(0, piece)
            except _PdfDecodeError:
                self._pipeline = None
                if after is not None:
                    self._buf = bytearray(after)
                    self._state = "seek"
                else:
                    self._buf = bytearray(
                        feed_data[start + len(piece):]
                        + data[-16:])
                    self._state = "skip_end"
                return True
            if any(stage.eof
                   for stage in self._pipeline):
                # A stage terminator inside the data:
                # bytes after it in this slice belong
                # to the file again only when the
                # first stage terminated; otherwise
                # resync on endstream in what follows.
                first = self._pipeline[0]
                self._flush_pipeline()
                rest = feed_data[start + len(piece):]
                if first.eof:
                    tail = first.unused + rest
                    if after is not None:
                        tail += b"endstream" + after
                    else:
                        tail += data[-16:]
                    self._buf = bytearray(tail)
                    self._state = "seek"
                elif after is not None:
                    self._buf = bytearray(after)
                    self._state = "seek"
                else:
                    self._buf = bytearray(rest + data[-16:])
                    self._state = "skip_end"
                return True
        if after is not None:
            self._flush_pipeline()
            self._buf = bytearray(after)
            self._state = "seek"
            return True
        self._buf = bytearray(data[-16:])
        return False

    def _consume_collecting(self, final: bool) -> bool:
        """No-length indirect-filter stream: buffer
        up to the endstream keyword (split-keyword
        tail kept), judged at finish."""
        data = bytes(self._buf)
        index = data.find(b"endstream")
        if index >= 0:
            self._collect(data[:index])
            self._buf = bytearray(
                data[index + len(b"endstream"):])
            self._finish_collecting()
            self._state = "seek"
            return True
        if final:
            self._collect(data)
            self._buf.clear()
            self._finish_collecting()
            self._state = "seek"
            return True
        if len(data) > 16:
            self._collect(data[:-16])
            self._buf = bytearray(data[-16:])
        return False

    def _consume_skip_end(self, final: bool) -> bool:
        index = self._buf.find(b"endstream")
        if index < 0:
            if final:
                self._buf.clear()
                self._state = "seek"
                return True
            # Keep a partial keyword tail.
            if len(self._buf) > 16:
                del self._buf[:-16]
            return False
        del self._buf[:index + len(b"endstream")]
        self._state = "seek"
        return True

    @staticmethod
    def _dict_gap_before(data, index: int, lo: int = 0,
                         allow_open_comment: bool = False):
        """What precedes data[index] (Audit38 data-L1):
        "close" when a dict close >> is followed only
        by gap -- whitespace and comment lines, with no
        4096 cap and comments allowed; "start" when
        data[lo:index] is gap only (the close may have
        scrolled out, see _gap_dict_close); else None.
        Linear backward scan, line by line."""
        j = index - 1
        first_line = True
        while True:
            while j >= lo and data[j] in _PDF_WS_INTS:
                j -= 1
            if j < lo:
                return "start"
            if j - 1 >= lo and data[j] == 0x3E \
                    and data[j - 1] == 0x3E:
                return "close"
            line_start = max(
                data.rfind(b"\n", lo, j + 1),
                data.rfind(b"\r", lo, j + 1)) + 1
            if line_start < lo:
                line_start = lo
            segment = bytes(data[line_start:j + 1])
            pct = segment.find(b"%")
            if pct < 0:
                return None
            if first_line and not allow_open_comment \
                    and not any(
                        byte in (0x0A, 0x0D)
                        for byte in data[j + 1:index]):
                # The keyword sits inside this comment
                # line (no newline ends it first).
                return None
            prefix = segment[:pct].rstrip(
                b" \x00\t\n\r\f\v")
            if prefix.endswith(b">>"):
                return "close"
            if prefix:
                return None
            first_line = False
            j = line_start - 1

    @staticmethod
    def _gap_ends_in_comment(data) -> bool:
        """True when data ends inside a % comment line
        whose line prefix is gap or a dict close."""
        if not data:
            return False
        line_start = max(data.rfind(b"\n"),
                         data.rfind(b"\r")) + 1
        segment = bytes(data[line_start:])
        pct = segment.find(b"%")
        if pct < 0:
            return False
        prefix = segment[:pct].rstrip(b" \x00\t\n\r\f\v")
        return not prefix or prefix.endswith(b">>")

    def _consume_seek(self, final: bool) -> bool:
        search = 0
        while True:
            index = self._buf.find(b"stream", search)
            if index < 0:
                self._trim_seek(final)
                return False
            # endstream is not a stream start.
            if index >= 3 and bytes(
                    self._buf[index - 3:index]) == b"end":
                search = index + 6
                continue
            # A real stream keyword follows its dict
            # close, with only gap between -- whitespace
            # of any length and comment lines (Audit38
            # data-L1: >4096 whitespace or any comment
            # in the gap stored unjudged). The close may
            # have scrolled out of the lookback during a
            # >64 KiB gap; _gap_dict_close remembers it.
            gap = self._dict_gap_before(self._buf, index)
            if gap is None and self._gap_dict_close \
                    and self._gap_in_comment:
                # Buffer starts inside the gap comment;
                # its first line is comment content.
                newline = min(
                    (pos for pos in (
                        self._buf.find(b"\n", 0, index),
                        self._buf.find(b"\r", 0, index))
                     if pos >= 0), default=-1)
                if newline >= 0:
                    gap = self._dict_gap_before(
                        self._buf, index, newline + 1)
            if gap == "start" and not self._gap_dict_close:
                gap = None
            if gap is None:
                search = index + 6
                continue
            after = index + 6
            if after >= len(self._buf):
                if final:
                    self._trim_seek(final)
                    return False
                self._trim_before(index)
                return False
            byte = self._buf[after]
            if byte == 0x0A:  # LF
                data_start = after + 1
            elif byte == 0x0D:  # CR or CRLF
                if after + 1 >= len(self._buf) and not final:
                    self._trim_before(index)
                    return False
                data_start = after + 2 if (
                    after + 1 < len(self._buf)
                    and self._buf[after + 1] == 0x0A) \
                    else after + 1
            else:
                search = index + 6
                continue
            region = bytes(self._buf[:index])
            # Indirect objects defined since the last
            # stream (a /Filter name/array object, an
            # EarlyChange dict, a Length integer) are
            # cached before the dict is judged.
            self._scan_objects(region)
            boundary = max(region.rfind(b"endobj"),
                           region.rfind(b"endstream"))
            if boundary >= 0:
                region = region[boundary:]
            if len(region) > _PDF_STREAM_LOOKBACK:
                # A dict padded past the lookback: the
                # /Filter declaration may sit in the part
                # that scrolls out, so arm the pending
                # chain from it before trimming (the
                # chunk-fed twin of _note_dropped).
                self._note_dropped(
                    region[:-_PDF_STREAM_LOOKBACK])
                region = region[-_PDF_STREAM_LOOKBACK:]
            del self._buf[:data_start]
            self._start_stream(region)
            return True

    def _trim_before(self, index: int) -> None:
        keep_from = max(0, index - _PDF_STREAM_LOOKBACK)
        if keep_from:
            self._note_dropped(bytes(self._buf[:keep_from]))
            del self._buf[:keep_from]

    def _trim_seek(self, final: bool) -> None:
        if final:
            self._scan_objects(bytes(self._buf))
            self._buf.clear()
            return
        keep = _PDF_STREAM_LOOKBACK + 16
        if len(self._buf) > keep:
            dropped = bytes(self._buf[:-keep])
            self._note_dropped(dropped)
            del self._buf[:-keep]

    def _note_dropped(self, dropped: bytes) -> None:
        """Amplifying filter tokens in a dict region
        that scrolled out of the lookback still arm
        the next stream, in order; an endobj/endstream
        after them disarms, and a /Filter declaration
        with no readable amplifying name arms the
        hypothesis reading. Indirect objects in the
        dropped region are cached on the way past."""
        self._scan_objects(dropped)
        boundary = max(dropped.rfind(b"endobj"),
                       dropped.rfind(b"endstream"))
        tail = dropped[boundary:] if boundary >= 0 \
            else dropped
        if boundary >= 0:
            self._pending_chain = []
            self._pending_unknown = False
        # Gate: a literal token needs its word, an
        # escaped spelling needs a #. Dense slash-token
        # shapes (40,000 /Next dicts) otherwise pay the
        # escaped-name regex over every dropped chunk.
        if any(word in tail for word in (
                b"FlateDecode", b"LZW", b"RunLength",
                b"/RL", b"/Fl", b"#")):
            for match in _PDF_AMPLIFYING_NAME_RE.finditer(
                    tail):
                name = _pdf_name_value(
                    match.group()).lstrip("/")
                if len(self._pending_chain) <= \
                        MAX_PDF_FILTER_CHAIN:
                    self._pending_chain.append(name)
                else:
                    self._pending_unknown = True
        if not self._pending_chain and (
                b"Filter" in tail or b"#" in tail) and \
                _PDF_FILTER_NAME_RE.search(tail):
            self._pending_unknown = True
        # Audit38 data-L1: remember a dict close whose
        # gap (whitespace / comment lines) scrolls out
        # of the lookback, so the stream keyword after
        # a >64 KiB gap is still judged. The flag holds
        # only while every dropped byte since the close
        # is gap; any other byte clears it.
        if not dropped:
            return
        if self._gap_dict_close:
            if self._gap_in_comment:
                newline = min(
                    (pos for pos in (dropped.find(b"\n"),
                                     dropped.find(b"\r"))
                     if pos >= 0), default=-1)
                if newline < 0:
                    # Still inside the gap comment.
                    self._gap_pending_gt = False
                    return
                gap = self._dict_gap_before(
                    dropped, len(dropped), newline + 1,
                    allow_open_comment=True)
            else:
                gap = self._dict_gap_before(
                    dropped, len(dropped),
                    allow_open_comment=True)
            if gap is None:
                self._gap_dict_close = False
                self._gap_in_comment = False
            else:
                self._gap_in_comment = \
                    self._gap_ends_in_comment(dropped)
            self._gap_pending_gt = False
            return
        if self._gap_pending_gt and dropped[:1] == b">":
            # Dict close split across the drop boundary.
            gap = self._dict_gap_before(
                dropped, len(dropped), 1,
                allow_open_comment=True)
            if gap is not None:
                self._gap_dict_close = True
        if not self._gap_dict_close:
            gap = self._dict_gap_before(
                dropped, len(dropped),
                allow_open_comment=True)
            if gap == "close":
                self._gap_dict_close = True
        if self._gap_dict_close:
            self._gap_in_comment = \
                self._gap_ends_in_comment(dropped)
            self._gap_pending_gt = False
        else:
            self._gap_in_comment = False
            self._gap_pending_gt = dropped.endswith(b">") \
                and not dropped.endswith(b">>")


# Audit10 data-M3: XML character/named references in .rels
# attribute values (TargetMode="Exter&#110;al" is valid XML and
# Word decodes it), decoded before the external check.
_XML_CHAR_REF_RE = re.compile(r"&#(?:[xX]([0-9A-Fa-f]+)|([0-9]+));")
_XML_NAMED_REFS = {"amp": "&", "lt": "<", "gt": ">",
                   "quot": '"', "apos": "'"}
_XML_NAMED_REF_RE = re.compile(r"&(amp|lt|gt|quot|apos);")


# Audit13 data-L1: /OpenAction URI evasion by structure. The flat
# regex above cannot cross a ">" (nested dict:
# /OpenAction << /Next << /X 1 >> /S /URI ... >>) or follow an
# indirect reference (/OpenAction 2 0 R, URI action in object 2),
# and /Next chains can hop through further objects. The walk
# below parses the OpenAction dict with balanced << >> (literal /
# hex strings skipped), collects direct /Next references, records
# which indirect objects are URI actions and their /Next edges,
# and refuses when a URI action is reachable from OpenAction.
# Click-only /URI link annotations stay allowed: only objects
# reachable from /OpenAction count. Plain /OpenAction page
# destinations ([3 0 R /XYZ]) and GoTo dicts stay allowed.
# Audit14 data-L1 (residual shapes past the Audit13 walk):
# comments as token separators everywhere below, a hex-escaped
# /OpenAction or /Next name with an indirect/nested target, an
# indirect-object dict starting after a long whitespace/comment
# gap, a /Next array longer than 1024 bytes, and padding an
# action dict past the span cap. The last two fail closed: an
# action dict reachable from /OpenAction that does not close
# within _PDF_DICT_SPAN_CAP bytes (or whose dict starts after a
# separator gap over _PDF_GAP_CAP) is refused rather than
# judged on a prefix -- action dicts are normally tiny, so a
# legitimate >16 KiB OpenAction/Next action dict is the trade.
# Unreachable large dicts (metadata, resources, click-only link
# annotations) are unaffected. Dictionaries in compressed
# object streams remain unscanned, as before.
_PDF_DICT_SPAN_CAP = 16384
_PDF_GAP_CAP = 4096
_PDF_ACTION_GRAPH_CAP = 100_000
_PDF_OPENACTION_RE = re.compile(
    rb"/OpenAction(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(<<|(\d+)" + _PDF_SEP_PLUS + rb"(\d+)" + _PDF_SEP_PLUS
    + rb"R(?![A-Za-z0-9]))")
# Hex-escaped /OpenAction name (any letter, or the slash) with a
# literal << dict or indirect target; the flat escaped direct
# shape is already in _PDF_ACTIVE_ESCAPED_RE.
_PDF_OPENACTION_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"OpenAction") + _PDF_NOT_ALNUM
    + _PDF_WS
    + rb"(<<|(\d+)" + _PDF_SEP_PLUS + rb"(\d+)" + _PDF_SEP_PLUS
    + rb"R(?![A-Za-z0-9]))")
_PDF_URI_ACTION_RE = re.compile(
    rb"/S" + _PDF_SEP_STAR + rb"/URI(?![A-Za-z0-9])")
_PDF_URI_ACTION_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_char_pattern(0x53) + _PDF_WS
    + _PDF_SLASH + _pdf_word_pattern(b"URI") + _PDF_NOT_ALNUM)
# Audit17 data-L6: a /Named action reachable from /OpenAction
# (auto-print/find/...) refuses like the URI shape; the span
# judge below covers both, so indirect/nested Named actions
# meet the same graph. Click-only Named links stay allowed.
_PDF_NAMED_ACTION_RE = re.compile(
    rb"/S" + _PDF_SEP_STAR + rb"/Named(?![A-Za-z0-9])")
_PDF_NAMED_ACTION_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_char_pattern(0x53) + _PDF_WS
    + _PDF_SLASH + _pdf_word_pattern(b"Named") + _PDF_NOT_ALNUM)
_PDF_OBJ_RE = re.compile(
    rb"(?:^|[^\d])(\d+)" + _PDF_SEP_PLUS + rb"(\d+)"
    + _PDF_SEP_PLUS + rb"obj(?![A-Za-z0-9])")
# /Next value: an array (parsed manually in _pdf_next_refs so a
# long array cannot hide a late reference) or one reference.
_PDF_NEXT_RE = re.compile(
    rb"/Next(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(?:\[|(\d+)" + _PDF_SEP_PLUS + rb"(\d+)"
    + _PDF_SEP_PLUS + rb"R(?![A-Za-z0-9]))")
_PDF_NEXT_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"Next") + _PDF_NOT_ALNUM
    + _PDF_WS
    + rb"(?:\[|(\d+)" + _PDF_SEP_PLUS + rb"(\d+)"
    + _PDF_SEP_PLUS + rb"R(?![A-Za-z0-9]))")
_PDF_REF_RE = re.compile(
    rb"(\d+)" + _PDF_SEP_PLUS + rb"(\d+)" + _PDF_SEP_PLUS
    + rb"R(?![A-Za-z0-9])")
_PDF_SEP_RUN_RE = re.compile(_PDF_SEP_STAR)
# Audit25 data-M1: bulk passes for simple flat object
# dicts. Every dict carrying a /Next reference used to pay
# the per-dict graph walk (span + URI check + next-ref
# extraction in Python), so a PDF of nothing but small
# /Next dicts validated at ~1 MB/s and a 141,016 B zip of
# eight ~1 MB inner PDFs took 6.494 s to store and
# 6.998 s to extract. A simple dict here is narrow: short
# object numbers, separators within the gap cap, and a
# body with no string, stray > or # escape closing within
# the span cap. Audit27 data-M2 widened it past the next
# shapes: comment separators (obj%c\n<<...>> is a legal
# separator spelling and defeated the count proof whole)
# and one nested flat dict in the body (the dense inline
# /OpenAction<</S/GoTo/D[N 0 R]>> object). Separator tokens
# are bounded so a separator run stays within the gap cap
# the oversized rule judges; a longer comment, escaped
# names, strings, deeper nesting, oversized dicts and long
# numbers are not simple and take the original per-object
# walk unchanged. The judged extraction below still uses
# the flat body when /Next or URI outcomes are owed (its
# lookaheads cannot see inside a nested dict), so a nested
# batch that must materialise takes the exact walk there;
# with neither outcome present in the window the nested
# body is judged by the same count proof.
# Audit28 data-M1: each of those exclusions was the next
# dense shape (zip4 x 20,000 /Next objects: a 100-char
# comment separator, depth-2 nesting, a title string, a
# # escape in a name, 11-digit object numbers all stored
# 13-24 s against a 0.609 s control). The proof is widened
# without weakening what it proves:
# * Separators before ``obj`` carry no gap cap in the exact
#   walk, so their comment tokens widen to the gap cap;
#   the obj-to-<< run stays within the gap cap by tier
#   (token size x repetitions <= 4096 in every tier), so a
#   simple dict is still never an oversized-gap object.
# * A # escape is ordinary flat-body text; the count proof
#   additionally counts escaped /Next and URI/Named
#   spellings into the deferred upper bounds, and a batch
#   carrying # (or a string) is never targeted-eligible --
#   it materialises through the exact span helpers.
# * Strings, hex strings and depth-2 nesting join the body
#   as bounded atoms (one special atom is required, so a
#   pure flat body still takes the span-capped first
#   alternative); a body past the span cap is caught by an
#   explicit length guard in the count proof, so a simple
#   dict is still never an oversized-span object.
# * Object/generation/reference numbers widen to 32
#   digits everywhere the bulk patterns capture them.
# Audit29 data-M1: the next exclusions re-armed the exact
# walk (zip4 x 20,000 /Next objects, 0.386 s control:
# 17 sibling nested dicts -- one past the 16-atom body
# allowance -- 18.511 s store / 27.615 s extract, 33-digit
# object numbers 12.399 s, a nested-paren title string
# 4.858 s, depth-3 nesting 4.187 s, a /Next array with
# two references 4.500 s). The grammar widens again
# without weakening what it proves:
# * Body/dict atom allowances and nesting depth grow
#   (63 body atoms, 32 atoms per nested dict, six nested
#   dict levels, four literal-string paren levels); every
#   atom is possessive and first-byte deterministic, and
#   the count proof's explicit body-length guard still
#   keeps a simple dict inside the span cap, so it is
#   still never an oversized-span object. A body past
#   any allowance takes the original walk unchanged.
# * Numbers widen to 128 digits everywhere the bulk
#   patterns capture them (int() stays far inside its
#   conversion limit; longer numbers take the exact
#   walk exactly as before).
# * A /Next array of plain references (any count,
#   empty included) is well-formed for the count proof
#   and captured whole -- brackets included -- by the
#   judged/index extraction, which collects every
#   reference in it exactly as _pdf_next_refs does for
#   that shape (comments inside the array included).
#   An array carrying a string, nested array or inline
#   dict is not well-formed and takes the exact walk.
# Audit30 data-M1: one past every Audit29 cap re-armed
# the exact walk again (zip4 x 20,000 /Next objects,
# 0.409 s control: 33 sibling nested dicts 45.010 s
# store / 35.919 s extract, 33 strings 29.997 s, depth-7
# nesting 6.617 s, paren-5 strings 5.007 s, 129-digit
# object numbers 10.875 s), and the capped grammar was
# itself ~8-13x control at the atom cap. Widening the
# caps again would only move the cliff, so the proof
# is span-bounded instead:
# * The grammar's atom counts are unbounded (possessive
#   first-byte-deterministic tokens: flat run, literal
#   string, hex string, nested dict, stray > or )), so
#   sibling counts of any size match in one C pass; the
#   count proof's body-length guard (now owed whenever
#   a special token or an overlong flat run could carry
#   a body past the span cap) still keeps a simple dict
#   inside the span cap. Grammar nesting depth (six
#   dict levels, four paren levels) is now only a fast
#   path, not a cliff: deeper bodies take the segment
#   proof below.
# * Numbers widen to the int() conversion limit
#   everywhere the bulk patterns capture them; longer
#   numbers take the exact walk exactly as before.
# * The segment proof (_pdf_segment_proof) judges a
#   prefix the grammar cannot match -- arbitrary dict
#   nesting, paren nesting, hex strings, malformed
#   /Next arrays -- in one token pass: headers at depth
#   zero, balanced spans inside the span cap, every obj
#   token accounted for. Its spans are the exact
#   walk's spans, so the deferred batch it produces
#   answers materialisation/targeted queries from the
#   recorded segment positions with the exact span
#   helpers. A prefix it cannot prove (fake header in
#   a string/body, overlong span, truncated tail past
#   the remainder bound) takes the original walk.
_PDF_SIMPLE_SEP_TOKEN = (
    rb"(?:[ \x00\t\n\r\f\v]{1,64}"
    rb"|%[^\r\n]{0,61}(?:\r\n|[\r\n]))")
# Largest tier first: a long comment then matches in one
# scan instead of failing through every smaller tier.
_PDF_SIMPLE_SEP_STAR = (
    rb"(?:(?:[ \x00\t\n\r\f\v]{1,64}"
    rb"|%[^\r\n]{0,4093}(?:\r\n|[\r\n])){0,1}+"
    rb"|(?:[ \x00\t\n\r\f\v]{1,64}"
    rb"|%[^\r\n]{0,1021}(?:\r\n|[\r\n])){0,4}+"
    rb"|(?:[ \x00\t\n\r\f\v]{1,64}"
    rb"|%[^\r\n]{0,253}(?:\r\n|[\r\n])){0,16}+"
    rb"|" + _PDF_SIMPLE_SEP_TOKEN + rb"{0,64}+)")
_PDF_SIMPLE_SEP_PLUS = (
    rb"(?:[ \x00\t\n\r\f\v]{1,64}"
    rb"|%[^\r\n]{0,4093}(?:\r\n|[\r\n])){1,64}+")
def _pdf_simple_string() -> bytes:
    """Literal string with balanced nested parens, four
    levels deep (Audit29 data-M1; Audit30 data-M1 made
    the atom counts unbounded): each level's atoms are
    first-byte deterministic (escape, plain run, nested
    string) and possessive, so matching stays linear.
    Deeper paren nesting takes the segment proof."""
    string = rb"\((?:\\[\s\S]|[^()\\]++)*+\)"
    for _level in range(3):
        string = (rb"\((?:\\[\s\S]|[^()\\]++|" + string
                  + rb")*+\)")
    return string


_PDF_SIMPLE_STRING = _pdf_simple_string()
# Depth-1 string / flat nested dict fast atoms: the
# dense sibling shapes match these in one run instead
# of paying the deep grammar's alternation per sibling
# (Audit30 data-M1; the deep patterns remain the
# fallback alternative for nested shapes).
_PDF_SIMPLE_STRING1 = rb"\((?:\\[\s\S]|[^()\\]++)*+\)"
# Audit31 data-M3: a % outside a literal string starts a
# comment to end of line, so a >> inside it does not
# close the dict a reader sees. Flat body text therefore
# excludes % (a % inside a string atom stays string
# text): a body carrying a comment fails this grammar
# and takes the comment-aware segment proof / exact
# span walk, instead of the grammar truncating the
# judged body at the comment's >> and hiding the
# /S/URI, /S/Named or /Next after the comment.
_PDF_SIMPLE_FLATDICT = rb"<<[^<>()%]*+>>"
# Audit32 data-M3: a plain comment in a dict body
# (% an object, %c, % >>) is an atom of the simple
# grammar, so the dense comment shapes bulk-judge
# instead of re-arming the segment/exact walks. The
# comment text carries no <()#/ -- a ( or << inside
# it, an escaped marker spelling, or a /Next//S/URI
# marker spelled inside it still fails the grammar
# and takes the comment-aware segment proof / exact
# span walk exactly as Audit31 left it -- and the
# terminator is required, so a comment running into
# the dict close never truncates the judged body.
# A >> inside the comment is consumed to end of
# line, as a reader reads it, and the judged
# lookahead scan crosses the comment atomically
# (below), so markers after it stay visible exactly
# as the exact raw span judges see them.
_PDF_SIMPLE_COMMENT = rb"%[^<()#/\r\n]*(?:\r\n|[\r\n])"
_PDF_SIMPLE_HEXSTR = rb"<(?![<])[0-9A-Fa-f \x00\t\n\r\f\v]*+>"
_PDF_SIMPLE_FLAT_ATOM = rb"[^<>()%]++"
# Stray single > or ) inside a body is ordinary flat
# text to the exact span walk; as tokens they keep the
# body grammar exact without a flat run crossing them.
_PDF_SIMPLE_STRAY = rb"(?:>(?!>)|\))"


def _pdf_simple_dict() -> bytes:
    """Nested dict, six levels deep (Audit29 data-M1;
    Audit30 data-M1 made the atom counts unbounded):
    each level's atoms are a flat run, a flat nested
    dict, a string, a hex string, a stray > or ), or
    the next level down, first-byte deterministic and
    possessive throughout. Deeper nesting takes the
    segment proof."""
    atom = (rb"(?:" + _PDF_SIMPLE_FLAT_ATOM
            + rb"|" + _PDF_SIMPLE_FLATDICT
            + rb"|" + _PDF_SIMPLE_STRING1
            + rb"|" + _PDF_SIMPLE_HEXSTR
            + rb"|" + _PDF_SIMPLE_COMMENT
            + rb"|" + _PDF_SIMPLE_STRING
            + rb"|" + _PDF_SIMPLE_STRAY + rb")")
    dict_pattern = rb"<<" + atom + rb"*+>>"
    for _level in range(5):
        atom = (rb"(?:" + _PDF_SIMPLE_FLAT_ATOM
                + rb"|" + _PDF_SIMPLE_FLATDICT
                + rb"|" + _PDF_SIMPLE_STRING1
                + rb"|" + _PDF_SIMPLE_HEXSTR
                + rb"|" + _PDF_SIMPLE_COMMENT
                + rb"|" + dict_pattern
                + rb"|" + _PDF_SIMPLE_STRING
                + rb"|" + _PDF_SIMPLE_STRAY + rb")")
        dict_pattern = rb"<<" + atom + rb"*+>>"
    return dict_pattern


_PDF_SIMPLE_ATOM = (rb"(?:" + _PDF_SIMPLE_FLAT_ATOM
                    + rb"|" + _PDF_SIMPLE_FLATDICT
                    + rb"|" + _PDF_SIMPLE_STRING1
                    + rb"|" + _PDF_SIMPLE_HEXSTR
                    + rb"|" + _PDF_SIMPLE_COMMENT
                    + rb"|" + _pdf_simple_dict()
                    + rb"|" + _PDF_SIMPLE_STRING
                    + rb"|" + _PDF_SIMPLE_STRAY + rb")")
# Flat-only body first: the dense control shape matches
# in one run without paying the token alternation; a
# body with a special token falls to the token run,
# which rescans only the flat prefix the first
# alternative consumed.
_PDF_SIMPLE_BODY = (
    rb"(?:[^<>()%]*+|" + _PDF_SIMPLE_ATOM + rb"*+)")
# Audit30 data-M1: bulk numbers up to the int()
# conversion limit (4300 digits by default); a longer
# number takes the exact walk, whose int() conversion
# behaves exactly as before.
_PDF_BULK_DIGITS = rb"\d{1,4300}+"
_PDF_SIMPLE_HEAD = (
    rb"(?:^|[^\d])(" + _PDF_BULK_DIGITS + rb")"
    + _PDF_SIMPLE_SEP_PLUS
    + rb"(" + _PDF_BULK_DIGITS + rb")"
    + _PDF_SIMPLE_SEP_PLUS
    + rb"obj(?![A-Za-z0-9])" + _PDF_SIMPLE_SEP_STAR + rb"<<")
_PDF_SIMPLE_OBJ_RE = re.compile(
    _PDF_SIMPLE_HEAD + rb"(" + _PDF_SIMPLE_BODY + rb")>>")
# Audit30 data-M1 segment proof (see
# _pdf_segment_proof) merges two scans: object headers
# and structural runs (<<, >>, (, ) runs collapse the
# dense nesting shapes; single < opens a hex string,
# single > / stray ) are flat text, escapes matter
# inside a string). Flat text between tokens is
# skipped by the searches themselves.
_PDF_SEGMENT_HEADER_RE = re.compile(
    rb"(?<![0-9])(" + _PDF_BULK_DIGITS + rb")"
    + _PDF_SIMPLE_SEP_PLUS
    + rb"(" + _PDF_BULK_DIGITS + rb")"
    + _PDF_SIMPLE_SEP_PLUS
    + rb"obj(?![A-Za-z0-9])" + _PDF_SIMPLE_SEP_STAR
    + rb"<<")
_PDF_SEGMENT_STRUCT_RE = re.compile(
    rb"(?:<<)++|(?:>>)++|\(++|\)++|<|>|\\[()\\]|%")
# Audit32 data-M3: obj tokens for the segment proof's
# accounting fast path (see _pdf_segment_proof).
_PDF_OBJ_TOKEN_RE = re.compile(rb"obj(?![A-Za-z0-9])")


def _pdf_next_ref_fragment(sep_plus: bytes) -> bytes:
    return (_PDF_BULK_DIGITS + sep_plus + _PDF_BULK_DIGITS
            + sep_plus + rb"R(?![A-Za-z0-9])")


def _pdf_next_array_fragment(sep_star: bytes,
                             sep_plus: bytes,
                             capture: bool = False) -> bytes:
    """A /Next array of plain references (Audit29
    data-M1): any count, empty included, separators only
    between references. Captured whole, brackets
    included, so an empty array is distinguishable from
    no /Next in findall rows and every reference inside
    -- comment text included, exactly as _pdf_next_refs
    collects them -- is recovered by _PDF_REF_RE."""
    ref = _pdf_next_ref_fragment(sep_plus)
    array = (rb"\[" + sep_star + rb"(?:" + ref
             + rb"(?:" + sep_plus + ref + rb")*+)?"
             + sep_star + rb"\]")
    return rb"(" + array + rb")" if capture else array


# Audit26 data-M3: count-proof patterns for deferring
# simple-dict edge extraction (see _pdf_window_openaction).
# A /Next name count equal to the well-formed /Next count
# proves every /Next in the prefix is a single reference
# or a plain-reference array (each well-formed match
# contains exactly one /Next name, matches do not
# overlap, and a malformed /Next anywhere breaks the
# equality); the URI-action count bounds the distinct
# URI objects a deferred batch can contain.
_PDF_NEXT_WELLFORMED_RES = {
    sep_is_sep: re.compile(
        rb"/Next(?![A-Za-z0-9])"
        + (sep_star := _PDF_SEP_STAR if sep_is_sep
           else rb"[ \x00\t\n\r\f\v]*")
        + rb"(?:"
        + _pdf_next_ref_fragment(
            sep_plus := _PDF_SEP_PLUS if sep_is_sep
            else rb"[ \x00\t\n\r\f\v]+")
        + rb"|" + _pdf_next_array_fragment(
            sep_star, sep_plus) + rb")")
    for sep_is_sep in (False, True)}
_PDF_URI_ACTION_COUNT_RES = {
    sep_is_sep: re.compile(
        rb"/S" + (_PDF_SEP_STAR if sep_is_sep
                  else rb"[ \x00\t\n\r\f\v]*")
        + rb"/(?:URI|Named)(?![A-Za-z0-9])")
    for sep_is_sep in (False, True)}


# Necessary condition for a string object: obj followed by
# a literal/hex string opener (not a dict). Gates the
# candidate walk in _pdf_window_uri_schemes, which dense
# dict windows otherwise pay per object in C regex steps
# for no possible match (Audit25 data-M1).
_PDF_STRING_OBJ_POSSIBLE_RE = re.compile(
    rb"obj(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(?:\(|<(?![<]))")
# Audit32 data-M3: a flat dict body carrying plain
# comments, bounded like the flat body (atoms of at
# most 64 bytes, at most 255 of them, so the body
# stays inside the span cap): the dense OpenAction
# dict with a % comment bulk-judges instead of paying
# the per-dict exact span walk. The judged lookahead
# scan crosses a comment atomically -- the comment
# atom carries no <()#/, so no marker spells inside
# it and the scan sees a /Next or /S/URI after it
# exactly as the exact raw span judges do; a second
# or malformed /Next there still refuses the bulk
# match.
_PDF_JUDGED_COMMENT_BODY = (
    rb"(?:[^<>()#%]{1,64}+|%[^<()#/\r\n]{0,61}"
    rb"(?:\r\n|[\r\n])){0,255}+")
_PDF_JUDGED_SCAN = (
    rb"(?:[^<>()#%]|%[^<()#/\r\n]*(?:\r\n|[\r\n]))*?")


def _pdf_simple_judged_re(sep_star: bytes, sep_plus: bytes,
                          want_next: bool, want_uri: bool,
                          head: bytes = _PDF_SIMPLE_HEAD,
                          capture_body: bool = False):
    """Simple dicts whose URI//Next outcomes are fully
    captured (Audit25 data-M1): at most one /Next, in
    single-reference or plain-reference-array form
    (captured as number, generation, array text), and
    the URI/Named action flag. Dicts with a second or
    malformed /Next do not match and take the fallback
    walk, so a match count equal to the header count
    proves the bulk pass judged every object."""
    pattern = head
    if want_next:
        pattern += (
            rb"(?!" + _PDF_JUDGED_SCAN
            + rb"/Next(?![A-Za-z0-9])"
            + _PDF_JUDGED_SCAN
            + rb"/Next(?![A-Za-z0-9]))"
            rb"(?!" + _PDF_JUDGED_SCAN
            + rb"/Next(?![A-Za-z0-9])(?!"
            + sep_star + rb"(?:"
            + _pdf_next_ref_fragment(sep_plus)
            + rb"|" + _pdf_next_array_fragment(
                sep_star, sep_plus) + rb")))")
    if want_uri:
        pattern += (
            rb"(?=(" + _PDF_JUDGED_SCAN + rb"/S" + sep_star
            + rb"/(?:URI|Named)(?![A-Za-z0-9])))?")
    if want_next:
        pattern += (
            rb"(?=" + _PDF_JUDGED_SCAN
            + rb"/Next(?![A-Za-z0-9])" + sep_star
            + rb"(?:(" + _PDF_BULK_DIGITS + rb")" + sep_plus + rb"(" + _PDF_BULK_DIGITS + rb")"
            + sep_plus + rb"R(?![A-Za-z0-9])|"
            + _pdf_next_array_fragment(
                sep_star, sep_plus, capture=True)
            + rb"))?")
    if not want_next and not want_uri:
        body = _PDF_SIMPLE_BODY
    elif capture_body:
        # OpenAction bulk dicts: the comment-atom body
        # joins the flat body, and the caller bounds
        # the captured body length, so an overlong
        # dict (nested/string/comment atoms past the
        # span cap) takes the exact walk's capped
        # refusal instead of bulk-accepting.
        body = (rb"(?:[^<>()#%]{0,16380}+|"
                + _PDF_JUDGED_COMMENT_BODY + rb")")
    else:
        body = rb"[^<>()#%]{0,16380}+"
    if capture_body:
        body = rb"(" + body + rb")"
    return re.compile(pattern + body + rb">>")


# Audit25 data-M1: bulk /OpenAction values -- dense
# direct dicts paid the same per-dict span walk as object
# dicts, dense references a Python match loop each. The
# count proof in _pdf_window_openaction (bulk matches
# equal every /OpenAction occurrence) keeps any other
# shape on the original walk.
_PDF_OPENACTION_BULK_REF_RE = re.compile(
    rb"/OpenAction(?![A-Za-z0-9])"
    + _PDF_SIMPLE_SEP_TOKEN + rb"{0,16}+"
    + rb"(" + _PDF_BULK_DIGITS + rb")" + _PDF_SIMPLE_SEP_TOKEN + rb"{1,4}+"
    + rb"(" + _PDF_BULK_DIGITS + rb")" + _PDF_SIMPLE_SEP_TOKEN + rb"{1,4}+"
    + rb"R(?![A-Za-z0-9])")
_PDF_OPENACTION_BULK_DICT_RES = {
    (sep_is_sep, want_next, want_uri):
    _pdf_simple_judged_re(
        _PDF_SEP_STAR if sep_is_sep else rb"[ \x00\t\n\r\f\v]*",
        _PDF_SEP_PLUS if sep_is_sep else rb"[ \x00\t\n\r\f\v]+",
        want_next, want_uri,
        head=rb"/OpenAction(?![A-Za-z0-9])"
             + _PDF_SIMPLE_SEP_TOKEN + rb"{0,16}+<<",
        capture_body=True)
    for sep_is_sep in (False, True)
    for want_next in (False, True)
    for want_uri in (False, True)}
_PDF_SIMPLE_JUDGED_RES = {
    (sep_is_sep, want_next, want_uri):
    _pdf_simple_judged_re(
        _PDF_SEP_STAR if sep_is_sep else rb"[ \x00\t\n\r\f\v]*",
        _PDF_SEP_PLUS if sep_is_sep else rb"[ \x00\t\n\r\f\v]+",
        want_next, want_uri)
    for sep_is_sep in (False, True)
    for want_next in (False, True)
    for want_uri in (False, True)}
# Audit24 data-L2: click-only /URI link actions stay allowed,
# but their target scheme was never judged -- javascript:,
# vbscript:, data:text/html and file: targets (literal and
# hex-string spellings) stored, inconsistent with the docx
# HYPERLINK and text/markdown scheme refusals. Every /URI
# value is now judged: literal string (escapes decoded),
# hex string, hex-escaped /URI name, and an indirect
# reference to a string object (collected across windows by
# _PdfActionGraph, like the OpenAction graph). Only the
# scheme prefix is parsed: controls/whitespace a reader
# strips are skipped (capped at _PDF_GAP_CAP, past which the
# shape refuses fail-closed like the OpenAction gap rule,
# so a padded scheme cannot split across scan chunks), and
# parsing stops as soon as the prefix can no longer spell a
# dangerous scheme -- a long https URL costs a few bytes.
# A UTF-16BE/LE BOM string is judged by its ASCII chars.
# Audit25 data-L3: handler schemes judge here too, so a
# click-only /URI(ms-word:...) refuses like the txt/docx
# twin.
# Audit33 data-L1: a /URI target is a navigation target,
# so every active-document MIME judges here, svg
# included. The longest target (data:application/
# xhtml+xml, 28 chars) widens the safe-string decision
# span below from 20 to 32 chars.
_PDF_URI_SCHEME_TARGETS = (
    "javascript:", "vbscript:") + tuple(
    "data:" + mime for mime in _ACTIVE_DOC_MIMES) + tuple(
    word + ":" for word in _HANDLER_SCHEMES)
_PDF_CONTROL_RUN_RE = re.compile(rb"[\x00-\x20\x7f]+")
_PDF_DIGITS_RE = re.compile(rb"\d+")
# Provably-safe string shapes, judged in C so a link-dense
# PDF (thousands of https annotations / string objects)
# does not pay a Python parse per unit -- the Audit23/24
# dense-shape CPU class. A literal string is safe-shaped
# when its raw prefix, after reader-stripped padding, does
# not spell a dangerous scheme and no escape or NUL sits
# within the scheme-decision span (padding + 32 chars: an
# escape-spelled or UTF-16 scheme is a candidate for the
# Python judge below, never safe-shaped). A hex string is
# safe-shaped in its ordinary contiguous form when its
# decoded prefix, after control-pair padding, spells no
# dangerous scheme and carries no BOM. Anything else --
# dangerous, escape/BOM-spelled, whitespace-split hex,
# nested parens, truncated -- is a candidate and takes the
# exact Python judge at the same verdicts.
# Audit29 data-M1: the safe literal's tail admits
# balanced nested parens (three levels) -- the scheme
# judgement is the two prefix lookaheads, which a nested
# paren later in the string cannot change, so a dense
# /URI (https://... (note)) annotation no longer pays
# the candidate walk per unit. Merge v99 (Task 613): the
# second lookahead also refuses a control/whitespace
# inside the scheme-decision span -- a tab-split scheme
# (java<TAB>script:) was only caught before because the
# old tail could not cross the nested paren in
# alert(1); with the nested tail it safe-shaped past
# the judge. A control that early makes it a candidate
# for the exact judge instead (verdicts unchanged for
# ordinary URLs, which carry no control that early).
# Audit31 data-M1: paren depth five re-armed the
# candidate walk (zip4 x 20,000 /URI objects, https
# depth-5 4.320/4.168 s store/extract against 0.824/
# 1.085 s plain on this tree). Widening the tail depth
# would only move the cliff, and the tail proves
# nothing the lookaheads do not: the exact judge
# decides on the scheme prefix alone (every target is
# at most 28 chars, inside the 32-char decision span
# the second lookahead keeps free of controls and
# escapes, BOM/NUL spellings included), returning
# False as soon as the prefix diverges or the string
# closes first. The safe literal is therefore the
# opener plus the two lookaheads, span-bounded at any
# paren depth; a later /URI spelled inside the string
# is still a candidate key of its own, exactly as the
# flat scan judged it before.
# Audit38 data-L3: trie-factored over the grown handler
# set, as _JS_SCHEME; the prefix set keeps the exact
# judge's per-character decision O(1).
_PDF_URI_SCHEME_PREFIXES = frozenset(
    target[:index]
    for target in _PDF_URI_SCHEME_TARGETS
    for index in range(1, len(target) + 1))
_PDF_SAFE_LITERAL = (
    rb"\((?![\x00-\x20\x7f]*"
    # Audit33 data-L1: re.escape -- the "+" in
    # image/svg+xml is a literal, not a quantifier.
    + _trie_pattern(
        _PDF_URI_SCHEME_TARGETS,
        lambda char, depth: re.escape(char.encode()), b"")
    + rb")"
    rb"(?![\x00-\x20\x7f]*[^()\\\x00]{0,32}"
    rb"[\x00-\x20\x7f\\])")
# Audit30 data-L1 (Task 627): the hex control pair is
# every C0 pair (00-1f, spelled [01][0-9a-f]) plus space
# (20) and DEL (7f) -- the exact judge's strip set
# (bytes <= 0x20 / 0x7f) and the literal shape's set.
# The old 00|09|0a|0c|0d|20|7f subset let hex strings
# split by e.g. 0x01/0x08/0x0b/0x0e/0x1f safe-shape past
# the judge while their literal twins refused.
# Audit31 data-M1: whitespace between hex pairs (or
# nibbles) is skipped by the exact judge, so the
# whitespace-split https spelling is safe-shaped too
# (2.015/2.009 s against 1.109/1.467 s contiguous
# before): both lookaheads allow whitespace between
# every nibble, so a whitespace-split dangerous
# scheme, BOM or early control pair is still a
# candidate, and the tail admits only hex digits and
# whitespace to the closing > (any other byte before
# the decision is the exact judge's malformed case).
# Hex-string whitespace between nibbles, NUL included
# (Audit32 data-M2: bytes \s has no NUL, so a
# NUL-split dangerous scheme would safe-shape past
# lookaheads spelled with it once the tail admits NUL).
_PDF_HEX_WS = rb"[ \x00\t\n\r\f\v]*"


def _pdf_hex_ws(hex_text: bytes) -> bytes:
    return _PDF_HEX_WS.join(
        bytes([byte]) for byte in hex_text)


def _pdf_hex_scheme(target: str) -> bytes:
    """Hex spelling of one scheme target, either letter
    case per byte (Audit32 data-M1): the lookahead used
    to search only the lowercase bytes' hex (javascript:
    -> 6a61...), and re.IGNORECASE folds hex digits, not
    decoded bytes -- an uppercase letter is a different
    byte (J is 4a, not 6a), so Javascript:/JAVASCRIPT:/
    DATA:TEXT/HTML/FILE:/MS-WORD: hex spellings
    safe-shaped past the judge while their lowercase-hex
    and uppercase-literal twins refused. Each letter
    byte now alternates its two hex spellings, whitespace
    (NUL included) between every nibble as before."""
    return _PDF_HEX_WS.join(
        _pdf_hex_char(char) for char in target)


def _pdf_hex_char(char: str, depth: int = 0) -> bytes:
    spellings = {char}
    if char.isalpha():
        spellings.add(char.upper())
    return rb"(?:" + b"|".join(
        _pdf_hex_ws(spelling.encode().hex().encode())
        for spelling in sorted(spellings)) + rb")"


_PDF_HEX_CONTROL_PAIR = (
    rb"(?:[01]" + _PDF_HEX_WS + rb"[0-9a-f]|2"
    + _PDF_HEX_WS + rb"0|7" + _PDF_HEX_WS + rb"f)")
_PDF_SAFE_HEX = (
    rb"<[ \x00\t\n\r\f\v]*+(?!(?:"
    + _PDF_HEX_WS
    + _PDF_HEX_CONTROL_PAIR + rb")*+" + _PDF_HEX_WS
    + rb"(?:"
    + _trie_pattern(_PDF_URI_SCHEME_TARGETS,
                    _pdf_hex_char, _PDF_HEX_WS)
    + rb"|" + _pdf_hex_ws(b"feff")
    + rb"|" + _pdf_hex_ws(b"fffe") + rb"))"
    # Merge v99 (Task 613): a control pair inside the
    # scheme-decision span (tab-split scheme, hex
    # spelling) is a candidate, never safe-shaped.
    rb"(?!(?:" + _PDF_HEX_WS + _PDF_HEX_CONTROL_PAIR
    + rb")*+"
    rb"(?:" + _PDF_HEX_WS + rb"[0-9A-Fa-f]"
    + _PDF_HEX_WS + rb"[0-9A-Fa-f]){0,32}"
    + _PDF_HEX_WS + _PDF_HEX_CONTROL_PAIR + rb")"
    rb"[0-9A-Fa-f \x00\t\n\r\f\v]*+>")
_PDF_SAFE_STRING = rb"(?:%s|%s)" % (_PDF_SAFE_LITERAL,
                                    _PDF_SAFE_HEX)
_PDF_URI_REF_TAIL = (
    rb"\d{1,128}" + _PDF_SEP_PLUS + rb"\d{1,128}"
    + _PDF_SEP_STAR + rb"R(?![A-Za-z0-9])")
_PDF_URI_CANDIDATE_RE = re.compile(
    rb"/URI(?![A-Za-z0-9])(?!" + _PDF_SEP_STAR
    + rb"(?:%s|%s))" % (_PDF_SAFE_STRING, _PDF_URI_REF_TAIL),
    re.IGNORECASE)
_PDF_URI_CANDIDATE_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"URI") + _PDF_NOT_ALNUM
    + rb"(?!" + _PDF_SEP_STAR
    + rb"(?:%s|%s))" % (_PDF_SAFE_STRING, _PDF_URI_REF_TAIL),
    re.IGNORECASE)
_PDF_URI_REF_RE = re.compile(
    rb"/URI(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"(\d{1,128})" + _PDF_SEP_PLUS + rb"(\d{1,128})"
    + _PDF_SEP_STAR + rb"R(?![A-Za-z0-9])")
_PDF_URI_REF_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"URI") + _PDF_NOT_ALNUM
    + _PDF_WS + rb"(\d{1,128})" + _PDF_SEP_PLUS + rb"(\d{1,128})"
    + _PDF_SEP_STAR + rb"R(?![A-Za-z0-9])")
_PDF_STRING_OBJ_CANDIDATE_RE = re.compile(
    rb"(?:^|[^\d])(\d{1,128})" + _PDF_SEP_PLUS + rb"(\d{1,128})"
    + _PDF_SEP_PLUS + rb"obj(?![A-Za-z0-9])(?!"
    + _PDF_SEP_STAR + rb"(?:<<|%s))" % _PDF_SAFE_STRING
    + _PDF_SEP_STAR + rb"[(<]",
    re.IGNORECASE)
# A string object whose value is still unseen past an
# over-cap separator gap at the window end: the obj header
# would fall out of the scan tail before the string
# arrives, so the object is marked dangerous fail-closed
# (it only refuses if a /URI actually references it).
_PDF_STRING_OBJ_UNSEEN_RE = re.compile(
    rb"(?:^|[^\d])(\d{1,128})" + _PDF_SEP_PLUS + rb"(\d{1,128})"
    + _PDF_SEP_PLUS + rb"obj(?![A-Za-z0-9])"
    + _PDF_SEP_STAR + rb"\Z")


def _pdf_skip_sep(window: bytes, pos: int):
    """(end, over_cap) for the separator run at ``pos``."""
    end = _PDF_SEP_RUN_RE.match(window, pos).end()
    return end, end - pos > _PDF_GAP_CAP


def _pdf_string_scheme_dangerous(window: bytes, pos: int):
    """True/False/None for the PDF string at ``pos`` (``(``
    literal or ``<`` hex): True when its scheme prefix is
    javascript:/vbscript:/data:text/html/file: after the
    control/whitespace stripping readers do, False when the
    prefix provably diverges or the string closes first,
    None when the window ends undecided (the scan tail
    re-judges it; the padding cap keeps the undecided span
    inside the tail)."""
    cleaned = ""
    padding = 0
    bom = None  # None undecided, "" none, "be"/"le" UTF-16
    first: list = []
    pending = None

    def feed_clean(byte: int):
        nonlocal cleaned, padding
        if byte <= 0x20 or byte == 0x7F:
            padding += 1
            return True if padding > _PDF_GAP_CAP else None
        cleaned += chr(byte).lower()
        if _active_url_scheme(cleaned) \
                or cleaned.startswith("file:"):
            return True
        if cleaned in _PDF_URI_SCHEME_PREFIXES:
            return None
        return False

    def feed(byte: int):
        nonlocal bom, pending
        if bom is None:
            first.append(byte)
            if len(first) < 2:
                return None
            if first == [0xFE, 0xFF]:
                bom = "be"
                return None
            if first == [0xFF, 0xFE]:
                bom = "le"
                return None
            bom = ""
            for held in first:
                result = feed_clean(held)
                if result is not None:
                    return result
            return None
        if bom:
            if pending is None:
                pending = byte
                return None
            pair, pending = (pending, byte), None
            char_byte = pair[1] if bom == "be" else pair[0]
            other = pair[0] if bom == "be" else pair[1]
            if other != 0:
                return False  # non-ASCII char: no ASCII scheme
            return feed_clean(char_byte)
        return feed_clean(byte)

    size = len(window)
    if window[pos] == 0x28:  # ( literal string
        pos += 1
        while pos < size:
            byte = window[pos]
            if byte == 0x29:  # ) closes before a scheme forms
                return False
            if (byte <= 0x20 or byte == 0x7F) and not (
                    bom in ("be", "le") or (bom is None and first
                                            and first[0] in (
                                                0xFE, 0xFF))):
                # Control/whitespace padding, skipped in C.
                # Inside a UTF-16 string the same bytes are
                # pair halves, so they feed instead.
                run = _PDF_CONTROL_RUN_RE.match(window, pos)
                padding += run.end() - pos
                if padding > _PDF_GAP_CAP:
                    return True
                pos = run.end()
                continue
            if byte == 0x5C:  # backslash escape
                pos += 1
                if pos >= size:
                    return None
                esc = window[pos]
                if esc in b"nrtbf":
                    result = feed({0x6E: 10, 0x72: 13, 0x74: 9,
                                   0x62: 8, 0x66: 12}[esc])
                    if result is not None:
                        return result
                    pos += 1
                    continue
                if esc in b"\r\n":  # line continuation
                    pos += 1
                    if esc == 0x0D and pos < size \
                            and window[pos] == 0x0A:
                        pos += 1
                    padding += 1
                    if padding > _PDF_GAP_CAP:
                        return True
                    continue
                if 0x30 <= esc <= 0x37:  # octal, up to 3 digits
                    value = 0
                    for _digit in range(3):
                        if pos < size \
                                and 0x30 <= window[pos] <= 0x37:
                            value = value * 8 + window[pos] - 0x30
                            pos += 1
                        else:
                            break
                    result = feed(value & 0xFF)
                else:  # \(, \), \\ and any other escaped byte
                    result = feed(esc)
                    pos += 1
                if result is not None:
                    return result
                continue
            result = feed(byte)
            if result is not None:
                return result
            pos += 1
        return None
    # < hex string (caller excluded the << dict opener)
    pos += 1
    nibble = None
    while pos < size:
        byte = window[pos]
        if byte == 0x3E:  # > closes; odd nibble pads with 0
            if nibble is not None:
                result = feed(nibble << 4)
                if result is not None:
                    return result
            return False
        if byte <= 0x20 or byte == 0x7F:
            run = _PDF_CONTROL_RUN_RE.match(window, pos)
            padding += run.end() - pos
            if padding > _PDF_GAP_CAP:
                return True
            pos = run.end()
            continue
        if 0x30 <= byte <= 0x39:
            digit = byte - 0x30
        elif 0x41 <= byte <= 0x46:
            digit = byte - 0x37
        elif 0x61 <= byte <= 0x66:
            digit = byte - 0x57
        else:
            # A non-hex byte while the prefix can still spell
            # a dangerous scheme: malformed, fail closed.
            return True
        pos += 1
        if nibble is None:
            nibble = digit
            continue
        result = feed(nibble * 16 + digit)
        nibble = None
        if result is not None:
            return result
    return None


def _pdf_uri_key_target(window: bytes, pos: int):
    """(hit, ref) for the /URI value at ``pos``: hit for a
    dangerous-scheme string (or an over-cap separator gap,
    fail-closed), ref for an indirect string-object target
    the graph must meet, neither for anything else."""
    pos, over_cap = _pdf_skip_sep(window, pos)
    if over_cap:
        return True, None
    if pos >= len(window):
        return False, None
    byte = window[pos]
    if byte == 0x28 or (byte == 0x3C
                        and window[pos:pos + 2] != b"<<"):
        return _pdf_string_scheme_dangerous(
            window, pos) is True, None
    if not 0x30 <= byte <= 0x39:
        return False, None
    numbers = []
    for _part in range(2):
        match = _PDF_DIGITS_RE.match(window, pos)
        if match is None or match.end() - pos > 10:
            return False, None
        numbers.append(int(match.group()))
        pos, over_cap = _pdf_skip_sep(window, match.end())
        if over_cap:
            return True, None
    if pos < len(window) and window[pos] == 0x52 \
            and not window[pos + 1:pos + 2].isalnum():
        return False, (numbers[0], numbers[1])
    return False, None


def _pdf_window_uri_schemes(window: bytes):
    """(hit, uri_refs, dangerous_string_objects) for one
    scan window (Audit24 data-L2). String objects are
    collected whether or not a /URI reference has been seen
    yet -- the reference may sit in a later window -- and
    only refuse when a /URI value actually references them,
    so a page-text string spelling a scheme stays allowed."""
    uri_refs: set = set()
    dangerous: set = set()
    # Indirect references collect in C (findall + set dedupe
    # before int conversion, so a repeated reference costs
    # no per-match Python); safe-shaped direct values skip
    # in the candidate regexes' lookaheads. Only candidate
    # keys -- dangerous or ambiguous values -- take the
    # Python judge.
    patterns = []
    if b"/URI" in window:
        uri_refs |= {(int(num), int(gen)) for num, gen
                     in set(_PDF_URI_REF_RE.findall(window))}
        patterns.append(_PDF_URI_CANDIDATE_RE)
    if b"#" in window and _PDF_ESCAPED_MARKER_PRESENT_RE \
            .search(window):
        uri_refs |= {(int(num), int(gen)) for num, gen
                     in set(_PDF_URI_REF_ESCAPED_RE
                            .findall(window))}
        patterns.append(_PDF_URI_CANDIDATE_ESCAPED_RE)
    if len(patterns) == 1:
        matches = patterns[0].finditer(window)
    else:
        deduped: dict = {}
        for pattern in patterns:
            for match in pattern.finditer(window):
                deduped.setdefault(match.start(), match)
        matches = deduped.values()
    for match in matches:
        hit, ref = _pdf_uri_key_target(window, match.end())
        if hit:
            return True, uri_refs, dangerous
        if ref is not None:
            uri_refs.add(ref)
    # Audit25 data-M1: a string object needs obj followed
    # by a string opener; dense dict windows (obj<< ...)
    # fail that necessary condition in one C search
    # instead of paying the candidate walk per object.
    if b"obj" in window and (b"(" in window or b"<" in window) \
            and _PDF_STRING_OBJ_POSSIBLE_RE.search(window):
        for match in _PDF_STRING_OBJ_CANDIDATE_RE.finditer(window):
            pos = match.end() - 1  # the string opener
            if window[pos] == 0x3C \
                    and window[pos:pos + 2] == b"<<":
                continue  # dict object, not a string object
            if _pdf_string_scheme_dangerous(window, pos) is True:
                dangerous.add((int(match.group(1)),
                               int(match.group(2))))
    if b"obj" in window and len(window) > _PDF_GAP_CAP:
        # Cheap trailing-gap detection (C rstrip / last-line
        # check) before the unseen-object search, so dense
        # ordinary windows never pay for it.
        trailing_ws = len(window) - len(
            window.rstrip(b" \x00\t\n\r\f\v"))
        end = len(window.rstrip(b"\r\n"))
        line = window[window.rfind(b"\n", 0, end) + 1:end]
        if trailing_ws > _PDF_GAP_CAP or (
                b"%" in line
                and len(line) - line.find(b"%") > _PDF_GAP_CAP):
            unseen = _PDF_STRING_OBJ_UNSEEN_RE.search(window)
            if unseen is not None:
                dangerous.add((int(unseen.group(1)),
                               int(unseen.group(2))))
    return False, uri_refs, dangerous


def _pdf_dict_span(window: bytes, start: int):
    """(span, capped) for the << ... >> dict at ``start`` (which
    points at "<<"), balanced and string-aware, capped at
    _PDF_DICT_SPAN_CAP. ``capped`` is True when the dict did not
    close within the cap and more window data follows -- the
    caller fails closed for OpenAction-reachable dicts instead
    of judging a prefix (Audit14 data-L1). A dict truncated by
    the window end is not capped: the scan tail re-judges it in
    the next window."""
    # Fuzz round 18 (Task 432): absurd window/start crashed raw
    # (negative start indexed from the end).
    if not isinstance(window, (bytes, bytearray)) \
            or isinstance(start, bool) \
            or not isinstance(start, int) \
            or not (0 <= start <= len(window)):
        raise ValidationError("pdf dict span is invalid")
    window = bytes(window)
    limit = min(len(window), start + _PDF_DICT_SPAN_CAP)
    # Audit21 data-M1: flat-dict fast path. Most action dicts
    # are << /S /GoTo >> -- no nested dict, hex string, literal
    # string or stray > before the closing >> -- so the first
    # >> closes the span and three C substring scans over the
    # short body replace the per-byte Python walk. A body
    # carrying any of (<> takes the original walk unchanged,
    # as does a dict whose first >> sits past the span cap.
    if window[start:start + 2] == b"<<":
        end = window.find(b">>", start + 2, limit)
        if end >= 0:
            body = window[start + 2:end]
            # Audit31 data-M3: a % in the body may start
            # a comment whose >> is not the dict close
            # a reader sees; such a body takes the
            # comment-aware walk below.
            if b"(" not in body and b"<" not in body \
                    and b">" not in body \
                    and b"%" not in body:
                return window[start:end + 2], False
    depth = 0
    i = start
    while i < limit:
        byte = window[i]
        if byte == 0x25:  # % comment to end of line
            # Audit31 data-M3: structural bytes inside a
            # comment (>>, <<, parens) are not dict
            # structure; the reader resumes after the
            # line terminator, and so does this walk.
            # The span still returns the comment bytes,
            # so the flat span judges keep refusing a
            # dangerous spelling inside a comment
            # exactly as before (stricter, unchanged).
            nl = window.find(b"\n", i, limit)
            cr = window.find(b"\r", i, limit)
            ends = [e for e in (nl, cr) if e >= 0]
            if not ends:
                i = limit
                continue
            end = min(ends)
            i = end + 2 if window[end:end + 2] == b"\r\n" \
                else end + 1
            continue
        if byte == 0x28:  # ( literal string, nestable, \\ escapes
            nest = 1
            i += 1
            while i < limit and nest:
                if window[i] == 0x5C:
                    i += 1
                elif window[i] == 0x28:
                    nest += 1
                elif window[i] == 0x29:
                    nest -= 1
                i += 1
            continue
        if byte == 0x3C:  # <
            if window[i:i + 2] == b"<<":
                depth += 1
                i += 2
                continue
            end = window.find(b">", i, limit)  # <hex string>
            i = limit if end < 0 else end + 1
            continue
        if byte == 0x3E and window[i:i + 2] == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                return window[start:i], False
            continue
        i += 1
    return window[start:limit], limit < len(window)


def _pdf_span_has_uri_action(span: bytes) -> bool:
    """URI or Named action in an OpenAction-reachable span
    (Audit17 data-L6 added Named; name kept for callers)."""
    if not isinstance(span, (bytes, bytearray)):
        raise ValidationError("pdf span is invalid")
    span = bytes(span)
    # Audit21 data-M1: substring gates before the regexes. The
    # literal shapes spell /URI or /Named and every escaped
    # spelling carries a #; a plain /S /GoTo span -- the dense
    # OpenAction shape -- now costs three C scans of a short
    # span instead of two regex searches (four with a # in the
    # window's spans, where the escaped pair also ran).
    if b"/URI" in span and _PDF_URI_ACTION_RE.search(span):
        return True
    if b"/Named" in span and _PDF_NAMED_ACTION_RE.search(span):
        return True
    return b"#" in span and (
        _PDF_URI_ACTION_ESCAPED_RE.search(span) is not None
        or _PDF_NAMED_ACTION_ESCAPED_RE.search(span) is not None)


def _pdf_next_refs(span: bytes) -> set:
    """Indirect /Next targets in an action dict span, literal or
    hex-escaped name, single reference or array of any length
    the span holds (Audit14 data-L1: the old 1024-byte array cap
    hid a late reference). Inline dict actions in the array are
    judged by the span URI search, not here."""
    if not isinstance(span, (bytes, bytearray)):
        raise ValidationError("pdf span is invalid")
    span = bytes(span)
    refs = set()
    # Audit21 data-M1: no literal /Next and no # (every escaped
    # spelling carries one) means no /Next shape can match;
    # skip the regex scan every plain action dict paid.
    if b"/Next" not in span and b"#" not in span:
        return refs
    patterns = [_PDF_NEXT_RE]
    if b"#" in span:
        patterns.append(_PDF_NEXT_ESCAPED_RE)
    # Audit20 data-M2: array regions already scanned. A /Next
    # array nested inside a scanned region needs no second
    # walk -- the outer scan's reference collection already
    # covered every reference in the region -- and without
    # this, /Next [ /Next [ /Next [ ... soup rescanned to the
    # span end per match (quadratic inside one span).
    scanned_regions: list = []
    for pattern in patterns:
        for match in pattern.finditer(span):
            if match.group(1) is not None:
                refs.add((int(match.group(1)),
                          int(match.group(2))))
                continue
            if any(start <= match.start() < end
                   for start, end in scanned_regions):
                continue
            # Array value: scan to the matching ] (strings and
            # comments skipped, nested arrays counted), then
            # collect every reference inside it.
            depth = 1
            i = match.end()
            while i < len(span) and depth:
                byte = span[i]
                if byte == 0x25:  # % comment to end of line
                    nl = span.find(b"\n", i)
                    cr = span.find(b"\r", i)
                    ends = [e for e in (nl, cr) if e >= 0]
                    i = min(ends) if ends else len(span)
                    continue
                if byte == 0x28:  # ( literal string
                    nest = 1
                    i += 1
                    while i < len(span) and nest:
                        if span[i] == 0x5C:
                            i += 1
                        elif span[i] == 0x28:
                            nest += 1
                        elif span[i] == 0x29:
                            nest -= 1
                        i += 1
                    continue
                if byte == 0x5B:  # [
                    depth += 1
                elif byte == 0x5D:  # ]
                    depth -= 1
                i += 1
            scanned_regions.append((match.end(), i))
            for ref in _PDF_REF_RE.finditer(span, match.end(), i):
                refs.add((int(ref.group(1)), int(ref.group(2))))
    return refs


def _pdf_ws_obj_count(data: bytes) -> int:
    """Whitespace-obj occurrences in ``data`` (Audit31
    data-M1). Every exact object header spells a
    separator run before ``obj`` whose last byte is
    whitespace (a comment separator ends with its line
    terminator), so each header contributes exactly one
    whitespace-obj occurrence and no header contributes
    none; ordinary text spelling the substring ``obj``
    -- a title ``(object)``, a name ``/object``, a
    comment ``%object`` -- contributes none either.
    A proved header count equal to this count therefore
    proves no further header hides anywhere in the
    region, which the old substring count
    (``count(b"obj") - count(b"endobj")``) could not:
    one ``(object)`` title per object broke it and
    re-armed the exact per-object walk for the whole
    prefix (zip4 x 20,000 depth-7 /Next objects:
    6.876/6.212 s store/extract against 0.867/0.794 s
    without the title, on this tree). Six C substring
    counts keep the proof at memchr speed; a mismatch
    (a space-obj inside a string/comment, an
    unaccounted header) falls to the exact-header
    accounting in _pdf_segment_proof."""
    return sum(data.count(mark) for mark in (
        b" obj", b"\x00obj", b"\tobj", b"\nobj",
        b"\robj", b"\fobj", b"\vobj"))


def _pdf_segment_proof(prefix: bytes):
    """Span-bounded bulk proof for a prefix the simple
    grammar cannot match (Audit30 data-M1): arbitrary
    dict/paren nesting, hex strings and malformed /Next
    arrays, judged in one token pass instead of the
    per-object exact walk.

    Returns (proved, segments, remainder_start,
    extra_count) or None. ``proved`` is the prefix
    slice the proof covers, ``segments`` its (key,
    dict_start, span_end) object dicts, and
    ``remainder_start`` the offset in ``prefix`` where
    exact judging resumes (a truncated tail object, an
    overlong span -- the proved region ends at the
    last clean point before it, and the remainder is
    bounded so the exact walk over it stays cheap; a
    longer remainder fails the proof). ``extra_count``
    is how many recorded segments are not sequential
    object dicts (below), for the caller's deferred
    upper bounds.

    The token state machine mirrors _pdf_dict_span
    exactly: literal strings nest with backslash
    escapes, a single < opens a hex string to the next
    >, << and >> nest dicts, and a % outside a string
    comments out the rest of the line (Audit31
    data-M3: a >> inside a comment does not close the
    dict, so an OpenAction URI/Named/Next after the
    comment is inside the judged span). A header at
    depth zero outside any string/hex string/comment
    is a segment start, so each such segment's span is
    the exact walk's span for that object. A header
    anywhere else -- inside a string, hex string,
    comment or nested dict, where the exact walk
    still judges its dict -- is recorded as an extra
    segment judged by the exact span helpers, exactly
    the outcome the exact walk records for it; an
    extra span that is capped, crosses the proved
    region, or pushes the recorded span lengths past
    the proved region (the span-budget invariant:
    sequential spans sum to at most the proved
    region) fails the proof and the exact walk
    decides. Stray dicts/strings between objects are
    tracked for balance but assign no markers, exactly
    as the exact walk assigns none.

    Completeness is the whitespace-obj count
    (_pdf_ws_obj_count): accounted headers equal to
    it prove no further header hides in a string, hex
    string, comment or flat nested dict the token
    scan consumed whole. A mismatch takes the
    exact-header accounting pass: every exact header
    in the proved region is an accounted header, a
    no-outcome header (no dict after its separator
    gap, the exact walk records nothing for it), or
    an outcome header the segment-header tiers missed
    (a separator spelling past the tiers), recorded
    as an extra segment like the in-body headers; an
    oversized-gap outcome, which no segment can
    record, fails the proof.
    """
    segments: list = []
    segment_starts: list = []
    extra: list = []
    depth = 0
    nest = 0
    in_hex = False
    seg_key = None
    seg_dict_start = 0
    header_dict_at = -1
    clean = 0
    comment_until = -1
    stopped = False
    headers = _PDF_SEGMENT_HEADER_RE.finditer(prefix)
    header = next(headers, None)
    for match in _PDF_SEGMENT_STRUCT_RE.finditer(prefix):
        start = match.start()
        while header is not None and header.start() < start:
            if nest or in_hex or depth \
                    or header.start() < comment_until:
                # A header the exact walk judges but
                # which is no sequential object dict:
                # record it for exact span judging
                # below instead of truncating the proof
                # (Audit31 data-M1: a fake header in a
                # string re-armed the exact walk for
                # the whole prefix).
                extra.append((
                    (int(header.group(1)),
                     int(header.group(2))),
                    header.end() - 2, header.start()))
            else:
                seg_key = (int(header.group(1)),
                           int(header.group(2)))
                seg_dict_start = header.end() - 2
                header_dict_at = seg_dict_start
                segment_starts.append(header.start())
                depth = 1
            header = next(headers, None)
        if stopped:
            break
        if start < comment_until:
            continue  # structural bytes in a comment
        token = match.group()
        first = token[0]
        if nest:
            if first == 40:  # ( run
                nest += len(token)
            elif first == 41:  # ) run
                nest -= len(token)
                if nest <= 0:
                    nest = 0
                    if not depth:
                        clean = match.end()
            continue
        if in_hex:
            if first == 62:  # > ends the hex string
                in_hex = False
                pairs = (len(token) - 1) // 2
                if depth and pairs >= depth:
                    if seg_key is not None:
                        span_end = start + 1 + 2 * depth
                        if span_end - seg_dict_start \
                                > _PDF_DICT_SPAN_CAP:
                            stopped = True
                            break
                        segments.append(
                            (seg_key, seg_dict_start,
                             span_end))
                        seg_key = None
                    depth = 0
                    clean = match.end()
                elif depth:
                    depth -= pairs
                else:
                    clean = match.end()
            continue
        if first == 37:  # % comment to end of line
            nl = prefix.find(b"\n", start)
            cr = prefix.find(b"\r", start)
            ends = [e for e in (nl, cr) if e >= 0]
            comment_until = min(ends) if ends \
                else len(prefix)
            if not depth:
                clean = comment_until
        elif first == 40:  # ( run opens a string
            nest = len(token)
        elif first == 92:  # escape \(, \) or \\
            if token[1] == 40:
                # Outside a string the backslash is flat
                # text and the paren opens a string.
                nest = 1
            elif not depth:
                clean = match.end()
        elif first == 60:  # < or << run
            if len(token) == 1:
                in_hex = True
            else:
                pairs = len(token) // 2
                if start == header_dict_at:
                    # The header already counted its
                    # own dict opener.
                    pairs -= 1
                    header_dict_at = -1
                depth += pairs
        elif first == 62:  # > or >> run
            pairs = len(token) // 2
            if depth and pairs >= depth:
                if seg_key is not None:
                    span_end = start + 2 * depth
                    if span_end - seg_dict_start \
                            > _PDF_DICT_SPAN_CAP:
                        stopped = True
                        break
                    segments.append(
                        (seg_key, seg_dict_start, span_end))
                    seg_key = None
                depth = 0
                clean = match.end()
            elif depth:
                depth -= pairs
            else:
                clean = match.end()
        elif not depth:  # stray ) run between objects
            clean = match.end()
    while header is not None:
        # A header past the last structural token (its
        # dict opener inside a comment to end of prefix,
        # or past a stopped span): recorded/filtered
        # like the in-body headers below.
        extra.append((
            (int(header.group(1)), int(header.group(2))),
            header.end() - 2, header.start()))
        header = next(headers, None)
    if stopped or depth or nest or in_hex \
            or seg_key is not None:
        remainder = clean
    else:
        remainder = len(prefix)
    if len(segments) < 32 or not remainder \
            or len(prefix) - remainder > 32768:
        return None
    proved = prefix[:remainder]
    extra = [row for row in extra if row[2] < remainder]
    if len(segments) + len(extra) \
            != _pdf_ws_obj_count(proved) and not (
                # Audit32 data-M3: ordinary " obj" text
                # (an (an object) title, a % an object
                # comment) breaks the whitespace-obj
                # equality without hiding a header, and
                # the exact-header accounting walk then
                # re-scans every header in Python. Every
                # exact header spells an obj token, each
                # accounted header's token is a distinct
                # token occurrence, and no header token
                # coincides with an endobj token (the
                # separator before a header's obj ends in
                # whitespace, never the d of endobj), so
                # token count equal to accounted plus
                # endobj count proves no unaccounted
                # header hides anywhere -- in C counts.
                # Any other obj token in text breaks the
                # equality and the walk below decides.
                _PDF_OBJ_TOKEN_RE.subn(b"", proved)[1]
                == len(segments) + len(extra)
                + proved.count(b"endobj")):
        accounted = set(segment_starts)
        accounted.update(row[2] for row in extra)
        for match in _PDF_OBJ_RE.finditer(proved):
            if match.start(1) in accounted:
                continue
            pos = _PDF_SEP_RUN_RE.match(
                proved, match.end()).end()
            if proved[pos:pos + 2] == b"<<":
                if pos - match.end() > _PDF_GAP_CAP \
                        or len(match.group(1)) > 4300 \
                        or len(match.group(2)) > 4300:
                    return None  # oversized: exact walk
                extra.append((
                    (int(match.group(1)),
                     int(match.group(2))),
                    pos, match.start(1)))
                accounted.add(match.start(1))
            elif pos - match.end() > _PDF_GAP_CAP \
                    and pos >= len(proved):
                return None  # unseen value: exact walk
            # Otherwise the exact walk records nothing
            # for this header (no dict follows it).
    total_span = sum(end - start
                     for _key, start, end in segments)
    extra_count = 0
    for key, dict_start, _digit_start in extra:
        if dict_start >= remainder:
            return None
        # Flat extra dicts (the fake-header-in-a-title
        # shape, Audit32 data-M3) span inline: the
        # first >> closes a body with no string, nested
        # dict or comment marker, exactly the flat
        # fast path _pdf_dict_span takes, without the
        # per-extra call.
        span_end = None
        if prefix[dict_start:dict_start + 2] == b"<<":
            end = prefix.find(
                b">>", dict_start + 2,
                dict_start + _PDF_DICT_SPAN_CAP)
            if end >= 0:
                body = prefix[dict_start + 2:end]
                if b"(" not in body and b"<" not in body \
                        and b">" not in body \
                        and b"%" not in body:
                    span_end = end + 2
        if span_end is None:
            span, capped = _pdf_dict_span(
                prefix, dict_start)
            span_end = dict_start + len(span)
            if capped:
                return None
        if span_end > remainder:
            return None
        total_span += span_end - dict_start
        if total_span > remainder:
            return None
        segments.append((key, dict_start, span_end))
        extra_count += 1
    return proved, segments, remainder, extra_count


def _pdf_segment_outcomes(proved: bytes, segments):
    """{key: (is_uri, edges)} for segment-proof spans,
    judged by the exact span helpers (Audit30 data-M1):
    a malformed /Next array or escaped name in a span
    therefore contributes exactly the edges the exact
    walk would collect from it."""
    outcomes: dict = {}
    index: dict = {}
    for key, start, end in segments:
        span = proved[start:end]
        outcome = outcomes.get(span)
        if outcome is None:
            outcome = (
                _pdf_span_has_uri_action(span)
                if b"/URI" in span or b"/Named" in span
                or b"#" in span else False,
                frozenset(_pdf_next_refs(span))
                if b"/Next" in span or b"#" in span
                else frozenset())
            outcomes[span] = outcome
        previous = index.get(key)
        if previous is None:
            index[key] = outcome
        else:
            index[key] = (previous[0] or outcome[0],
                          previous[1] | outcome[1])
    return index


_PDF_OPENACTION_NAME_RE = re.compile(
    rb"/OpenAction(?![A-Za-z0-9])")
_PDF_OPENACTION_NAME_ESCAPED_RE = re.compile(
    _PDF_SLASH + _pdf_word_pattern(b"OpenAction")
    + _PDF_NOT_ALNUM)
# Audit21 data-M1: gate for the hex-escaped OpenAction patterns.
# They also match the plain literal spelling, so running them
# whenever a # sits anywhere in the window (a stray #x after
# every dict) doubled the per-dict work for no new matches:
# every escaped-pattern match the literal pattern misses has
# an escape in the slash, in a name letter, or in the
# whitespace before the value, and each of those shapes is
# spelled here. A false positive only runs the escaped scan
# as before; there is no false negative.
_PDF_OPENACTION_ESCAPED_PRESENT_RE = re.compile(
    rb"/[A-Za-z]*(?:#[0-9A-Fa-f]{2}[A-Za-z]*)+"
    rb"|#2[Ff][A-Za-z0-9#]*"
    rb"|/OpenAction(?![A-Za-z0-9])" + _PDF_SEP_STAR
    + rb"#(?:00|09|0[A-Da-d]|20)")


def _pdf_openaction_gap_hit(window: bytes) -> bool:
    """Audit14 data-L1: an /OpenAction value hidden behind a
    separator gap over _PDF_GAP_CAP (whitespace/comments), or a
    gap over the cap running to the window end with the value
    still unseen, is refused fail-closed -- otherwise padding
    the gap past the scan tail would split name from value
    across chunks. A page-destination array after a long gap
    stays allowed, as does any normal gap."""
    patterns = []
    if b"/OpenAction" in window:
        patterns.append(_PDF_OPENACTION_NAME_RE)
    if b"#" in window and _PDF_OPENACTION_ESCAPED_PRESENT_RE \
            .search(window):
        patterns.append(_PDF_OPENACTION_NAME_ESCAPED_RE)
    # Audit21 data-M1: the separator run is walked by hand
    # instead of a regex match per /OpenAction name (the dense
    # shape paid a match object plus three token iterations
    # for a one-space gap). Semantics are the _PDF_SEP_RUN_RE
    # ones exactly: whitespace bytes and %-comments to end of
    # line (CRLF counts as one terminator, a comment running
    # to the window end is consumed whole).
    size = len(window)
    for pattern in patterns:
        for match in pattern.finditer(window):
            i = match.end()
            start = match.start()
            for _token in range(3):
                gap_start = i
                while i < size:
                    byte = window[i]
                    if byte in b" \x00\t\n\r\f\v":
                        i += 1
                        continue
                    if byte == 0x25:  # % comment
                        nl = window.find(b"\n", i)
                        cr = window.find(b"\r", i)
                        ends = [e for e in (nl, cr) if e >= 0]
                        if not ends:
                            i = size
                            break
                        end = min(ends)
                        i = end + 2 if window[end:end + 2] \
                            == b"\r\n" else end + 1
                        continue
                    break
                gap_end = i
                if gap_end >= size:
                    if gap_end - gap_start > _PDF_GAP_CAP:
                        return True
                    break
                nxt = window[gap_end:gap_end + 2]
                if nxt == b"<<" or nxt[:1].isdigit():
                    if gap_end - start > _PDF_GAP_CAP + 64:
                        return True
                else:
                    break
                if nxt == b"<<":
                    break
                while i < size and 0x30 <= window[i] <= 0x39:
                    i += 1
    return False


def _pdf_window_openaction(window: bytes,
                           _materialize: bool = False):
    """(direct_hit, openaction_refs, uri_objects, next_edges,
    oversized_objects, deferred_batches) for one scan window
    (Audit13 data-L1, Audit14 data-L1 residual). Stream
    callers accumulate the collections across windows so an
    OpenAction in the catalog and its URI object many chunks
    later still meet. Oversized objects are indirect dicts
    that did not close within the span cap (or start after
    an over-cap separator gap); the graph refuses only when
    one is OpenAction-reachable.

    Audit26 data-M3: deferred_batches are simple-dict
    prefixes proved complete by count (see the bulk pass
    below) whose /Next edges / URI objects the graph has
    not materialised yet; ``_materialize`` is the graph's
    exact re-judgement of one such batch, where the bulk
    proof extracts eagerly instead of deferring again."""
    refs: set = set()
    uri_objects: set = set()
    next_edges: dict = {}
    oversized: set = set()
    deferred: list = []
    # Audit20 data-M2: dict-span work budget for this window.
    # Every object dict ran the balanced-span walk (up to the
    # 16 KiB cap) plus the URI//Next span scans, so unclosed
    # dict soup rescanned 16 KiB per object -- quadratic (800
    # objects in 24 KiB, 2.87 s; a 256 KiB chunk doubles it).
    # Legit object dicts are sequential and non-overlapping, so
    # their spans sum to at most the window; the budget allows
    # twice the window plus one capped span (overlap tail,
    # false obj headers in streams, one oversized dict) and
    # past it the window refuses fail-closed (direct hit)
    # instead of scanning without bound. Span bytes are charged
    # before the per-span URI//Next scans, bounding those too.
    span_budget = 2 * len(window) + _PDF_DICT_SPAN_CAP
    if _materialize:
        # The batch was already proved simple-dict complete
        # when deferred, so the exact walk's span work is
        # bounded by the batch length; the budget refusal
        # (a whole-window shape) must not re-fire on the
        # prefix alone.
        span_budget = 10 * len(window) + _PDF_DICT_SPAN_CAP
    span_work = 0

    # Audit21 data-M1: the gap check used to walk every
    # /OpenAction name before the main scan walked them again.
    # It is now deferred: when every literal /OpenAction in
    # the window matched the main pattern with a short match
    # (name + gap + value within the gap cap) and no escaped
    # spelling is present, no name can hide its value behind
    # an over-cap gap, so the gap walk is skipped entirely.
    # Any other shape runs it exactly as before -- on the
    # refusal paths too, so a gap hit still returns the empty
    # collections the original order returned. The dedupe
    # dict is likewise only needed when both the literal and
    # hex-escaped patterns run (same start can match both);
    # the ordinary literal-only window iterates the regex
    # matches directly, and the span charge is inlined
    # instead of a closure call per dict.
    patterns = []
    if b"/OpenAction" in window:
        patterns.append(_PDF_OPENACTION_RE)
    if b"#" in window and _PDF_OPENACTION_ESCAPED_PRESENT_RE \
            .search(window):
        patterns.append(_PDF_OPENACTION_ESCAPED_RE)
    literal_only = patterns == [_PDF_OPENACTION_RE]

    def hit():
        if _pdf_openaction_gap_hit(window):
            return True, set(), set(), {}, set(), []
        return (True, refs, uri_objects, next_edges,
                oversized, deferred)

    matched = 0
    long_match = False
    bulk_openaction = False
    if literal_only:
        oa_count = window.count(b"/OpenAction")
        ref_found = _PDF_OPENACTION_BULK_REF_RE.findall(window)
        want_next = b"/Next" in window
        want_uri = b"/URI" in window or b"amed" in window
        dict_found = _PDF_OPENACTION_BULK_DICT_RES[(
            b"%" in window, want_next, want_uri)] \
            .findall(window) if b"<<" in window else []
        # findall rows end with the captured dict body
        # (Audit32 data-M3): a body past the span cap
        # is the exact walk's capped refusal, never a
        # bulk accept, and the URI flag is the first
        # capture when wanted.
        uri_flagged = want_uri and any(
            found[0] for found in dict_found)
        bodies_ok = all(
            len(found[-1] if isinstance(found, tuple)
                else found) <= 16380
            for found in dict_found)
        if len(ref_found) + len(dict_found) == oa_count \
                and not uri_flagged and bodies_ok:
            # Every /OpenAction occurrence is a bulk
            # reference or fully-judged dict with a short
            # gap: no gap hit can hide, and no URI/Named
            # direct action is present (that shape takes
            # the original walk and its refusal order).
            refs |= {(int(num), int(gen))
                     for num, gen in set(ref_found)}
            if want_next:
                for found in set(dict_found):
                    rest = found[1:4] if want_uri \
                        else found[:3]
                    refs |= _pdf_captured_next_edges(rest)
            matched = oa_count
            bulk_openaction = True
    if bulk_openaction:
        matches = ()
    elif len(patterns) == 1:
        matches = patterns[0].finditer(window)
    else:
        deduped: dict = {}
        for pattern in patterns:
            for match in pattern.finditer(window):
                deduped.setdefault(match.start(), match)
        matches = deduped.values()
    for match in matches:
        matched += 1
        if match.end() - match.start() > _PDF_GAP_CAP + 64:
            long_match = True
        if match.group(1) == b"<<":
            start = match.start(1)
            # Flat benign dict inline: << /S /GoTo >> with no
            # nested/string markers and no URI/Named/Next/#
            # in the body is not capped, carries no action
            # and no /Next refs, so only its span charge is
            # owed. Anything else takes the original span
            # walk and judges below.
            end = window.find(b">>", start + 2,
                              start + _PDF_DICT_SPAN_CAP)
            if end >= 0:
                body = window[start + 2:end]
                if b"(" not in body and b"<" not in body \
                        and b">" not in body \
                        and b"/URI" not in body \
                        and b"/Named" not in body \
                        and b"/Next" not in body \
                        and b"#" not in body \
                        and b"%" not in body:
                    span_work += end + 2 - start
                    if span_work > span_budget:
                        return hit()
                    continue
            span, capped = _pdf_dict_span(window, start)
            span_work += len(span)
            if span_work > span_budget or capped \
                    or _pdf_span_has_uri_action(span):
                return hit()
            if b"/Next" in span or b"#" in span:
                refs |= _pdf_next_refs(span)
        else:
            refs.add((int(match.group(2)),
                      int(match.group(3))))
    # Object scan gate: a URI action (any escaped letter of URI),
    # a Named action (Audit17 data-L6; "amed" catches escaped
    # spellings like /N#61med, #4E/#6E the escaped first letter),
    # a /Next edge, or an /OpenAction in this window. The /Next
    # arm joins a chain whose URI object sits in another chunk.
    if b"obj" in window and (
            b"/URI" in window or b"/Next" in window
            or b"amed" in window
            or b"/OpenAction" in window
            or any(mark in window for mark in (
                b"#55", b"#75", b"#52", b"#72", b"#49", b"#69",
                b"#4E", b"#4e", b"#6E", b"#6e"))):
        # Audit25 data-M1: bulk simple-dict pass first.
        # A judged-simple match count equal to the
        # whitespace-obj header count proves every object
        # in the prefix was fully judged in bulk (the
        # pattern refuses a second/malformed /Next, and a
        # simple body holds no # escape for the URI/Named
        # flag to miss), so the prefix needs no per-object
        # walk. When a proof fails, simple
        # dicts are judged from their captured bodies
        # (outcome cached per distinct body, so a repeated
        # dict costs one span judgement) and the original
        # walk runs over the remaining objects only; the
        # whitespace-obj count (every header spells
        # whitespace+obj, comment terminators included)
        # proves that case complete when it equals the
        # simple-dict count.
        simple_starts = None
        scan_windows = [window]
        bulk_done = False
        # Split off a short suffix at a dict boundary: a
        # dict truncated by the window end (the chunk-
        # boundary shape) then sits in the suffix, judged
        # by the original walk below, while the prefix
        # bulk proof stays exact. A split through a dict
        # or a complex dict in the prefix breaks the
        # count proof and takes the fallback.
        split = len(window)
        if split > 32768:
            cut = window.rfind(b"endobj\n", 0, split - 512)
            if cut >= 0:
                split = cut + len(b"endobj\n")
            else:
                # Audit30 data-M1: objects separated by a
                # bare endobj (no newline) split at the
                # same boundary; a split through a dict
                # still breaks the proofs and falls back.
                cut = window.rfind(b"endobj", 0, split - 512)
                if cut >= 0:
                    split = cut + len(b"endobj")
                else:
                    cut = window.rfind(b"\n", 0, split - 512)
                    if cut >= 0:
                        split = cut + 1
        head_end = 0
        if len(window) > 32768:
            cut = window.find(b"endobj\n", 0, 24576)
            if cut >= 0:
                head_end = cut + len(b"endobj\n")
            else:
                cut = window.find(b"endobj", 0, 24576)
                if cut >= 0:
                    head_end = cut + len(b"endobj")
        prefix = window[head_end:split]
        want_next = b"/Next" in prefix
        want_uri = b"/URI" in prefix or b"amed" in prefix
        sep_is_sep = b"%" in prefix
        # Audit26 data-M3: the Audit25 bulk proof extracted
        # every judged dict into Python tuples and built
        # the edge dict eagerly, so distinct-object /Next
        # dicts (40,000 x "N 0 obj<</Next N+1 0 R>>endobj")
        # still validated at ~1.5 MB/s even though no
        # OpenAction ever reaches them -- a 1.43 MB zip of
        # eight such PDFs stored in ~5-7 s, extract re-paid.
        # The proof is now by count, in C: simple-dict
        # matches equal the whitespace-obj count (Audit31
        # data-M1, see _pdf_ws_obj_count -- every header
        # is a simple dict, no simple body hides a further
        # header, and an (object) title / /object name /
        # %object comment breaks nothing), and /Next
        # names equal well-formed
        # /Next references (every /Next is a single or
        # one-element-array reference). That proves the
        # prefix's edges/URI objects are exactly what the
        # judged extraction would produce, so extraction is
        # deferred to the graph, which materialises a batch
        # only when OpenAction refs and URI/oversized
        # targets actually coexist, or the graph cap needs
        # the exact count. A batch with a second /Next in
        # one dict passes the count proof but not the
        # judged pattern; materialisation detects the
        # judged-count shortfall and takes the exact walk
        # for that batch, preserving the original verdict.
        obj_count = _pdf_ws_obj_count(prefix)
        # Audit28/30 data-M1 body-length guard: a
        # string/hex/nested/stray body can pass the span
        # cap through its unbounded atoms, and an
        # overlong simple dict would be an oversized
        # object in the exact walk, so the proof owes
        # the length check exactly when a special atom
        # or an overlong flat run (a >>-separated
        # segment past the cap is the necessary
        # condition) could carry a body past it. The
        # guard is owed against the simple-match count
        # itself (Audit31 data-M1): a whitespace-obj
        # spelled inside a string/comment could inflate
        # obj_count and mask the nested-atom counts, so
        # the match count is taken first in C and the
        # finditer guard runs only when the count proof
        # could pass and a special atom is present; a
        # match no longer than the span cap cannot carry
        # an overlong body, so only longer matches pay
        # the body extraction.
        length_ok = True
        # Audit30 data-M1: when a sample of the prefix
        # mostly fails the simple grammar (deep nesting,
        # deep parens), the segment proof below judges
        # the whole prefix without first paying a full
        # grammar scan that only fails; a segment-proof
        # failure still falls through to coverage + the
        # exact walk, so the sample only orders proofs.
        segment_first = False
        if obj_count >= 32 and len(prefix) > 16384:
            sample_end = prefix.rfind(b"endobj", 0, 65536)
            if sample_end > 0:
                sample = prefix[:sample_end + 6]
                sample_obj = _pdf_ws_obj_count(sample)
                if sample_obj >= 32:
                    sample_simple = _PDF_SIMPLE_OBJ_RE \
                        .subn(b"", sample)[1]
                    segment_first = \
                        sample_simple * 2 < sample_obj
                    if segment_first and not _pdf_ws_obj_count(
                            _PDF_SIMPLE_OBJ_RE.sub(
                                b"", sample)):
                        # Audit32 data-M3: the sample's
                        # extra whitespace-obj spellings
                        # sit inside simple matches (an
                        # (an object) title, a fake
                        # header in a title), so the
                        # cover proof below judges the
                        # prefix; the segment proof is
                        # not first.
                        segment_first = False
        # Audit32 data-M3 cover proof: ordinary text
        # spelling " obj" inside a simple dict -- an
        # (an object) / (my object file) title, a
        # % an object comment, a fake header in a
        # title -- inflates the whitespace-obj count
        # past the simple-match count and re-armed the
        # segment proof plus exact-header accounting
        # for the whole prefix (zip4 x 20,000 depth-7
        # /Next objects: (an object) 9.797/11.301 s
        # store/extract against (object) 3.218/3.093 s
        # and a 0.7-1.1 s control; fake header x1
        # 9.626/9.286 s, x10 42.978/43.823 s). When
        # removing the simple matches leaves no
        # whitespace-obj occurrence behind, every such
        # occurrence -- hence every exact header, each
        # of which spells one -- sits inside a simple
        # match: the simple headers are judged as
        # before, and a header hidden in a body is
        # accounted by extra_ws below (the deferred
        # batch is never targeted-eligible, its graph
        # cap bound carries the extra keys, and
        # materialisation judges it exactly through
        # the index guard / segment proof).
        cover = False
        extra_ws = 0
        if segment_first:
            simple_count = -1
        else:
            simple_count = _PDF_SIMPLE_OBJ_RE.subn(
                b"", prefix)[1]
            if simple_count and simple_count != obj_count:
                cover = not _pdf_ws_obj_count(
                    _PDF_SIMPLE_OBJ_RE.sub(b"", prefix))
                if cover:
                    extra_ws = obj_count - simple_count
            if (simple_count == obj_count or cover) and (
                    b"(" in prefix or b")" in prefix
                    or prefix.count(b"<")
                    > 2 * simple_count
                    or prefix.count(b">")
                    > 2 * simple_count
                    or max(map(len, prefix.split(b">>")),
                           default=0) > 16380):
                for match in _PDF_SIMPLE_OBJ_RE \
                        .finditer(prefix):
                    if match.end() - match.start() \
                            > _PDF_DICT_SPAN_CAP \
                            and len(match.group(3)) \
                            > 16380:
                        length_ok = False
                        break
        if simple_count == obj_count or cover:
            next_upper = 0
            counts_ok = length_ok
            if want_next:
                next_upper = _PDF_NEXT_WELLFORMED_RES[
                    sep_is_sep].subn(b"", prefix)[1]
                # Substring count: a /NextFoo spelling
                # breaks the equality and takes the
                # fallback, never a weaker proof.
                counts_ok = counts_ok and \
                    next_upper == prefix.count(b"/Next")
            if counts_ok:
                uri_upper = _PDF_URI_ACTION_COUNT_RES[
                    sep_is_sep].subn(b"", prefix)[1] \
                    if want_uri else 0
                if b"#" in prefix:
                    # Audit28 data-M1: escaped /Next and
                    # URI/Named spellings join the deferred
                    # upper bounds (overcounting literal
                    # spellings is safe: the bounds only
                    # trigger materialisation/reachability,
                    # which then judge exactly). Without
                    # this a # body could hide the only URI
                    # object from the trigger.
                    escaped_next = _PDF_NEXT_ESCAPED_RE \
                        .subn(b"", prefix)[1]
                    escaped_uri = (
                        _PDF_URI_ACTION_ESCAPED_RE
                        .subn(b"", prefix)[1]
                        + _PDF_NAMED_ACTION_ESCAPED_RE
                        .subn(b"", prefix)[1])
                    if escaped_next:
                        want_next = True
                        next_upper += escaped_next
                    if escaped_uri:
                        want_uri = True
                        uri_upper += escaped_uri
                if _materialize:
                    judged = _PDF_SIMPLE_JUDGED_RES[(
                        sep_is_sep, want_next, want_uri)] \
                        .findall(prefix)
                    if len(judged) == simple_count:
                        for found in set(judged):
                            num, gen = found[0], found[1]
                            rest = found[2:]
                            if want_uri:
                                if rest[0]:
                                    uri_objects.add(
                                        (int(num), int(gen)))
                                rest = rest[1:]
                            if want_next:
                                edges = \
                                    _pdf_captured_next_edges(
                                        rest)
                                if edges:
                                    next_edges.setdefault(
                                        (int(num), int(gen)),
                                        set()).update(edges)
                        scan_windows = [
                            part for part in
                            (window[:head_end],
                             window[split:]) if part]
                        bulk_done = True
                    # Judged shortfall (second /Next): fall
                    # through to the coverage + exact walk.
                else:
                    if next_upper or uri_upper or extra_ws:
                        deferred.append([
                            prefix, simple_count, next_upper,
                            uri_upper, sep_is_sep, want_next,
                            want_uri, {}, None, None,
                            extra_ws])
                    scan_windows = [
                        part for part in
                        (window[:head_end],
                         window[split:]) if part]
                    bulk_done = True
        if not bulk_done and obj_count >= 32 \
                and len(prefix) > 16384:
            # Audit30 data-M1: segment proof for the
            # prefix the simple grammar/count proof
            # cannot judge (deep nesting, deep parens,
            # malformed /Next arrays). The deferred
            # upper bounds count every /Next and URI
            # action occurrence in the proved region --
            # an object with edges/a URI action carries
            # at least one occurrence, so the bounds
            # stay upper bounds for the graph cap and
            # materialisation trigger, and the segment
            # positions answer extraction exactly.
            segment_proof = _pdf_segment_proof(prefix)
            if segment_proof is not None:
                proved, segments, remainder, \
                    extra_count = segment_proof
                seg_want_next = b"/Next" in proved
                seg_want_uri = b"/URI" in proved \
                    or b"amed" in proved
                seg_sep_is_sep = b"%" in proved
                next_upper = proved.count(b"/Next") \
                    if seg_want_next else 0
                uri_upper = _PDF_URI_ACTION_COUNT_RES[
                    seg_sep_is_sep].subn(b"", proved)[1] \
                    if seg_want_uri else 0
                if b"#" in proved:
                    escaped_next = _PDF_NEXT_ESCAPED_RE \
                        .subn(b"", proved)[1]
                    escaped_uri = (
                        _PDF_URI_ACTION_ESCAPED_RE
                        .subn(b"", proved)[1]
                        + _PDF_NAMED_ACTION_ESCAPED_RE
                        .subn(b"", proved)[1])
                    if escaped_next:
                        seg_want_next = True
                        next_upper += escaped_next
                    if escaped_uri:
                        seg_want_uri = True
                        uri_upper += escaped_uri
                # Extra segments can share one /Next or
                # URI-action occurrence with another
                # segment, so each can add a graph key
                # past the occurrence count (Audit31
                # data-M1); with no occurrence at all no
                # segment carries the outcome and the
                # bound stays zero.
                if next_upper:
                    next_upper += extra_count
                if uri_upper:
                    uri_upper += extra_count
                if _materialize:
                    for key, (is_uri, edges) in \
                            _pdf_segment_outcomes(
                                proved, segments).items():
                        if is_uri:
                            uri_objects.add(key)
                        if edges:
                            next_edges.setdefault(
                                key, set()).update(edges)
                elif next_upper or uri_upper:
                    deferred.append([
                        proved, len(segments), next_upper,
                        uri_upper, seg_sep_is_sep,
                        seg_want_next, seg_want_uri, {},
                        True, segments])
                scan_windows = [
                    part for part in
                    (window[:head_end],
                     window[head_end + remainder:])
                    if part]
                bulk_done = True
        if not bulk_done:
            # Audit30 data-M1: an overlong simple body is
            # an oversized object for the exact walk, so
            # coverage neither judges nor skips it.
            coverage = [
                row for row in
                _PDF_SIMPLE_OBJ_RE.findall(window)
                if len(row[2]) <= 16380]
            if coverage:
                outcomes: dict = {}
                for num, gen, body in set(coverage):
                    outcome = outcomes.get(body)
                    if outcome is None:
                        span = b"<<" + body + b">>"
                        outcome = (
                            _pdf_span_has_uri_action(span)
                            if b"/URI" in body
                            or b"/Named" in body
                            or b"#" in body else False,
                            _pdf_next_refs(span)
                            if b"/Next" in body
                            or b"#" in body else set())
                        outcomes[body] = outcome
                    is_uri, edges = outcome
                    if is_uri:
                        uri_objects.add((int(num), int(gen)))
                    if edges:
                        next_edges.setdefault(
                            (int(num), int(gen)),
                            set()).update(edges)
            if len(coverage) == _pdf_ws_obj_count(window):
                # Every header is a simple dict already
                # judged above; no walk remains.
                scan_windows = []
                bulk_done = True
            elif coverage:
                simple_starts = {
                    match.start() for match in
                    _PDF_SIMPLE_OBJ_RE.finditer(window)
                    if len(match.group(3)) <= 16380}
        for scan_window in scan_windows:
            for match in _PDF_OBJ_RE.finditer(
                    scan_window):
                if simple_starts is not None \
                        and match.start() in simple_starts:
                    continue
                # The object's dict, if it has one, starts after a
                # separator gap (whitespace/comments, Audit14
                # data-L1); a stream body is never judged as an
                # action. An over-cap gap records the object as
                # oversized instead of guessing where its dict is.
                # Audit21 data-M1: the common obj<< / obj << shapes
                # skip the separator regex; anything else (longer
                # gaps, comments) takes the original run match.
                end = match.end()
                if scan_window[end:end + 2] == b"<<":
                    start = end
                elif scan_window[end:end + 1] in (b" ", b"\n", b"\r",
                                             b"\t") \
                        and scan_window[end + 1:end + 3] == b"<<":
                    start = end + 1
                else:
                    start = _PDF_SEP_RUN_RE.match(scan_window, end).end()
                if start - end > _PDF_GAP_CAP:
                    if scan_window[start:start + 2] == b"<<" \
                            or start >= len(scan_window):
                        oversized.add((int(match.group(1)),
                                       int(match.group(2))))
                    continue
                if scan_window[start:start + 2] != b"<<":
                    continue
                # Flat benign dict inline, as in the OpenAction
                # loop above: no capped/URI/Next outcome to record,
                # only the span charge.
                dict_end = scan_window.find(b">>", start + 2,
                                       start + _PDF_DICT_SPAN_CAP)
                if dict_end >= 0:
                    body = scan_window[start + 2:dict_end]
                    if b"(" not in body and b"<" not in body \
                            and b">" not in body \
                            and b"/URI" not in body \
                            and b"/Named" not in body \
                            and b"/Next" not in body \
                            and b"#" not in body \
                            and b"%" not in body:
                        span_work += dict_end + 2 - start
                        if span_work > span_budget:
                            return hit()
                        continue
                key = (int(match.group(1)), int(match.group(2)))
                span, capped = _pdf_dict_span(scan_window, start)
                span_work += len(span)
                if span_work > span_budget:
                    return hit()
                if capped:
                    oversized.add(key)
                if _pdf_span_has_uri_action(span):
                    uri_objects.add(key)
                if b"/Next" in span or b"#" in span:
                    edges = _pdf_next_refs(span)
                    if edges:
                        next_edges.setdefault(key, set()).update(edges)
    if patterns and not bulk_openaction and not (
            literal_only and not long_match
            and matched == window.count(b"/OpenAction")) \
            and _pdf_openaction_gap_hit(window):
        return True, set(), set(), {}, set(), []
    return (False, refs, uri_objects, next_edges, oversized,
            deferred)


def _pdf_openaction_reaches(refs, targets, next_edges) -> bool:
    """BFS from OpenAction targets through /Next edges."""
    # Fuzz round 18 (Task 432): absurd graph shapes crashed raw;
    # a string edge set iterated characters as object keys.
    def _keys(value):
        if not isinstance(value, (set, frozenset, list, tuple)) \
                or len(value) > 100000 or any(
                    not isinstance(k, tuple) or len(k) != 2
                    or any(isinstance(n, bool)
                           or not isinstance(n, int) or n < 0
                           for n in k) for k in value):
            raise ValidationError("pdf action graph is invalid")
        return set(value)
    refs = _keys(refs)
    targets = _keys(targets)
    if not isinstance(next_edges, dict) or len(next_edges) > 100000:
        raise ValidationError("pdf action graph is invalid")
    next_edges = {k: _keys(v) for k, v in
                  ((_keys([k]).pop(), v)
                   for k, v in next_edges.items())}
    seen = set()
    stack = list(refs)
    while stack:
        key = stack.pop()
        if key in seen:
            continue
        seen.add(key)
        if key in targets:
            return True
        stack.extend(next_edges.get(key, ()))
    return False


# Audit27 data-M2: targeted deferred-batch reachability.
# A dead OpenAction plus one unreachable URI object used to
# force materialisation of every deferred batch (extracting
# tens of thousands of /Next edges no OpenAction reaches),
# and a second /Next per dict made that materialisation
# fall through to the exact per-object walk. Reachability
# only ever needs the objects the BFS actually visits, so
# an eligible batch answers per-object queries instead:
# every definition of the visited key in the batch, judged
# by the exact span helpers. Eligibility is the proof that
# those answers are the materialised graph's: either the
# << / >> counts equal the simple-dict count with no string
# or escape anywhere (every dict is a flat simple dict, no
# fake header can hide in a comment/string/body), or
# removing the simple dicts leaves no <<, >>, string or
# escape behind and no comment carries a << (every dict,
# nested ones included, is a simple dict, and no fake
# header hides in a separator comment). Ineligible batches
# materialise exactly as before, as does any batch when
# the visited frontier or a key's occurrence count passes
# the budget -- the work then is proportional to a graph
# the OpenAction genuinely reaches.
# Audit28 data-M1: that budget fallback was itself the
# next shape (all /Next to one object past the occurrence
# cap, a 20,000-long reachable dead chain past the
# frontier cap: 2.6-6.3 s zip4 against a 0.609 s control),
# and string/# bodies (now simple) could hide a fake
# header from the targeted proof. So: a batch carrying a
# string or # anywhere is never targeted-eligible, and
# past either budget the batch answers from a bulk index
# instead of materialising through the judged/exact walk.
# The index is exact under its guard -- no exact header
# hides inside a simple match body (Audit31 data-M1:
# the guard is the header pattern, not the obj
# substring an (object) title spells), the deferral
# whitespace-obj count proof leaves no header outside
# a match, and
# every body is within the span cap (the grammar already
# bounds the obj-to-<< gap) -- so its per-object outcomes
# are the exact walk's, judged by the same span helpers
# with a per-body cache. A guard failure returns None and
# the original materialisation decides. The same index
# serves materialisation itself: OpenAction refs, gap
# hits and oversized outcomes for the prefix were already
# judged by the window scan that deferred the batch, and
# under the guard no other object in the prefix can add
# one, so merging the index is the eager graph.
_PDF_COMMENT_DICT_RE = re.compile(rb"%[^\r\n]*<<")
# Well-formed /Next with captures, for index extraction:
# the count proof already proved every literal /Next in a
# deferred prefix is this shape, so capturing it is the
# exact _pdf_next_refs outcome for a #-free body.
_PDF_NEXT_CAPTURE_RES = {
    sep_is_sep: re.compile(
        rb"/Next(?![A-Za-z0-9])"
        + (sep_star := _PDF_SEP_STAR if sep_is_sep
           else rb"[ \x00\t\n\r\f\v]*")
        + rb"(?:(" + _PDF_BULK_DIGITS + rb")"
        + (sep_plus := _PDF_SEP_PLUS if sep_is_sep
           else rb"[ \x00\t\n\r\f\v]+")
        + rb"(" + _PDF_BULK_DIGITS + rb")" + sep_plus
        + rb"R(?![A-Za-z0-9])|"
        + _pdf_next_array_fragment(
            sep_star, sep_plus, capture=True) + rb")")
    for sep_is_sep in (False, True)}


def _pdf_captured_next_edges(capture) -> set:
    """Edges from one captured /Next value: (number,
    generation, array text) with exactly one form
    present. An array's references are collected whole,
    as _pdf_next_refs collects them for that shape."""
    num, gen, array = capture
    if array:
        return {(int(ref_num), int(ref_gen))
                for ref_num, ref_gen
                in _PDF_REF_RE.findall(array)}
    if num:
        return {(int(num), int(gen))}
    return set()


# Escape codes that could spell a letter of /S/URI, /S/Named
# or /Next (or the slash): a # body carrying none of them
# cannot hide an escaped action/edge, so the index judges
# it by the literal captures instead of the exact helpers
# (the dense /A#42 shape).
_PDF_URI_ESCAPE_GATE_RE = re.compile(
    rb"#(?:55|75|52|72|49|69|4[Ee]|6[Ee]|53|73|2[Ff])")
_PDF_NEXT_ESCAPE_GATE_RE = re.compile(
    rb"#(?:4[Ee]|6[Ee]|45|65|58|78|54|74|2[Ff])")
# One compiled targeted-definition pattern for every key
# (Audit28 data-M1: compiling the widened body pattern per
# visited key cost more than the lookup it served).
# Flat-batch index extraction in one C pass: head, URI
# flag lookahead, and the first /Next capture in body
# sequence. The index fast path below proves from the
# deferred counts that no dict carries a second /Next or
# URI action the capture would miss, and falls back to
# the per-body loop otherwise.
_PDF_INDEX_EXTRACT_RES = {
    sep_is_sep: re.compile(
        _PDF_SIMPLE_HEAD
        + rb"(?=([^<>()#%]*?/S"
        + (sep_star := _PDF_SEP_STAR if sep_is_sep
           else rb"[ \x00\t\n\r\f\v]*")
        + rb"/(?:URI|Named)(?![A-Za-z0-9])))?"
        + rb"(?:[^<>()#%]*?/Next(?![A-Za-z0-9])" + sep_star
        + rb"(?:(" + _PDF_BULK_DIGITS + rb")"
        + (sep_plus := _PDF_SEP_PLUS if sep_is_sep
           else rb"[ \x00\t\n\r\f\v]+")
        + rb"(" + _PDF_BULK_DIGITS + rb")" + sep_plus
        + rb"R(?![A-Za-z0-9])|"
        + _pdf_next_array_fragment(
            sep_star, sep_plus, capture=True)
        + rb")[^<>()#%]*|[^<>()#%]*)>>")
    for sep_is_sep in (False, True)}
_PDF_BODY_OBJ_RE = re.compile(rb"<<[^<>()#]*?obj")
_PDF_DEFERRED_DEF_RE = re.compile(
    rb"(" + _PDF_BULK_DIGITS + rb")" + _PDF_SIMPLE_SEP_PLUS
    + rb"(" + _PDF_BULK_DIGITS + rb")" + _PDF_SIMPLE_SEP_PLUS
    + rb"obj(?![A-Za-z0-9])" + _PDF_SIMPLE_SEP_STAR
    + rb"<<(" + _PDF_SIMPLE_BODY + rb")>>")


def _pdf_deferred_batch_eligible(batch) -> bool:
    if len(batch) > 9 and batch[9] is not None:
        # Audit30 data-M1: a segment-proof batch answers
        # targeted queries from its recorded spans, fake
        # headers and string bodies included in the
        # proof, so it is always eligible.
        return True
    if batch[8] is None:
        prefix, simple_count = batch[0], batch[1]
        if len(batch) > 10 and batch[10]:
            # Audit32 data-M3 cover batch: a header
            # hidden in a simple body is no targeted
            # definition the per-key answer can see;
            # materialise exactly when refs arrive.
            batch[8] = False
        elif b"(" in prefix or b"#" in prefix:
            # Audit28 data-M1: a string/# body can hide a
            # fake header (or an escaped name) from the
            # targeted proof; materialise instead.
            batch[8] = False
        elif prefix.count(b"<<") == simple_count \
                and prefix.count(b">>") == simple_count:
            batch[8] = True
        else:
            remaining = _PDF_SIMPLE_OBJ_RE.sub(b"", prefix)
            batch[8] = (
                b"<<" not in remaining
                and b">>" not in remaining
                and b"(" not in remaining
                and b"#" not in remaining
                and not _PDF_COMMENT_DICT_RE.search(prefix))
    return batch[8]


def _pdf_deferred_index(batch):
    """Bulk {key: (is_uri, edges)} for one deferred batch,
    or None when the guard above fails (the caller then
    materialises exactly as before). Cached in the batch
    cache under None, which no object key can equal."""
    cache = batch[7]
    if None in cache:
        return cache[None]
    if len(batch) > 9 and batch[9] is not None:
        # Audit30 data-M1: segment-proof spans judged by
        # the exact span helpers; no guard can fail.
        index = _pdf_segment_outcomes(batch[0], batch[9])
        cache[None] = index
        return index
    prefix, simple_count = batch[0], batch[1]
    if b"#" not in prefix and b"(" not in prefix \
            and b"%" not in prefix \
            and prefix.count(b"<<") == simple_count \
            and not _PDF_BODY_OBJ_RE.search(prefix):
        # Flat batch, no comment/string/escape/nesting and
        # no obj token inside a body: one C extraction
        # pass, proved complete by the deferred counts
        # (every /Next and URI action captured exactly
        # once, no duplicate definition overwritten).
        rows = _PDF_INDEX_EXTRACT_RES[batch[4]] \
            .findall(prefix)
        if len(rows) == simple_count and sum(
                1 for row in rows if row[3] or row[5]) \
                == batch[2] and sum(
                1 for row in rows if row[2]) == batch[3]:
            index = {
                (int(num), int(gen)): (
                    bool(uri),
                    frozenset(_pdf_captured_next_edges(
                        (n1, n2, array))))
                for num, gen, uri, n1, n2, array in rows}
            if len(index) == len(rows):
                cache[None] = index
                return index
    # No separate remaining-text scan: the deferral
    # whitespace-obj count proof plus the exact-header
    # guard per match below already prove no header
    # hides inside or outside a match.
    capture_re = _PDF_NEXT_CAPTURE_RES[batch[4]]
    outcomes: dict = {}
    index: dict = {}
    count = 0
    for match in _PDF_SIMPLE_OBJ_RE.finditer(prefix):
        count += 1
        num, gen, body = match.groups()
        if b"obj" in body \
                and _PDF_OBJ_RE.search(body):
            # Audit31 data-M1: an exact header inside a
            # body is a fake header the index cannot
            # judge; the substring obj alone (an
            # (object) title, an /object name) is
            # ordinary body text the span helpers judge
            # exactly, and no longer forces the exact
            # walk on materialisation.
            cache[None] = None
            return None
        if len(body) > 16380:
            cache[None] = None
            return None
        outcome = outcomes.get(body)
        if outcome is None:
            span = None
            if b"/URI" in body or b"/Named" in body \
                    or (b"#" in body
                        and _PDF_URI_ESCAPE_GATE_RE
                        .search(body)):
                span = b"<<" + body + b">>"
                is_uri = _pdf_span_has_uri_action(span)
            else:
                is_uri = False
            if b"#" in body \
                    and _PDF_NEXT_ESCAPE_GATE_RE.search(body):
                if span is None:
                    span = b"<<" + body + b">>"
                edges = frozenset(_pdf_next_refs(span))
            elif b"/Next" in body:
                edges = frozenset().union(*(
                    _pdf_captured_next_edges(found)
                    for found in capture_re.findall(body)))
            else:
                edges = frozenset()
            outcome = (is_uri, edges)
            outcomes[body] = outcome
        key = (int(num), int(gen))
        previous = index.get(key)
        if previous is None:
            index[key] = outcome
        else:
            index[key] = (previous[0] or outcome[0],
                          previous[1] | outcome[1])
    if count != simple_count:
        cache[None] = None
        return None
    cache[None] = index
    return index


def _pdf_deferred_object(batch, key):
    """(is_uri, next_edges) for every definition of ``key``
    in one eligible deferred batch, or None when the key's
    number occurs too often for a targeted answer (the
    caller materialises instead). Cached per batch, so a
    later window re-asking about the same key is free."""
    cache = batch[7]
    if key in cache:
        return cache[key]
    prefix = batch[0]
    if len(batch) > 9 and batch[9] is not None:
        # Audit30 data-M1: targeted answer from the
        # recorded segment spans for this key (the
        # key-to-spans map is built once per batch).
        spans_by_key = cache.get(("segments",))
        if spans_by_key is None:
            spans_by_key = {}
            for seg_key, start, end in batch[9]:
                spans_by_key.setdefault(
                    seg_key, []).append((start, end))
            cache[("segments",)] = spans_by_key
        is_uri = False
        edges = set()
        for start, end in spans_by_key.get(key, ()):
            span = prefix[start:end]
            if _pdf_span_has_uri_action(span):
                is_uri = True
            edges |= _pdf_next_refs(span)
        result = (is_uri, frozenset(edges))
        cache[key] = result
        return result
    num, gen = key
    needle = str(num).encode()
    is_uri = False
    edges: set = set()
    occurrences = 0
    pos = 0
    while True:
        idx = prefix.find(needle, pos)
        if idx < 0:
            break
        occurrences += 1
        if occurrences > 32:
            # Audit28 data-M1: answer from the bulk index
            # instead of materialising the whole batch
            # through the exact walk.
            index = _pdf_deferred_index(batch)
            if index is None:
                return None
            result = index.get(key, (False, frozenset()))
            cache[key] = result
            return result
        start = idx
        while start > 0 and 0x30 <= prefix[start - 1] <= 0x39:
            start -= 1
        end = idx + len(needle)
        while end < len(prefix) \
                and 0x30 <= prefix[end] <= 0x39:
            end += 1
        if prefix[start:end].lstrip(b"0") in (needle, b""):
            match = _PDF_DEFERRED_DEF_RE.match(prefix, start)
            if match is not None \
                    and int(match.group(1)) == num \
                    and int(match.group(2)) == gen:
                span = b"<<" + match.group(3) + b">>"
                if _pdf_span_has_uri_action(span):
                    is_uri = True
                edges |= _pdf_next_refs(span)
        pos = idx + 1
    result = (is_uri, frozenset(edges))
    cache[key] = result
    return result


def _pdf_deferred_distinct_keys(batch) -> int:
    """Distinct exact-header keys in a cover batch
    (Audit32 data-M3): the graph-cap bound for a
    header hidden in a simple body is three keys
    (URI/oversized/Next) per distinct hidden key, not
    per whitespace-obj occurrence -- a fake header
    repeated in every title (x3/x10) is one key, and
    bounding by occurrences forced cap materialisation
    of the whole batch. Byte-spelled keys overcount
    leading-zero spellings of one key, which keeps
    the bound an upper bound. Cached in the batch;
    computed only when the occurrence bound could
    cross the cap."""
    if len(batch) > 11 and batch[11] is not None:
        return batch[11]
    distinct = len(set(_PDF_OBJ_RE.findall(batch[0])))
    if len(batch) > 11:
        batch[11] = distinct
    else:
        batch.append(distinct)
    return distinct


class _PdfActionGraph:
    """Cross-window accumulator for Audit13 data-L1 (and the
    Audit24 data-L2 /URI target scheme: indirect string
    objects and the /URI references to them). Bounded: past
    the cap the file is refused fail-closed rather than
    tracked without limit.

    Audit26 data-M3: simple-dict batches proved complete
    by count are retained as deferred prefixes (bounded by
    the scanned file size, released on materialisation or
    with the graph) instead of extracted edge dicts. A
    batch materialises only when OpenAction refs and
    URI/oversized targets coexist -- the only state where
    its edges can change the verdict -- or when the
    deferred upper bound could cross the graph cap and
    the exact count is owed. Verdicts, including the cap
    refusal, are exactly the eager graph's."""

    def __init__(self):
        self.refs: set = set()
        self.uri_objects: set = set()
        self.next_edges: dict = {}
        self.oversized: set = set()
        self.uri_refs: set = set()
        self.dangerous_string_objects: set = set()
        self.deferred: list = []
        self.deferred_next_upper = 0
        self.deferred_uri_upper = 0
        self.deferred_extra_upper = 0

    def _materialize_deferred(self, batches=None) -> bool:
        """Extract deferred batches exactly (all of them, or
        the given subset); True on a direct hit inside a
        batch (the eager walk's hit, deferred with it)."""
        if batches is None:
            batches, self.deferred = self.deferred, []
            self.deferred_next_upper = 0
            self.deferred_uri_upper = 0
            self.deferred_extra_upper = 0
        else:
            chosen = {id(batch) for batch in batches}
            self.deferred = [
                batch for batch in self.deferred
                if id(batch) not in chosen]
            for batch in batches:
                self.deferred_next_upper -= batch[2]
                self.deferred_uri_upper -= batch[3]
                if len(batch) > 10:
                    self.deferred_extra_upper -= batch[10]
        for batch in batches:
            index = _pdf_deferred_index(batch)
            if index is not None:
                # Audit28 data-M1 bulk materialisation
                # (see _pdf_deferred_index): the window
                # scan that deferred this batch already
                # judged its OpenAction refs and gap/span
                # hits, and under the index guard no
                # oversized object can hide in the prefix.
                for key, (is_uri, edges) in index.items():
                    if is_uri:
                        self.uri_objects.add(key)
                    if edges:
                        self.next_edges.setdefault(
                            key, set()).update(edges)
                continue
            prefix = batch[0]
            hit, refs, uri_objects, next_edges, oversized, \
                _deferred = _pdf_window_openaction(
                    prefix, _materialize=True)
            if hit:
                return True
            self.refs |= refs
            self.uri_objects |= uri_objects
            self.oversized |= oversized
            for key, edges in next_edges.items():
                self.next_edges.setdefault(
                    key, set()).update(edges)
        return False

    def _exact_total(self) -> int:
        return (len(self.refs) + len(self.uri_objects)
                + len(self.next_edges) + len(self.oversized)
                + len(self.uri_refs)
                + len(self.dangerous_string_objects))

    def _deferred_reaches(self, targets):
        """OpenAction reachability over the exact graph plus
        eligible deferred batches, answering per visited
        object (Audit27 data-M2). True/False, or None when
        the frontier passes the budget and the caller must
        materialise instead."""
        seen: set = set()
        stack = list(self.refs)
        indexes = None
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            if len(seen) > _PDF_ACTION_GRAPH_CAP:
                return None
            if indexes is None and len(seen) > 32:
                # Audit28 data-M1: a genuinely long reachable
                # chain answers from bulk indexes instead of
                # materialising every batch exactly.
                indexes = []
                for batch in self.deferred:
                    index = _pdf_deferred_index(batch)
                    if index is None:
                        return None
                    indexes.append(index)
            if key in targets:
                return True
            stack.extend(self.next_edges.get(key, ()))
            if indexes is not None:
                for index in indexes:
                    is_uri, edges = index.get(
                        key, (False, ()))
                    if is_uri:
                        return True
                    stack.extend(edges)
                continue
            for batch in self.deferred:
                result = _pdf_deferred_object(batch, key)
                if result is None:
                    return None
                is_uri, edges = result
                if is_uri:
                    return True
                stack.extend(edges)
        return False

    def feed(self, window: bytes) -> bool:
        hit, refs, uri_objects, next_edges, oversized, \
            deferred = _pdf_window_openaction(window)
        if hit:
            return True
        uri_hit, uri_refs, dangerous_strings = \
            _pdf_window_uri_schemes(window)
        if uri_hit:
            return True
        self.refs |= refs
        self.uri_objects |= uri_objects
        self.oversized |= oversized
        self.uri_refs |= uri_refs
        self.dangerous_string_objects |= dangerous_strings
        if not self.next_edges:
            # Adopt the window dict instead of merging it
            # key by key (Audit25 data-M1: a dense /Next
            # window carries thousands of edges).
            self.next_edges = next_edges
        else:
            for key, edges in next_edges.items():
                self.next_edges.setdefault(
                    key, set()).update(edges)
        for batch in deferred:
            self.deferred.append(batch)
            self.deferred_next_upper += batch[2]
            self.deferred_uri_upper += batch[3]
            if len(batch) > 10:
                self.deferred_extra_upper += batch[10]
        if self.uri_refs & self.dangerous_string_objects:
            return True
        # Audit25 data-M1: reachability is empty without
        # OpenAction refs or without URI/oversized targets
        # -- the dense /Next shape has neither -- and the
        # accumulated graph is built internally from regex
        # captures, so the BFS needs none of the absurd-
        # shape validation _pdf_openaction_reaches applies
        # to direct callers (that validation re-walked every
        # edge on every window). Audit26 data-M3: deferred
        # batches materialise exactly when that state is
        # reached (refs present, and targets present or
        # possibly inside a deferred batch), or when their
        # upper bound could cross the cap.
        targets = self.uri_objects | self.oversized
        exact_total = self._exact_total()
        if self.deferred and exact_total \
                + self.deferred_next_upper \
                + self.deferred_uri_upper \
                + 3 * self.deferred_extra_upper \
                > _PDF_ACTION_GRAPH_CAP and exact_total \
                + self.deferred_next_upper \
                + self.deferred_uri_upper + 3 * sum(
                    _pdf_deferred_distinct_keys(batch)
                    for batch in self.deferred
                    if len(batch) > 10 and batch[10]) \
                > _PDF_ACTION_GRAPH_CAP:
            # The exact count is owed: materialise all.
            if self._materialize_deferred():
                return True
            targets = self.uri_objects | self.oversized
            exact_total = self._exact_total()
        elif self.deferred and self.refs and (
                targets or self.deferred_uri_upper
                or self.deferred_extra_upper):
            # Audit27 data-M2: ineligible batches materialise
            # exactly; eligible ones answer the BFS per
            # visited object, so a dead OpenAction beside an
            # unreachable URI no longer extracts every edge.
            ineligible = [
                batch for batch in self.deferred
                if not _pdf_deferred_batch_eligible(batch)]
            if ineligible:
                if self._materialize_deferred(ineligible):
                    return True
                targets = self.uri_objects | self.oversized
                exact_total = self._exact_total()
            if self.deferred:
                reaches = self._deferred_reaches(targets)
                if reaches is not None:
                    return reaches
                if self._materialize_deferred():
                    return True
                targets = self.uri_objects | self.oversized
                exact_total = self._exact_total()
        if exact_total > _PDF_ACTION_GRAPH_CAP:
            return True
        if not self.refs or not targets:
            return False
        seen = set()
        stack = list(self.refs)
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            if key in targets:
                return True
            stack.extend(self.next_edges.get(key, ()))
        return False

def _pdf_window_has_active(window: bytes, graph=None) -> bool:
    """Active-content keys in one PDF scan window. Raw markers
    match first; hex-escaped spellings (Audit10 data-M3) match
    via the escape-tolerant regex, only when a # is present at
    all (Audit12 data-L6: no per-#XX Python normalisation).
    Audit13 data-L1: nested/indirect /OpenAction URI actions are
    judged by the balanced-dict walk above. Audit24 data-L2:
    click-only /URI targets are scheme-judged in the graph
    feed. Audit20 data-M2: stream callers pass their
    cross-window graph so each window is fed exactly once
    (the old shape fed it to a fresh graph here and again to
    the caller's graph -- the accumulated graph's
    reachability is a superset of the fresh one's, so one
    feed judges identically at half the work)."""
    # Every marker starts with a slash, literal or hex-escaped
    # (#2F); a window with neither cannot match either regex, so
    # "#41"-filled windows skip both scans at memchr speed.
    # Audit24 data-L2: a window with only a string object (no
    # slash) still feeds the graph -- a later /URI reference
    # may point at it.
    if b"/" not in window and b"#2F" not in window \
            and b"#2f" not in window and b"obj" not in window:
        return False
    if _PDF_ACTIVE_RE.search(window):
        return True
    if _pdf_geometry_too_large(window):
        return True  # Audit19 data-L4
    if (graph if graph is not None
            else _PdfActionGraph()).feed(window):
        return True
    if b"#" not in window:
        return False
    # Audit21 data-M1: escaped-marker gate (see
    # _PDF_ESCAPED_MARKER_PRESENT_RE) -- a stray # with no
    # escape in a marker position cannot add a match the
    # literal regex missed.
    if not _PDF_ESCAPED_MARKER_PRESENT_RE.search(window):
        return False
    return _PDF_ACTIVE_ESCAPED_RE.search(window) is not None


def _scan_text(value) -> str:
    """Fuzz round 16 (Task 424): scan helpers take text only.
    Non-text refuses typed (decoders) -- a raw TypeError out of an
    upload scan is a 500, not a refusal. Lone surrogates become
    U+FFFD so decoded scan text is always UTF-8 encodable."""
    if not isinstance(value, str):
        raise ValidationError(
            f"scan text must be text ({type(value).__name__})")
    if value.isascii():
        return value  # no lone surrogates in ASCII text
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _char_ref_code(match) -> int | None:
    """Code point of a numeric character reference, or None when
    out of range. Fuzz round 16: a 5000-digit decimal reference
    (&#999...;) raised raw ValueError from int()'s digit limit
    inside the upload scan; leading zeros are stripped and any
    overlong digit run is out of range without converting it."""
    # Fuzz round 29: an absurd match object (None/int/evil group)
    # crashed raw AttributeError; not a char ref, so no code point.
    try:
        hex_digits, dec_digits = match.group(1), match.group(2)
    except Exception:
        return None
    if not isinstance(hex_digits, (str, type(None))) or \
            not isinstance(dec_digits, (str, type(None))):
        return None
    try:
        if hex_digits:
            digits = hex_digits.lstrip("0")
            if len(digits) > 6:
                return None
            code = int(digits or "0", 16)
        elif dec_digits:
            digits = dec_digits.lstrip("0")
            if len(digits) > 7:
                return None
            code = int(digits or "0", 10)
        else:
            return None
    except ValueError:
        return None
    if code > 0x10FFFF or 0xD800 <= code <= 0xDFFF:
        return None
    return code


def _xml_unescape_value(value: str) -> str:
    """Decode XML character/named references in an attribute
    value. Invalid code points become U+FFFD (the value then
    simply will not match a known keyword)."""
    def char_ref(match):
        code = _char_ref_code(match)
        return "\ufffd" if code is None else chr(code)
    value = _XML_CHAR_REF_RE.sub(char_ref, _scan_text(value))
    return _XML_NAMED_REF_RE.sub(
        lambda m: _XML_NAMED_REFS[m.group(1)], value)


_HTML_NAMED_REFS = {"tab": "\t", "newline": "\n", "colon": ":",
                    "amp": " ", "lt": " ", "gt": " ",
                    "quot": " ", "apos": " "}
_HTML_NAMED_REF_RE = re.compile(
    r"&(tab|newline|colon|amp|lt|gt|quot|apos);?")
# Audit13 data-L2: browsers / markdown renderers also decode
# numeric character references without the trailing semicolon
# (&#106avascript:, on&#99lick=), so the scan decoder accepts the
# semicolon-less spelling too. Only used for scanning, never for
# stored data; the XML .rels decoder keeps requiring ";".
_HTML_CHAR_REF_RE = re.compile(
    r"&#(?:[xX]([0-9A-Fa-f]+)|([0-9]+));?")
# Audit23 data-M1: capture twins for the bulk decoder below.
_HTML_CHAR_REF_CAPTURE_RE = re.compile(
    r"(&#(?:[xX][0-9A-Fa-f]+|[0-9]+);?)")
_HTML_NAMED_CAPTURE_RE = re.compile(
    r"(&(?:tab|newline|colon|amp|lt|gt|quot|apos);?)")


def _html_decode_for_scan(value: str) -> str:
    """Decode character references inside one tag for the active
    scan (Audit11 data-L4): href="&#106;avascript:..." and
    on&#99;lick= are decoded by browsers. Decoded <>"'& become
    spaces -- a reference inside an attribute value never ends the
    attribute or the tag when a browser parses it, so it must not
    do so here either."""
    def char_ref(match):
        code = _char_ref_code(match)
        if code is None:
            return "\ufffd"
        char = chr(code)
        # Audit16 data-L3: a decoded C0/C1 control (&#1; etc.)
        # is URL lead junk browsers strip before a scheme, so
        # judge it as the space it effectively becomes; tab/
        # CR/LF keep their spelling (the scheme patterns
        # already allow them inside the scheme word).
        if char in "<>\"'&" or (
                (code < 0x20 or 0x7F <= code <= 0x9F)
                and char not in "\t\r\n"):
            return " "
        return char
    value = _scan_text(value)
    if "&" not in value:
        return value
    if len(value) < 4096:
        value = _HTML_CHAR_REF_RE.sub(char_ref, value)
        return _HTML_NAMED_REF_RE.sub(
            lambda m: _HTML_NAMED_REFS[m.group(1)], value)
    # Audit23 data-M1: entity-dense windows paid a Python
    # callback per reference (&#97; repeated: ~0.4 s/MB for the
    # markdown-link decode alone). The bulk path is the same
    # two passes in the same order -- numeric references first,
    # then named references on the result, so a named reference
    # formed by a decoded letter (&t&#97;b; -> tab) still
    # decodes -- but each pass splits on the reference pattern
    # in C, decodes each distinct reference once, and rejoins
    # through a dict lookup. Split matches are exactly the
    # substitution matches (same pattern, leftmost,
    # non-overlapping), so the decoded text is identical.
    parts = _HTML_CHAR_REF_CAPTURE_RE.split(value)
    if len(parts) > 1:
        decoded = {
            entity: char_ref(_HTML_CHAR_REF_RE.fullmatch(entity))
            for entity in set(parts[1::2])}
        value = "".join(map(decoded.get, parts, parts))
    parts = _HTML_NAMED_CAPTURE_RE.split(value)
    if len(parts) > 1:
        decoded = {
            entity: _HTML_NAMED_REFS[entity[1:].rstrip(";")]
            for entity in set(parts[1::2])}
        value = "".join(map(decoded.get, parts, parts))
    return value


_TAG_END_RE = re.compile(
    r"""(?:[^>"']++|"[^"]*+"|'[^']*+')*+>""")
# Audit21 data-M1: compiled once instead of re.sub's pattern
# cache lookup per judged tag.
_QUOTED_VALUE_RE = re.compile(r'"[^"]*"|\'[^\']*\'')
# Audit23 data-M1: shortest-tag/entity-dense text. A 128,776 B
# zip of eight ~1 MB inner .txt entries of "<p>" repeated took
# 10.5-31.1 s to validate (and extract re-paid it); a direct
# 9.9 MB "<p>" .txt took 17.8-18.7 s. The per-tag Python loop
# in _text_has_active is the cost, so runs of provably inert
# tags (and the text between them) skip in C, like Task 527's
# image-unit run-skips. Two inert tag shapes:
#
# * No decoded "=" anywhere in the tag. Every judge below
#   (handler, ping, URL-attribute scheme, style, srcset)
#   requires a decoded "name=" shape, so such a tag cannot
#   fire whatever words it carries ("<button>", "<p on>",
#   "<p &#97;>", boolean attributes). The body is quote-aware
#   exactly like _TAG_END_RE, and a literal "=" or a numeric
#   reference decoding to "=" (&#61; / &#x3d;) ends the shape
#   for the slow judge. Named references never decode to "=".
# * Structured attributes: name / name=value pairs where the
#   name is not a handler (on<letters>) or ping with a value,
#   and the value cannot carry an active shape. Quoted values
#   carry no entity, tab/CR/LF/FF, backslash or comment opener
#   (so decoding/compacting/CSS-unescaping cannot join or
#   reveal a trigger the raw value does not spell), do not
#   start with an active scheme, and contain no active-scheme
#   / style-script word anywhere (a quoted value is searched
#   by the scheme/style/srcset judges, so "title=
#   \"href=javascript:x\"" must not skip). Unquoted values
#   are one token with the same word ban; a bare "&" that
#   starts no reference and a lone reference as the whole
#   value (one decoded character cannot spell a scheme,
#   handler or style shape) are also inert. A value carrying
#   references but no decoded colon, "=" or "(" is inert too:
#   every scheme/style/srcset shape needs one of those to
#   complete, however its letters are spelled. Anything else
#   -- handler/ping attributes, active tag names, unclosed/
#   over-long tags -- ends the run for the slow judge below,
#   at the same verdicts.
def _entity_char_pattern(char: str) -> str:
    code = ord(char)
    hex_digits = "".join(
        digit if digit.isdigit()
        else "[%s%s]" % (digit, digit.upper())
        for digit in "%x" % code)
    return (r"(?:%s|&#0*+%d(?![0-9]);?"
            r"|&#[xX]0*+%s(?![0-9A-Fa-f]);?)"
            % (re.escape(char), code, hex_digits))


def _named_spelling_pattern(name: str) -> str:
    return "&" + "".join(
        _entity_char_pattern(char) for char in name) + r";?"


# Audit33 data-L1: the inert proof must not skip a tag
# carrying an active-document data: target. A generic
# value bans every such MIME anywhere (title="href=
# data:image/svg+xml" is re-read by the scheme judge);
# an image-context attribute value bans only the
# non-image types, so dense <img src="data:image/
# svg+xml,..."> still skips in C.
_INERT_DATA_DOC = (
    r"data:[ \t\r\n]*(?:text[ \t\r\n]*/[ \t\r\n]*html"
    r"|image[ \t\r\n]*/[ \t\r\n]*svg[ \t\r\n]*\+"
    r"[ \t\r\n]*xml"
    r"|application[ \t\r\n]*/[ \t\r\n]*xhtml"
    r"[ \t\r\n]*\+[ \t\r\n]*xml"
    r"|text[ \t\r\n]*/[ \t\r\n]*xhtml"
    r"|application[ \t\r\n]*/[ \t\r\n]*xml"
    r"|text[ \t\r\n]*/[ \t\r\n]*xml)")
_INERT_DATA_DOC_NO_SVG = (
    r"data:[ \t\r\n]*(?:text[ \t\r\n]*/[ \t\r\n]*html"
    r"|application[ \t\r\n]*/[ \t\r\n]*xhtml"
    r"[ \t\r\n]*\+[ \t\r\n]*xml"
    r"|text[ \t\r\n]*/[ \t\r\n]*xhtml"
    r"|application[ \t\r\n]*/[ \t\r\n]*xml"
    r"|text[ \t\r\n]*/[ \t\r\n]*xml)")
_INERT_DANGER = (
    r"(?:java[sſ]cript|vb[sſ]cript|" + _INERT_DATA_DOC
    + r"|expre[sſ][sſ]ion\s*\(|behavior\s*:|-moz-binding\s*:"
    r"|url\s*\(|\\|/\*)")
_INERT_DANGER_NO_SVG = (
    r"(?:java[sſ]cript|vb[sſ]cript|"
    + _INERT_DATA_DOC_NO_SVG
    + r"|expre[sſ][sſ]ion\s*\(|behavior\s*:|-moz-binding\s*:"
    r"|url\s*\(|\\|/\*)")
# Audit25 data-L3: handler schemes (file:/shell:/ms-word:
# and kin) are ordinary English words in a caption --
# dense <p title="file: notes"> slow-judged every tag at
# ~0.7 s/MB when the handler word banned the inert skip
# anywhere in any value. Only a URL-bearing attribute's
# value can carry the scheme to a judge (href/src/srcset
# and kin, _ACTIVE_URL_ATTRS), so those attributes keep
# the strict value (handler scheme at the start or
# anywhere, srcset's later candidates included) while a
# generic attribute's value bans the handler word only
# after =/(/, -- title="href=file:x" still slow-judges
# and refuses like title="href=javascript:x", while
# title="file: notes" skips in C.
# Audit38 data-L3: the whole handler set, trie-factored
# with the long-s spelling for s, as before.
_INERT_HANDLER_SCHEME = (
    _trie_pattern(
        _HANDLER_SCHEMES,
        lambda char, depth: "[sſ]" if char == "s"
        else re.escape(char), "")
    + r"\s*:")
_INERT_DANGER_STRICT = (
    r"(?:" + _INERT_DANGER + r"|" + _INERT_HANDLER_SCHEME
    + r")")
_INERT_DANGER_IMAGE = (
    r"(?:" + _INERT_DANGER_NO_SVG + r"|"
    + _INERT_HANDLER_SCHEME + r")")
_INERT_DANGER_GENERIC = (
    r"(?:" + _INERT_DANGER
    + r"|[=\(,]\s*[\"']?\s*" + _INERT_HANDLER_SCHEME + r")")
_INERT_ENTITY = (
    r"(?:&#(?:[xX][0-9A-Fa-f]+|[0-9]+);?"
    r"|&(?:tab|newline|colon|amp|lt|gt|quot|apos);?)")


def _inert_quoted_value(quote: str, kind: str = "") -> str:
    # kind: "" generic, "nav" navigation attribute,
    # "image" image-context attribute (Audit33 data-L1).
    start = (
        r"java[sſ]cript\s*:|vb[sſ]cript\s*:|"
        + (_INERT_DATA_DOC_NO_SVG if kind == "image"
           else _INERT_DATA_DOC)
        + (r"|" + _INERT_HANDLER_SCHEME if kind else ""))
    danger = (_INERT_DANGER_STRICT if kind == "nav"
              else _INERT_DANGER_IMAGE if kind == "image"
              else _INERT_DANGER_GENERIC)
    return (
        quote
        + r"(?![ ]*(?:" + start + r"))"
        + r"(?![^" + quote + r"]*" + danger + r")"
        + r"[^" + quote + r"&\t\r\n\f]*+" + quote)


# No decoded colon / "=" / "(" in the value (see above):
# literal spellings, numeric references for those codes, and
# a colon named reference however its letters are spelled.
_INERT_VALUE_FORBIDDEN = (
    r"(?:[:=(]|&#0*+(?:58|61|40)(?![0-9]);?"
    r"|&#[xX]0*+(?:3[aAdD]|28)(?![0-9A-Fa-f]);?"
    r"|" + _named_spelling_pattern("colon") + r")")


def _inert_entity_quoted_value(quote: str) -> str:
    return (
        quote
        + r"(?![^" + quote + r"]*" + _INERT_VALUE_FORBIDDEN
        + r")(?:[^" + quote + r"&\t\r\n\f]++|"
        + _INERT_ENTITY + r")*+" + quote)


def _inert_value(kind: str = "") -> str:
    danger = (_INERT_DANGER_STRICT if kind == "nav"
              else _INERT_DANGER_IMAGE if kind == "image"
              else _INERT_DANGER_GENERIC)
    return (
        r"(?:" + _inert_quoted_value('"', kind)
        + r"|" + _inert_quoted_value("'", kind)
        + r"|" + _inert_entity_quoted_value('"')
        + r"|" + _inert_entity_quoted_value("'")
        + r"|\"" + _INERT_ENTITY + r"\""
        + r"|'" + _INERT_ENTITY + r"'"
        + r"|" + _INERT_ENTITY + r"(?=[\s/>])"
        + r"|(?![^\s>\"']*" + _INERT_VALUE_FORBIDDEN + r")"
          r"(?:[^\s>\"'=&()]+|" + _INERT_ENTITY
          + r"|&(?![#a-z]))++"
        + r"|(?![^\s>\"']*" + danger + r")"
          r"(?:[^\s>\"'=&()]+|&(?![#a-z]))++)")


_INERT_VALUE = _inert_value()
# URL-bearing attributes (the _ACTIVE_URL_ATTRS vocabulary)
# take the strict value for their context (Audit33
# data-L1: navigation vs image); every other attribute
# name takes the generic value, and handler/ping names
# take neither.
_INERT_ATTR = (
    r"(?:(?:" + _ACTIVE_NAV_ATTRS + r")(?![a-z0-9_-])"
    r"(?:\s*=\s*" + _inert_value("nav") + r")?"
    r"|(?:" + _ACTIVE_IMAGE_ATTRS + r")(?![a-z0-9_-])"
    r"(?:\s*=\s*" + _inert_value("image") + r")?"
    r"|(?!(?:on[a-z][a-z0-9]*|ping)(?![a-z0-9_-])\s*=)"
    r"(?!" + _ACTIVE_URL_ATTRS + r"(?![a-z0-9_-]))"
    r"[a-z][a-z0-9_-]*(?::[a-z][a-z0-9_-]*)?"
    r"(?:\s*=\s*" + _INERT_VALUE + r")?)")
_INERT_AMP = (
    r"&(?![#]0*61(?![0-9])|[#][xX]0*3[dD](?![0-9A-Fa-f]))")
# _ACTIVE_TEXT_TAGS as a trie: the candidate search runs on
# every window with a "<", so shared prefixes matter.
_ACTIVE_TAG_PATTERN = (
    r"(?:i(?:frame|sindex)|object|embed"
    r"|f(?:orm|rame(?:set)?)|base"
    r"|m(?:eta|ath|glyph|alignmark)|link|style"
    r"|a(?:pplet|nnotation-xml)"
    r"|t(?:itle|extarea)|no(?:script|embed|frames)|xmp)")
_ACTIVE_TAG_CANDIDATE_RE = re.compile(
    r"<" + _ACTIVE_TAG_PATTERN + r"(?![a-z0-9-])")


def _inert_run_pattern(active_lookahead: bool) -> re.Pattern:
    # With no active-tag candidate anywhere in the window the
    # lookahead is redundant (marker tags script/html/svg are
    # refused before the loop); with one present -- even
    # swallowed inside another tag or a quoted value, where
    # the old loop never judged it -- the lookahead run keeps
    # the exact old verdicts.
    lookahead = (
        r"(?!" + _ACTIVE_TAG_PATTERN + r"(?![a-z0-9-]))"
        if active_lookahead else "")
    # A run tag must also fit the slow judge's tag window:
    # an over-long tag refuses fail-closed however inert its
    # content (Audit17 data-L1), so the run only skips tags
    # provably inside _MAX_ACTIVE_TAG_CHARS -- bounded name
    # plus at most 63 body tokens (ordinary characters or
    # quoted strings of at most 255 content characters).
    # Longer tags end the run for the slow judge.
    length_lookahead = (
        r"(?=(?:[^>\"']|\"[^\"]{0,255}\"|'[^']{0,255}')"
        r"{0,63}>)")
    structured = (
        r"<" + lookahead + r"[a-z][a-z0-9-]{0,63}\b"
        + length_lookahead
        + r"(?:[\s/]++" + _INERT_ATTR + r")*+[\s/]*+/?>")
    no_equals = (
        r"<" + lookahead + r"[a-z][a-z0-9-]{0,63}\b"
        + length_lookahead
        + r"(?:[^=&>\"']++|" + _INERT_AMP
        + r"|\"(?:[^=&\"]++|" + _INERT_AMP + r")*+\""
        + r"|'(?:[^=&']++|" + _INERT_AMP + r")*+')*+>")
    # Audit25 data-L1: <xmp> is the first active tag short
    # enough for the short-tag run alternative, which has
    # no active-tag lookahead -- exclude it explicitly or
    # the run skips the opener the slow judge must refuse.
    return re.compile(
        r"(?:</?(?!xmp>)[a-z][a-z0-9-]{0,2}>|" + structured
        + r"|" + no_equals + r"|[^<]++)++")


_INERT_RUN = _inert_run_pattern(False)
_INERT_RUN_ACTIVE = _inert_run_pattern(True)
# Audit24 data-M1/M2: raw-spelling scan tokens. The judges
# below used to decode a whole entity-dense window (M1:
# distinct numeric references defeated the distinct-reference
# bulk decoder and the bare-digit substring gates, ~12 s for
# a 1.2 MB zip, re-paid on extract) or run the inert-run
# regex over every attribute-bearing tag (M2: ~0.4 s/MB,
# zip-amplified). Both are replaced by necessary-condition
# proofs checked on the raw spelling: a decoded character
# is spelled literally, as a numeric reference (leading
# zeros, optional semicolon, exact digit run), or -- for
# tab/newline/colon/amp/lt/gt/quot/apos -- as a named
# reference whose letters may themselves be references
# (&t&#97;b; decodes to a tab). Token alternatives group
# every reference spelling behind one literal "&" so a
# non-reference position fails in two regex steps.
def _ref_alternatives(codes) -> str:
    """Reference spellings (after the "&") of the given
    code points, decimal and hex, exact digit run."""
    parts = []
    for code in codes:
        hex_digits = "".join(
            digit if digit.isdigit()
            else "[%s%s]" % (digit, digit.upper())
            for digit in "%x" % code)
        parts.append(r"#0*+%d(?![0-9]);?" % code)
        parts.append(r"#[xX]0*+%s(?![0-9A-Fa-f]);?" % hex_digits)
    return "(?:" + "|".join(parts) + ")"


def _letter_token(char: str, md: bool = False) -> str:
    """One decoded letter. Tag judges lower the decoded
    tag, so an uppercase reference (&#79;nclick=) and, for
    s, a long-s spelling (javaſcript:, which the IGNORECASE
    scheme pattern matches) count. The markdown-link rule
    runs on the decoded window as-is (case-sensitive), so
    md=True keeps only the lowercase spelling."""
    if md:
        return ("(?:" + re.escape(char) + "|&"
                + _ref_alternatives([ord(char)]) + ")")
    codes = [ord(char), ord(char.upper())]
    literal = re.escape(char)
    if char == "s":
        codes.append(0x17F)
        literal += "|ſ"
    return ("(?:" + literal + "|&"
            + _ref_alternatives(codes) + ")")


def _named_body(name: str) -> str:
    """A named reference after its "&", letters literal or
    reference-spelled (the decoder's second pass)."""
    return ("".join(_letter_token(char, md=True)
                    for char in name) + r";?")


# Tab/CR/LF in decoded form: literal, numeric reference,
# or a tab/newline named reference however spelled.
_SCAN_CTRL = (
    r"(?:[\t\r\n]|&(?:#0*+(?:9|10|13)(?![0-9]);?"
    r"|#[xX]0*+(?:9|[aAdD])(?![0-9A-Fa-f]);?|"
    + _named_body("tab") + "|" + _named_body("newline")
    + r"))*+")
# Audit38 data-L3: the same ctrl spellings in compact
# form for the scheme trie, where _SCAN_CTRL repeated at
# every trie node made the trigger/md patterns import-
# time sinks over the grown handler set. Every exact
# ctrl spelling matches (literal, numeric reference,
# &tab;/&newline; with letters literal or reference-
# spelled); a non-ctrl named reference starting t/n
# between scheme letters also matches, which only
# defeats the inert proof / refuses fail-closed in
# scheme position.
_SCAN_CTRL_COMPACT = (
    r"(?:[\t\r\n]|&(?:#0*+(?:9|10|13)(?![0-9]);?"
    r"|#[xX]0*+(?:9|[aAdD])(?![0-9A-Fa-f]);?"
    r"|(?:[tn]|&#[0-9]+;?|&#[xX][0-9A-Fa-f]+;?)"
    r"(?:[a-z]|&#[0-9]+;?|&#[xX][0-9A-Fa-f]+;?){2,6};?"
    r"))*+")
# A decoded URL-lead character ([\x00-\x20]): literal, a
# reference to a C0/space code or to <>"'& / a C1 control
# (all decoded to space), or a space/tab/newline named
# reference.
_SCAN_LEAD_REFS = (
    r"#0*+(?:[0-9]|[12][0-9]|3[0-2]|34|38|39|60|62"
    r"|12[7-9]|1[3-5][0-9])(?![0-9]);?"
    r"|#[xX]0*+(?:[0-9a-fA-F]|1[0-9a-fA-F]|20|22|26|27"
    r"|3[cCeE]|7[fF]|[89][0-9a-fA-F])(?![0-9A-Fa-f]);?|"
    + "|".join(_named_body(name) for name in
               ("tab", "newline", "amp", "lt", "gt",
                "quot", "apos")))
_SCAN_LEAD_TOKEN = (
    r"(?:[\x00-\x20]|&(?:" + _SCAN_LEAD_REFS + r"))")
_SCAN_LEAD = _SCAN_LEAD_TOKEN + r"*+"
# A decoded whitespace character: the lead set plus
# literal Unicode whitespace and references to Unicode
# spaces.
_SCAN_SPACE = (
    r"(?:\s|&(?:#0*+(?:160|5760|819[2-9]|820[0-2]|8232"
    r"|8233|8239|8287|12288)(?![0-9]);?"
    r"|#[xX]0*+(?:[aA]0|1680|200[0-9aA]|202[89]"
    r"|202[fF]|205[fF]|3000)(?![0-9A-Fa-f]);?|"
    + _SCAN_LEAD_REFS + r"))*+")
_SCAN_COLON = (
    r"(?::|&(?:" + _ref_alternatives([58]) + "|"
    + _named_body("colon") + r"))")
_SCAN_EQUALS = r"(?:=|&" + _ref_alternatives([61]) + r")"
_SCAN_LPAREN = r"(?:\(|&" + _ref_alternatives([40]) + r")"
_SCAN_SLASH = r"(?:/|&" + _ref_alternatives([47]) + r")"
_SCAN_DASH = r"(?:-|&" + _ref_alternatives([45]) + r")"
_SCAN_PLUS = r"(?:\+|&" + _ref_alternatives([43]) + r")"


def _word_token(word: str, first: str = "",
                md: bool = False) -> str:
    """A decoded word, tab/CR/LF allowed between letters
    (the compacted tag / scheme patterns strip them).
    first="lit" forces a literal first letter and
    first="ent" a reference first letter, so each pass
    starts with a literal the regex search can skip to."""
    parts = []
    for index, char in enumerate(word):
        if index:
            parts.append(_SCAN_CTRL)
        if index == 0 and first == "lit":
            parts.append(re.escape(char))
        elif index == 0 and first == "ent":
            parts.append("&" + _ref_alternatives(
                [ord(char)] if md else
                [ord(char), ord(char.upper())]))
        elif char == "-":
            # Audit25 data-L3: handler-scheme hyphen, literal
            # or reference-spelled (&#45;) like the letters.
            parts.append(_SCAN_DASH)
        else:
            parts.append(_letter_token(char, md=md))
    return "".join(parts)


def _scheme_token(first: str = "", md: bool = False,
                  image_context: bool = False,
                  space_ok: bool = False) -> str:
    """Dangerous scheme in decoded form, mirroring
    _JS_SCHEME/_DATA_DOC_SCHEME plus the whitespace run
    before the colon (Audit25 data-L3 handler schemes
    included; Audit33 data-L1 active-document MIMEs,
    image/svg+xml dropped in an image context)."""
    mimes = (_IMAGE_CONTEXT_DOC_MIMES if image_context
             else _ACTIVE_DOC_MIMES)
    # space_ok (tag triggers only): a decoded space/C0
    # around the MIME separators is HTTP whitespace a
    # MIME parser trims, so href="data: image/svg+xml"
    # is a trigger; a markdown destination ends at the
    # space and keeps the tab-only form.
    sep = (_SCAN_CTRL if not space_ok else
           r"(?:[\x00-\x20]|&(?:"
           + _SCAN_LEAD_REFS + r"))*+")
    mime_alternatives = []
    for mime in mimes:
        type_word, subtype = mime.split("/", 1)
        parts = [_word_token(type_word, md=md), sep,
                 _SCAN_SLASH, sep]
        for index, piece in enumerate(subtype.split("+")):
            if index:
                parts += [sep, _SCAN_PLUS, sep]
            parts.append(_word_token(piece, md=md))
        mime_alternatives.append("".join(parts))
    def scheme_char(char, depth):
        # One scheme character as _word_token spells it:
        # the first letter literal/entity per ``first``,
        # a hyphen literal or reference-spelled, any other
        # character literal or reference-spelled.
        if depth == 0 and first == "lit":
            return re.escape(char)
        if depth == 0 and first == "ent":
            return "&" + _ref_alternatives(
                [ord(char)] if md
                else [ord(char), ord(char.upper())])
        if char == "-":
            return _SCAN_DASH
        return _letter_token(char, md=md)

    return (
        r"(?:"
        # Audit38 data-L3: trie-factored, as _JS_SCHEME --
        # a flat alternation over the grown handler set
        # made these trigger patterns import-time sinks.
        + _trie_pattern(_DANGEROUS_SCHEMES, scheme_char,
                        _SCAN_CTRL_COMPACT)
        + _SCAN_CTRL_COMPACT + _SCAN_SPACE + _SCAN_COLON
        + r"|" + _word_token("data", first, md) + _SCAN_CTRL
        + _SCAN_COLON + sep
        + r"(?:" + r"|".join(mime_alternatives) + r"))")


# Audit24 data-M2 (adaptive proof, generalised): a tag can
# fire only through a handler/ping attribute, an active
# scheme, a style danger shape, an active tag name, or the
# over-long-tag refusal. Each trigger below is a necessary
# condition for one of those judges on the raw spelling,
# so a window with no trigger, no active-tag candidate, no
# over-long candidate and no long quoted string is inert
# without judging every tag. Handler/ping names are
# contiguous in the decoded tag (that judge does not
# compact tab/CR/LF); scheme/style words join across them
# (that judge does). A style value is also CSS-unescaped
# and comment-stripped, so a backslash or comment opener
# in any spelling defeats the proof outright. This also
# fixes the Audit23 proof's blind spot: it spelled trigger
# letters lowercase-only, so a capital reference
# (&#79;nclick=, &#74;avascript:) after many slow tags was
# skipped; _letter_token covers both cases. Substring
# gates keep each pass from scanning windows that cannot
# contain its shape; every gate is itself necessary.
_SCAN_LETTER_ANY = (
    r"(?:[a-z]|&(?:#0*+(?:[6-9][0-9]|1[01][0-9]|12[0-2])"
    r"(?![0-9]);?|#[xX]0*+(?:[46][1-9a-fA-F]|5[0-9aA])"
    r"(?![0-9A-Fa-f]);?))")
_SCAN_ALNUM_ANY = (
    r"(?:[a-z0-9]|&(?:#0*+(?:4[8-9]|5[0-9]|[6-9][0-9]"
    r"|1[01][0-9]|12[0-2])(?![0-9]);?"
    r"|#[xX]0*+(?:3[0-9]|[46][1-9a-fA-F]|5[0-9aA])"
    r"(?![0-9A-Fa-f]);?))")
_HANDLER_TAIL = (
    _SCAN_LETTER_ANY + _SCAN_ALNUM_ANY + r"*+"
    + _SCAN_SPACE + _SCAN_EQUALS)
_TRIGGER_PASSES = {
    # No separator lookbehind on handler/ping: it defeats
    # the regex literal-prefix search and made the pass
    # scan every position. A name merely ending in a
    # handler shape (xonclick=) is a false positive that
    # only defeats the proof, falling back to the inert
    # run, which still skips it.
    "handler_lit": re.compile(r"on" + _HANDLER_TAIL),
    "handler_ent_o": re.compile(
        r"&" + _ref_alternatives([111, 79])
        + _letter_token("n") + _HANDLER_TAIL),
    "handler_o_ent_n": re.compile(
        r"o&" + _ref_alternatives([110, 78])
        + _HANDLER_TAIL),
    "ping_lit": re.compile(
        r"p" + "".join(
            _letter_token(char) for char in "ing")
        + _SCAN_SPACE + _SCAN_EQUALS),
    "ping_ent": re.compile(
        r"&" + _ref_alternatives([112, 80])
        + "".join(_letter_token(char) for char in "ing")
        + _SCAN_SPACE + _SCAN_EQUALS),
    "scheme_lit": re.compile(_scheme_token("lit", space_ok=True)),
    "scheme_ent": re.compile(_scheme_token("ent", space_ok=True)),
    "expr_lit": re.compile(
        _word_token("expression", "lit") + _SCAN_SPACE
        + _SCAN_LPAREN),
    "expr_ent": re.compile(
        _word_token("expression", "ent") + _SCAN_SPACE
        + _SCAN_LPAREN),
    "behav_lit": re.compile(
        _word_token("behavior", "lit") + _SCAN_SPACE
        + _SCAN_COLON),
    "behav_ent": re.compile(
        _word_token("behavior", "ent") + _SCAN_SPACE
        + _SCAN_COLON),
    "moz_lit": re.compile(
        _SCAN_DASH + _word_token("moz", "lit") + _SCAN_CTRL
        + _SCAN_DASH + _word_token("binding")
        + _SCAN_SPACE + _SCAN_COLON),
    "moz_ent": re.compile(
        _SCAN_DASH + _word_token("moz", "ent") + _SCAN_CTRL
        + _SCAN_DASH + _word_token("binding")
        + _SCAN_SPACE + _SCAN_COLON),
    # Audit33 data-L1: a style url() is an image context,
    # so url(data:image/svg+xml) is no trigger.
    "url_lit": re.compile(
        _word_token("url", "lit") + _SCAN_SPACE
        + _SCAN_LPAREN + _SCAN_SPACE + r"[\"']?"
        + _SCAN_LEAD + _scheme_token(image_context=True, space_ok=True)),
    "url_ent": re.compile(
        _word_token("url", "ent") + _SCAN_SPACE
        + _SCAN_LPAREN + _SCAN_SPACE + r"[\"']?"
        + _SCAN_LEAD + _scheme_token(image_context=True, space_ok=True)),
}
# Reference first letters of the entity-first passes:
# o p j v d e b m u, both cases; Audit25 data-L3 adds
# s/f (search-ms/shell/file scheme first letters).
# Audit38 data-L3: generated from the first letters
# every entity-first pass can start with (handler/ping/
# scheme/expression/behavior/moz/url), scheme first
# letters included.
_ENTITY_FIRST_LETTERS = "".join(sorted(
    set("opjvdebmusf") | set(_SCHEME_FIRST_LETTERS)))
_ENTITY_FIRST_RE = re.compile(
    r"&#0*+(?:"
    + "|".join(str(ord(letter)) for letter in
               _ENTITY_FIRST_LETTERS
               + _ENTITY_FIRST_LETTERS.upper())
    + r")(?![0-9])|&#[xX]0*+(?:"
    + "|".join(format(ord(letter), "x") for letter in
               _ENTITY_FIRST_LETTERS
               + _ENTITY_FIRST_LETTERS.upper())
    + r")(?![0-9A-Fa-f])", re.IGNORECASE)
_CSS_DEFEAT_RE = re.compile(
    r"\\|/\*|&" + _ref_alternatives([92])
    + r"|&" + _ref_alternatives([47]) + r"\*"
    + r"|/&" + _ref_alternatives([42])
    + r"|&" + _ref_alternatives([47])
    + r"&" + _ref_alternatives([42]))
_CSS_DEFEAT_ENTITY_GATES = (
    "&#92", "&#x5c", "&#x5C", "&#47", "&#x2f", "&#x2F",
    "/&#42", "/&#x2a", "/&#x2A")
_LONG_DQUOTE_RE = re.compile(r'"[^"]{256,}')
_LONG_SQUOTE_RE = re.compile(r"'[^']{256,}")


def _active_trigger_present(window: str) -> bool:
    """Any handler/ping/scheme/style-danger shape, or a
    CSS escape/comment spelling, in raw form (see above).
    False positives only defeat the inert proof."""
    has_amp = "&" in window
    has_ctrl = ("\t" in window or "\r" in window
                or "\n" in window)
    # An equals/colon/paren token is literal or a reference.
    equals_possible = "=" in window or has_amp
    colon_possible = ":" in window or has_amp
    paren_possible = "(" in window or has_amp
    passes = _TRIGGER_PASSES
    if equals_possible and "on" in window \
            and passes["handler_lit"].search(window):
        return True
    if equals_possible and has_amp and "o&" in window \
            and passes["handler_o_ent_n"].search(window):
        return True
    if equals_possible and ("ping" in window
                            or (has_amp and ("p&" in window
                                             or "i&" in window
                                             or "n&" in window))) \
            and passes["ping_lit"].search(window):
        return True
    if colon_possible and (
            # Audit38 data-L3: every dangerous scheme word
            # trie-searched; an entity/control-split scheme
            # gates on its first letter instead.
            _DANGEROUS_WORD_RE.search(window)
            or "data" in window
            or ((has_amp or has_ctrl)
                and _SCHEME_FIRST_RE.search(window))) \
            and passes["scheme_lit"].search(window):
        return True
    if paren_possible and (
            "expre" in window
            or (has_amp and "e" in window)
            or (has_ctrl and "e" in window)) \
            and passes["expr_lit"].search(window):
        return True
    if colon_possible and (
            "behavior" in window
            or (has_amp and "b" in window)
            or (has_ctrl and "b" in window)) \
            and passes["behav_lit"].search(window):
        return True
    if colon_possible and (
            "moz" in window
            or (has_amp and "m" in window)
            or (has_ctrl and "m" in window)) \
            and passes["moz_lit"].search(window):
        return True
    if paren_possible and colon_possible and (
            "url" in window
            or (has_amp and "u" in window)
            or (has_ctrl and "u" in window)) \
            and passes["url_lit"].search(window):
        return True
    if has_amp and _ENTITY_FIRST_RE.search(window):
        for name in ("handler_ent_o", "ping_ent",
                     "scheme_ent", "expr_ent", "behav_ent",
                     "moz_ent", "url_ent"):
            if passes[name].search(window):
                return True
    if ("\\" in window or "/*" in window
            or (has_amp and any(
                gate in window
                for gate in _CSS_DEFEAT_ENTITY_GATES))) \
            and _CSS_DEFEAT_RE.search(window):
        return True
    return False


# An over-long tag body (over _MAX_ACTIVE_TAG_CHARS) with no
# quoted string of 256+ characters is at least 64 body tokens
# (ordinary characters / short quoted strings); either shape
# is a candidate that defeats the proof. False positives
# only continue the slow loop.
_OVERLONG_TAG_CANDIDATE_RE = re.compile(
    r"<[a-z][a-z0-9-]*\b"
    r"(?:[^>\"']|\"[^\"]{0,255}\"|'[^']{0,255}'){64}+")
_LONG_QUOTE_RE = re.compile(r"\"[^\"]{256,}|'[^']{256,}")


def _window_tags_inert(window: str) -> bool:
    """No tag in ``window`` can fire (see proof above)."""
    if _active_trigger_present(window):
        return False
    if _ACTIVE_TAG_CANDIDATE_RE.search(window):
        return False
    if _OVERLONG_TAG_CANDIDATE_RE.search(window):
        return False
    if '"' in window and _LONG_DQUOTE_RE.search(window):
        return False
    if "'" in window and _LONG_SQUOTE_RE.search(window):
        return False
    return True


def _remaining_text_inert(window: str, pos: int) -> bool:
    """No tag at/after ``pos`` can fire (see proof above)."""
    return _window_tags_inert(window[pos:])


_CONTROL_STRIP_TABLE = {9: None, 10: None, 13: None}


def _md_link_possible(window: str) -> bool:
    """Necessary conditions for _ACTIVE_MD_LINK_RE on the raw
    window: an anchor (](, ]: or <) and a scheme word, where
    tab/CR/LF may sit between scheme letters (stripped here
    in C). Audit23 data-M1: the regex itself scanned every
    window at ~0.02-0.09 s/MB even with no link shape."""
    if "](" not in window and "]:" not in window \
            and "<" not in window:
        return False
    # Audit25 data-L3: handler schemes gate the same way;
    # the colon is part of the gate word so prose "file"
    # or "shell" without a scheme colon stays cheap.
    # Audit38 data-L3: one trie search over the grown
    # handler set instead of a substring pass per word.
    if _MD_SCHEME_GATE_RE.search(window):
        return True
    if "\t" not in window and "\r" not in window \
            and "\n" not in window:
        return False
    stripped = window.translate(_CONTROL_STRIP_TABLE)
    return bool(_MD_SCHEME_GATE_RE.search(stripped))


# Audit24 data-M1: the entity-decoded markdown-link rule
# checked on the raw spelling, in passes split by anchor
# shape so each search starts from a literal. This is the
# same verdict as _ACTIVE_MD_LINK_RE over
# _html_decode_for_scan(window): every decoded character
# the rule can consume is spelled as a token above (anchor
# brackets/paren, lead run, scheme letters joined by
# tab/CR/LF, colon, slash), a decoded "<" is literal-only
# (a reference decodes to space), and the reference-label
# token counts decoded characters (a reference or named
# reference is one, and one decoding to "]" or newline
# ends the label). Distinct-entity soup contains none of
# the exact ingredient references, so the gate below
# rejects it in one C scan instead of a whole-window
# decode; sprinkling the ingredients still only pays the
# anchor-anchored passes, never a decode.
_MD_TAIL = _SCAN_LEAD + r"<?" + _SCAN_LEAD \
    + _scheme_token(md=True)
_MD_LABEL_TOKEN = (
    r"(?:[^\]\n&]|&(?:#(?:[xX](?![0]*5[dD]"
    r"(?![0-9A-Fa-f]))(?![0]*[aA](?![0-9A-Fa-f]))"
    r"[0-9A-Fa-f]+|(?![0]*93(?![0-9]))"
    r"(?![0]*10(?![0-9]))[0-9]+);?|"
    + "|".join(_named_body(name) for name in
               ("tab", "colon", "amp", "lt", "gt",
                "quot", "apos"))
    + r"|(?!(?:#(?:[xX][0-9A-Fa-f]+|[0-9]+)|"
    + "|".join(_named_body(name) for name in
               ("tab", "newline", "colon", "amp", "lt",
                "gt", "quot", "apos"))
    + r"))))")
# A decoded space/tab (refdef indent): space-decoding
# codes and tab, but not LF/CR (10/13, a/A and d/D hex).
_MD_SPACE_TAB_TOKEN = (
    r"(?:[ \t]|&(?:#0*+(?:[0-9]|11|12|1[4-9]|2[0-9]"
    r"|3[0-2]|34|38|39|60|62|12[7-9]|1[3-5][0-9])"
    r"(?![0-9]);?"
    r"|#[xX]0*+(?:[0-9]|[bBcC]|1[0-9a-fA-F]|20|22|26|27"
    r"|3[cCeE]|7[fF]|[89][0-9a-fA-F])(?![0-9A-Fa-f]);?|"
    + "|".join(_named_body(name) for name in
               ("tab", "amp", "lt", "gt", "quot", "apos"))
    + r"))")
_MD_PASSES = (
    re.compile(r"\]\(" + _MD_TAIL),
    re.compile(r"\](?:\(|&" + _ref_alternatives([40])
               + r")" + _MD_TAIL),
    re.compile(r"&" + _ref_alternatives([93])
               + r"(?:\(|&" + _ref_alternatives([40])
               + r")" + _MD_TAIL),
    # Audit33 data-L2: the autolink alternative judges
    # the data: active-document set too, like the
    # literal _ACTIVE_MD_LINK_RE autolink branch.
    re.compile(
        r"<" + _SCAN_LEAD + _scheme_token(md=True)),
    # A reference definition starts a decoded line: at
    # the window start, after a literal newline (the ^
    # anchor), or after a reference/named newline.
    re.compile(
        r"(?:^|&(?:" + _ref_alternatives([10]) + r"|"
        + _named_body("newline") + r"))"
        + _MD_SPACE_TAB_TOKEN + r"{0,3}"
        r"(?:\[|&" + _ref_alternatives([91]) + r")"
        + _MD_LABEL_TOKEN + r"{0,200}+"
        r"(?:\]|&" + _ref_alternatives([93]) + r")"
        + _SCAN_COLON + _MD_TAIL, re.MULTILINE),
)
# Exact ingredient references: colon (58/3a) and scheme
# first letters j/v/d/m/s/f (Audit25 data-L3). Bare digit
# substrings (the Audit23 gate) match inside unrelated
# references (&#1093; carries "93"); these do not.
_MD_COLON_REF_RE = re.compile(
    r"&" + _ref_alternatives([58]))
_MD_SCHEME_FIRST_REF_RE = re.compile(
    r"&" + _ref_alternatives([106, 118, 100, 109, 115, 102]))
_MD_NAMED_COLON_RE = re.compile(
    r"&" + _named_body("colon"))
_MD_ENT_ANCHOR_RE = re.compile(
    r"&" + _ref_alternatives([93, 40]))
# A reference definition needs a "]:" token pair; gate
# the label scan on the pair, not on "]" and "&" anywhere
# (sprinkled ingredients in entity soup paid the scan).
_MD_REFDEF_PAIR_RES = (
    re.compile(r"\]" + _SCAN_COLON),
    re.compile(r"&" + _ref_alternatives([93])
               + _SCAN_COLON),
)


def _entity_md_link_possible(window: str) -> bool:
    """Necessary conditions for _ACTIVE_MD_LINK_RE on the
    entity-decoded window, checked on the raw window: a
    decoded colon and a decoded scheme first letter, each
    literal or exact-reference/named spelled (Audit24
    data-M1; the Audit23 bare-digit gates matched inside
    distinct-entity soup)."""
    colon = ":" in window or (
        "&" in window and (
            _MD_COLON_REF_RE.search(window) is not None
            or (("colon" in window or "&c" in window
                 or "&#99" in window or "&#x63" in window
                 or "&#x63".upper() in window)
                and _MD_NAMED_COLON_RE.search(window)
                is not None)))
    if not colon:
        return False
    return (any(letter in window for letter in "jvdmsf")
            or ("&" in window
                and _MD_SCHEME_FIRST_REF_RE.search(window)
                is not None))


def _entity_md_inline_active(pattern, window: str) -> bool:
    """One inline-link entity pass, with the Audit33
    data-L1 markdown image-embed carve-out: a match whose
    decoded scheme is data:image/svg+xml and whose label
    is a ![...] embed is an image context, exactly as
    _md_link_has_active judges the literal spelling.
    Only the bounded match text is decoded, never the
    window."""
    for match in pattern.finditer(window):
        decoded = _html_decode_for_scan(
            match.group(0)).lower()
        if _DATA_SVG_SCHEME_RE.search(decoded) \
                and _md_image_embed(window, match.start()):
            continue
        return True
    return False


def _entity_md_link_has_active(window: str) -> bool:
    """_ACTIVE_MD_LINK_RE over the entity-decoded window,
    judged on the raw spelling (see above)."""
    if not _entity_md_link_possible(window):
        return False
    lit_anchor, lit_rbrack, ent_rbrack, autolink, \
        refdef = _MD_PASSES
    if "](" in window \
            and _entity_md_inline_active(lit_anchor, window):
        return True
    if "]" in window and "&" in window \
            and _entity_md_inline_active(lit_rbrack, window):
        return True
    ent_anchor = "&" in window \
        and _MD_ENT_ANCHOR_RE.search(window) is not None
    if ent_anchor \
            and _entity_md_inline_active(ent_rbrack, window):
        return True
    if "<" in window and autolink.search(window):
        return True
    if ("]:" in window
            or ("]" in window and "&" in window
                and _MD_REFDEF_PAIR_RES[0].search(window))
            or (ent_anchor
                and _MD_REFDEF_PAIR_RES[1].search(window))) \
            and refdef.search(window):
        return True
    return False


def _tag_end(text: str, start: int, limit: int) -> int:
    """Index of the '>' closing a tag scanned from ``start``
    (just past the tag name), quote-aware, or ``limit`` when it
    does not close within the bound. Possessive quantifiers keep
    the match linear on crafted quote soup (Python 3.11+)."""
    # Fuzz round 16: absurd bounds (None/float/bool/huge/negative)
    # refuse typed or clamp into the text, never raw
    # TypeError/OverflowError or a negative index.
    if not isinstance(text, str) or isinstance(start, bool) \
            or isinstance(limit, bool) \
            or not isinstance(start, int) \
            or not isinstance(limit, int):
        raise ValidationError("tag scan bounds must be integers")
    limit = min(max(limit, 0), len(text))
    start = min(max(start, 0), limit)
    match = _TAG_END_RE.match(text, start, limit)
    return match.end() - 1 if match else limit


def _strip_url_controls(value: str) -> str:
    """Remove tab/CR/LF, which browsers strip inside a URL
    scheme (java<TAB>script: still runs). Spaces are kept: a
    space ends a markdown destination and is not stripped from
    an href scheme, so compacting it would refuse prose."""
    # Fuzz round 22: non-text crashed replace() raw.
    if not isinstance(value, str):
        return ""
    # Fuzz round 29: lone surrogates passed through unencodable;
    # replace them (scan text only, never stored). No length cap:
    # the active scan must see the whole tag.
    # Audit21 data-M1: ASCII text carries no surrogates, and a
    # tag with no tab/CR/LF needs no copies at all -- the old
    # encode/decode plus three replaces ran per tag in a
    # tag-dense upload. Non-ASCII keeps the original path.
    if value.isascii():
        if "\t" not in value and "\r" not in value \
                and "\n" not in value:
            return value
    else:
        value = value.encode(
            "utf-8", errors="replace").decode("utf-8")
    return value.replace("\t", "").replace("\r", "") \
        .replace("\n", "")


# Audit25 data-L1 (comment half): a comment ends at -->
# regardless of quotes, so <!-- <a title='--><img
# onerror=...>'> stored -- the quote-aware walk swallowed
# the handler inside the quoted value, a downstream HTML
# tokenizer ends the comment at --> and the img is real.
# The segment after a --> that sits inside a quoted value
# is therefore judged as markup in its own right. The
# candidate regex only fires when that segment carries a
# trigger ingredient (handler/ping/scheme/active tag/
# entity/style-danger word), so dense benign comments
# (<!--x--> carries no quote at all) and quoted --> with
# inert text after it never pay the segment judge. The
# tempered possessive run to the first --> keeps the
# scan linear on -->-dense quoted text. No comment
# opener is required: the opener may sit past the
# callers' overlap tail while the close + handler sit in
# this window, and a quoted --> followed by a real
# handler shape is refused fail-closed either way (the
# same shape in an ordinary tag's quoted value with a
# </p> close stays allowed -- only --> ends a context
# the walk does not track).
_COMMENT_CLOSE_TRIGGER = (
    r"(?:<(?:" + _ACTIVE_TAG_PATTERN
    + r"|script|svg|html)(?![a-z0-9-])"
    r"|on[a-z][a-z0-9]*\s*=|ping\s*="
    r"|java|vbscript|data|&#|"
    + _trie_pattern(
        _HANDLER_SCHEMES,
        lambda char, depth: re.escape(char), "")
    + r"\s*:"
    r"|(?:url|expression|behavior|-moz-binding)\s*[:(])")


def _comment_close_re(quote: str) -> re.Pattern:
    return re.compile(
        quote + r"(?:(?!-->)[^" + quote + r"])*+-->"
        + r"(?=[^" + quote + r"]*?" + _COMMENT_CLOSE_TRIGGER
        + r")([^" + quote + r"]*)(?:" + quote + r"|\Z)")


_COMMENT_CLOSE_RES = (_comment_close_re("'"),
                      _comment_close_re('"'))


def _comment_close_hides_active(window: str,
                               depth: int) -> bool:
    if "-->" not in window \
            or ("'" not in window and '"' not in window):
        return False
    for pattern in _COMMENT_CLOSE_RES:
        for match in pattern.finditer(window):
            # Nested quoted --> shapes recurse on a strictly
            # shorter segment; past a small depth refuse
            # fail-closed instead of recursing on crafted
            # alternating-quote nesting.
            if depth >= 8:
                return True
            if _text_has_active(match.group(1), depth + 1):
                return True
    return False


def _text_has_active(window: str, _depth: int = 0) -> bool:
    """Active HTML/script shapes in one lowercased text window
    (Audit11 data-L4). Tag walk is linear: the search position
    only moves forward and each tag is scanned quote-aware up to
    _MAX_ACTIVE_TAG_CHARS. Audit17 data-L1: a tag that does not
    close within that window while more window follows refuses
    fail-closed (like the OOXML walk) -- padding a handler /
    javascript: href / ping past 16 KiB of spaces used to store.
    Trade: a legitimate single tag over 16 KiB (a long data-URI
    image, a giant inline style) is refused; split or link it.
    A tag unclosed only because the window ends is not refused
    here: its start sits inside the callers' overlap tail, so
    the next window re-judges it whole."""
    if not isinstance(window, str):
        return True  # fuzz round 16: fail closed
    window = _scan_text(window)
    if any(marker in window for marker in _ACTIVE_TEXT_MARKERS):
        return True
    # Audit25 data-L1: bogus declaration (<!foo ...>) --
    # a bogus comment in HTML content, ending at the
    # first ">" regardless of quotes (see markers above).
    # Real comments (<!--) stay allowed; their close is
    # judged by _comment_close_hides_active below.
    if "<!" in window and _BOGUS_DECL_RE.search(window):
        return True
    if _comment_close_hides_active(window, _depth):
        return True
    # The link rule itself allows tab/CR/LF inside the scheme
    # word (Audit14 data-L2, _scheme_pattern above), so a literal
    # [x](java<TAB>script:...) destination is refused here.
    # Audit23 data-M1: substring gates first (see
    # _md_link_possible); the regex only runs when an anchor
    # and a scheme word are both present.
    if _md_link_possible(window) \
            and _md_link_has_active(window):
        return True
    # Audit13 data-L2: entity-encoded markdown link targets
    # ([x](&#106;avascript:...) / [x](javascript&#58;...)) are
    # decoded by downstream renderers; judge the decoded window
    # by the same link rule. An entity tab inside the scheme
    # ([x](java&#9;script:...)) decodes to a literal tab the
    # scheme pattern allows.
    # Audit24 data-M1: judged on the raw spelling in
    # anchor-anchored passes, never by decoding the whole
    # window (distinct references made that ~1 s/MB).
    if "&" in window and _entity_md_link_has_active(window):
        return True
    if "<" not in window:
        return False
    # Audit24 data-M2: a window with no trigger shape, no
    # active-tag candidate, no over-long candidate and no
    # long quoted string is inert as a whole (see
    # _window_tags_inert); dense attribute-bearing tags
    # skip the inert-run regex entirely. The "=" gate is
    # only an optimisation choice: every trigger judge
    # needs an equals token, and a window without a literal
    # one keeps the run/slow path below unchanged.
    if "=" in window and _window_tags_inert(window):
        return False
    # Audit23 data-M1: inert tag/text runs skip in C (see
    # _inert_run_pattern); the slow judge below handles one
    # non-run tag at a time, exactly as before.
    inert_run = (_INERT_RUN_ACTIVE
                 if _ACTIVE_TAG_CANDIDATE_RE.search(window)
                 else _INERT_RUN)
    window_len = len(window)
    pos = 0
    slow_tags = 0
    next_inert_proof = 1024
    while True:
        run = inert_run.match(window, pos)
        if run is not None and run.end() > pos:
            pos = run.end()
            if pos >= window_len:
                return False
            continue
        match = _ACTIVE_TAG_START_RE.search(window, pos)
        if match is None:
            return False
        if match.group(1) in _ACTIVE_TEXT_TAGS:
            return True
        limit = min(window_len, match.start()
                    + _MAX_ACTIVE_TAG_CHARS)
        # Audit21 data-M1: _tag_end inlined -- bounds here are
        # already valid ints inside the window, so its fuzz
        # validation and clamping were per-tag overhead in a
        # tag-dense upload. Same regex, same result.
        end_match = _TAG_END_RE.match(window, match.end(), limit)
        i = end_match.end() - 1 if end_match else limit
        if i >= limit and limit < len(window):
            # Audit17 data-L1: over-long tag, more window
            # follows -- attribute content past the window
            # would never be judged. Refuse fail-closed.
            return True
        raw_tag = window[match.start():i]
        # Audit14 data-L2: decode entities and strip tab/CR/LF
        # BEFORE the fast-path substring checks. The old order
        # gated on the raw tag, so href="java<TAB>script:..."
        # contained no "javascript"/"on"/"data"/"&" substring and
        # was never judged, even though browsers strip the tab
        # and run the scheme. Generic on* handlers (marquee
        # onstart/onfinish/onbounce included) are judged below
        # on the decoded tag.
        # Audit18 data-L1: lower the decoded tag -- an entity
        # spelling of an uppercase letter (&#74;avascript:,
        # on&#67;lick=) decodes past the window lowercasing and
        # past every lowercase scheme/handler pattern.
        tag = _html_decode_for_scan(raw_tag).lower() \
            if "&" in raw_tag else raw_tag
        # Audit21 data-M1: _strip_url_controls inlined for the
        # tag loop. The tag carries no lone surrogates here
        # (the window went through _scan_text and decoded
        # character references refuse surrogate code points),
        # so only tab/CR/LF removal remains, and a tag without
        # them is already compact -- no copies per tag.
        compact = tag.replace("\t", "").replace("\r", "") \
            .replace("\n", "") \
            if "\t" in tag or "\r" in tag or "\n" in tag else tag
        # Fast path: no handler name or active scheme substring
        # in the decoded, compacted tag means it cannot match
        # either rule. Audit18 data-L1: style=/srcset= tags are
        # judged regardless -- a CSS-escaped scheme
        # (url(\6aavascript:...)) carries no scheme substring.
        has_on = "on" in compact
        has_ping = "ping" in compact
        has_scheme_word = (
            "data" in compact or "ſ" in compact
            # Audit25 data-L3 / Audit38 data-L3: handler-
            # scheme words (compact is tab-stripped, so a
            # scheme spells contiguously), trie-searched.
            or _DANGEROUS_WORD_RE.search(compact)
            is not None)
        if has_on or has_ping or has_scheme_word \
                or "style" in compact or "srcset" in compact:
            # Audit21 data-M1: each judge is gated on the
            # substring its pattern cannot match without, so a
            # srcset/style tag no longer also pays the scheme
            # regex, the quoted-value strip and both handler
            # regexes (and an onerror caption pays no scheme
            # regex). Compact has tab/CR/LF removed and is
            # lowercased, so an active scheme spells its word
            # contiguously here -- ſ for s is the one spelling
            # the substring misses, hence its own gate (also
            # added to the outer fast-path gate, which missed
            # a javaſcript: href entirely before this fix). A
            # handler/ping match likewise spells on/ping in
            # the tag, and therefore in compact.
            if has_scheme_word \
                    and _ACTIVE_ATTR_SCHEME_RE.search(compact):
                return True
            if _tag_style_srcset_has_active(compact):
                return True
            # Event handlers count only outside quoted attribute
            # values: alt="onerror=x" is a caption, not a handler.
            # Audit15 data-L6: ping= beacons judged the same way.
            if has_on or has_ping:
                unquoted = _QUOTED_VALUE_RE.sub('""', tag)
                if (has_on
                        and _ACTIVE_HANDLER_RE.search(unquoted)) \
                        or (has_ping
                            and _ACTIVE_PING_RE.search(unquoted)) \
                        or ("/" in unquoted
                            and _tag_slash_active_attr(
                                unquoted, has_on, has_ping)):
                    # Audit24 data-L1: slash-run separators
                    # the regexes miss, judged by attribute
                    # tokenisation (see _tag_slash_active_attr).
                    return True
        # Past this tag when it closed; past the scanned span
        # when it did not (unclosed/over-long), never backwards.
        pos = i + 1 if i < limit else limit
        if pos <= match.start():  # pragma: no cover - progress guard
            pos = match.start() + 1
        slow_tags += 1
        if slow_tags >= next_inert_proof:
            # Audit23 data-M1: many slow tags and none fired;
            # if the rest of the window provably cannot fire
            # either, stop instead of judging every remaining
            # tag in Python. A failed proof re-checks only
            # after four times as many slow tags, so proof
            # scans stay a small fraction of the window work.
            if _remaining_text_inert(window, pos):
                return False
            next_inert_proof = slow_tags * 4 + 1024


_FIELD_TOKEN_RE = re.compile(r'''"([^"]*)"|'([^']*)'|(\S+)''')


def _hyperlink_field_has_active(rest: str) -> bool:
    """HYPERLINK field target scheme (Audit18 data-L2).

    The target is the first positional token; switch arguments
    (bookmark/tooltip/frame switch args) are not targets, so
    a bookmark jump and a tooltip mentioning a scheme stay
    allowed, while the positional target is judged by the
    active-scheme rule however it is quoted."""
    if not isinstance(rest, str):
        return True  # fail closed
    tokens = []
    for match in _FIELD_TOKEN_RE.finditer(rest):
        tokens.append(next(
            g for g in match.groups() if g is not None))
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if len(token) >= 2 and token[0] == "\\" \
                and token[1].isalpha():
            # Switch: l/o/t consume one argument token, unless
            # the argument is attached (\\o"tip").
            if token[1].casefold() in "lot" and len(token) == 2:
                index += 2
            else:
                index += 1
            continue
        return _active_url_scheme(token)
    return False


def _field_instruction_has_active(instruction: str) -> bool:
    """One Word field instruction (Audit11 data-L3): DDE/DDEAUTO
    fields always; INCLUDETEXT/INCLUDEPICTURE/LINK/IMPORT/RD/
    SUBDOCUMENT only with a remote/absolute target, so a local
    relative include and ordinary PAGE/TOC/HYPERLINK/REF fields
    stay allowed. The same words in document text never reach
    here -- only instrText/fldSimple content does.
    Audit17 data-L5: DATABASE (ODBC/DSN query on field update),
    MACROBUTTON (runs a named macro on double-click) and PRINT
    (PostScript to the printer) are active by definition, with
    no local-only shape, so they refuse always like DDE.
    Audit19 data-L1: GOTOBUTTON is the MACROBUTTON twin (jumps
    to / runs a named macro or bookmark target on double-
    click) and refuses always too; the earlier comment here
    wrongly called it inert. The remaining field codes
    (PAGE/TOC/REF/ASK/FILLIN/AUTOTEXT/eq/form fields...)
    fetch nothing and run nothing.
    Audit18 data-L2: a HYPERLINK field is click-only for an
    ordinary https/mailto/bookmark target, but a
    javascript:/vbscript:/data:text/html target runs on that
    click -- the same scheme rule the external hyperlink
    relationship scan already applies. MACROBUTTON and the
    external-rel scheme check landed with Audit17; pinned by
    the Task 475 tests.
    Audit20 data-L3: FILENAME (with \\p, the opener's full
    path), USERNAME, USERADDRESS and USERINITIALS disclose
    the opener's path/identity when fields update on open
    (w:updateFields, judged in the OOXML walk below) and leak
    it if the file is returned or shared -- refused always,
    like the CELL("filename")/INFO("directory") formulas."""
    if not isinstance(instruction, str):
        return True  # fuzz round 16: fail closed
    text = _xml_unescape_value(instruction).strip()
    if _FIELD_DDE_RE.search(text):
        return True
    first = re.match(r"([A-Za-z]+)\b", text)
    if first and first.group(1).upper() in (
            "DATABASE", "MACROBUTTON", "GOTOBUTTON", "PRINT",
            "FILENAME", "USERNAME", "USERADDRESS",
            "USERINITIALS"):
        return True
    if first and first.group(1).upper() == "HYPERLINK":
        return _hyperlink_field_has_active(text[first.end():])
    if first and first.group(1).upper() in (
            "INCLUDETEXT", "INCLUDEPICTURE", "LINK", "IMPORT",
            "RD", "SUBDOCUMENT"):
        return bool(_FIELD_REMOTE_TARGET_RE.search(
            text[first.end():]))
    return False


def _formula_has_active(content: str) -> bool:
    """One spreadsheet formula (Audit11 data-L3): DDE pipe
    references, external-workbook references and remote/COM
    functions. Pipe inside a quoted string, a structured-reference
    bracket, or a plain single-quoted sheet name ('a|b'!A1) is
    data, not DDE. Audit14 data-M2: external references are
    judged by shape, not by a workbook-extension list --
    [Book]Sheet!A1, [Book.txt]Sheet!A1, [1]Sheet!A1, [1]!Name,
    [Book]DefinedName, quoted path/URL references and
    INDIRECT(...) all refuse, while structured references
    (Table1[Amount], Table1[[#All],[Amount]], [@Amount]) and
    plain quoted sheet names stay allowed."""
    if not isinstance(content, str):
        return True  # fuzz round 16: fail closed
    content = _scan_text(content)
    # Fast path: no pipe/bracket/quote/entity and no
    # active-function name substring means an ordinary formula.
    # Audit14 data-M2: a single quote can open a quoted
    # path/URL reference ('C:\...\[Book]Sheet'!A1) with no
    # bracket or pipe at all, and INDIRECT is an active
    # function, so both defeat the fast path.

    lowered = content.lower()
    if "|" not in content and "[" not in content \
            and "'" not in content \
            and "&" not in content and not any(
                name in lowered
                for name in _FORMULA_ACTIVE_NAME_SUBSTRINGS):
        return False
    text = _xml_unescape_value(content).strip()
    if text.startswith("="):
        text = text[1:]
    if _formula_hyperlink_has_active(text) \
            or _formula_cell_info_has_active(text):
        return True
    no_strings = re.sub(r'"(?:[^"]|"")*"', '""', text)
    if _FORMULA_ACTIVE_FN_RE.search(no_strings):
        return True
    # Audit14 data-M2: quoted path/URL references. A plain
    # single-quoted sheet name ('My Sheet'!A1, 'O''Brien'!A1,
    # 'a|b'!A1) contains none of / \ : [ ] -- Excel forbids
    # them in sheet names -- so a '...'! segment carrying one
    # is a file path, UNC share, URL or bracketed external
    # book: 'C:\folder\Book'!A1, '\\server\share\Book'!A1,
    # 'https://example.invalid/Book'!A1, '[Book]Sheet'!A1.
    # Linear partition scan: '' is an escaped quote inside the
    # segment, each character is visited once, and an unclosed
    # quote ends the scan (the pipe check below still judges
    # the DDE shape of what remains).
    pos = 0
    while True:
        start = no_strings.find("'", pos)
        if start < 0:
            break
        end = start + 1
        while end < len(no_strings):
            if no_strings[end] == "'":
                if end + 1 < len(no_strings) \
                        and no_strings[end + 1] == "'":
                    end += 2  # escaped quote, segment continues
                    continue
                break
            end += 1
        if end >= len(no_strings):
            break  # unclosed quote: no '...'! segment here
        if end + 1 < len(no_strings) \
                and no_strings[end + 1] == "!" and any(
                    char in _FORMULA_QUOTED_PATH_CHARS
                    for char in no_strings[start + 1:end]):
            return True
        pos = end + 1
    # Audit13 data-M3: one linear pass over bracket spans. Each
    # span runs from a "[" to the next "]" (the same leftmost,
    # non-overlapping spans the old re.sub stripped, and the
    # only spans an external-book match could use, since
    # [^\]]+ cannot cross a "]"). A span whose content ends in
    # a workbook extension with at least one character before
    # the dot is an external-book reference ([Book.xlsx],
    # [[Book.xlsx] -- the inner "[" is span content, as before;
    # [.xlsx] alone is not). Spans are replaced by "[]" for the
    # pipe check, so a structured-reference pipe stays data.
    # The search position only moves forward: a run of "["
    # with no "]" costs one find, not one rescan per bracket.
    # Audit14 data-M2: the extension list was the whole rule,
    # so [Book]Sheet!A1, [Book.txt]Sheet!A1 and the
    # external-link index form [1]Sheet!A1 / [1]!Name passed.
    # A bracket span is now also an external reference when
    # (a) a sheet token and "!" follow it ([Book]Sheet!,
    # [1]!, '[Book]My Sheet'! -- the token may carry the
    # closing quote or a bracketed file-name tail), or
    # (b) a defined name follows it and no table name precedes
    # it ([Book]MyName, [Book.txt]MyName at the start or after
    # an operator/quote; Table1[Amount] is a structured
    # reference because the table name touches the bracket).
    # Structured specifiers starting with # or @ ([#All],
    # [@Amount], [@[Column]]) are exempt from both: they are
    # table-internal by construction, and their following
    # character is a comma/bracket/operator in every valid
    # shape, so the "!" lookahead cannot fire on them either.
    parts: list[str] = []
    pos = 0
    while True:
        start = no_strings.find("[", pos)
        if start < 0:
            parts.append(no_strings[pos:])
            break
        end = no_strings.find("]", start + 1)
        if end < 0:
            parts.append(no_strings[pos:])
            break
        span = no_strings[start + 1:end].casefold()
        if any(span.endswith(ext) and len(span) > len(ext)
               for ext in _FORMULA_EXTERNAL_BOOK_EXTS):
            return True
        if span and span[0] not in "#@":
            after = no_strings[end + 1:end + 2]
            before = no_strings[start - 1:start]
            # A table name touching the bracket makes it a
            # structured reference (Table1[Amount], even in an
            # intersection with a sheet reference); an external
            # book bracket only ever follows an operator, a
            # quote, a path separator or the formula start.
            if not (before.isalnum()
                    or before in ("_", ".", "$", "]")):
                if _FORMULA_AFTER_BRACKET_RE.match(
                        no_strings, end + 1):
                    return True
                if (after.isalpha() or after in ("_", "\\")) \
                        and "[" not in span:
                    return True
        parts.append(no_strings[pos:start])
        parts.append("[]")
        pos = end + 1
    stripped = "".join(parts)
    if "|" not in stripped:
        return False
    # A plain single-quoted sheet name ('a|b'!A1) is data, not
    # DDE. Linear scan for the old
    # '[^'\s/\\:]*\|[^'\s/\\:]*'! shape, which backtracked
    # quadratically over "'a|a|a|..." runs (same Audit13 data-M3
    # class): each candidate segment lies between consecutive
    # quotes (or ends at a disallowed character), so segments
    # partition the text and no span is rescanned.
    parts = []
    pos = 0
    while True:
        start = stripped.find("'", pos)
        if start < 0:
            parts.append(stripped[pos:])
            break
        end = start + 1
        while end < len(stripped) and stripped[end] not in "'/\\:" \
                and not stripped[end].isspace():
            end += 1
        if (end < len(stripped) and stripped[end] == "'"
                and "|" in stripped[start + 1:end]
                and end + 1 < len(stripped)
                and stripped[end + 1] == "!"):
            parts.append(stripped[pos:start])
            parts.append("Sheet!")
            pos = end + 2
        else:
            parts.append(stripped[pos:start + 1])
            pos = start + 1
    return "|" in "".join(parts)


# Audit17 data-L4: DTD declarations and XInclude. Legitimate
# OOXML parts carry neither a DOCTYPE internal subset / ENTITY
# declaration (XXE / entity expansion in downstream XML
# tooling) nor an xi:include element; a bare DOCTYPE with no
# subset and no SYSTEM/PUBLIC external DTD stays allowed.
# Audit19 data-M1: the old single regex
# ``<!DOCTYPE[^>\[]*\[`` / ``...*\b(?:SYSTEM|PUBLIC)\b``
# rescanned to end-of-part for every repeated ``<!DOCTYPE``
# with no ``>``/``[`` after it -- quadratic in part size
# (202k chars ~0.5-2.5 s, 16 MiB scanned-XML cap, and the
# shape compresses to a small upload). The walk below keeps
# the exact same verdicts in one forward pass: each
# DOCTYPE's preamble runs to the next ``>`` or ``[``
# (whichever first, quotes not honoured, as before); a ``[``
# first is an internal subset, SYSTEM/PUBLIC as a word in
# the preamble is an external DTD. DOCTYPEs inside a
# preamble already judged share its terminator and a subset
# of its preamble, so they cannot change the verdict and
# are skipped; a preamble with no terminator at all is
# judged once over the remainder and ends the walk. Every
# character is examined by at most one preamble scan.
_OOXML_ENTITY_RE = re.compile(r"<!ENTITY\b", re.IGNORECASE)
_OOXML_DOCTYPE_RE = re.compile(r"<!DOCTYPE", re.IGNORECASE)
_OOXML_DTD_EXTERNAL_RE = re.compile(
    r"\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)


def _ooxml_dtd_has_active(text: str) -> bool:
    """DTD/ENTITY verdict for one OOXML part text (Audit17
    data-L4, linearised Audit19 data-M1; see above)."""
    if not isinstance(text, str):
        return True  # fail closed, as the other scan judges
    if _OOXML_ENTITY_RE.search(text):
        return True
    pos = 0
    # Next "[" at or after the last probe, cached: probing
    # afresh per DOCTYPE rescans to end-of-part whenever no
    # "[" exists at all (the same quadratic in C). Probes
    # only move forward, so their scans stay disjoint.
    bracket = -2  # not probed yet; -1 means none remains
    while True:
        match = _OOXML_DOCTYPE_RE.search(text, pos)
        if match is None:
            return False
        gt = text.find(">", match.end())
        if bracket != -1 and bracket < match.end():
            bracket = text.find("[", match.end())
        if bracket >= 0 and (gt < 0 or bracket < gt):
            return True  # internal subset opens first
        end = gt if gt >= 0 else len(text)
        # pos/endpos keep \b honest at the preamble start:
        # "<!DOCTYPESYSTEM" has no word boundary before
        # SYSTEM and stays allowed, exactly as the old regex.
        if _OOXML_DTD_EXTERNAL_RE.search(text, match.end(), end):
            return True
        if gt < 0:
            return False  # no terminator: remainder judged once
        pos = gt + 1
_OOXML_XINCLUDE_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":include\b"
    r"|include\b[^>]{0,4096}?2001/XInclude)",
    re.IGNORECASE)
# Audit17 data-L3: SVG-shaped parts (an svg root / SVG
# namespace / SMIL animation element) get the HTML-active
# attribute scan the element vocabulary missed: on* handlers,
# javascript:/vbscript:/data:text/html link targets, external
# image/use references and style imports. Word renders SVG
# statically, but a browser/SVG viewer honours all of these.
# Ordinary OOXML vocabulary is untouched: the tier only runs
# on SVG-shaped parts, and attribute values are judged
# entity-decoded, outside quoted-value false positives.
_OOXML_SVG_SHAPE_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?(?:svg|animate|animateTransform"
    r"|animateMotion|animateColor|set)\b"
    r"|www\.w3\.org/2000/svg",
    re.IGNORECASE)
_OOXML_ANY_TAG_RE = re.compile(r"<([a-zA-Z][^\s<>/=]*)")
_OOXML_HANDLER_NAME_RE = re.compile(r"on[a-z][a-z0-9]*$")
# Audit28 data-M2: the bulk grammar above was the next
# dense shape (zip4 docx x 20,000 tags: an apostrophe in a
# double-quoted value stored 21.410 s, a unicode attribute
# name 16.282 s, "<" in a value 10.387 s, dense animate
# 7.839 s, image href="#..." 6.500 s, against 2.374 s
# paragraph / 3.682 s distinct-rect controls; unquoted and
# valueless attributes likewise in exploration). The
# grammar widens only where the walk's own judgement is
# provably unchanged:
# * Quote-aware values: the other quote may appear inside
#   a quoted value, but after the first inner quote no "="
#   may be followed by whitespace or a quote -- exactly
#   the shape the walk's attribute regex (which ends a
#   value at either quote) would re-read as a further
#   attribute (title="x' onload='evil" stays non-bulk and
#   the walk refuses it). "it's 5" and 'say "hi" there'
#   are bulk; a spaced "=" after an inner quote is not.
# * Attribute/tag names take unicode word characters, the
#   same class the walk's attribute regex captures; the
#   handler/href/src/location lookaheads run IGNORECASE,
#   which also folds the long-s/Kelvin spellings the
#   walk's casefold would judge as those names.
# * Unquoted and valueless attributes are bulk: the walk's
#   attribute regex captures neither, so it judges the tag
#   on its quoted attributes alone. Handler/href/src/
#   location names stay excluded in every form.
# * href/src with a fragment-only value are bulk on any
#   local (image/use/feImage included): the scheme and
#   external-target judgements both pass a value whose
#   first character is "#", entity decoding included.
# * The SMIL animate/set family is bulk when every value
#   carries no ":" and no "&": no value segment can then
#   spell an active scheme, directly or entity-decoded
#   (a fragment href/src is the one exception, as above).
# * A "<letter" inside a quoted value breaks the count
#   equality without being a walk-visited tag. The strip
#   proof below covers it: removing every bulk tag leaves
#   no any-tag/content-tag start behind, so every such
#   start was a bulk start or sat inside a bulk span the
#   walk jumps over. It runs only when the count
#   shortfall is no larger than the "<" count inside bulk
#   spans, so ordinary shapes pay nothing for it.
# Audit29 data-M2: the next ordinary spellings paid the
# per-tag walk (zip4 docx x 20,000 tags, 0.517 s rect
# control: a relative link href 4.369 s, a relative
# image href 3.704 s, an apostrophe plus spaced equals
# in a title 3.786 s, a two-colon attribute name
# 3.519 s). The grammar widens only where the walk's
# judgement is provably unchanged:
# * href/src/location with a plain relative value are
#   bulk: no colon and no "&" anywhere, no leading "//"
#   and no leading control/space, so neither the
#   dangerous-scheme judgement nor the image/use
#   external-target judgement (http/https///file:) can
#   fire, entity decoding included. Anything else --
#   a scheme, an entity, a protocol-relative target --
#   stays non-bulk and the walk judges it exactly.
# * After an inner quote, "=" may be spaced as long as
#   no quote follows it (after optional whitespace):
#   the walk's attribute regex re-reads a further
#   attribute only from a name="value" shape, so
#   title="it's a = b" stays one benign attribute while
#   title="x' onload = 'evil" stays non-bulk and the
#   walk refuses it. The handler-smuggling guard holds.
# * Attribute names take any number of colon segments;
#   the excluded-local lookahead and the link-attribute
#   alternative both account for every prefix segment,
#   so a:b:onload / a:b:href judge by their local name
#   exactly as the walk's rsplit(":", 1) does. Tag names
#   keep their one-colon grammar, so a two-colon judged
#   local (a:b:foreignObject) stays non-bulk.
# Audit30 data-M2: ordinary href spellings just past
# the relative-value charset paid the per-tag walk
# again (zip4 docx x 20,000 tags, 0.575 s rect control,
# 1.100 s relative href: query-amp href 3.567 s store /
# 3.519 s extract, ordinary https href 3.379 s, paren
# href 3.214 s, brackets/space/unquoted/colon-in-path/
# entity-amp shapes ~5.4-9.8 s). The link grammar is
# now judgement-shaped instead of charset-shaped: a
# quoted href/src/location value is bulk when its
# entity-decoded form provably cannot fire the
# dangerous-scheme judgement (no colon, a scheme-
# breaking character before the first colon with no
# character reference before the break, a non-dangerous
# scheme, data: that is not text/html, or a fragment)
# and cannot fire the image/use external judgement
# (no leading // after stripped controls, http/https
# values bulk only on locals that judgement does not
# apply to). Tab/CR/LF and the long-s spelling are
# scheme-transparent, never break characters, and a
# character reference before the break/scheme decision
# stays non-bulk, so entity/tab-split schemes take the
# exact walk. Animate link/generic values are bulk
# segment by segment under the same proof (a fragment
# segment included), so a ;-separated dangerous
# segment stays non-bulk. Unquoted/valueless link
# attributes are bulk like other unquoted attributes:
# the walk's attribute regex captures neither. After
# an inner quote, a further name='value' shape is bulk
# only when the inner local name is no handler/link
# name, so title="it's a = 'b'" is bulk while
# title="x' onload = 'evil" stays non-bulk and refuses.
# Attribute names take empty colon segments and a
# trailing colon (a::b, a:b:), judged by local name in
# the lookaheads; generic tag names take any colon
# segments, with the always-judged locals
# (foreignObject, animate/set, image/use/feImage)
# excluded at every prefix depth.
# Audit31 data-M2: inner-quote/entity href spellings
# re-armed the per-tag walk (zip4 docx x 20,000 tags,
# 0.689/0.598 s rect control store/extract on this
# tree: href apostrophe 6.682/4.907 s, https apostrophe
# 6.683/6.022 s, page&#39;s 5.585/4.503 s, tab-split
# https 5.266/5.199 s, &#104;ttps 5.492/6.022 s,
# no-space attributes 3.191/3.343 s, image apostrophe
# 3.608/3.400 s, animate values &#59; 2.418/3.162 s
# against 0.718/0.869 s plain ;). The grammar widens
# judgement-shaped only: a link value is a judgement
# prefix plus an inner other-quote with benign
# further-attribute shapes after it (the walk capture
# ends at the inner quote; handler/link smuggling
# after it stays non-bulk), character references are
# classified by decoded code point (break references
# are break characters, scheme-letter/hyphen/colon/tab
# references stay non-bulk except the https spelling
# on https/animate kinds), tab/CR/LF inside a scheme
# word is transparent with the dangerous spellings
# excluded transparently, the animate segment
# separator may be spelled &#59;, and attributes may
# abut a quoted value. Entity-split schemes, handler
# smuggling and external image/use targets (entity
# protocol-relative included) still refuse in the walk.
_OOXML_BULK_NAME = r"[\w:.-]++"
_OOXML_BULK_INNER_EXCLUDED = (
    r"(?!(?:[\w.-]*+:)*?"
    # Audit32 data-L1 (Task 651): srcset is judged in the
    # walk now, so an inner-quote smuggled srcset is no
    # benign further attribute either.
    r"(?:on[a-z][a-z0-9]*|href|src|location|srcset"
    r"|imagesrcset)"
    r"(?![\w:.-]))")


def _ooxml_char_ref(dec: str, hex_digits: str) -> str:
    """Character reference decoding to one of the given
    decimal/hex code points (leading zeros allowed, as
    the walk's decoder strips them)."""
    return (r"&#(?:0*(?:" + dec + r");"
            r"|[xX]0*(?:" + hex_digits + r");)")


def _ooxml_char_ref_not(dec: str, hex_digits: str) -> str:
    """Character reference decoding to any code point
    except the given decimal/hex ones (an out-of-range
    or surrogate reference decodes to U+FFFD in the
    walk, a break character, and is included)."""
    return (r"&#(?:(?!0*(?:" + dec + r");" + r")[0-9]+"
            r"|[xX](?!0*(?:" + hex_digits
            + r");" + r")[0-9A-Fa-f]+);")


# Audit31 data-M2 character-reference classes, judged
# by decoded code point: a reference that decodes to a
# scheme-break character (not a letter/long-s/hyphen,
# not tab/CR/LF, not a colon) breaks the scheme
# exactly as the literal character does, quote
# included (page&#39;s.html); one that decodes to a
# scheme letter, hyphen, colon or tab/CR/LF stays
# non-bulk, so entity-split schemes (&#106;avascript:,
# ms&#45;word:, javascript&#58;, java&#9;script:)
# take the exact walk and refuse there. A break-first
# reference additionally excludes the stripped leading
# controls/space (&#32;javascript: refuses in the
# walk, so it is no break there).
# Audit38 data-L3: digits are scheme characters too
# (tn3270), literal and reference-spelled alike.
_OOXML_ENT_BREAK = _ooxml_char_ref_not(
    r"9|10|13|45|4[8-9]|5[0-7]|58|6[5-9]|7[0-9]|8[0-9]|90"
    r"|9[7-9]|1[01][0-9]|12[0-2]|383",
    r"9|a|d|2d|3[0-9a]|4[1-9a-f]|5[0-9a]|6[1-9a-f]"
    r"|7[0-9a]|17f")
_OOXML_ENT_BREAK_FIRST = _ooxml_char_ref_not(
    r"[0-9]|[12][0-9]|3[0-2]|45|4[8-9]|5[0-7]|58|6[5-9]"
    r"|7[0-9]|8[0-9]|90|9[7-9]|1[01][0-9]|12[0-2]|383",
    r"[0-9a-f]|1[0-9a-f]|20|2d|3[0-9a]|4[1-9a-f]|5[0-9a]"
    r"|6[1-9a-f]|7[0-9a]|17f")
_OOXML_ENT_STRIP = _ooxml_char_ref(
    r"[0-9]|[12][0-9]|3[0-2]",
    r"[0-9a-f]|1[0-9a-f]|20")
_OOXML_ENT_SLASH = _ooxml_char_ref(r"47", r"2f")
_OOXML_ENT_SEMI = _ooxml_char_ref(r"59", r"3b")
_OOXML_ENT_TAB = _ooxml_char_ref(r"9|10|13", r"9|a|d")
_OOXML_ENT_COLON = _ooxml_char_ref(r"58", r"3a")
# Audit32 data-M4: character references decoding to a
# scheme letter/hyphen/long-s are scheme characters
# in the judgement prefix (page&#45;1.html,
# p&#97;ge.html bulk-judge), with the dangerous
# spellings excluded in the same entity-tolerant
# form below, so an entity-split dangerous scheme
# (&#106;avascript:, ms&#45;word:, javascript&#58;,
# java&#9;script:) stays non-bulk and refuses in the
# walk exactly as before.
_OOXML_ENT_SCHEME = _ooxml_char_ref(
    r"45|4[8-9]|5[0-7]|6[5-9]|7[0-9]|8[0-9]|90|9[7-9]"
    r"|1[01][0-9]|12[0-2]|383",
    r"2d|3[0-9]|4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]"
    r"|17f")
_OOXML_ENT_LETTER = _ooxml_char_ref(
    r"6[5-9]|7[0-9]|8[0-9]|90|9[7-9]|1[01][0-9]"
    r"|12[0-2]|383",
    r"4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]|17f")
# (No entity scheme-continuation class: a scheme
# word carrying an entity letter/hyphen/colon before
# its colon stays non-bulk, so the dangerous
# exclusions keep their literal tab-transparent
# spelling and the bulk pattern stays compact.)
_OOXML_CHAR_REF_NOT_SEMI = (
    r"&#(?!(?:0*59|[xX]0*3[bB]);)"
    r"(?:[0-9]+|[xX][0-9A-Fa-f]+);")


def _ooxml_bulk_inner_segment(quote: str,
                              animate: bool = False) -> str:
    """Text after an inner other-quote inside a quoted
    value (Audit28/29/30, widened Audit31 data-M2 to
    link values): the walk's attribute regex ends the
    value at the inner quote and re-reads only a
    further name='value' shape, so that shape is bulk
    only with a benign local name (no handler/link
    name -- title="x' onload='evil" and
    href="page' href='javascript:evil" stay non-bulk
    and refuse in the walk), a standalone quoted chunk
    is bulk (no name= precedes it, and the equals atom
    refuses a following quote so a smuggled attribute
    cannot re-enter through the chunk), and words,
    whitespace and unquoted equals are bulk. Animate
    inner values/chunks carry no ':' or '&', so an
    inner attribute the animate walk judges segment by
    segment cannot spell a scheme."""
    other = "'" if quote == '"' else '"'
    word = r"[^\"'=\s:&]++" if animate else r"[^\"'=\s]++"
    inner_value = r"[^\"':&]*" if animate else r"[^\"']*"
    inner_attr = (
        _OOXML_BULK_INNER_EXCLUDED + r"[\w:.-]++\s*=\s*"
        + other + inner_value + other)
    chunk = other + inner_value + other
    return (r"(?:(?:" + inner_attr + r"|" + chunk
            + r"|" + word + r"|\s++|=(?!\s*[\"']))*+)")


def _ooxml_bulk_value(animate: bool = False,
                      frag: bool = False) -> str:
    """Quoted generic/fragment value fragment: the other
    quote may appear inside, and after an inner quote
    only benign further-attribute shapes may follow
    (see the Audit28/29/30 notes above). Animate values
    additionally carry no ':' or '&' outside a benign
    inner attribute, so no segment can spell a scheme."""
    prefix = r"#[^\"']*+" if frag else (
        r"[^\"':&]*+" if animate else r"[^\"']*+")
    return (
        r"(?:\"" + prefix + r"(?:'"
        + _ooxml_bulk_inner_segment('"', animate)
        + r")*+\""
        r"|'" + prefix + r"(?:\""
        + _ooxml_bulk_inner_segment("'", animate)
        + r")*+')")


_OOXML_BULK_VALUE = _ooxml_bulk_value()
_OOXML_BULK_FRAG_VALUE = _ooxml_bulk_value(frag=True)
_OOXML_BULK_ANIMATE_VALUE = _ooxml_bulk_value(animate=True)


def _ooxml_tab_word(word: str) -> str:
    """A scheme word with tab/CR/LF allowed between its
    letters, as the walk's scheme judge strips them."""
    return r"[\t\r\n]*".join(word)


def _ooxml_tab_mime(mime: str) -> str:
    """An active-document MIME type with tab/CR/LF
    allowed between its letters and around the slash
    and plus, as the walk's scheme judge strips them
    (Audit33 data-L1)."""
    type_word, subtype = mime.split("/", 1)
    parts = [_ooxml_tab_word(type_word),
             r"[ \t\r\n]*/[ \t\r\n]*"]
    for index, piece in enumerate(subtype.split("+")):
        if index:
            parts.append(r"[ \t\r\n]*\+[ \t\r\n]*")
        parts.append(_ooxml_tab_word(piece))
    return "".join(parts)


def _ooxml_entity_letter(letter: str, dec: str,
                         hex_digits: str) -> str:
    """One https letter, literal or character-reference
    spelled (either case; the bulk patterns compile
    IGNORECASE)."""
    return (r"(?:[" + letter + letter.upper() + r"]|"
            + _ooxml_char_ref(dec, hex_digits) + r")")


def _ooxml_bulk_link_content(kind: str,
                             quote: str = '"') -> str:
    """One quoted link-value content whose decoded form
    cannot fire the scheme/external judgements
    (Audit30 data-M2, widened Audit31 data-M2). ``kind``
    is "safe" (every local, image/use included),
    "https" (http/https values too, for locals the
    external judgement does not apply to) or "animate"
    (one ;-segment, http/https allowed). ``quote`` is
    the value's quote character: the judgement prefix
    carries no quote character, and an inner
    other-quote may follow it with only benign
    further-attribute shapes after it (the walk ends
    its capture at the inner quote, so
    href="page's.html" judges as page and
    href="https://example.invalid/it's" as the https
    prefix). Character references that decode to a
    scheme-break character are break characters
    (page&#39;s.html); references that decode to a
    scheme letter/hyphen are scheme characters in
    the judgement prefix where no colon can follow
    them or a break precedes the colon (Audit32
    data-M4: page&#45;1.html and p&#97;ge.html
    bulk-judge, zip4 docx x 20,000 tags
    7.5-12.5/9.8-9.9 s store/extract against
    2.8-3.5 s apostrophe-bulk and a 1.1-1.4 s rect
    control before); a scheme word carrying an
    entity letter/hyphen/colon before its colon
    stays non-bulk, so entity-split schemes refuse
    in the walk exactly as before; the https
    spelling itself is bulk only on https/animate
    kinds (&#104;ttps:// on an <a> is bulk, on an
    <image> it stays non-bulk and the external
    judgement refuses it). Tab/CR/LF inside a scheme
    word is scheme-transparent in the walk, so the
    scheme/data alternatives allow it between letters
    with the dangerous spellings excluded in the same
    transparent form (ht\\ttps:// bulk on an <a>,
    java\\tscript: non-bulk and refused)."""
    animate = kind == "animate"
    other = "'" if quote == '"' else '"'
    # No leading protocol-relative target, literal or
    # entity-spelled, after stripped controls in either
    # spelling: the image/use external judgement
    # refuses //, /&#47;, &#47;/, &#47;&#47; and
    # &#32;// alike, so none of them is bulk on any
    # kind (an <a> stores them through the walk).
    guard = (
        r"(?!(?:[\x00-\x20]|" + _OOXML_ENT_STRIP + r")*"
        r"(?:/|" + _OOXML_ENT_SLASH + r")[\t\r\n]*"
        r"(?:/|" + _OOXML_ENT_SLASH + r"|&))")
    entity = r"&(?:amp|lt|gt|quot|apos);"
    # A character that breaks a scheme word in the
    # decoded value: not a letter/long-s/hyphen (scheme
    # characters), not tab/CR/LF (scheme-transparent),
    # not a literal quote/colon, and not a character
    # reference decoding to any of those.
    brk = (r"(?:[^A-Za-z0-9ſ\-\"':&\t\r\n;]|&(?!#)|"
           + _OOXML_ENT_BREAK + r")" if animate else
           r"(?:[^A-Za-z0-9ſ\-\"':&\t\r\n]|&(?!#)|"
           + _OOXML_ENT_BREAK + r")")
    brk_ns = (r"(?:[^A-Za-z0-9ſ\-\"':&\t\r\n\x00-\x20;]"
              r"|&(?!#)|" + _OOXML_ENT_BREAK_FIRST + r")"
              if animate else
              r"(?:[^A-Za-z0-9ſ\-\"':&\t\r\n\x00-\x20]"
              r"|&(?!#)|" + _OOXML_ENT_BREAK_FIRST + r")")
    # Scheme characters before the first break: the
    # earliest break is the one that breaks the scheme,
    # so the prefix never needs to cross a break (and
    # matching stays linear in the value length).
    # Audit32 data-M4: entity-spelled scheme letters,
    # hyphen and tab are prefix characters too, after
    # a stripped-controls lead in either spelling.
    lead = r"(?:[\x00-\x20]|" + _OOXML_ENT_STRIP + r")*"
    colon = r"(?::|" + _OOXML_ENT_COLON + r")"
    prefix = (r"(?:[A-Za-z0-9ſ\-\t\r\n]|" + _OOXML_ENT_SCHEME
              + r"|" + _OOXML_ENT_TAB + r")*+")
    first_letter = (r"(?:[A-Za-zſ]|" + _OOXML_ENT_LETTER
                    + r")")
    if animate:
        # Before the break/scheme decision a character
        # reference is only a named entity or a break;
        # after it, any reference except the segment
        # separator is ordinary segment text.
        rest = (r"(?:[^\"';&]++|" + entity
                + r"|&(?!#))*+")
        rest_before_colon = (
            r"(?:[^\"':;&]++|" + entity + r"|&(?!#))*+")
        after_break = (
            r"(?:[^\"';&]++|" + entity + r"|&(?!#)|"
            + _OOXML_CHAR_REF_NOT_SEMI + r")*+")
        after_break_before_colon = (
            r"(?:[^\"':;&]++|" + entity + r"|&(?!#)|"
            + _OOXML_CHAR_REF_NOT_SEMI + r")*+")
        no_colon = (
            r"(?:" + rest_before_colon
            + r"|" + lead + prefix + brk
            + after_break_before_colon
            + r"|" + lead + prefix + r")")
        data_rest = rest
        scheme_rest = after_break
    else:
        rest = r"[^\"']*"
        rest_before_colon = r"[^\"':]*+"
        after_break = rest
        after_break_before_colon = rest_before_colon
        no_colon = (
            r"(?:(?:[^\"':&]++|&(?!#))*+"
            r"|" + lead + prefix + brk
            + r"[^\"':]*"
            + r"|" + lead + prefix + r")")
        data_rest = r"(?:[^\"'&]++|&(?!#))*+"
        scheme_rest = rest
    break_after_letter = (
        lead + first_letter + prefix + brk
        + after_break_before_colon + colon + after_break)
    break_first = (
        lead + brk_ns
        + after_break_before_colon + colon + after_break)
    # Audit38 data-L3: every dangerous scheme, trie-
    # factored with tab/CR/LF between characters.
    dangerous = _trie_pattern(
        _DANGEROUS_SCHEMES + ("data", "https", "http"),
        lambda char, depth: re.escape(char), r"[\t\r\n]*")
    scheme = (
        lead + r"(?!(?:" + dangerous + r")[\t\r\n]*:)"
        r"[A-Za-z](?:[\t\r\n]*[A-Za-z0-9+.\-])*"
        r"[\t\r\n]*:" + scheme_rest)
    # Audit33 data-L1: a data: value is bulk only when
    # its MIME type is no active-document type for this
    # kind -- "safe" is the image-like locals, where
    # data:image/svg+xml stays bulk-allowed exactly as
    # the walk allows it; https/animate kinds are
    # navigation/segment targets and exclude it too.
    bulk_mimes = (_IMAGE_CONTEXT_DOC_MIMES
                  if kind == "safe" else _ACTIVE_DOC_MIMES)
    data = (
        lead + _ooxml_tab_word("data")
        + r"[\t\r\n]*:(?![ \t\r\n]*(?:"
        + r"|".join(_ooxml_tab_mime(mime)
                    for mime in bulk_mimes)
        + r"))" + data_rest)
    parts = [no_colon, break_after_letter, break_first,
             scheme, data]
    if kind in ("https", "animate"):
        tab = r"(?:[\t\r\n]|" + _OOXML_ENT_TAB + r")*"
        https = (
            r"(?:[\x00-\x20]|" + _OOXML_ENT_STRIP + r")*"
            + _ooxml_entity_letter("h", r"104|72", r"68|48")
            + tab
            + _ooxml_entity_letter("t", r"116|84", r"74|54")
            + tab
            + _ooxml_entity_letter("t", r"116|84", r"74|54")
            + tab
            + _ooxml_entity_letter("p", r"112|80", r"70|50")
            + tab + r"(?:"
            + _ooxml_entity_letter("s", r"115|83", r"73|53")
            + tab + r")?(?::|" + _OOXML_ENT_COLON + r")"
            + scheme_rest)
        parts.append(https)
    # Audit32 data-L1 (Task 651): an HTML named reference
    # (&Tab; / &NewLine; / &colon;) before the scheme
    # decision is scheme-transparent / a colon to an
    # HTML consumer of the extracted part, and the walk
    # now decodes it -- so it is never bulk (the generic
    # &(?!#) break above would have bulk-cleaned
    # java&Tab;script: and javascript&colon;). The scan
    # stops at the first literal colon (and, for animate
    # segments, the segment separator), so an ordinary
    # https value carrying one later stays bulk; these
    # are undefined XML entities, so no benign OOXML
    # value pays the walk for one in scheme position.
    named_guard = (
        r"(?![^\"';:]*?&(?:[Tt]ab|[Nn]ew[Ll]ine|colon);?)"
        if animate else
        r"(?![^\"':]*?&(?:[Tt]ab|[Nn]ew[Ll]ine|colon);?)")
    content = guard + named_guard + r"(?:" + r"|".join(parts) + r")"
    return (content + r"(?:"
            + re.escape(other)
            + _ooxml_bulk_inner_segment(quote, animate)
            + r")*+")


def _ooxml_bulk_segment_list(quote: str,
                             frag_first: bool = False) -> str:
    """Animate ;-separated segment list for one quote
    character; the separator may be spelled &#59; (the
    walk unescapes before splitting, so the segment
    after an entity separator is judged exactly like
    the segment after a literal one)."""
    segment = _ooxml_bulk_link_content("animate", quote)
    if frag_first:
        entity = r"&(?:amp|lt|gt|quot|apos);"
        other = "'" if quote == '"' else '"'
        frag = (r"#[^\"';&]*+(?:(?:" + entity
                + r"|&(?!#))[^\"';&]*+)*+"
                + r"(?:" + re.escape(other)
                + _ooxml_bulk_inner_segment(
                    quote, animate=True)
                + r")*+")
        first = r"(?:" + frag + r"|" + segment + r")"
    else:
        first = segment
    separator = r"(?:;|" + _OOXML_ENT_SEMI + r")"
    return first + r"(?:" + separator + segment + r")*"


def _ooxml_bulk_link_value(kind: str) -> str:
    """Quoted link value for ``kind`` (see
    _ooxml_bulk_link_content), fragment values
    included. Animate values are a ;-separated list of
    segment-safe contents, fragment first segment
    included, matching the walk's per-segment scheme
    judgement."""
    if kind == "animate":
        return (
            r"(?:\"" + _ooxml_bulk_segment_list(
                '"', frag_first=True)
            + r"\"|'"
            + _ooxml_bulk_segment_list(
                "'", frag_first=True)
            + r"')")
    return (
        r"(?:(?:" + _OOXML_BULK_FRAG_VALUE
        + r"|\"" + _ooxml_bulk_link_content(kind, '"')
        + r"\"|'"
        + _ooxml_bulk_link_content(kind, "'")
        + r"'))")


def _ooxml_bulk_attrs(excluded: str, link: str = "https",
                      animate: bool = False) -> str:
    """Attribute-run fragment for the bulk tag patterns:
    href/src/location with a judgement-safe value of
    the given ``link`` kind (quoted, unquoted or
    valueless), then generic attributes whose local
    name is none of ``excluded`` (a regex alternation).
    Animate generic values are segment-safe quoted
    values or the no-colon/no-entity inner-quote form.
    Audit32 data-L1 (Task 651): the walk captures
    unquoted values and judges src/srcset on image-like
    locals, so unquoted link values are bulk only in
    the judgement-safe spelling of their kind (no
    colon/entity/protocol-relative lead, plus an
    http(s) token on https/animate kinds), animate
    generic unquoted values only as colon/entity-free
    segments, and srcset only with a colon/entity-free
    candidate list (an https/data candidate stays
    non-bulk for the walk's per-candidate judgement).
    Audit31 data-M2: attributes may abut a quoted value
    with no whitespace (x="1"y="2" -- the walk's
    attribute regex reads both, and the excluded-name
    lookaheads still guard the abutting name, so
    x="1"onload="evil" stays non-bulk and refuses)."""
    if animate:
        value = (
            r"(?:\"" + _ooxml_bulk_segment_list('"')
            + r"\"|'"
            + _ooxml_bulk_segment_list("'")
            + r"|" + _OOXML_BULK_ANIMATE_VALUE + r")")
    else:
        value = _OOXML_BULK_VALUE
    unquoted = r"[^\s>\"'=<]+"
    if animate:
        generic_unquoted = (
            r"[^\s>\"'=<:&]+(?:;[^\s>\"'=<:&]*)*")
    else:
        generic_unquoted = unquoted
    if link == "safe":
        link_unquoted = r"(?!//)[^\s>\"'=<:&]+"
    else:
        link_unquoted = (
            r"(?:https?://[^\s>\"'=<&]+"
            r"|(?!//)[^\s>\"'=<:&]+)")
    srcset_value = (
        r"(?:\"[^\"'&:]*\"|'[^\"'&:]*'"
        r"|[^\s>\"'=<:&]+)")
    link_value = _ooxml_bulk_link_value(link)
    # Audit33 data-L1: location is a navigation target on
    # every local, so it never takes the safe (image)
    # kind: a data:image/svg+xml location stays non-bulk
    # and refuses in the walk, while an image href/src
    # with the same value is bulk-allowed.
    location_kind = "animate" if animate else "https"
    location_value = _ooxml_bulk_link_value(location_kind)
    location_unquoted = (
        r"(?:https?://[^\s>\"'=<&]+"
        r"|(?!//)[^\s>\"'=<:&]+)")
    return (
        r"(?:\s*(?:[\w.-]*+:)*?(?:href|src)"
        r"(?:\s*=\s*(?:" + link_value + r"|" + link_unquoted
        + r")|(?=[\s/>]))"
        + r"|\s*(?:[\w.-]*+:)*?location"
        r"(?:\s*=\s*(?:" + location_value + r"|"
        + location_unquoted + r")|(?=[\s/>]))"
        + r"|\s*(?:[\w.-]*+:)*?(?:srcset|imagesrcset)"
        r"(?:\s*=\s*" + srcset_value + r"|(?=[\s/>]))"
        + r"|\s*(?!(?:[\w.-]*+:)*?(?:" + excluded
        + r"|srcset|imagesrcset)(?=[\s=/>]))"
        + _OOXML_BULK_NAME
        + r"(?:\s*=\s*(?:" + value + r"|" + generic_unquoted
        + r"))?)*+")

_OOXML_BULK_ANIMATE_TAG = (
    r"(?:[\w.-]*+:)*?"
    r"(?:animate(?:transform|motion|color)?|set)"
    r"(?=[\s/>])"
    + _ooxml_bulk_attrs(r"on[a-z][a-z0-9]*|href|src",
                        link="animate", animate=True)
    + r"\s*/?>")
# Audit27 data-M3: bulk proof for dense handler-free SVG
# shape tags. A bulk tag is a strict ASCII tag (one optional
# namespace prefix on the name and on each attribute, every
# attribute quoted name=value) whose local name is none of
# the judged locals (foreignObject, the SMIL animate/set
# family, image/use/feImage) and which carries no handler,
# href or src attribute -- exactly the tags the walk below
# judges clean on sight, at any attribute values. When the
# bulk-tag count equals the any-tag count, every tag start
# in the part is a bulk tag (bulk starts are any-tag starts,
# and the any-tag scan counts every "<letter" occurrence),
# so every tag the walk would visit is bulk-benign and the
# per-tag Python walk is owed nothing. Anything else --
# a judged local, a handler/link attribute, unquoted or
# valueless attributes, a "<letter" inside a quoted value
# or comment, an over-long tag -- breaks the count or the
# length check and takes the original walk unchanged.
_OOXML_SVG_BULK_TAG_RE = re.compile(
    r"<(?:"
    + _OOXML_BULK_ANIMATE_TAG
    # image/use/feImage: external-target judgement, so
    # link values are the safe kind only (Audit30 M2).
    # Audit32 data-L1 (Task 651): the HTML image-like
    # locals (img/input/video/audio/source/track) carry
    # the same src/srcset external judgement in the
    # walk, so they take the safe kind too, not the
    # generic https kind.
    + r"|(?:[\w.-]*+:)*?(?:image|use|feimage|img|input"
    r"|video|audio|source|track)(?=[\s/>])"
    + _ooxml_bulk_attrs(r"on[a-z][a-z0-9]*|href|src",
                        link="safe")
    + r"\s*/?>"
    + r"|(?!(?:[\w.-]*+:)*?"
    r"(?:foreignobject|animate(?:transform|motion|color)?"
    r"|set|image|use|feimage|img|input|video|audio"
    r"|source|track)(?=[\s/>]))"
    r"[A-Za-z][\w:.-]*+"
    + _ooxml_bulk_attrs(r"on[a-z][a-z0-9]*|href|src",
                        link="https")
    + r"\s*/?>)",
    re.IGNORECASE)
# Audit33 data-L1: a style url() is an image context, so
# data:image/svg+xml stays allowed; the non-image
# document types refuse like the txt style-attr rule
# (@import itself already refuses whatever it loads).
_OOXML_STYLE_IMPORT_RE = re.compile(
    r"@import\b|url\(\s*['\"]?\s*(?:https?:|file:|javascript:|//"
    r"|data:\s*(?:text\s*/\s*html"
    r"|application\s*/\s*xhtml\s*\+\s*xml"
    r"|text\s*/\s*xhtml|application\s*/\s*xml"
    r"|text\s*/\s*xml))",
    re.IGNORECASE)


# Audit21 data-M1: the _active_url_scheme judge as one anchored
# regex. It is the old strip-controls + lstrip-C0/space +
# casefold + startswith spelled out: leading C0/space, tab/CR/LF
# allowed between scheme letters (and around the colon/slash),
# letters in either case. [sSſ] is the one casefold spelling
# beyond ASCII case (javaſcript: casefolds to javascript:);
# explicit classes keep İ/ı out exactly as casefold did, where
# re.IGNORECASE would have let them in. Audit25 data-L3: the
# pattern is generated from _DANGEROUS_SCHEMES so the handler
# schemes judge here exactly as in the text passes.
def _scheme_word_regex(word: str) -> str:
    parts = []
    for char in word:
        if char == "-":
            parts.append("-")
        elif char == "s":
            parts.append("[sSſ]")
        else:
            parts.append("[%s%s]" % (char, char.upper()))
    return r"[\t\r\n]*".join(parts)


def _scheme_char_regex(char: str, depth: int = 0) -> str:
    if char == "-":
        return "-"
    if char == "s":
        return "[sSſ]"
    if char.isdigit():
        return char
    return "[%s%s]" % (char, char.upper())


def _data_doc_regex_alt(mimes) -> str:
    alternatives = []
    for mime in mimes:
        type_word, subtype = mime.split("/", 1)
        # A space around the slash/plus is HTTP
        # whitespace a MIME parser trims (href="data:
        # image/svg+xml" navigates to the document).
        parts = [_scheme_word_regex(type_word),
                 r"[ \t\r\n]*/[ \t\r\n]*"]
        for index, piece in enumerate(subtype.split("+")):
            if index:
                parts.append(r"[ \t\r\n]*\+[ \t\r\n]*")
            parts.append(_scheme_word_regex(piece))
        alternatives.append("".join(parts))
    return (_scheme_word_regex("data") + r"[\t\r\n]*:"
            r"[ \t\r\n]*(?:"
            + "|".join(alternatives) + r")")


def _active_scheme_re(mimes):
    # Audit38 data-L3: trie-factored over the grown
    # handler set, as _JS_SCHEME.
    return re.compile(
        r"\A[\x00-\x20]*(?:"
        + _trie_pattern(_DANGEROUS_SCHEMES,
                        _scheme_char_regex, r"[\t\r\n]*")
        + r"[\t\r\n]*:"
        + r"|" + _data_doc_regex_alt(mimes) + r")")


_ACTIVE_SCHEME_RE = _active_scheme_re(_ACTIVE_DOC_MIMES)
_ACTIVE_SCHEME_IMAGE_RE = _active_scheme_re(
    _IMAGE_CONTEXT_DOC_MIMES)


def _active_url_scheme(value: str,
                       image_context: bool = False) -> bool:
    """Dangerous-scheme target (javascript:/vbscript:,
    the Audit25 data-L3 handler schemes, and the Audit33
    data-L1 data: active-document MIMEs -- image/svg+xml
    dropped when ``image_context``), judged as a browser
    reads it: leading C0/space stripped, tab/CR/LF removed
    inside the scheme (Audit14/16 text-scan rules).
    Audit21 data-M1: one anchored regex match instead of
    encode/decode + three replaces + a rebuilt lstrip set
    + casefold of the whole value per candidate -- that
    constant made srcset-dense uploads scan at
    ~0.2 MB/s."""
    if not isinstance(value, str):
        return True  # fail closed, as the other scan judges
    pattern = (_ACTIVE_SCHEME_IMAGE_RE if image_context
               else _ACTIVE_SCHEME_RE)
    return pattern.match(value) is not None


# Audit19 data-L1: elements whose attributes carry the active
# shape (see _OOXML_CONTENT_TAG_RE). VML shape-family elements
# take a click href; the rest are judged per attribute below.
_OOXML_ATTR_SHAPE_TAGS = frozenset({
    "hyperlink", "frame", "dataref", "webpublishitem",
    "shapetype", "shape", "roundrect", "rect", "oval",
    "polyline", "line", "curve", "arc", "image", "group",
    "background",
    # Audit20 data-L3: w:updateFields w:val (see below).
    "updatefields",
})
_DATAREF_EXTERNAL_RE = re.compile(
    r"\[|://|^[a-z]:[\\/]|^\\\\|^//|^(?:file|https?|ftp):",
    re.IGNORECASE)


def _ooxml_attr_occurrences(tag_text: str, pattern=None,
                            local: bool = True) -> tuple:
    """Every quoted attribute occurrence in one tag as
    (name, entity-decoded value) pairs, in document order
    (Audit31 data-L1). Duplicate attributes are not
    well-formed XML, but a lenient/first-wins consumer
    (HTML parsing of an extracted SVG part) honours the
    first occurrence, and xlink:href/href collide on the
    local name, so the walks judge every occurrence
    instead of a last-wins dict that hid a dangerous
    first value behind a benign second one. ``local``
    folds names to their local part (the SVG/content
    walks); the relationships parse keeps the full name.
    Unquoted/valueless attributes stay uncaptured, exactly
    as the old dict parse (and the bulk grammar) read
    them, so non-duplicate verdicts are unchanged."""
    if pattern is None:
        pattern = _OOXML_ATTR_RE
    if local:
        return tuple(
            (key.rsplit(":", 1)[-1].casefold(),
             _xml_unescape_value(value))
            for key, value in pattern.findall(tag_text))
    return tuple(
        (key.casefold(), _xml_unescape_value(value))
        for key, value in pattern.findall(tag_text))


def _ooxml_attr_values(attrs, name: str) -> list:
    """All values carried by ``name`` in an occurrence
    tuple, in order (Audit31 data-L1)."""
    return [value for key, value in attrs if key == name]


# Audit32 data-L1 (Task 651): HTML-consumer spellings in
# an SVG-shaped part. Undefined XML entities and
# unquoted attributes are XML parse errors, but the
# extracted part read as HTML decodes &Tab; / &NewLine;
# / &colon; and semicolon-less numeric references
# (&#106avascript:) and honours unquoted values, so
# href="java&Tab;script:...", javascript&colon;,
# &#106avascript: and href=javascript:... stored while
# their txt twins refused. The SVG walk therefore
# captures quoted and unquoted occurrences and judges
# each value both XML-decoded (the old verdict) and
# HTML-decoded (the extracted-as-HTML reading); either
# reading firing refuses, neither reading loosens the
# other. The content/relationships walks keep the
# quoted XML reading only: their consumers are XML
# parsers, for whom these spellings are parse errors,
# not alternate values.
_OOXML_SVG_ATTR_RE = re.compile(
    r"""([\w:.-]+)\s*=\s*(?:["']([^"']*)["']"""
    r"""|([^\s>"']+))""")
_OOXML_HTML_NAMED_REF_RE = re.compile(
    r"&([Tt]ab|[Nn]ew[Ll]ine|colon);?")
_OOXML_HTML_NAMED_REFS = {"tab": "\t", "newline": "\n",
                          "colon": ":"}
# Locals whose src/srcset load an external resource in
# an HTML consumer, judged like image/use href: the
# SVG image family plus the HTML media elements.
_OOXML_EXTERNAL_SRC_TAGS = frozenset({
    "image", "use", "feimage", "img", "input", "video",
    "audio", "source", "track",
})


def _ooxml_html_unescape_value(value: str) -> str:
    """HTML-consumer reading of one attribute value:
    &Tab;/&NewLine;/&colon; (the spellings the text
    tier's lowercased decoder misses in original
    case), semicolon-less numeric references, and the
    XML named references at their literal characters
    (an isolated value, unlike a tag scan, is not
    ended by a decoded quote or ampersand, so
    &amp;javascript:... stays a non-scheme). Order is
    single-pass honest: a reference formed by decoding
    another (&amp;Tab;, &#38;colon;) is not decoded
    again."""
    def char_ref(match):
        code = _char_ref_code(match)
        if code is None:
            return "\ufffd"
        char = chr(code)
        # Decoded C0/C1 controls are URL lead junk a
        # browser strips before a scheme (Audit16
        # data-L3); tab/CR/LF keep their spelling.
        if (code < 0x20 or 0x7F <= code <= 0x9F) \
                and char not in "\t\r\n":
            return " "
        return char
    value = _OOXML_HTML_NAMED_REF_RE.sub(
        lambda m: _OOXML_HTML_NAMED_REFS[
            m.group(1).casefold()], _scan_text(value))
    value = _HTML_CHAR_REF_RE.sub(char_ref, value)
    return _XML_NAMED_REF_RE.sub(
        lambda m: _XML_NAMED_REFS[m.group(1)], value)


def _ooxml_svg_attr_occurrences(tag_text: str) -> tuple:
    """Every quoted/unquoted attribute occurrence in
    one SVG-tier tag as (local name, XML-decoded value,
    HTML-decoded value) triples, in document order
    (Audit31 data-L1 duplicates, Audit32 data-L1
    spellings)."""
    if not isinstance(tag_text, str):
        return (("onload", "x", "x"),)  # fail closed
    return tuple(
        (key.rsplit(":", 1)[-1].casefold(),
         _xml_unescape_value(quoted or unquoted),
         _ooxml_html_unescape_value(quoted or unquoted))
        for key, quoted, unquoted
        in _OOXML_SVG_ATTR_RE.findall(tag_text))


def _ooxml_attr_shape_has_active(name: str, attrs) -> bool:
    """One attribute-carried OOXML shape (Audit19 data-L1),
    judged over every attribute occurrence (Audit31
    data-L1): any single occurrence a lenient consumer
    could honour refuses, in either duplicate order.

    * VML shape href / worksheet hyperlink location (and any
      href on these elements): an active scheme runs on click,
      the HYPERLINK-field rule; https/internal targets pass.
    * w:frame src: a frameset frame loads another document by
      definition, so any non-empty src refuses fail-closed
      (a frameset document is the trade, like mailMerge).
    * dataRef ref: only an external-book reference ([Book],
      URL, drive/UNC path) refuses; internal consolidation
      (Sheet1!A1:B2) passes.
    * webPublishItem destinationFile: publishing writes to
      that target, so any non-empty destination refuses.
    * w:updateFields (Audit20 data-L3): fields refresh on
      open unless w:val is an explicit off spelling
      (false/0/off/no); a missing val defaults on in OOXML,
      and an unrecognised val refuses fail-closed."""
    if not isinstance(name, str) \
            or not isinstance(attrs, (tuple, list)) \
            or any(not isinstance(pair, (tuple, list))
                   or len(pair) != 2
                   or not isinstance(pair[0], str)
                   or not isinstance(pair[1], str)
                   for pair in attrs):
        return True  # fail closed, as the other scan judges
    for attr in ("href", "location"):
        # Audit33 data-L1: an <image> href is an image
        # source (the SVG walk's reading, which this
        # content walk must not contradict), so
        # data:image/svg+xml stays allowed there; every
        # other href/location here is a click/navigation
        # target and refuses it.
        image_context = name == "image" and attr == "href"
        if any(value and _active_url_scheme(
                value, image_context=image_context)
               for value in _ooxml_attr_values(attrs, attr)):
            return True
    if name == "frame":
        return any(value.strip() for value
                   in _ooxml_attr_values(attrs, "src"))
    if name == "dataref":
        return any(_DATAREF_EXTERNAL_RE.search(value.strip())
                   for value in _ooxml_attr_values(attrs, "ref"))
    if name == "webpublishitem":
        return any(value.strip() for value
                   in _ooxml_attr_values(attrs,
                                         "destinationfile"))
    if name == "updatefields":
        vals = _ooxml_attr_values(attrs, "val")
        if not vals:
            return True
        return any(val.strip().casefold()
                   not in ("false", "0", "off", "no")
                   for val in vals)
    return False


# Audit27 data-M3, content-walk twin: dense SVG shape tags
# are also content tags (rect/shape/image/... are
# attribute-shape vocabulary), so the formula/field walk
# paid a per-tag attribute parse on top of the SVG tier.
# A bulk content tag is a strict ASCII attribute-shape tag
# whose local name carries no attribute judgement beyond
# href/location (frame/dataRef/webPublishItem/updateFields
# are excluded) and which carries neither attribute: the
# walk judges it clean on sight. When the bulk count
# equals the content-tag count, every content-tag
# occurrence in the part is bulk-benign and the walk is
# owed nothing; anything else takes the original walk.
# Audit33 data-L1: the image local takes the safe link
# kind, so a dense data:image/svg+xml image href stays
# bulk exactly as the walk allows it, while the
# click-href locals exclude it from bulk and refuse in
# the walk.
_OOXML_CONTENT_BULK_TAG_RE = re.compile(
    r"<(?:(?:[\w.-]++:)?"
    r"(?:hyperlink|shapetype|shape|roundrect|rect|oval"
    r"|polyline|line|curve|arc|group|background)"
    r"(?=[\s/>])"
    + _ooxml_bulk_attrs(r"href|location")
    + r"|(?:[\w.-]++:)?image(?=[\s/>])"
    + _ooxml_bulk_attrs(r"href|location", link="safe")
    + r")\s*/?>",
    re.IGNORECASE)


def _ooxml_content_bulk(text: str):
    """(bulk_ends, clean): clean when every content tag is
    bulk-benign; otherwise bulk_ends lets the walk skip
    bulk tags and judge only the rest (one dangerous tag
    among dense shapes), when the shortfall is small."""
    if text.count("<") < 64:
        return {}, False
    bulk_ends: dict = {}
    bulk_count = 0
    bulk_overlong = False
    inside_lt = 0
    for bulk_match in _OOXML_CONTENT_BULK_TAG_RE.finditer(text):
        bulk_count += 1
        inside_lt += bulk_match.group(0).count("<") - 1
        if bulk_match.end() - bulk_match.start() \
                > _MAX_OOXML_TAG_CHARS:
            bulk_overlong = True
        elif bulk_count <= 262144:
            bulk_ends[bulk_match.start()] = bulk_match.end()
    content_count = _OOXML_CONTENT_TAG_RE.subn("", text)[1]
    if bulk_count == content_count and not bulk_overlong:
        return {}, True
    if not bulk_overlong and bulk_count >= 64 \
            and 0 < content_count - bulk_count <= inside_lt:
        # Audit28 data-M2 strip proof (see the bulk
        # grammar): content starts inside bulk values are
        # not walk-visited.
        remainder = _OOXML_CONTENT_BULK_TAG_RE.sub("", text)
        if not _OOXML_CONTENT_TAG_RE.search(remainder):
            return {}, True
    if bulk_count >= 64 and bulk_ends \
            and (content_count - bulk_count <= 4096
                 or content_count - bulk_count <= inside_lt):
        return bulk_ends, False
    return {}, False


# Audit27 data-M3, combined proof: one bulk scan proving
# both the SVG tier and the content walk clean, instead of
# each tier scanning dense shape tags separately. A
# combined tag is a strict ASCII tag whose local name is
# benign in both tiers (attribute-shape locals with no
# judgement beyond href/location, or any local neither
# tier judges -- document/body wrappers included) and
# which carries no handler, href, src or location
# attribute. Every judged local is named in the negative
# lookahead, so a tag carrying one breaks the proof.
# Clean requires the bulk count to equal the any-tag count
# (every SVG-tier tag is bulk-benign) and the bulk
# content-local count to equal the content-tag count
# (every content occurrence is bulk-benign, including any
# spelled past the ASCII grammar, which breaks the count).
_OOXML_DENSE_SHAPE_TAG_RE = re.compile(
    r"<(?:"
    + _OOXML_BULK_ANIMATE_TAG
    # Content locals, captured for the content count:
    # image takes safe link values only (the SVG
    # external judgement), the rest https values too
    # (Audit30 data-M2). The one-segment prefix matches
    # the content-tag count pattern exactly.
    + r"|((?:[\w.-]++:)?"
    r"(?:hyperlink|shapetype|shape|roundrect|rect|oval"
    r"|polyline|line|curve|arc|group|background))"
    r"(?=[\s/>])"
    + _ooxml_bulk_attrs(
        r"on[a-z][a-z0-9]*|href|src|location",
        link="https")
    + r"\s*/?>"
    + r"|((?:[\w.-]++:)?image)(?=[\s/>])"
    + _ooxml_bulk_attrs(
        r"on[a-z][a-z0-9]*|href|src|location",
        link="safe")
    + r"\s*/?>"
    # Audit32 data-L1 (Task 651): HTML image-like locals
    # beside use/feImage, safe kind as in the SVG bulk
    # pattern above.
    + r"|(?:[\w.-]*+:)*?(?:use|feimage|img|input|video"
    r"|audio|source|track)(?=[\s/>])"
    + _ooxml_bulk_attrs(
        r"on[a-z][a-z0-9]*|href|src|location",
        link="safe")
    + r"\s*/?>"
    # Generic locals: always-judged locals excluded at
    # every prefix depth; content/formula/refuse locals
    # excluded only at the one-segment prefix the
    # content walk visits, so a multi-colon spelling
    # (a:b:rect, a:b:frame) is generic in both tiers.
    + r"|(?!(?:[\w.-]*+:)*?"
    r"(?:foreignobject|animate(?:transform|motion|color)?"
    r"|set|image|use|feimage|img|input|video|audio"
    r"|source|track)(?=[\s/>]))"
    r"(?!(?:[\w.-]+:)?"
    r"(?:frame|dataref|webpublishitem"
    r"|updatefields|fldsimple|fldchar|instrtext|f"
    r"|formula1|formula2|formula|definedname"
    r"|calculatedcolumnformula|totalsrowformula|altchunk"
    r"|connectstring|customui|webextension"
    r"|pivottabledefinition|pivotcachedefinition"
    r"|attachedtemplate|oleobjects|oleobject"
    r"|activexcontrol|controls|control"
    r"|externalreferences|externalreference"
    r"|externallinks|externallink|connections|connection"
    r"|querytables|querytable|mailmerge|ddeitems|ddeitem"
    r"|ddelink|ocx|script|iframe|embed|object|form|base"
    r"|meta|hlinkmouseover|hyperlink|shapetype|shape"
    r"|roundrect|rect|oval|polyline|line|curve|arc"
    r"|group|background)(?=[\s/>]))"
    r"[A-Za-z][\w:.-]*+"
    + _ooxml_bulk_attrs(
        r"on[a-z][a-z0-9]*|href|src|location",
        link="https")
    + r"\s*/?>)",
    re.IGNORECASE)


def _ooxml_dense_shape_bulk_clean(text: str) -> bool:
    if text.count("<") < 64:
        return False
    bulk_count = 0
    content_bulk_count = 0
    inside_lt = 0
    for bulk_match in _OOXML_DENSE_SHAPE_TAG_RE.finditer(text):
        if bulk_match.end() - bulk_match.start() \
                > _MAX_OOXML_TAG_CHARS:
            return False
        bulk_count += 1
        inside_lt += bulk_match.group(0).count("<") - 1
        if bulk_match.group(1) is not None \
                or bulk_match.group(2) is not None:
            content_bulk_count += 1
    if bulk_count < 64:
        return False
    any_count = _OOXML_ANY_TAG_RE.subn("", text)[1]
    content_count = _OOXML_CONTENT_TAG_RE.subn("", text)[1]
    if bulk_count == any_count \
            and content_bulk_count == content_count:
        return True
    if 0 < any_count - bulk_count <= inside_lt \
            and content_bulk_count <= content_count \
            and content_count - content_bulk_count \
            <= inside_lt:
        # Audit28 data-M2 strip proof (see the bulk
        # grammar): tag starts inside bulk values are not
        # walk-visited in either tier.
        remainder = _OOXML_DENSE_SHAPE_TAG_RE.sub("", text)
        return not _OOXML_ANY_TAG_RE.search(remainder) \
            and not _OOXML_CONTENT_TAG_RE.search(remainder)
    return False


def _ooxml_tag_end_fast(text: str, start: int, limit: int) -> int:
    """_tag_end with a C fast path (Audit26 data-M1): a
    closing ">" with no quote before it is the tag end
    exactly as the quote-aware walk finds it, and no ">"
    at all within the bound is the bound. Quoted tags
    take the original walk."""
    gt = text.find(">", start, limit)
    if gt < 0:
        return limit
    segment = text[start:gt]
    if '"' not in segment and "'" not in segment:
        return gt
    return _tag_end(text, start, limit)


def _ooxml_svg_part_has_active(text: str) -> bool:
    """Handler/link/external-reference scan for one SVG-shaped
    XML part (Audit17 data-L3). Linear tag walk, quote-aware,
    bounded like the content-tag walk: a tag that does not
    close within _MAX_OOXML_TAG_CHARS while more part follows
    refuses fail-closed instead of hiding a handler past the
    window (the Audit17 data-L1 padding shape)."""
    if _OOXML_STYLE_IMPORT_RE.search(text):
        return True
    bulk_ends: dict = {}
    if text.count("<") >= 64:
        # Audit27 data-M3 bulk proof (see the pattern): dense
        # distinct shape tags paid the per-tag walk below at
        # ~15x the paragraph control. The length check keeps
        # the over-long-tag refusal the walk would make: with
        # counts equal every bulk tag is walk-visited, so an
        # over-long one refuses exactly as the walk would.
        # With a small count shortfall (one handler tag among
        # dense shapes) the walk below skips bulk tags by
        # their recorded ends and judges only the rest, in
        # the original order and with the original code.
        bulk_count = 0
        bulk_overlong = False
        inside_lt = 0
        for bulk_match in _OOXML_SVG_BULK_TAG_RE.finditer(text):
            bulk_count += 1
            inside_lt += bulk_match.group(0).count("<") - 1
            if bulk_match.end() - bulk_match.start() \
                    > _MAX_OOXML_TAG_CHARS:
                bulk_overlong = True
            elif bulk_count <= 262144:
                bulk_ends[bulk_match.start()] = bulk_match.end()
        any_count = _OOXML_ANY_TAG_RE.subn("", text)[1]
        if bulk_count == any_count:
            return bulk_overlong
        if bulk_count >= 64 \
                and 0 < any_count - bulk_count <= inside_lt:
            # Audit28 data-M2 strip proof (see the bulk
            # grammar): any-tag starts inside bulk values
            # are not walk-visited; an over-long bulk tag
            # still refuses exactly as the walk would.
            remainder = _OOXML_SVG_BULK_TAG_RE.sub("", text)
            if not _OOXML_ANY_TAG_RE.search(remainder):
                return bulk_overlong
        if not bulk_ends or (any_count - bulk_count > 4096
                             and any_count - bulk_count
                             > inside_lt):
            bulk_ends = {}
    pos = 0
    # Audit26 data-M1: repeated identical tags (dense SVG
    # shapes) judge once; the outcome depends only on the
    # local name and attributes inside the tag text.
    judged_tags: dict = {}
    while True:
        match = _OOXML_ANY_TAG_RE.search(text, pos)
        if match is None:
            return False
        bulk_end = bulk_ends.get(match.start())
        if bulk_end is not None:
            pos = bulk_end
            continue
        local = match.group(1).rsplit(":", 1)[-1].casefold()
        limit = min(len(text), match.start()
                    + _MAX_OOXML_TAG_CHARS)
        i = _ooxml_tag_end_fast(text, match.end(), limit)
        if i >= limit and limit < len(text):
            return True  # over-long tag: refuse, never skip
        tag_key = text[match.start():i + 1] \
            if i - match.start() <= 512 else None
        if tag_key is not None and tag_key in judged_tags:
            if judged_tags[tag_key]:
                return True
            pos = i + 1
            continue
        # Audit31 data-L1: every occurrence judged, not a
        # last-wins dict (duplicate href/src/values and
        # xlink:href/href collisions hid the first value).
        # The bulk grammar above already judges each
        # occurrence (a dangerous duplicate value is never
        # bulk-shaped), so bulk and walk verdicts agree.
        # Audit32 data-L1 (Task 651): quoted and unquoted
        # occurrences, each judged XML- and HTML-decoded;
        # src/srcset on image-like locals judged like
        # href (external target included), and location
        # judged as the link attribute the bulk grammar
        # already treats it as.
        attrs = _ooxml_svg_attr_occurrences(
            text[match.end():i])
        pos = i + 1
        if local == "foreignobject":
            return True  # embedded HTML inside the SVG
        for attr_name, xml_value, html_value in attrs:
            if _OOXML_HANDLER_NAME_RE.match(attr_name):
                return True
            values = (xml_value,) if html_value == xml_value \
                else (xml_value, html_value)
            # Audit33 data-L1: href/src on the image-like
            # locals is an image context (data:image/
            # svg+xml allowed, as before); href/src on
            # any other local and location anywhere are
            # navigation targets and refuse it.
            if attr_name in ("href", "src", "location") \
                    and any(_active_url_scheme(
                        value,
                        image_context=(
                            attr_name in ("href", "src")
                            and local
                            in _OOXML_EXTERNAL_SRC_TAGS))
                            for value in values):
                return True
            if attr_name in ("srcset", "imagesrcset") \
                    and any(_srcset_value_has_active(value)
                            for value in values):
                return True
            if local in ("animate", "animatetransform",
                         "animatemotion", "animatecolor", "set") \
                    and any(_active_url_scheme(segment)
                            for value in values
                            for segment in value.split(";")):
                return True
        if local in _OOXML_EXTERNAL_SRC_TAGS:
            for attr_name, xml_value, html_value in attrs:
                values = (xml_value,) \
                    if html_value == xml_value \
                    else (xml_value, html_value)
                if attr_name in ("href", "src"):
                    targets = values
                elif attr_name in ("srcset", "imagesrcset"):
                    targets = tuple(
                        candidate.split()[0].strip("\"'")
                        for value in values
                        for candidate in value.split(",")
                        if candidate.split())
                else:
                    continue
                for target0 in targets:
                    target = _strip_url_controls(
                        target0).strip().casefold()
                    if target.startswith(
                            ("http://", "https://", "//",
                             "file:")):
                        return True
        if tag_key is not None and len(judged_tags) < 8192:
            judged_tags[tag_key] = False


# Audit27 data-L1: dense formula/content tags walked per tag
# even when identical (zip of 4 inner .xlsx, ~2.1 MB sheet XML
# of <f>SUM(...)</f> cells: 1.372 s store identical /
# 1.799 s distinct, extract re-paid it, vs 0.367 s paragraph
# control; bounded by the 16 MiB XML budget). The bulk proof
# below summarises the common dense shapes in C instead of
# the per-tag Python walk, without changing any verdict:
#
# * A stripped element is a plain-spelling formula element
#   (<f>, <f t="shared" ...>, <formula1>, <definedName ...>,
#   ...) whose content carries no "<" (no nested tag the walk
#   would skip over), no | [ ' trigger and no entity except
#   &gt;/&lt;/&amp; (comparison/concatenation operators --
#   &apos;/&quot;/numeric references, which could unescape
#   into a quoted-path or string boundary, are not stripped),
#   bounded well inside the walk's tag/content caps, or an
#   https <hyperlink href="..."> element judged benign by
#   _ooxml_attr_shape_has_active on its only attribute.
# * Stripping happens only outside windows around every
#   active-call match (_FORMULA_ACTIVE_CALL_RE on the lowered
#   part), so a stripped formula's content holds no call the
#   judge could refuse on; with the trigger characters above
#   also absent, _formula_has_active on it is False (its
#   remaining refusal shapes all need a pipe, a bracket, a
#   quoted path, an entity or an active/HYPERLINK/CELL/INFO
#   call). One hostile formula at the end therefore lands in
#   a residual window and is judged exactly, not re-armed
#   into the slow walk, and a trigger word elsewhere in the
#   part (copy/cell/info prose) costs at most a window.
# * Completeness is a count proof, as in the Audit25 PDF
#   bulk passes: stripped elements plus content-tag openings
#   inside the residual windows must equal every content-tag
#   opening in the part (gate regex on the lowered text).
#   Any other content tag -- refuse tag, instrText/fldChar
#   field state, attr-shape tag, prefixed/upper-case/
#   single-quoted spelling, unclosed/oversized/nested
#   formula, structured-reference or quoted-sheet content --
#   breaks the count and the original walk decides, so the
#   transformed text is never walked and no adjacency or
#   nesting shape can change a verdict.
# * Residual windows are judged tag by tag below; a window
#   holding anything but formula/hyperlink tags, or a tag
#   that does not close inside the window, falls back.
#
# Preconditions are load-bearing: lowered text must exist
# (a gate-bypass character -- Audit27 data-M4's parallel
# branch -- takes the original walk, so lowered call/gate
# matches are exact) and align index-for-index with the
# part. Dense CELL("width")/HYPERLINK("https://...") formula
# calls past the window cap, and the fallback shapes above,
# still take the per-tag walk.
_OOXML_BULK_FORMULA_NAMES = frozenset({
    "f", "formula", "formula1", "formula2", "definedname",
    "calculatedcolumnformula", "totalsrowformula"})
_OOXML_BULK_CONTENT = (
    r"(?:[^<|'[&]{1,256}+|&(?:gt|lt|amp);){0,32}")
_OOXML_BULK_STRIP_RES = (
    re.compile(r'<f(?: [a-zA-Z:]+="[^"<>]{0,64}"){0,8}>'
               + _OOXML_BULK_CONTENT + r"</f>"),
    re.compile(r"<(formula1|formula2|formula"
               r"|calculatedColumnFormula|totalsRowFormula)>"
               + _OOXML_BULK_CONTENT + r"</\1>"),
    re.compile(r'<definedName(?: [a-zA-Z:]+="[^"<>]{0,64}")'
               r"{0,8}>" + _OOXML_BULK_CONTENT
               + r"</definedName>"),
    re.compile(r'<hyperlink href="https://[^"<>]{0,512}">'
               r"[^<]{0,128}</hyperlink>"),
    re.compile(r'<hyperlink href="https://[^"<>]{0,512}"/>'),
)
_OOXML_BULK_MIN_CHARS = 16384
_OOXML_BULK_MIN_TAGS = 32
_OOXML_BULK_MAX_WINDOWS = 16
_OOXML_BULK_WINDOW_RADIUS = 8192


def _ooxml_dense_content_bulk_verdict(text: str, lowered):
    """Audit27 data-L1 bulk verdict for a dense formula part:
    True/False when the count proof above accounts for every
    content tag, else None and the original walk decides."""
    if lowered is None or len(lowered) != len(text) \
            or len(text) < _OOXML_BULK_MIN_CHARS:
        return None
    dense = lowered.count("<f") \
        + lowered.count("<hyperlink ") \
        + lowered.count("<definedname") \
        + lowered.count("formula")
    if dense < _OOXML_BULK_MIN_TAGS:
        return None
    # Windows around active-call matches, located by C
    # substring finds plus an anchored call check at each
    # occurrence (a call-regex scan of the whole part cost
    # more than the walk it replaces on the active-at-end
    # shape). Occurrence/window caps keep dense active-name
    # calls (CELL("width") cells) on the original walk.
    windows: list[list] = []
    present = [name for name in _FORMULA_ACTIVE_NAME_SUBSTRINGS
               if name in lowered]
    examined = 0
    for name in present:
        pos = lowered.find(name)
        while pos >= 0:
            examined += 1
            if examined > 65536:
                return None
            match = _FORMULA_ACTIVE_CALL_RE.match(lowered, pos)
            if match is not None:
                start = max(0, pos - _OOXML_BULK_WINDOW_RADIUS)
                end = min(len(text), match.end()
                          + _OOXML_BULK_WINDOW_RADIUS)
                windows.append([start, end])
            pos = lowered.find(name, pos + 1)
    # Align window edges to element boundaries, so an element
    # crossing an edge is judged whole in the residual window
    # instead of breaking the count proof into the slow walk.
    aligned: list[list] = []
    for start, end in windows:
        back = lowered.rfind(
            "<f", max(0, start - _OOXML_BULK_WINDOW_RADIUS),
            start)
        for marker in ("<hyperlink", "<definedname",
                       "<calculatedcolumnformula",
                       "<totalsrowformula"):
            back = max(back, lowered.rfind(
                marker,
                max(0, start - _OOXML_BULK_WINDOW_RADIUS),
                start))
        if back >= 0:
            start = back
        forward = None
        for marker in ("</f>", "</hyperlink>",
                       "</definedname>", "</formula>",
                       "</formula1>", "</formula2>",
                       "</calculatedcolumnformula>",
                       "</totalsrowformula>"):
            found = lowered.find(
                marker, end,
                min(len(text),
                    end + _OOXML_BULK_WINDOW_RADIUS))
            if found >= 0:
                candidate = found + len(marker)
                if forward is None or candidate < forward:
                    forward = candidate
        if forward is not None:
            end = forward
        aligned.append([start, end])
    aligned.sort()
    merged: list[list] = []
    for start, end in aligned:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    windows = merged
    if len(windows) > _OOXML_BULK_MAX_WINDOWS or sum(
            end - start for start, end in windows) \
            > max(_OOXML_BULK_WINDOW_RADIUS * 4, len(text) // 2):
        return None  # dense active-name calls: walk decides
    stripped = 0
    segment_start = 0
    for start, end in windows + [[len(text), len(text)]]:
        segment = text[segment_start:start]
        for pattern in _OOXML_BULK_STRIP_RES:
            segment, count = pattern.subn(" ", segment)
            stripped += count
        segment_start = end
    window_tags = sum(
        len(_OOXML_CONTENT_GATE_RE.findall(lowered[start:end]))
        for start, end in windows)
    if stripped + window_tags != len(
            _OOXML_CONTENT_GATE_RE.findall(lowered)):
        return None  # unaccounted content tag: walk decides
    content_cache: dict = {}
    for start, end in windows:
        window = text[start:end]
        pos = 0
        while True:
            match = _OOXML_CONTENT_TAG_RE.search(window, pos)
            if match is None:
                break
            name = match.group(1).casefold()
            if name not in _OOXML_BULK_FORMULA_NAMES \
                    and name != "hyperlink":
                return None  # field/refuse/attr state: walk
            limit = min(len(window), match.start()
                        + _MAX_OOXML_TAG_CHARS)
            i = _ooxml_tag_end_fast(window, match.end(), limit)
            if i >= limit:
                return None  # tag crosses the window: walk
            pos = i + 1
            if name == "hyperlink":
                attrs = _ooxml_attr_occurrences(
                    window[match.end():i])
                if _ooxml_attr_shape_has_active(name, attrs):
                    return True
                continue
            if window[match.end():i].rstrip().endswith("/"):
                continue
            close_re = _OOXML_CLOSE_RES.get(name)
            if close_re is None:
                close_re = re.compile(
                    r"</(?:" + _XML_PREFIX + r":)?"
                    + re.escape(name) + r"\s*>", re.IGNORECASE)
                _OOXML_CLOSE_RES[name] = close_re
            close = close_re.search(
                window, pos,
                min(len(window),
                    pos + _MAX_OOXML_CONTENT_CHARS + 64))
            if close is None:
                return None  # close crosses the window: walk
            content = window[pos:close.start()]
            active = content_cache.get(content)
            if active is None:
                active = _formula_has_active(content)
                if len(content_cache) < 8192:
                    content_cache[content] = active
            if active:
                return True
            pos = close.end()
    return False


# Audit35 data-L5: form-control macro assignment. A
# ctrlProps <formControlPr macro="[0]!EvilMacro"/>, a
# drawing shape <xdr:sp macro="EvilMacro"/> and a VML
# <x:FmlaMacro>[0]!EvilMacro</x:FmlaMacro> all stored --
# the macro lives in another workbook and runs on click,
# so no macro code need ship in this file (the
# MACROBUTTON / vbaProject twins already refused). The
# assignment is refused in any XML part, like the
# refuse-tag vocabulary, so a renamed ctrlProps/drawing/
# VML part cannot dodge it; a ctrlProps/drawing part
# without a macro assignment stays allowed (a declared
# ctrlProp content type still refuses upstream). The
# attribute must sit inside a tag (the last "<" before
# it, within one tag bound, after the last ">"), so
# cell text spelling macro="x" stays ordinary; every
# occurrence is judged (Audit31 duplicate rule) and an
# empty assignment names no macro. Namespace-prefixed
# and case-variant spellings match; an entity-spelled
# attribute name is not well-formed XML and no OOXML
# parser reads it as the attribute.
_OOXML_MACRO_ATTR_RE = re.compile(
    r"\s(?:" + _XML_PREFIX + r":)?macro\s*=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
_OOXML_FMLA_MACRO_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?fmlamacro\b[^<>]{0,16384}>"
    r"([^<]{1,4096})</(?:" + _XML_PREFIX + r":)?fmlamacro\s*>",
    re.IGNORECASE)


def _ooxml_macro_assignment_has_active(text: str) -> bool:
    for match in _OOXML_MACRO_ATTR_RE.finditer(text):
        value = match.group(1)
        if value is None:
            value = match.group(2)
        if not _xml_unescape_value(value).strip():
            continue  # empty assignment: no macro named
        start = match.start()
        window_start = max(0, start - _MAX_OOXML_TAG_CHARS)
        if text.rfind("<", window_start, start) > \
                text.rfind(">", window_start, start):
            return True
    for match in _OOXML_FMLA_MACRO_RE.finditer(text):
        if _xml_unescape_value(match.group(1)).strip():
            return True
    return False


def _ooxml_xml_has_active(text: str) -> bool:
    """Active formula/field content in one OOXML XML part
    (Audit11 data-L3). Bounded, linear walk: each opening tag is
    scanned quote-aware up to _MAX_OOXML_TAG_CHARS and each
    formula/field content up to _MAX_OOXML_CONTENT_CHARS; a tag
    or content that does not close within its bound refuses
    (never silently skipped, never rescanned quadratically).
    Word fields are reconstructed across split instrText runs
    via fldChar begin/separate/end."""
    if not isinstance(text, str):
        return True  # fuzz round 16: fail closed
    text = _scan_text(text)
    # Audit17 data-L4/L3: DTD/XInclude declarations anywhere in
    # the part, and the SVG handler/link tier on SVG-shaped
    # parts, before the formula/field walk below.
    # Audit26 data-M1: necessary-condition gates first (see
    # _OOXML_CONTENT_TAG_NAMES) -- a DTD needs "<!", an
    # XInclude needs the word include, the SVG tier needs
    # an SVG element name or namespace, and the content
    # walk needs a content-tag name; ordinary paragraph /
    # cell markup carries none of them and no longer pays
    # four alternation scans at every "<".
    lowered = _ooxml_lowered_gate_text(text)
    if "macro" in lowered and \
            _ooxml_macro_assignment_has_active(text):
        return True  # Audit35 data-L5
    if "<!" in text and _ooxml_dtd_has_active(text):
        return True
    if "include" in lowered \
            and _OOXML_XINCLUDE_RE.search(text):
        return True
    svg_gate = ("www.w3.org/2000/svg" in lowered
                or "svg" in lowered or "animate" in lowered
                or "<set" in lowered or ":set" in lowered)
    content_gate = _OOXML_CONTENT_GATE_RE.search(lowered) \
        is not None
    if svg_gate and content_gate \
            and _ooxml_dense_shape_bulk_clean(text):
        # Both tiers proved clean in one scan; the style
        # import judgement the SVG tier would have made is
        # still owed on an SVG-shaped part. The combined
        # scan only runs when both tiers would, so ordinary
        # paragraph markup keeps its gate-miss fast path.
        return bool(_OOXML_SVG_SHAPE_RE.search(text)
                    and _OOXML_STYLE_IMPORT_RE.search(text))
    if svg_gate and _OOXML_SVG_SHAPE_RE.search(text) \
            and _ooxml_svg_part_has_active(text):
        return True
    if not content_gate:
        return False
    bulk_ends, bulk_clean = _ooxml_content_bulk(text)
    if bulk_clean:
        return False
    # Audit27 data-L1: dense benign formula cells summarised
    # by count proof; None takes the original walk below.
    bulk = _ooxml_dense_content_bulk_verdict(text, lowered)
    if bulk is not None:
        return bulk
    pos = 0
    field_stack: list[list] = []  # [instruction, separated]
    standalone: list[str] = []
    # Audit26 data-M1: dense repeated formula/field cells
    # judge their identical tag attributes / content once.
    attrs_cache: dict = {}
    content_cache: dict = {}
    while True:
        match = _OOXML_CONTENT_TAG_RE.search(text, pos)
        if match is None:
            break
        bulk_end = bulk_ends.get(match.start())
        if bulk_end is not None:
            pos = bulk_end
            continue
        name = match.group(1).casefold()
        limit = min(len(text), match.start()
                    + _MAX_OOXML_TAG_CHARS)
        i = _ooxml_tag_end_fast(text, match.end(), limit)
        if i >= limit:
            return True  # unclosed/oversized tag: refuse
        attrs = {}
        if name in ("fldsimple", "fldchar") \
                or name in _OOXML_ATTR_SHAPE_TAGS:
            tag_text = text[match.end():i]
            attrs = attrs_cache.get(tag_text)
            if attrs is None:
                attrs = _ooxml_attr_occurrences(tag_text)
                if len(attrs_cache) < 8192:
                    attrs_cache[tag_text] = attrs
        pos = i + 1
        if name in _OOXML_REFUSE_TAGS:
            return True
        if name in _OOXML_ATTR_SHAPE_TAGS:
            # Audit19 data-L1: judged on attributes only; the
            # element content (textbox, dataRef name) is walked
            # normally by later iterations.
            if _ooxml_attr_shape_has_active(name, attrs):
                return True
            continue
        if name == "fldsimple":
            if any(_field_instruction_has_active(instr)
                   for instr in _ooxml_attr_values(attrs,
                                                   "instr")):
                return True
            continue
        if name == "fldchar":
            kinds = {value.casefold() for value
                     in _ooxml_attr_values(attrs,
                                           "fldchartype")}
            if len(kinds) > 1:
                # Audit31 data-L1: duplicate fldCharType
                # values disagree, so the field state a
                # lenient consumer builds is ambiguous;
                # applying both transitions could hide an
                # instruction, so refuse fail-closed.
                return True
            kind = kinds.pop() if kinds else ""
            if kind == "begin":
                field_stack.append(["", False])
            elif kind == "separate" and field_stack:
                field_stack[-1][1] = True
            elif kind == "end" and field_stack:
                instruction, _separated = field_stack.pop()
                if _field_instruction_has_active(instruction):
                    return True
            continue
        if text[match.end():i].rstrip().endswith("/"):
            continue
        close_re = _OOXML_CLOSE_RES.get(name)
        if close_re is None:
            close_re = re.compile(
                r"</(?:" + _XML_PREFIX + r":)?" + re.escape(name)
                + r"\s*>",
                re.IGNORECASE)
            _OOXML_CLOSE_RES[name] = close_re
        search_end = min(len(text),
                         pos + _MAX_OOXML_CONTENT_CHARS + 64)
        # Audit26 data-M1: ordinary formula/field content
        # carries no "<" before its close tag.
        lt = text.find("<", pos, search_end)
        close = close_re.match(text, lt) if lt >= 0 else None
        if close is None:
            close = close_re.search(text, pos, search_end)
        if close is None:
            return True  # unclosed/oversized content: refuse
        content = text[pos:close.start()]
        pos = close.end()
        if name == "instrtext":
            if field_stack:
                if not field_stack[-1][1]:
                    field_stack[-1][0] += content
                    if len(field_stack[-1][0]) \
                            > _MAX_OOXML_CONTENT_CHARS:
                        return True
            else:
                standalone.append(content)
                active = content_cache.get(content)
                if active is None:
                    active = _field_instruction_has_active(
                        content)
                    if len(content_cache) < 8192:
                        content_cache[content] = active
                if active:
                    return True
        else:
            active = content_cache.get(content)
            if active is None:
                active = _formula_has_active(content)
                if len(content_cache) < 8192:
                    content_cache[content] = active
            if active:
                return True
    for instruction, _separated in field_stack:
        if _field_instruction_has_active(instruction):
            return True
    # Bare instrText runs with no fldChar structure (not how Word
    # writes fields) may still split one instruction across runs.
    if len(standalone) > 1 and _field_instruction_has_active(
            "".join(standalone)):
        return True
    return False


# ------------------------------------------------------------------
# Audit15 data-M1: extension-agnostic OOXML part resolution.
# Declared content types ([Content_Types].xml Default/Override)
# and relationship types decide what a part is; the file name
# is only one signal among several. See the constants above
# _OOXML_ACTIVE_CONTENT_TYPE_FRAGMENTS for the policy.

def _ooxml_compact(value: str) -> str:
    """Alphanumeric-compacted casefold, so macroEnabled,
    external-link and ctrlProps spellings compare equal."""
    # Fuzz round 22: non-text crashed casefold() raw.
    if not isinstance(value, str):
        return ""
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _ooxml_content_type_base(content_type: str) -> str:
    # Fuzz round 22: non-text crashed split() raw; "" here, and
    # the active/xml judges below fail closed on non-text.
    if not isinstance(content_type, str):
        return ""
    return content_type.split(";", 1)[0].strip().casefold()


def _ooxml_content_type_active(content_type: str) -> bool:
    # Fuzz round 22: absurd declared type judged active.
    if not isinstance(content_type, str):
        return True
    base = _ooxml_content_type_base(content_type)
    if base in _OOXML_ACTIVE_CONTENT_TYPES:
        return True
    # Embedded-package part type (...officedocument.package);
    # the relationships type (...-package.relationships+xml)
    # must not match, so this is a suffix check, not a
    # "package" fragment.
    if base.endswith((".package", "/package")):
        return True
    compact = _ooxml_compact(base)
    return any(fragment in compact for fragment in
               _OOXML_ACTIVE_CONTENT_TYPE_FRAGMENTS)


def _ooxml_content_type_is_xml(content_type: str) -> bool:
    if not isinstance(content_type, str):
        return True  # fuzz round 22: scan it, fail closed
    base = _ooxml_content_type_base(content_type)
    return (base.endswith("+xml")
            or base in ("application/xml", "text/xml")
            or base.endswith(("vmldrawing", "customxml"))
            or "relationships" in base)


def _ooxml_content_type_is_rels(content_type: str) -> bool:
    if not isinstance(content_type, str):
        return True  # fuzz round 22: fail closed
    return "relationships" in _ooxml_content_type_base(
        content_type)


def _ooxml_rel_tail(rel_type: str) -> str:
    # Fuzz round 22: non-text crashed strip() raw.
    if not isinstance(rel_type, str):
        return ""
    tail = rel_type.strip().split("#", 1)[0] \
        .split("?", 1)[0].rstrip("/")
    return _ooxml_compact(tail.rsplit("/", 1)[-1])


def _ooxml_rel_type_active(rel_type: str) -> bool:
    if not isinstance(rel_type, str):
        return True  # fuzz round 22: absurd rel judged active
    tail = _ooxml_rel_tail(rel_type)
    if tail == "package":
        return True
    return any(fragment in tail for fragment in
               _OOXML_ACTIVE_REL_FRAGMENTS)


def _ooxml_rel_type_is_xml(rel_type: str) -> bool:
    if not isinstance(rel_type, str):
        return True  # fuzz round 22: scan it, fail closed
    return _ooxml_rel_tail(rel_type) not in \
        _OOXML_BINARY_REL_TAILS


def _ooxml_part_key(name: str) -> str:
    """Match key for a part name / Override PartName /
    relationship target: percent-decoded, root-relative,
    casefolded. OPC part URIs are percent-encoded and
    Office resolves them case-insensitively on Windows, so
    sheet%31.dat and Sheet1.DAT are the same part here,
    fail-closed."""
    # Fuzz round 22: non-text crashed unquote()/iteration raw,
    # and bytes b"x" keyed as a real part name.
    if not isinstance(name, str):
        return ""
    key = unquote(name).replace("\\", "/").strip()
    while key.startswith("./"):
        key = key[2:]
    return key.lstrip("/").casefold()


_CONTENT_TYPE_TAG_RE = re.compile(
    r"<(?:" + _XML_PREFIX + r":)?(Default|Override)\b",
    re.IGNORECASE)


def _ooxml_parse_content_types(text: str):
    """(defaults, overrides) from one [Content_Types].xml:
    extension -> [content types], part key -> [content
    types]. Every declaration is kept, duplicates included:
    OPC forbids conflicting duplicates, and a parser that
    honours the second Override must not find a scan that
    only honoured the first, so a part resolves to ALL its
    candidate types and any active/XML candidate counts.
    None when a Default/Override tag does not close within
    the tag bound (fail-closed, never guessed)."""
    defaults: dict[str, list[str]] = {}
    overrides: dict[str, list[str]] = {}
    pos = 0
    while True:
        match = _CONTENT_TYPE_TAG_RE.search(text, pos)
        if match is None:
            return defaults, overrides
        limit = min(len(text),
                    match.start() + _MAX_OOXML_TAG_CHARS)
        i = _tag_end(text, match.end(), limit)
        if i >= limit:
            return None
        # Audit31 data-L1, same pattern: duplicate
        # ContentType/Extension/PartName occurrences all
        # declare, so a benign second value cannot hide an
        # active first declaration from the type resolution.
        attrs = _ooxml_attr_occurrences(text[match.end():i])
        pos = i + 1
        content_types = list(dict.fromkeys(
            value.strip() for value
            in _ooxml_attr_values(attrs, "contenttype")
            if value.strip()))
        if not content_types:
            continue
        if match.group(1).casefold() == "default":
            for extension in dict.fromkeys(
                    value.strip().lstrip(".").casefold()
                    for value in _ooxml_attr_values(
                        attrs, "extension")):
                if extension:
                    defaults.setdefault(extension, []) \
                        .extend(content_types)
        else:
            for part_name in dict.fromkeys(
                    value.strip() for value
                    in _ooxml_attr_values(attrs, "partname")):
                if part_name:
                    overrides.setdefault(
                        _ooxml_part_key(part_name), []) \
                        .extend(content_types)


def _ooxml_declared_types(name: str, defaults, overrides):
    """All candidate declared content types for one part:
    every matching Override plus the Default for its
    extension. Empty = missing declaration, which never
    exempts the part (sniff/marker scan still runs)."""
    candidates = list(overrides.get(_ooxml_part_key(name), ()))
    basename = name.rsplit("/", 1)[-1]
    if "." in basename:
        extension = basename.rpartition(".")[2].casefold()
        if extension:
            candidates.extend(defaults.get(extension, ()))
    return candidates


def _ooxml_rel_tags(text: str):
    """Yield each ``<Relationship ...>`` tag via the bounded,
    quote-aware walk (Audit9 data-M4); yield None once when
    a tag does not close within _MAX_REL_TAG_BYTES."""
    pos = 0
    while True:
        match = _REL_START_RE.search(text, pos)
        if match is None:
            return
        start = match.start()
        limit = min(len(text), start + _MAX_REL_TAG_BYTES)
        quote = ""
        i = match.end()
        while i < limit:
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in "\"'":
                quote = ch
            elif ch == ">":
                break
            i += 1
        if i >= limit:
            yield None
            return
        yield text[start:i + 1]
        pos = i + 1


def _ooxml_parse_rels(text: str):
    """[(type, target, target_mode)] for every Relationship
    tag in one part's text, attribute values entity-decoded
    as an XML reader presents them. None when a tag does
    not close within the bound. Parsed from ANY part, not
    only name-shaped .rels parts: a renamed relationships
    part is still a relationships part."""
    rels = []
    for tag in _ooxml_rel_tags(text):
        if tag is None:
            return None
        # Audit31 data-L1, same pattern: every Type/
        # Target/TargetMode occurrence is a reading a
        # lenient consumer could honour, so the tag
        # contributes each combination (deduplicated);
        # non-duplicate tags yield exactly the old tuple.
        attrs = _ooxml_attr_occurrences(
            tag, pattern=_REL_ATTR_RE, local=False)
        columns = []
        for attr in ("type", "target", "targetmode"):
            values = list(dict.fromkeys(
                value.strip() for value
                in _ooxml_attr_values(attrs, attr)))
            columns.append(values or [""])
        for rel_type in columns[0]:
            for target in columns[1]:
                for target_mode in columns[2]:
                    rels.append((rel_type, target, target_mode))
    return rels


def _ooxml_text_rels_refuse(text: str) -> bool:
    """External/active relationship check for one XML part,
    whatever it is named (Audit15 data-M1): an active
    relationship type refuses internal or external, and a
    non-hyperlink TargetMode="External" relationship
    refuses; an unclosed/oversized Relationship tag
    refuses rather than being skipped."""
    # Audit26 data-M1: a Relationship tag spells the word;
    # ordinary document XML without it skips the tag walk.
    lowered = _ooxml_lowered_gate_text(text)
    if "relationship" not in lowered:
        return False
    rels = _ooxml_parse_rels(text)
    if rels is None:
        return True
    for rel_type, target, target_mode in rels:
        if _ooxml_rel_type_active(rel_type):
            return True
        # Audit17 data-L3 (adjacent): an external hyperlink
        # relationship is click-only and allowed, but a
        # javascript:/vbscript:/data:text/html target runs on
        # that click in Word/viewers -- refuse the scheme
        # whatever the relationship type or mode.
        if _active_url_scheme(target):
            return True
        if target_mode.casefold() == "external" and not any(
                rel_type.casefold().endswith(ok)
                for ok in _OOXML_EXTERNAL_OK):
            return True
    return False


def _ooxml_rel_target_keys(source_name: str, target: str):
    """Part keys an internal relationship target may resolve
    to. The OPC-correct base (the folder containing the
    source part; the parent of a _rels folder) plus the
    source folder and package root as fail-closed extra
    readings, so a renamed relationships part whose source
    part is unknown still marks its target."""
    cleaned = unquote(target).replace("\\", "/").strip()
    cleaned = cleaned.split("#", 1)[0]
    if not cleaned:
        return []
    if cleaned.startswith("/"):
        candidates = [cleaned.lstrip("/")]
    else:
        folder = source_name.rsplit("/", 1)[0] \
            if "/" in source_name else ""
        bases = []
        if folder.casefold() == "_rels":
            bases.append("")
        elif folder.casefold().endswith("/_rels"):
            bases.append(folder[:-len("/_rels")])
        bases.extend([folder, ""])
        candidates = []
        for base in bases:
            joined = f"{base}/{cleaned}" if base else cleaned
            candidates.append(posixpath.normpath(joined))
    keys = []
    for candidate in candidates:
        if candidate and candidate != "." and not (
                candidate == ".."
                or candidate.startswith("../")):
            key = candidate.casefold()
            if key not in keys:
                keys.append(key)
    return keys


def _ooxml_sniffs_xml(raw: bytes) -> bool:
    """XML-shaped bytes, whatever the part declares: an
    optional BOM / whitespace then '<' opening a tag, PI,
    comment or DOCTYPE, in UTF-8/16/32 spellings. A binary
    part that sniffs XML is XML-scanned in full; legitimate
    media magic (PNG/JPEG/GIF/BMP/TIFF/EMF/font) never
    starts this way."""
    # Fuzz round 22: non-bytes crashed slicing/head indexing raw.
    if not isinstance(raw, (bytes, bytearray)):
        return False
    head = bytes(raw[:1024])
    text = None
    # UTF-16 without BOM whose first character is whitespace
    # or '<': the null-byte pattern decides the encoding,
    # as an XML reader would autodetect it.
    if len(head) >= 4 and head[1] == 0 and head[3] == 0 \
            and head[0] in b" \t\r\n<":
        text = head.decode("utf-16-le", errors="replace")
    elif len(head) >= 4 and head[0] == 0 and head[2] == 0 \
            and head[1] in b" \t\r\n<":
        text = head.decode("utf-16-be", errors="replace")
    else:
        for cut in (0, 1, 2, 3):
            # A truncated UTF-16/32 head can end mid-character;
            # retry shorter rather than calling it binary.
            text = _decode_ooxml_bytes(
                head[:len(head) - cut] if cut else head)
            if text is not None:
                break
    if text is None:
        return False
    stripped = text.lstrip("\ufeff \t\r\n")
    return (len(stripped) >= 2 and stripped[0] == "<"
            and (stripped[1].isalpha()
                 or stripped[1] in "?!"))


def _decode_ooxml_bytes(raw: bytes):
    """Decode one OOXML part honouring its XML encoding
    (BOM or leading-"<" null pattern selects UTF-16/32;
    otherwise UTF-8 with replacement). None = undecodable
    in its declared-by-shape encoding, refuse if the part
    is XML by any signal. (The .rels decoder this was
    generalised from keeps its name on UploadJail.)"""
    # Fuzz round 22: non-bytes crashed startswith() raw; None is
    # the undecodable/refuse signal.
    if not isinstance(raw, (bytes, bytearray)):
        return None
    raw = bytes(raw)
    if raw.startswith((codecs.BOM_UTF32_LE,
                       codecs.BOM_UTF32_BE)):
        encoding = "utf-32"
    elif raw.startswith((codecs.BOM_UTF16_LE,
                         codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    elif raw.startswith(b"<\x00\x00\x00"):
        encoding = "utf-32-le"
    elif raw.startswith(b"\x00\x00\x00<"):
        encoding = "utf-32-be"
    elif raw.startswith(b"<\x00"):
        encoding = "utf-16-le"
    elif raw.startswith(b"\x00<"):
        encoding = "utf-16-be"
    else:
        return raw.decode("utf-8", errors="replace")
    try:
        return raw.decode(encoding)
    except UnicodeDecodeError:
        return None


# Marker keywords gating the binary-part walk: a part with
# none of these (in UTF-8 or UTF-16 spelling) cannot carry
# a refuse-tag / formula / field / relationship marker.
_OOXML_MARKER_KEYWORDS = (
    b"<f", b"instrtext", b"fldsimple", b"fldchar",
    b"definedname", b"formula", b"relationship",
    b"oleobject", b"activex", b"externallink",
    b"connection", b"querytable", b"mailmerge", b"customui",
    b"webextension", b"pivot", b"attachedtemplate",
    b"altchunk", b"connectstring", b"control", b"ocx",
    b"script", b"iframe", b"embed", b"object", b"dde",
    b"<base", b"<meta", b"<form",
    # Audit17 data-L3/L4: DTD/XInclude declarations and
    # SVG-shaped handler payloads in a binary-declared part.
    b"<!doctype", b"<!entity", b"<svg", b"xinclude",
    b"animate", b"foreignobject",
    # Audit19 data-L1: attribute-carried shapes in a binary
    # part (VML href, frame src, dataRef, webPublishItem,
    # hyperlink location).
    b"href", b"hyperlink", b"dataref", b"webpublish",
    b"<v:frame", b":frame", b"gotobutton",
    # Audit20 data-L3: hover action / update-on-open shapes
    # in a binary-declared part.
    b"hlinkmouseover", b"updatefields",
)


def _ooxml_marker_text_has_active(text: str) -> bool:
    """Active-marker scan for a binary-declared part's text
    reading (Audit15 data-M1). Same vocabulary as
    _ooxml_xml_has_active, but lenient about shapes that
    are only suspicious in a part a parser would read as
    XML: an unclosed benign "<f>SUM(A1:A9)" or a stray
    "<Relationship" in media bytes does not refuse, while
    a positively identified marker does -- a refuse-tag
    opening, a DDE/external formula or field instruction
    (closed, or the segment up to the next tag when
    unclosed), a split fldChar field, or an external/active
    Relationship tag. Prose mentions (DDEAUTO, oleObject
    as words, no tag shape) stay allowed, so legitimate
    media text chunks pass. Total close-search work is
    capped; marker soup past the cap refuses fail-closed
    instead of rescanning quadratically."""
    if not isinstance(text, str):
        return True  # fail closed, as the XML scan
    # Audit17 data-L4/L3: same declaration/SVG markers as the
    # XML scan -- positively identified shapes, not lenient
    # unclosed-tag noise. Audit26 data-M1 gates as in
    # _ooxml_xml_has_active; the relationship-marker walk
    # at the end still runs when no content tag is present.
    lowered = _ooxml_lowered_gate_text(text)
    if "macro" in lowered and \
            _ooxml_macro_assignment_has_active(text):
        return True  # Audit35 data-L5
    if "<!" in text and _ooxml_dtd_has_active(text):
        return True
    if "include" in lowered \
            and _OOXML_XINCLUDE_RE.search(text):
        return True
    svg_gate = ("www.w3.org/2000/svg" in lowered
                or "svg" in lowered or "animate" in lowered
                or "<set" in lowered or ":set" in lowered)
    gate_hit = _OOXML_CONTENT_GATE_RE.search(lowered) \
        is not None
    dense_clean = svg_gate and gate_hit \
        and _ooxml_dense_shape_bulk_clean(text)
    if dense_clean and svg_gate \
            and _OOXML_SVG_SHAPE_RE.search(text) \
            and _OOXML_STYLE_IMPORT_RE.search(text):
        return True
    if not dense_clean and svg_gate \
            and _OOXML_SVG_SHAPE_RE.search(text) \
            and _ooxml_svg_part_has_active(text):
        return True
    pos = 0
    work = 0
    work_cap = 8 * len(text) + _MAX_OOXML_CONTENT_CHARS
    field_stack: list[list] = []
    standalone: list[str] = []
    bulk_ends, bulk_clean = _ooxml_content_bulk(text) \
        if gate_hit and not dense_clean else ({}, False)
    content_possible = gate_hit and not bulk_clean \
        and not dense_clean
    if content_possible:
        # Audit27 data-L1: same dense-formula bulk proof as
        # the XML walk; a proven-benign content tier still
        # takes the relationship-marker walk below.
        bulk = _ooxml_dense_content_bulk_verdict(text, lowered)
        if bulk:
            return True
        if bulk is False:
            content_possible = False
    while content_possible:
        match = _OOXML_CONTENT_TAG_RE.search(text, pos)
        if match is None:
            break
        bulk_end = bulk_ends.get(match.start())
        if bulk_end is not None:
            pos = bulk_end
            continue
        name = match.group(1).casefold()
        if name in _OOXML_REFUSE_TAGS:
            return True
        limit = min(len(text),
                    match.start() + _MAX_OOXML_TAG_CHARS)
        i = _ooxml_tag_end_fast(text, match.end(), limit)
        closed = i < limit
        tag_text = text[match.end():i if closed else limit]
        attrs = ()
        if name in ("fldsimple", "fldchar") \
                or name in _OOXML_ATTR_SHAPE_TAGS:
            attrs = _ooxml_attr_occurrences(tag_text)
        self_closing = tag_text.rstrip().endswith("/")
        pos = i + 1 if closed else match.end()
        if name in _OOXML_ATTR_SHAPE_TAGS:
            # Audit19 data-L1, binary-part twin: a positively
            # identified attribute shape refuses even unclosed.
            if _ooxml_attr_shape_has_active(name, attrs):
                return True
            continue
        if name == "fldsimple":
            if any(_field_instruction_has_active(instr)
                   for instr in _ooxml_attr_values(attrs,
                                                   "instr")):
                return True
            continue
        if name == "fldchar":
            kinds = {value.casefold() for value
                     in _ooxml_attr_values(attrs,
                                           "fldchartype")}
            if len(kinds) > 1:
                return True  # ambiguous state, as the XML walk
            kind = kinds.pop() if kinds else ""
            if kind == "begin":
                field_stack.append(["", False])
            elif kind == "separate" and field_stack:
                field_stack[-1][1] = True
            elif kind == "end" and field_stack:
                instruction, _separated = field_stack.pop()
                if _field_instruction_has_active(instruction):
                    return True
            continue
        if self_closing or not closed:
            continue
        close_re = _OOXML_CLOSE_RES.get(name)
        if close_re is None:
            close_re = re.compile(
                r"</(?:" + _XML_PREFIX + r":)?"
                + re.escape(name) + r"\s*>",
                re.IGNORECASE)
            _OOXML_CLOSE_RES[name] = close_re
        search_end = min(len(text),
                         pos + _MAX_OOXML_CONTENT_CHARS + 64)
        close = close_re.search(text, pos, search_end)
        work += (close.end() - pos if close is not None
                 else search_end - pos)
        if work > work_cap:
            return True  # marker soup: fail closed
        if close is not None:
            content = text[pos:close.start()]
            pos = close.end()
        else:
            # Unclosed in binary bytes: judge the segment up
            # to the next tag (a DDE formula/field there is
            # a marker; a benign one is media noise), then
            # keep scanning after the opening tag.
            nxt = text.find("<", pos, search_end)
            content = text[pos:nxt if nxt >= 0 else search_end]
        if name == "instrtext":
            if field_stack:
                if not field_stack[-1][1]:
                    field_stack[-1][0] += content
                    if len(field_stack[-1][0]) \
                            > _MAX_OOXML_CONTENT_CHARS:
                        return True
            else:
                standalone.append(content)
                if _field_instruction_has_active(content):
                    return True
        elif _formula_has_active(content):
            return True
    for instruction, _separated in field_stack:
        if _field_instruction_has_active(instruction):
            return True
    if len(standalone) > 1 and _field_instruction_has_active(
            "".join(standalone)):
        return True
    # Relationship markers: lenient about an unclosed tag
    # (judge the attributes inside the bounded segment),
    # strict about what they declare.
    pos = 0
    while True:
        match = _REL_START_RE.search(text, pos)
        if match is None:
            return False
        limit = min(len(text),
                    match.start() + _MAX_REL_TAG_BYTES)
        i = _tag_end(text, match.end(), limit)
        segment = text[match.start():i if i < limit else limit]
        # Audit31 data-L1: every occurrence judged, as
        # _ooxml_parse_rels reads the XML tier.
        attrs = _ooxml_attr_occurrences(
            segment, pattern=_REL_ATTR_RE, local=False)
        rel_types = [value.strip() for value
                     in _ooxml_attr_values(attrs, "type")]
        if any(_ooxml_rel_type_active(rel_type)
               for rel_type in rel_types):
            return True
        if any(_active_url_scheme(value.strip()) for value
               in _ooxml_attr_values(attrs, "target")):
            return True  # Audit17 data-L3, as the XML rels scan
        if any(value.strip().casefold() == "external"
               for value in _ooxml_attr_values(
                   attrs, "targetmode")) \
                and any(not any(
                    rel_type.casefold().endswith(ok)
                    for ok in _OOXML_EXTERNAL_OK)
                    for rel_type in rel_types or [""]):
            return True
        pos = i + 1 if i < limit else match.end()


def _ooxml_binary_has_active(raw: bytes) -> bool:
    """Active-marker scan for a part no signal calls XML
    (Audit15 data-M1): executable/OLE/script magic, then
    the marker walk over the UTF-8 reading and, when the
    bytes carry UTF-16 spellings of a marker keyword, the
    UTF-16LE/BE readings. Legitimate media (image/font/
    printer-settings/thumbnail bytes, prose text chunks,
    stray benign tag shapes) passes."""
    # Fuzz round 22: non-bytes crashed startswith() raw and is
    # judged active, as the marker walk judges non-text.
    if not isinstance(raw, (bytes, bytearray)):
        return True
    raw = bytes(raw)
    if raw.startswith(_OOXML_BINARY_ACTIVE_MAGICS):
        return True
    lowered = raw.lower()
    if any(keyword in lowered
           for keyword in _OOXML_MARKER_KEYWORDS):
        if _ooxml_marker_text_has_active(
                raw.decode("utf-8", errors="replace")):
            return True
    if b"\x00" in raw:
        for encoding in ("utf-16-le", "utf-16-be"):
            if any(keyword.decode("ascii").encode(encoding)
                   in lowered
                   for keyword in _OOXML_MARKER_KEYWORDS):
                if _ooxml_marker_text_has_active(
                        raw.decode(encoding,
                                   errors="replace")):
                    return True
    return False


class StorageError(Exception):
    """Base class for upload-jail errors."""


class ValidationError(StorageError):
    """The upload (or a parameter) failed validation."""


class QuotaExceededError(StorageError):
    """A per-file, per-owner size, or per-owner count quota was hit."""


class NotFoundError(StorageError):
    """File does not exist *for this owner* (same error either way)."""


class UnsafeArchiveError(ValidationError):
    """A zip-based upload failed archive-safety validation."""


# Audit20 data-H1: archive caps judged the declared entry size,
# but CPython zipfile decompresses bzip2/lzma entries with no
# max_length -- a 158-byte zip declaring 100 bytes expanded to
# 20 MiB in RAM during the inner scan (GB-scale from a sub-KiB
# upload), and a lying deflate/stored entry stored because the
# scan only ever saw the declared prefix. Every entry read in
# this module therefore goes through _BoundedZipEntryReader:
# our own decompressors, streamed with a hard max_length cap of
# declared-size-plus-one, so actual expansion past the declared
# size refuses typed (UnsafeArchiveError) after producing at
# most one byte past it, for every compression method. Reading
# to EOF also verifies actual size == declared, the CRC, the
# stream end, and that no compressed bytes trail the stream;
# _validate_archive verifies every entry that the content scans
# did not already read to EOF, so a lying archive never stores.
# The LZMA dictionary size is capped too: it is attacker-chosen
# in the entry header and a huge dictionary is an allocation
# request, not data. 64 MiB is far above what zip writers emit
# (CPython: 8 MiB).
_MAX_LZMA_DICT_BYTES = 64 * 1024 * 1024
_ENTRY_READ_CHUNK = 64 * 1024


class _BoundedZipEntryReader:
    """Streaming, hard-capped reader for one zip entry.

    ``read(n)`` returns at most ``n`` bytes and never produces
    more than ``entry.file_size + 1`` decompressed bytes in
    total; the +1 is the probe that proves the stream expands
    past its declared size, which refuses. ``read()`` returning
    ``b""`` means the entry verified whole: actual size equals
    declared, CRC matches, decompressor reached its stream end
    exactly at the end of the compressed data. Seek supports
    the image-geometry walk (rewind + forward skip, discarding
    through the same bounded decompression).

    Audit22 data-M1: decompressed output is buffered in
    ``_ENTRY_READ_CHUNK`` blocks and tiny reads are served from
    the buffer. The old reader produced exactly the requested
    1-2 bytes per call, so the geometry walk re-fed and copied
    the decompressor tail per segment (deflate) or re-seeked
    and re-read a fresh 64 KiB slice per segment (stored) --
    quadratic-feeling CPU on segment-dense inner images.
    Buffering changes only when bytes are produced, not the
    verdicts: a stream expanding past its declared size still
    refuses, after delivering the declared prefix exactly as
    tiny reads would have seen it."""

    def __init__(self, archive, entry):
        self._entry = entry
        self._name = getattr(entry, "filename", "?")
        fp = getattr(archive, "fp", None)
        if fp is None or not hasattr(fp, "seek") \
                or not hasattr(fp, "read"):
            raise UnsafeArchiveError(
                f"unreadable archive entry: {self._name!r}")
        self._fp = fp
        declared = entry.file_size
        compressed = entry.compress_size
        if isinstance(declared, bool) \
                or not isinstance(declared, int) or declared < 0 \
                or isinstance(compressed, bool) \
                or not isinstance(compressed, int) \
                or compressed < 0:
            raise UnsafeArchiveError(
                f"archive entry has invalid sizes: {self._name!r}")
        self._declared = declared
        self._compressed_total = compressed
        if entry.flag_bits & 0x1:
            raise UnsafeArchiveError(
                "encrypted entries not allowed")
        if entry.compress_type not in (
                zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
                zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            raise UnsafeArchiveError(
                "unsupported compression method in archive: "
                f"{self._name!r}")
        if entry.compress_type == zipfile.ZIP_STORED \
                and compressed != declared:
            raise UnsafeArchiveError(
                "archive entry size does not match its headers: "
                f"{self._name!r}")
        self._data_start = self._local_data_start(entry)
        try:
            self._fp.seek(0, os.SEEK_END)
            file_len = self._fp.tell()
        except (OSError, ValueError):
            raise UnsafeArchiveError(
                f"unreadable archive entry: {self._name!r}"
            ) from None
        if self._data_start < 0 or self._data_start + compressed \
                > file_len:
            raise UnsafeArchiveError(
                "archive entry extends past the archive: "
                f"{self._name!r}")
        self._closed = False
        self._reset()

    def _fail(self, what: str):
        raise UnsafeArchiveError(f"{what}: {self._name!r}")

    def _local_data_start(self, entry) -> int:
        """Offset of the compressed data, from the local header.

        Local and central headers must agree (name, method, and
        -- unless a data descriptor defers them -- CRC/sizes);
        a disagreement is a lying archive, refused, not a guess
        about which header a downstream extractor would honour.
        Zip64 sentinel sizes in the local header are left to the
        central directory values zipfile already resolved."""
        try:
            self._fp.seek(entry.header_offset)
            header = self._fp.read(30)
        except (OSError, ValueError):
            self._fail("unreadable archive entry")
        if len(header) < 30 or header[:4] != b"PK\x03\x04":
            self._fail("archive entry has no local header")
        (_version, flag, method, _mtime, _mdate, crc,
         comp_size, file_size, name_len,
         extra_len) = struct.unpack_from("<HHHHHIIIHH", header, 4)
        if method != entry.compress_type:
            self._fail("archive entry headers disagree")
        if flag & 0x1:
            raise UnsafeArchiveError(
                "encrypted entries not allowed")
        if not flag & 0x8:  # no data descriptor: sizes are final
            if crc != entry.CRC \
                    or (comp_size != 0xFFFFFFFF
                        and comp_size != entry.compress_size) \
                    or (file_size != 0xFFFFFFFF
                        and file_size != entry.file_size):
                self._fail("archive entry headers disagree")
        try:
            raw_name = self._fp.read(name_len)
        except (OSError, ValueError):
            self._fail("unreadable archive entry")
        if len(raw_name) != name_len:
            self._fail("archive entry has no local header")
        encoding = "utf-8" if flag & 0x800 else "cp437"
        try:
            local_name = raw_name.decode(encoding)
        except UnicodeDecodeError:
            self._fail("archive entry headers disagree")
        if local_name != entry.orig_filename:
            self._fail("archive entry headers disagree")
        return entry.header_offset + 30 + name_len + extra_len

    def _reset(self) -> None:
        self._comp_pos = 0          # compressed bytes consumed
        self._pending = b""         # compressed bytes not yet fed
        self._produced = 0          # decompressed bytes returned
        self._generated = 0         # decompressed bytes buffered
        self._buffer = b""          # produced, not yet returned
        self._buf_pos = 0
        # Refusal deferred until the buffered declared prefix
        # has been delivered (expands-past-declared only).
        self._pending_error = None
        self._crc = 0
        self._verified_eof = False
        self._decomp = None
        self._lzma_header = b""     # buffered ZIP-LZMA header
        method = self._entry.compress_type
        if method == zipfile.ZIP_DEFLATED:
            self._decomp = zlib.decompressobj(-15)
        elif method == zipfile.ZIP_BZIP2:
            self._decomp = bz2.BZ2Decompressor()
        # ZIP_LZMA decompressor is built once its property
        # header has been read from the stream (see _produce_block).

    def _make_lzma(self, header: bytes) -> bytes:
        """Build the raw LZMA1 decompressor from the ZIP-LZMA
        header (2 version bytes, 2 property-size bytes, then
        the properties); return any stream bytes past it."""
        if len(header) < 4:
            self._fail("archive entry is truncated")
        prop_size = struct.unpack_from("<H", header, 2)[0]
        if prop_size != 5 or len(header) < 4 + prop_size:
            self._fail("archive entry has invalid LZMA properties")
        props = header[4:4 + prop_size]
        code = props[0]
        if code > 224:
            self._fail("archive entry has invalid LZMA properties")
        lc = code % 9
        rest = code // 9
        lp = rest % 5
        pb = rest // 5
        if lc > 4 or lp > 4 or lc + lp > 4 or pb > 4:
            self._fail("archive entry has invalid LZMA properties")
        dict_size = struct.unpack_from("<I", props, 1)[0]
        if dict_size > _MAX_LZMA_DICT_BYTES:
            self._fail(
                "archive entry LZMA dictionary is too large")
        try:
            self._decomp = lzma.LZMADecompressor(
                lzma.FORMAT_RAW,
                filters=[{"id": lzma.FILTER_LZMA1,
                          "dict_size": max(dict_size, 4096),
                          "lc": lc, "lp": lp, "pb": pb}])
        except (lzma.LZMAError, ValueError):
            self._fail("archive entry has invalid LZMA properties")
        return header[4 + prop_size:]

    def _read_compressed(self) -> bytes:
        """Next slice of compressed data (b"" when exhausted)."""
        remaining = self._compressed_total - self._comp_pos
        if remaining <= 0:
            return b""
        try:
            self._fp.seek(self._data_start + self._comp_pos)
            chunk = self._fp.read(
                min(_ENTRY_READ_CHUNK, remaining))
        except (OSError, ValueError):
            self._fail("unreadable archive entry")
        if not chunk:
            self._fail("archive entry is truncated")
        self._comp_pos += len(chunk)
        return chunk

    def _finish(self) -> bytes:
        """Verify the whole entry at stream end; return b""."""
        if self._generated != self._declared:
            self._fail(
                "archive entry size does not match its headers")
        if self._crc != self._entry.CRC:
            self._fail(
                "archive entry content does not match its headers")
        if self._pending \
                or self._comp_pos < self._compressed_total:
            self._fail(
                "archive entry has data past its stream end")
        self._verified_eof = True
        return b""

    def _produce_block(self, want: int) -> bytes:
        """Up to ``want`` decompressed bytes for the buffer;
        b"" only at verified EOF (or with ``_pending_error``
        set). Never buffers past the declared size: output
        past it is cut at the declared prefix and the refusal
        is deferred until that prefix has been delivered."""
        if self._verified_eof:
            return b""
        method = self._entry.compress_type
        if method == zipfile.ZIP_STORED:
            if self._comp_pos >= self._compressed_total:
                return self._finish()
            # Whole slice into the buffer; tiny reads slice
            # it there instead of re-reading per read.
            out = self._read_compressed()
            self._generated += len(out)
            self._crc = binascii.crc32(out, self._crc)
            return out
        empty_drain_tried = False
        while True:
            if self._decomp is not None and self._decomp.eof:
                if getattr(self._decomp, "unused_data", b""):
                    self._fail(
                        "archive entry has data past its "
                        "stream end")
                return self._finish()
            # Feed only when the decompressor wants input
            # (bz2/lzma needs_input; zlib via unconsumed_tail,
            # kept in _pending).
            feed = b""
            if self._decomp is None:
                # ZIP-LZMA header first.
                while len(self._lzma_header) < 9:
                    chunk = self._read_compressed()
                    if not chunk:
                        self._fail("archive entry is truncated")
                    self._lzma_header += chunk
                feed = self._make_lzma(self._lzma_header)
                self._lzma_header = b""
            elif getattr(self._decomp, "needs_input", True):
                if self._pending:
                    feed, self._pending = self._pending, b""
                else:
                    feed = self._read_compressed()
                    if not feed:
                        # Compressed data exhausted. zlib may
                        # still hold buffered output (input fully
                        # consumed, output cap hit): one empty
                        # drain per produce call; still nothing
                        # and no stream end means truncated/lying.
                        if empty_drain_tried:
                            self._fail(
                                "archive entry is truncated")
                        empty_drain_tried = True
                        feed = b""
            try:
                out = self._decomp.decompress(feed, want)
            except Exception:
                self._fail("archive entry cannot be decompressed")
            tail = getattr(self._decomp, "unconsumed_tail", b"")
            if tail:
                self._pending = tail + self._pending
            if out:
                if self._generated + len(out) > self._declared:
                    out = out[:self._declared - self._generated]
                    self._pending_error = (
                        "archive entry expands past its "
                        "declared size")
                self._generated += len(out)
                self._crc = binascii.crc32(out, self._crc)
                return out
            # No output yet: loop to drain (needs_input False)
            # or feed the next compressed slice. Termination is
            # bounded by the compressed size: every feed either
            # consumes compressed bytes or drains buffered
            # output, and exhausted input refuses below.

    def _fill(self) -> bool:
        """Buffer the next block; False at verified EOF.
        Raises the deferred expands-past-declared refusal
        once the declared prefix has been delivered."""
        if self._buf_pos < len(self._buffer):
            return True
        if self._pending_error is not None:
            self._fail(self._pending_error)
        if self._verified_eof:
            return False
        block = self._produce_block(_ENTRY_READ_CHUNK)
        if not block:
            if self._pending_error is not None:
                self._fail(self._pending_error)
            return False
        self._buffer = block
        self._buf_pos = 0
        return True

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError("read from closed entry reader")
        if size is None or size < 0:
            size = self._declared - self._produced + 1
        if size == 0:
            return b""
        parts = []
        remaining = size
        while remaining > 0:
            avail = len(self._buffer) - self._buf_pos
            if avail <= 0:
                # One byte past declared is the lying-stream
                # probe; _fill refuses if that byte exists.
                if not self._fill():
                    break
                continue
            take = min(remaining, avail)
            if take == avail and self._buf_pos == 0:
                # Whole buffered block: hand it over as-is
                # (bytes are immutable) instead of copying.
                parts.append(self._buffer)
            else:
                parts.append(self._buffer[
                    self._buf_pos:self._buf_pos + take])
            self._buf_pos += take
            self._produced += take
            remaining -= take
        if len(parts) == 1:
            return parts[0]
        return b"".join(parts)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if self._closed:
            raise ValueError("seek on closed entry reader")
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = self._produced + offset
        elif whence == os.SEEK_END:
            target = self._declared + offset
        else:
            raise ValueError("invalid whence")
        if target < 0:
            raise ValueError("negative seek position")
        if target < self._produced:
            self._reset()
        while self._produced < target:
            avail = len(self._buffer) - self._buf_pos
            if avail > 0:
                step = min(avail, target - self._produced)
                self._buf_pos += step
                self._produced += step
            elif not self._fill():
                break  # EOF: position stays at declared size
        return self._produced

    def tell(self) -> int:
        return self._produced

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def close(self) -> None:
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def _open_entry_bounded(archive, entry) -> _BoundedZipEntryReader:
    """Audit20 data-H1: the only way this module reads entry
    data -- bounded actual decompression, never zipfile's."""
    return _BoundedZipEntryReader(archive, entry)


def _read_entry_bounded(archive, entry) -> bytes:
    """Whole entry bytes, actual size verified == declared."""
    with _open_entry_bounded(archive, entry) as handle:
        return handle.read()


def _verify_entry_actual(archive, entry) -> None:
    """Read an entry to verified EOF, discarding the bytes:
    actual expansion, size and CRC all match the headers."""
    with _open_entry_bounded(archive, entry) as handle:
        while handle.read(_CHUNK):
            pass


@dataclass(frozen=True)
class FileRecord:
    id: str
    owner_id: str
    original_name: str  # sanitised display name, metadata only
    extension: str
    content_type: str
    size: int
    sha256: str
    created_at: str


@dataclass(frozen=True)
class ServingInfo:
    record: FileRecord
    path: Path  # internal: hand to the HTTP layer, never to clients
    headers: dict[str, str]


@dataclass(frozen=True)
class ExtractRecord:
    """One live (quota-charged) zip extraction inside the jail."""

    id: str  # directory name under extracts/, server-generated
    owner_id: str
    file_id: str  # source .zip file id
    path: Path  # internal: never hand the raw path to clients
    file_count: int  # extracted files, charged to the count quota
    total_bytes: int  # extracted bytes, charged to the byte quota
    created_at: str  # ISO-8601 UTC
    expires_at: float  # epoch seconds; swept after this (TTL policy)


@dataclass
class _Reservation:
    """In-flight quota reservation (M2/M3), guarded by UploadJail._lock.

    ``waiting`` reservations hold no bytes/slots yet: the operation is
    queued behind older in-flight work for the same owner and holds
    nothing that could deadlock the operations ahead of it. Once active,
    ``reserved_bytes``/slots are charged against the owner's quota until
    the operation commits (converted to a DB row) or aborts (released).
    """

    ticket: int
    owner_id: str
    kind: str  # "upload" | "extract"
    waiting: bool = True
    reserved_bytes: int = 0
    file_slots: int = 0  # upload: 1; extract: extracted file count
    extract_slots: int = 0  # extract: 1; upload: 0
    needed_bytes: int = field(default=0, repr=False)
    needed_file_slots: int = field(default=0, repr=False)
    needed_extract_slots: int = field(default=0, repr=False)


def _sanitise_display_name(original_name: str) -> tuple[str, str]:
    """Return (display_name, extension) from an untrusted filename.

    Traversal is neutralised, not merely rejected: ``../../etc/x.png``
    and ``..\\..\\x.png`` both become the display name ``x.png``. The
    result is only ever metadata / a download filename, never a path.
    """
    if not isinstance(original_name, str) or not original_name.strip():
        raise ValidationError("filename is required")
    if "\x00" in original_name:
        raise ValidationError("filename contains a null byte")
    try:
        original_name.encode("utf-8")
    except UnicodeEncodeError:
        # Fuzz round 14: a lone-surrogate filename survived
        # sanitising as an unencodable display name.
        raise ValidationError("filename is not valid text") from None
    name = unicodedata.normalize("NFC", original_name)
    # Audit12 data-L3: strip bidi-control / zero-width spoofing
    # characters (``report<U+202E>gnp.txt`` renders as an
    # extension-spoofed name in save dialogs); ZWNJ/ZWJ are kept
    # for Indic text, as preview does.
    name = SPOOFING_CHARS_RE.sub("", name)
    # Strip any directory part, POSIX or Windows style.
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    # Remove control characters (incl. CR/LF: header-injection defence)
    # and characters that are illegal in Windows filenames / awkward in
    # a Content-Disposition header.
    name = "".join(
        "_" if ch in '<>:"|?*' else ch
        for ch in name
        if unicodedata.category(ch) != "Cc"
    )
    # Windows silently strips trailing dots/spaces; do it first so
    # "evil.html " and "evil.html." cannot sneak past the allowlist.
    name = name.strip().rstrip(". ")
    if not name or name in {".", ".."}:
        raise ValidationError("filename is empty after sanitising")
    stem, dot, ext = name.rpartition(".")
    if not dot or not stem.strip(". "):
        raise ValidationError("filename must have a name and an extension")
    extension = "." + ext.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"file type {extension!r} is not allowed")
    if stem.lower() in _WINDOWS_RESERVED:
        name = "_" + name
    if len(name) > 200:
        name = stem[: 200 - len(extension)] + extension
    return name, extension


def _validate_owner(owner_id) -> str:
    # Audit L5: canonical form shared with auth/tables/api-keys, so
    # int 1, "1" and "01" are one owner, never three.
    try:
        return canonical_owner_id(owner_id)
    except ValueError:
        raise ValidationError("invalid owner id") from None


class _PathTrie:
    """Audit9 data-L4: incremental path-collision / dir counting.

    The old archive validation materialised every ancestor string
    of every entry ("/".join of each prefix), which is O(depth^2)
    string building per entry: 1,000 entries at depth 300 took
    14.4 s to validate a 1.9 MB upload (Audit9 probe7). Walking a
    trie of path components is O(total name bytes): each component
    is hashed once, shared prefixes are shared nodes, and no
    ancestor string is ever built. extract_zip uses the same walk
    to count distinct implicit directories for the inode quota
    instead of building the full prefix set.
    """

    __slots__ = ("_children", "_is_file", "_is_dir", "dir_count")

    def __init__(self) -> None:
        self._children: dict = {}
        self._is_file = False
        self._is_dir = False
        self.dir_count = 0  # distinct directory nodes created

    def _child(self, part: str) -> "_PathTrie":
        node = self._children.get(part)
        if node is None:
            node = _PathTrie()
            self._children[part] = node
        return node

    def add(self, parts: list, is_dir: bool) -> bool:
        """Register one entry path; False on file/dir collision.

        ``parts`` are the entry's path components (already
        normalised by the caller: case-folded for archive
        validation, raw for extract inode counting). Empty
        components ("a//b") are skipped so they collide with
        their normalised twin ("a/b") exactly as extraction
        would. A file may not sit under a file, replace a
        directory (explicit or implicit), or be replaced by one.
        """
        parts = [p for p in parts if p]
        if not parts:
            return False
        node = self
        for part in parts[:-1]:
            node = node._child(part)
            if node._is_file:
                return False
            if not node._is_dir:
                node._is_dir = True
                self.dir_count += 1
        node = node._child(parts[-1])
        if is_dir:
            if node._is_file:
                return False
            if not node._is_dir:
                node._is_dir = True
                self.dir_count += 1
        else:
            if node._is_file or node._is_dir:
                return False
            node._is_file = True
        return True

    def add_dirs(self, parts: list) -> None:
        """Register directory components only (extract counting)."""
        node = self
        for part in parts:
            if not part:
                continue
            node = node._child(part)
            if not node._is_dir:
                node._is_dir = True
                self.dir_count += 1


def _validate_file_id(file_id: str) -> str:
    # Anything that is not exactly a server-generated id (including
    # traversal attempts like "../metadata") is simply "not found".
    if not isinstance(file_id, str) or not _FILE_ID_RE.match(file_id):
        raise NotFoundError("file not found")
    return file_id


class UploadJail:
    """Jailed file storage rooted at ``jail_dir``.

    ``served_dirs`` lists every directory the HTTP layer serves
    statically; the jail must not overlap any of them (in either
    direction) or construction fails.
    """

    def __init__(
        self,
        jail_dir: Union[str, Path],
        served_dirs: Iterable[Union[str, Path]] = (),
        *,
        max_file_bytes: int = 10 * 1024 * 1024,
        max_owner_bytes: int = 100 * 1024 * 1024,
        max_owner_files: int = 1000,
        max_zip_entries: int = 1000,
        max_zip_uncompressed_bytes: Optional[int] = None,
        max_zip_ratio: float = 100.0,
        max_owner_extracts: int = 20,
        extract_ttl_seconds: float = 24 * 60 * 60,
        quota_wait_seconds: float = 30.0,
    ) -> None:
        for label, value in (
            ("max_file_bytes", max_file_bytes),
            ("max_owner_bytes", max_owner_bytes),
            ("max_owner_files", max_owner_files),
            ("max_zip_entries", max_zip_entries),
            ("max_owner_extracts", max_owner_extracts),
        ):
            if not isinstance(value, int) or isinstance(value, bool) \
                    or value <= 0:
                raise ValueError(f"{label} must be a positive integer")
        # Audit16 data-L10: non-finite / non-numeric caps were
        # accepted -- NaN comparisons are always False, so a
        # NaN ratio/uncompressed cap silently disabled the
        # zip-bomb checks and a NaN TTL never expired extracts;
        # strings raised raw TypeError. Every cap is a finite
        # number in a bounded range, refused typed, before any
        # directory is created.
        if isinstance(max_zip_ratio, bool) \
                or not isinstance(max_zip_ratio, (int, float)) \
                or not math.isfinite(max_zip_ratio) \
                or not (1 < max_zip_ratio <= 1_000_000):
            raise ValueError("max_zip_ratio must be > 1")
        if max_zip_uncompressed_bytes is not None and (
                isinstance(max_zip_uncompressed_bytes, bool)
                or not isinstance(max_zip_uncompressed_bytes, int)
                or max_zip_uncompressed_bytes <= 0):
            raise ValueError(
                "max_zip_uncompressed_bytes must be positive")
        if not isinstance(extract_ttl_seconds, (int, float)) \
                or isinstance(extract_ttl_seconds, bool) \
                or not math.isfinite(extract_ttl_seconds) \
                or not (0 <= extract_ttl_seconds
                        <= 10 * 365 * 24 * 60 * 60):
            raise ValueError("extract_ttl_seconds must be >= 0")
        if not isinstance(quota_wait_seconds, (int, float)) \
                or isinstance(quota_wait_seconds, bool) \
                or not math.isfinite(quota_wait_seconds) \
                or not (0 <= quota_wait_seconds <= 24 * 60 * 60):
            raise ValueError("quota_wait_seconds must be >= 0")

        self.jail_dir = Path(jail_dir).resolve()
        for served in served_dirs:
            served_path = Path(served).resolve()
            if (
                self.jail_dir == served_path
                or self.jail_dir.is_relative_to(served_path)
                or served_path.is_relative_to(self.jail_dir)
            ):
                raise ValueError(
                    "upload jail must not overlap a served directory: "
                    f"{self.jail_dir} vs {served_path}"
                )

        self.max_file_bytes = max_file_bytes
        self.max_owner_bytes = max_owner_bytes
        self.max_owner_files = max_owner_files
        self.max_zip_entries = max_zip_entries
        self.max_zip_uncompressed_bytes = (
            max_zip_uncompressed_bytes
            if max_zip_uncompressed_bytes is not None
            else max_owner_bytes
        )
        self.max_zip_ratio = float(max_zip_ratio)
        self.max_owner_extracts = max_owner_extracts
        self.extract_ttl_seconds = float(extract_ttl_seconds)
        self.quota_wait_seconds = float(quota_wait_seconds)

        self._files_dir = self.jail_dir / "files"
        self._tmp_dir = self.jail_dir / "tmp"
        self._extracts_dir = self.jail_dir / "extracts"
        for directory in (
            self.jail_dir, self._files_dir, self._tmp_dir,
            self._extracts_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass  # best effort (e.g. non-POSIX filesystems)

        # Audit7 data L4: sweep stale upload-staging orphans. A
        # crash/kill mid-upload left tmp/*.tmp uncharged forever.
        # Single-process assumption (documented): at startup no
        # upload is in flight in THIS process; grace period keeps
        # a just-started sibling's fresh staging safe-ish.
        try:
            _cutoff = time.time() - 3600
            for _orphan in self._tmp_dir.iterdir():
                try:
                    if _orphan.is_file() and not _orphan.is_symlink() \
                            and _orphan.stat().st_mtime < _cutoff:
                        _orphan.unlink(missing_ok=True)
                except OSError:
                    pass
        except OSError:
            pass

        # One lock guards the DB connection and all quota accounting
        # (committed rows + in-flight reservations). It is only ever
        # held briefly -- never across streaming, content validation,
        # extraction, or tree deletion (M2). _cond (on the same lock)
        # wakes operations queued behind in-flight reservations.
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._closed = False
        self._reservations: dict[int, _Reservation] = {}
        self._next_ticket = 0
        prepare_private_sqlite(self.jail_dir / "metadata.sqlite3")  # M9
        self._db = sqlite3.connect(
            self.jail_dir / "metadata.sqlite3", check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS files (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    original_name TEXT NOT NULL,
                    extension TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_files_owner "
                "ON files(owner_id)"
            )
            # M3: live extracts are first-class quota-charged rows.
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS extracts (
                    id TEXT PRIMARY KEY,
                    owner_id TEXT NOT NULL,
                    file_id TEXT NOT NULL,
                    file_count INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
                """
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_extracts_owner "
                "ON extracts(owner_id)"
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_extracts_expiry "
                "ON extracts(expires_at)"
            )
            self._db.commit()
        chmod_sqlite_files(self.jail_dir / "metadata.sqlite3")  # M9
        # Startup cleanup (M3): sweep TTL-expired extracts and stale
        # unregistered extract dirs left by a crashed process. Best
        # effort -- a cleanup failure must not prevent opening the jail.
        try:
            self.cleanup_expired_extracts()
            self._reconcile_orphan_extracts()
            # Audit9 data-L5: committed-file orphans (crash between
            # os.replace and DB commit in store(), or between row
            # deletion and unlink in delete()) are reconciled
            # against the metadata DB, age-graced like tmp/.
            self._reconcile_orphan_files()
        except (StorageError, OSError, sqlite3.Error):
            pass

    # -- lifecycle ---------------------------------------------------

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            # Wake queued operations so they fail instead of hanging.
            self._cond.notify_all()
            self._db.close()

    def __enter__(self) -> "UploadJail":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- internal helpers ---------------------------------------------

    def _stored_path(self, file_id: str, extension: str) -> Path:
        # Shard by the first two hex chars so one directory never holds
        # a huge number of entries.
        return self._files_dir / file_id[:2] / (file_id + extension)

    def _checked_path(self, file_id: str, extension: str) -> Path:
        """Resolve a stored file's path, refusing jail escapes/symlinks."""
        path = self._stored_path(file_id, extension)
        if path.is_symlink():
            raise StorageError("stored file is a symlink; refusing")
        resolved = path.resolve()
        if not resolved.is_relative_to(self._files_dir.resolve()):
            raise StorageError("stored file escapes the jail; refusing")
        return resolved

    # -- quota accounting: committed rows + in-flight reservations ----
    #
    # Invariant (held under _lock at all times, M2/M3): for each owner,
    #   committed file bytes + committed extract bytes
    #     + active reserved bytes            <= max_owner_bytes
    #   committed files + extracted files
    #     + active reserved file slots       <= max_owner_files
    #   committed extracts + reserved extract slots
    #                                          <= max_owner_extracts
    # Streaming/extraction happen outside the lock against a
    # reservation, so the invariant -- and therefore exact quota --
    # survives concurrency without serialising the I/O.

    def _committed_usage_locked(
        self, owner_id: str
    ) -> tuple[int, int, int, int, int]:
        """(files, file_bytes, extracts, extract_bytes, extracted_files)."""
        row = self._db.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS total "
            "FROM files WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        erow = self._db.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(total_bytes), 0) AS total, "
            "COALESCE(SUM(file_count), 0) AS files "
            "FROM extracts WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        return (
            int(row["n"]), int(row["total"]),
            int(erow["n"]), int(erow["total"]), int(erow["files"]),
        )

    def _owner_usage_locked(self, owner_id: str) -> tuple[int, int]:
        files, file_bytes, _extracts, extract_bytes, _efiles = \
            self._committed_usage_locked(owner_id)
        # Extract bytes are charged to the owner (M3), so usage()
        # reports files + extracts; file count stays files only.
        return files, file_bytes + extract_bytes

    def _reserved_totals_locked(
        self, owner_id: str, exclude_ticket: Optional[int] = None
    ) -> tuple[int, int, int]:
        """(bytes, file_slots, extract_slots) held by active reservations."""
        total_bytes = file_slots = extract_slots = 0
        for res in self._reservations.values():
            if res.owner_id != owner_id or res.waiting:
                continue
            if exclude_ticket is not None and res.ticket == exclude_ticket:
                continue
            total_bytes += res.reserved_bytes
            file_slots += res.file_slots
            extract_slots += res.extract_slots
        return total_bytes, file_slots, extract_slots

    def _quota_violation_locked(
        self,
        owner_id: str,
        kind: str,
        needed_bytes: int,
        needed_file_slots: int,
        needed_extract_slots: int,
        *,
        include_reservations: bool,
        exclude_ticket: Optional[int] = None,
    ) -> Optional[str]:
        """Quota error message if the need does not fit, else None."""
        files, file_bytes, extracts, extract_bytes, extracted_files = \
            self._committed_usage_locked(owner_id)
        reserved_bytes = reserved_files = reserved_extracts = 0
        if include_reservations:
            reserved_bytes, reserved_files, reserved_extracts = \
                self._reserved_totals_locked(owner_id, exclude_ticket)
        if files + extracted_files + reserved_files \
                + needed_file_slots > self.max_owner_files:
            return "per-owner file-count quota reached"
        if extracts + reserved_extracts + needed_extract_slots \
                > self.max_owner_extracts:
            return "per-owner live-extract quota reached"
        if file_bytes + extract_bytes + reserved_bytes + needed_bytes \
                > self.max_owner_bytes:
            noun = "extract" if kind == "extract" else "file"
            return f"{noun} exceeds remaining per-owner quota"
        return None

    def _acquire_reservation(
        self,
        owner_id: str,
        kind: str,
        needed_bytes: int,
        needed_file_slots: int,
        needed_extract_slots: int,
        deadline: float,
    ) -> _Reservation:
        """Reserve quota for an in-flight upload/extract (brief lock).

        Fails fast if the need cannot fit against committed usage
        alone. If it is blocked only by other in-flight reservations
        (or an older queued operation for the same owner), waits --
        holding no bytes/slots -- until they finish or ``deadline``
        passes, then re-checks exactly. This is what lets concurrent
        uploads proceed while quota stays exact under races (M2).
        """
        with self._cond:
            ticket = self._next_ticket
            self._next_ticket += 1
            res = _Reservation(
                ticket=ticket, owner_id=owner_id, kind=kind,
                needed_bytes=needed_bytes,
                needed_file_slots=needed_file_slots,
                needed_extract_slots=needed_extract_slots,
            )
            self._reservations[ticket] = res
            try:
                while True:
                    if self._closed:
                        raise StorageError("storage is closed")
                    committed_violation = self._quota_violation_locked(
                        owner_id, kind, needed_bytes, needed_file_slots,
                        needed_extract_slots,
                        include_reservations=False,
                        exclude_ticket=ticket,
                    )
                    if committed_violation is not None:
                        raise QuotaExceededError(committed_violation)
                    older_waiting = any(
                        other.owner_id == owner_id and other.waiting
                        and other.ticket < ticket
                        for other in self._reservations.values()
                    )
                    violation = self._quota_violation_locked(
                        owner_id, kind, needed_bytes, needed_file_slots,
                        needed_extract_slots,
                        include_reservations=True,
                        exclude_ticket=ticket,
                    )
                    if violation is None and not older_waiting:
                        res.waiting = False
                        res.reserved_bytes = needed_bytes
                        res.file_slots = needed_file_slots
                        res.extract_slots = needed_extract_slots
                        # Younger queued ops may fit what remains.
                        self._cond.notify_all()
                        return res
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise QuotaExceededError(
                            violation
                            or "per-owner quota reached "
                               "(in-flight operations hold the remainder)"
                        )
                    self._cond.wait(remaining)
            except BaseException:
                self._reservations.pop(ticket, None)
                self._cond.notify_all()
                raise

    def _grow_reservation(
        self, res: _Reservation, delta_bytes: int, deadline: float
    ) -> None:
        """Grow an active reservation by ``delta_bytes`` (brief lock).

        Used while streaming an upload of unknown size and if an
        extract writes more than its declared size. If growth is
        blocked by an *older* in-flight operation for the same owner,
        this operation yields with a quota error (freeing its partial
        reservation) instead of deadlocking; the oldest operation
        waits for younger ones, which either finish or yield to it.
        """
        if delta_bytes <= 0:
            return
        with self._cond:
            while True:
                if self._closed:
                    raise StorageError("storage is closed")
                _f, file_bytes, _e, extract_bytes, _ef = \
                    self._committed_usage_locked(res.owner_id)
                committed_bytes = file_bytes + extract_bytes
                reserved_bytes, _rf, _re = self._reserved_totals_locked(
                    res.owner_id
                )
                if committed_bytes + reserved_bytes + delta_bytes \
                        <= self.max_owner_bytes:
                    res.reserved_bytes += delta_bytes
                    return
                if committed_bytes + res.reserved_bytes + delta_bytes \
                        > self.max_owner_bytes:
                    # Cannot fit even if every other in-flight
                    # operation vanished: fail fast.
                    noun = "extract" if res.kind == "extract" else "file"
                    raise QuotaExceededError(
                        f"{noun} exceeds remaining per-owner quota"
                    )
                older_active = any(
                    other.owner_id == res.owner_id and not other.waiting
                    and other.ticket < res.ticket
                    for other in self._reservations.values()
                )
                if older_active:
                    noun = "extract" if res.kind == "extract" else "file"
                    raise QuotaExceededError(
                        f"{noun} exceeds remaining per-owner quota"
                    )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    noun = "extract" if res.kind == "extract" else "file"
                    raise QuotaExceededError(
                        f"{noun} exceeds remaining per-owner quota"
                    )
                self._cond.wait(remaining)

    def _release_reservation_locked(self, res: _Reservation) -> None:
        if self._reservations.pop(res.ticket, None) is not None:
            self._cond.notify_all()

    def _release_reservation(self, res: _Reservation) -> None:
        with self._lock:
            self._release_reservation_locked(res)

    def _extract_path(self, extract_id: str) -> Path:
        return self._extracts_dir / extract_id

    def _checked_extract_path(self, extract_id: str) -> Path:
        """Resolve an extract dir, refusing symlinks/jail escapes."""
        path = self._extract_path(extract_id)
        if path.is_symlink():
            raise StorageError("extract directory is a symlink; refusing")
        resolved = path.resolve()
        if resolved.parent != self._extracts_dir.resolve():
            raise StorageError("extract directory escapes the jail; refusing")
        return resolved

    def _extract_removal_path(self, extract_id: str) -> Path:
        """Path safe to hand to _remove_tree for a registered extract.

        A symlink planted at the extract location is unlinked itself
        (never followed); anything resolving outside extracts/ is
        refused, so a tampered DB row cannot aim deletion elsewhere.
        """
        path = self._extract_path(extract_id)
        if path.is_symlink():
            return path
        return self._checked_extract_path(extract_id)

    @staticmethod
    def _remove_tree(path: Path) -> None:
        """Remove an extract tree without following symlinks."""
        if path.is_symlink() or path.is_file():
            path.unlink(missing_ok=True)
        elif path.is_dir():
            # rmtree unlinks symlinks inside the tree; it does not
            # follow them into their targets.
            shutil.rmtree(path)

    def _extract_record(self, row: sqlite3.Row) -> ExtractRecord:
        return ExtractRecord(
            id=row["id"],
            owner_id=row["owner_id"],
            file_id=row["file_id"],
            path=self._extract_path(row["id"]),
            file_count=int(row["file_count"]),
            total_bytes=int(row["total_bytes"]),
            created_at=row["created_at"],
            expires_at=float(row["expires_at"]),
        )

    def _fetch_locked(self, owner_id: str, file_id: str) -> FileRecord:
        row = self._db.execute(
            "SELECT * FROM files WHERE id = ? AND owner_id = ?",
            (file_id, owner_id),
        ).fetchone()
        if row is None:
            # Same error for "not yours" and "does not exist".
            raise NotFoundError("file not found")
        return FileRecord(
            id=row["id"],
            owner_id=row["owner_id"],
            original_name=row["original_name"],
            extension=row["extension"],
            content_type=row["content_type"],
            size=int(row["size"]),
            sha256=row["sha256"],
            created_at=row["created_at"],
        )

    # -- content validation -------------------------------------------

    def _validate_content(self, path: Path, extension: str) -> None:
        with open(path, "rb") as handle:
            head = handle.read(512)
        if not head:
            raise ValidationError("empty files are not allowed")

        def mismatch() -> ValidationError:
            return ValidationError(
                f"file content does not match its {extension} extension"
            )

        if extension in _IMAGE_EXTENSIONS:
            if not self._magic_matches(extension, head):
                raise mismatch()
            # Audit13 data-L12: declared-geometry cap. Audit19
            # data-L5: walk the whole stream by seeking (JPEG
            # SOF past APP padding, GIF/WebP frame geometry),
            # bounded by the per-file cap already enforced.
            with open(path, "rb") as handle:
                image_head = handle.read(_IMAGE_HEAD_BYTES)
                stream_too_large = _image_stream_too_large(
                    extension, handle)
            if stream_too_large or _image_dimensions_too_large(
                    extension, image_head):
                raise ValidationError(
                    "image dimensions are too large "
                    f"(max {MAX_IMAGE_DIMENSION}px per side, "
                    f"{MAX_IMAGE_PIXELS} pixels)")
        elif extension == ".pdf":
            if not self._magic_matches(extension, head):
                raise mismatch()
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - 2048))
                if b"%%EOF" not in handle.read():
                    raise ValidationError("truncated PDF (no %%EOF)")
            # Audit6 L3: JavaScript/launch/embedded-file PDFs are
            # active content, same class as macro documents.
            with open(path, "rb") as handle:
                if self._pdf_stream_has_active(handle):
                    raise ValidationError(
                        "PDF contains JavaScript, auto-action, "
                        "form-submit, embedded-file or external-"
                        "stream actions, absurd page geometry, "
                        "or an oversized compressed stream; "
                        "active PDFs are not allowed")
        elif extension in _TEXT_EXTENSIONS:
            self._validate_text(path)
            if extension == ".csv":
                self._validate_csv(path)  # audit L4 formula injection
            elif extension in (".txt", ".md"):
                # Audit6 L3 + Audit8 data-L6: a .txt/.md of TSV/CSV
                # formula cells is the same spreadsheet payload with
                # a text extension; markdown gets no exemption.
                self._validate_txt_formula(path)
        elif extension in (".zip", ".docx", ".xlsx"):
            if not self._magic_matches(extension, head):
                raise mismatch()
            self._validate_archive(path, extension)
        else:  # pragma: no cover - allowlist guards this
            raise ValidationError(f"file type {extension!r} is not allowed")

    def _validate_text(self, path: Path) -> None:
        decoder = codecs.getincrementaldecoder("utf-8-sig")()
        tail = ""
        first = True
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(_CHUNK)
                if not chunk:
                    break
                if b"\x00" in chunk:
                    raise ValidationError("text file contains binary data")
                try:
                    text = decoder.decode(chunk)
                except UnicodeDecodeError:
                    raise ValidationError(
                        "text file is not valid UTF-8"
                    ) from None
                if first and text.lstrip().startswith("#!"):
                    raise ValidationError("scripts are not allowed")
                first = False
                if _FORBIDDEN_CONTROL_RE.search(text):
                    raise ValidationError(
                        "text file contains control characters"
                    )
                # Scan with an overlap tail so a marker/tag split
                # across chunk boundaries is still caught
                # (Audit11 data-L4: tail covers one whole tag).
                window = (tail + text).lower()
                if _text_has_active(window):
                    raise ValidationError(
                        "active HTML/SVG/script content is not allowed"
                    )
                tail = window[-_MAX_ACTIVE_TAG_CHARS:]
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            raise ValidationError("text file is not valid UTF-8") from None

    @staticmethod
    def _csv_has_formula(text: str) -> bool:
        """Audit L4 + Audit5 M3/M4: formula check, shared predicate.

        Kept for callers/tests holding text already; file/archive
        validation streams via _csv_stream_has_formula instead of
        loading whole CSVs into RAM. Comma, semicolon, tab and pipe
        delimiters are all checked (import accepts all four)."""
        return UploadJail._csv_stream_has_formula(
            lambda: io.StringIO(text))

    # Audit7 data-M6: ONE delimiter-agnostic pass. The old check
    # decompressed + csv-parsed every inner CSV four times (once
    # per delimiter); ~90 MB of inner CSV at the archive caps was
    # ~80 s of GIL-holding parse in the request thread. A formula
    # cell starts at a line start or after any of , ; tab | (the
    # union the four passes checked), optionally quoted, after
    # the same lead junk cell_is_formula strips. +/- cells are
    # captured to the next delimiter and judged by the shared
    # predicate, so signed numbers stay allowed.
    # Audit12 data-L2: lead junk is the ONE shared class from
    # csv_import (FORMULA_LEAD_JUNK), the same set cell_is_formula
    # strips -- no narrower local copy. Kept as a pattern string so
    # the Audit12 data-M3 multiline twin below shares it exactly.
    # Audit13 data-L9: the scan junk class drops the tab (a tab is
    # itself a cell-start delimiter here, so the last tab of a
    # junk run is an equivalent start and no formula shape is
    # lost) and the run is possessive -- the old pattern
    # backtracked over long lead-junk runs (4 MiB of spaces after
    # a comma took ~2.2 s before the cell-too-long refusal).
    # cell_is_formula still strips the full shared class.
    # One character class (not an alternation) so a long junk
    # run is consumed at C speed: FORMULA_LEAD_JUNK minus the
    # tab, with \s spelled out (\s itself would re-add \t).
    # Audit18 data-L3: U+034F/U+061C/U+180E/tag chars included,
    # matching FORMULA_LEAD_JUNK (csv_import) exactly.
    _SCAN_LEAD_JUNK = (
        r"[ \x00-\x08\x0a-\x1f\x7f-\x9f\xa0\u00ad\u034f\u061c"
        r"\u1680\u180e\u2000-\u200f\u2028\u2029\u202a-\u202e"
        r"\u202f\u205f\u2060-\u2064\u2066-\u2069\u3000\ufeff"
        # Audit19 data-L8 additions, matching FORMULA_LEAD_JUNK.
        r"\u2065\u206a-\u206f\u2800\u3164\uffa0\u115f\u1160"
        r"\u17b4\u17b5\ufff9-\ufffb\U0001bca0-\U0001bca3"
        r"\U0001d173-\U0001d17a"
        r"\U000e0001\U000e0020-\U000e007f]")
    _CSV_FORMULA_PATTERN = (
        r"(?:^|[,;\t|])[\"']?" + _SCAN_LEAD_JUNK + r"*+[\"']?"
        r"([=@|]|[+-][^,;\t|\"\r\n]*)")
    _CSV_FORMULA_RE = re.compile(_CSV_FORMULA_PATTERN)
    # Audit12 data-M3: multiline twin for the inner-zip bulk
    # fast path (one regex pass over a chunk of complete lines
    # instead of one Python call per short line).
    _CSV_FORMULA_RE_ML = re.compile(
        _CSV_FORMULA_PATTERN, re.MULTILINE)
    _CSV_HUGE_CELL_RE = re.compile(r"[^,;\t|\r\n]{131073,}")
    # Audit10 data-M2: indexes for the linear _suppress_safe_quoted.
    _QUOTE_RUN_RE = re.compile(r'"+')
    _DELIM_RE = re.compile(r"[,;\t|]")
    _SEGMENT_STOP_RE = re.compile(r'["\x2c;\t|\r\n]')
    # Audit21 data-M1: formula-lead characters for the memchr
    # gates in the per-line checks (frozenset.isdisjoint beats
    # five generator `in` scans on ordinary short lines; long
    # lines keep the any() memchr form, which is faster there).
    _FORMULA_CHARS = frozenset("=@|+-")
    _TXT_FORMULA_CHARS = frozenset("=@|")
    # A segment starting with an ASCII letter/digit cannot be
    # a formula (no lead junk to strip, no formula lead), so
    # the shared predicate call is skippable for ordinary cells.
    _ASCII_ALNUM = frozenset(
        "abcdefghijklmnopqrstuvwxyz"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
    # An odd-length quote run, anchored at the run start: its
    # last quote is unescaped ("" pairs off), so a closing
    # quote exists in a line iff an odd run does.
    _ODD_QUOTE_RUN_RE = re.compile(r'(?<!")"(?:"{2})*+(?!")')

    @staticmethod
    def _closing_quote_exists(line: str, start: int) -> bool:
        """Any unescaped quote at/after start, where start is 0
        (entering the line inside a quoted cell) or 1 with
        line[0] the opening quote. Audit21 data-M1 helper for
        _quote_transition: short lines walk quote runs with
        find(), long lines search the odd-run regex at C speed
        instead of building the suppressor's position indexes."""
        if len(line) > 4096:
            if start == 0:
                return UploadJail._ODD_QUOTE_RUN_RE.search(
                    line) is not None
            run = UploadJail._QUOTE_RUN_RE.match(line)
            if run.end() % 2 == 0:
                # Opening run of even length: entering after
                # the first quote leaves an odd remainder, so
                # the run's last quote closes the cell.
                return True
            return UploadJail._ODD_QUOTE_RUN_RE.search(
                line, run.end()) is not None
        i = line.find('"', start)
        while i != -1:
            j = i + 1
            while j < len(line) and line[j] == '"':
                j += 1
            if (j - i) % 2 == 1:
                return True
            i = line.find('"', j)
        return False

    @staticmethod
    def _quote_transition(line: str, in_quote: bool,
                          segment_may_be_formula: bool = True) -> bool:
        """still_in_quote after ``line``, without building the
        suppressor's effective line (Audit21 data-M1).

        Exactly _suppress_safe_quoted's second return value:
        entering inside a quoted cell, the line stays in quote
        iff no unescaped closing quote appears (after one, the
        emitted x means no later quote sits at line start, and
        an unclosed span after a delimiter is never suppressed,
        so nothing re-enters). Entering outside, only an
        unclosed suppressed span from line start enters -- a
        quote after a delimiter does not -- so the line must
        start with a quote whose first segment is not a formula
        and which never closes."""
        if in_quote:
            return not UploadJail._closing_quote_exists(line, 0)
        if not line.startswith('"'):
            return False
        if segment_may_be_formula:
            stop = UploadJail._SEGMENT_STOP_RE.search(line, 1)
            segment = line[1:stop.start() if stop else len(line)]
            if segment and segment[0] not in UploadJail._ASCII_ALNUM \
                    and cell_is_formula(segment):
                return False
        return not UploadJail._closing_quote_exists(line, 1)


    @staticmethod
    def _bulk_suppress_transform(complete: str) -> str:
        """Suppress every provably-safe quoted span in a run
        of complete lines in C regex passes (Audit25
        data-M2 transform, factored out for Audit26
        data-M2): line-start spans, then delimiter spans
        per delimiter type. Each replaced span is exactly
        a span _suppress_safe_quoted replaces with x,
        provided no line enters quote state."""
        transformed = UploadJail._LINE_START_SPAN_RE.sub(
            "x", complete)
        for delim, pattern in zip(
                ",;\t|", UploadJail._DELIM_SPAN_RES):
            if delim in transformed:
                transformed = pattern.sub("x", transformed)
        return transformed

    @staticmethod
    def _suppress_safe_quoted(line: str, in_quote: bool):
        """Audit8 data-L1: blank out quoted spans whose delimiters
        are data, not cell boundaries, so a benign quoted cell like
        ``"a,=b"`` is not refused as a formula.

        A span is suppressed only when the opening quote sits at a
        cell start under EVERY delimiter interpretation (line
        start, or after a delimiter when no other delimiter type
        precedes it on the line) and the quoted content does not
        itself start as a formula. Anything else is left untouched
        for the delimiter-agnostic regex, so no formula shape the
        old scan caught is newly allowed. Returns (effective_line,
        still_in_quote) so multi-line quoted cells stay suppressed.

        Audit10 data-M2: linear in line length. The old version
        joined the whole emitted prefix for every quote, copied
        the rest of the line to find each segment, and rescanned
        for each closing quote -- a 32 KB quote-dense line took
        ~6 s to validate, a legal 128 KB first line ~100 s. Now
        only the last emitted character is tracked, segments end
        at the first stop character, and closing-quote /
        other-delimiter lookups bisect lazily built position
        indexes (quote runs, delimiter positions). Semantics are
        unchanged; equivalence is pinned by tests.

        Audit21 data-M1: building those indexes per ordinary
        short line (two regex finditers plus array appends for
        an 8-byte "a","b" line) is what made fully-quoted CSV
        scan at ~0.1 MB/s. Short lines now find the closing
        quote and other-delimiter presence directly with C
        substring scans; the indexed path still serves long
        lines, where its linear guarantee matters. The segment
        formula check also runs before the closing scan, so a
        formula segment never pays for a span it cannot use.

        Audit26 data-M2: a single long line dense with
        quoted cells plus one formula at the end defeated
        the Audit25 bulk verdict (a raw formula exists, so
        suppression is owed) and paid this per-span walk at
        ~4-6 s/MiB. Long lines now take the Audit25 bulk
        transform first: when the line does not enter
        quote state, the transform result is exactly this
        walk's effective line -- every span this walk
        suppresses matches a transform pattern (line-start
        spans, and delimiter spans whose content carries
        no other delimiter, with the segment-formula
        lookahead deciding the same segment check), every
        transform span is a span this walk suppresses, and
        the sequential delimiter passes cannot consume
        part of a suppressible span (its content holds no
        other delimiter for an earlier pass to anchor in).
        The one shape the transform cannot reproduce is
        the unclosed line-start span that enters quote
        state, which _quote_transition identifies.
        Audit27 data-M1: that shape is the walk's x/True
        result directly, and an entering-quote long line
        (the closing line of a multi-line cell, dense with
        quoted cells after the closing quote) transforms
        its remainder behind the leading x the walk emits,
        so neither pays the per-span walk. Short lines take
        the exact walk below, whose simple-span fast path
        and find-based closing lookup keep its per-span
        constant small.
        """
        n = len(line)
        single_line = n > 4096 and '"' in line \
            and line.count("\n") == (
                1 if line.endswith("\n") else 0)
        if single_line and in_quote:
            closing = UploadJail._ODD_QUOTE_RUN_RE.search(line)
            if closing is None:
                return "x", True
            rest = line[closing.end():]
            if len(rest) > 4096:
                return UploadJail._bulk_suppress_transform(
                    "x" + rest), False
        if single_line and not in_quote \
                and UploadJail._quote_transition(line, False):
            return "x", True
        if not in_quote and single_line \
                and not UploadJail._quote_transition(
                    line, False):
            # Single line: the line-start pass can only
            # match at position 0.
            transformed = line
            if transformed.startswith('"'):
                transformed = \
                    UploadJail._LINE_START_SPAN_RE.sub(
                        "x", transformed)
            for delim, pattern in zip(
                    ",;\t|", UploadJail._DELIM_SPAN_RES):
                if delim in transformed:
                    transformed = pattern.sub("x", transformed)
            return transformed, False
        quote_runs = None  # (run starts, run ends) arrays
        delim_pos = None   # delimiter char -> positions array

        def closing(start):
            """First unescaped quote at/after start ("" is an
            escaped pair), or None. Entering a quote run, an odd
            remaining run length leaves its last quote unescaped;
            an even one pairs off and the search moves on.
            Audit26 data-M2: find-based for every line length
            -- building the quote-run index cost a Python
            iteration per quote before the walk even started,
            and the find loop visits each quote run once per
            span attempt, whose closing quote bounds the
            attempt's span."""
            i = line.find('"', start)
            while i != -1:
                if i + 1 >= n or line[i + 1] != '"':
                    return i
                j = i + 2
                while j < n and line[j] == '"':
                    j += 1
                if (j - i) % 2 == 1:
                    return j - 1
                i = line.find('"', j)
            return None

        def span_has_other_delim(lo, hi, preceding):
            """Any delimiter != preceding in line[lo:hi]?"""
            nonlocal delim_pos
            if n <= 1024 or hi - lo <= 8192:
                span = line[lo:hi]
                return (preceding != "," and "," in span) \
                    or (preceding != ";" and ";" in span) \
                    or (preceding != "\t" and "\t" in span) \
                    or (preceding != "|" and "|" in span)
            if delim_pos is None:
                delim_pos = {c: array("l") for c in ",;\t|"}
                for match in UploadJail._DELIM_RE.finditer(line):
                    delim_pos[match.group()].append(match.start())
            for char, positions in delim_pos.items():
                if char == preceding:
                    continue
                k = bisect_left(positions, lo)
                if k < len(positions) and positions[k] < hi:
                    return True
            return False

        # Audit21 data-M1: emit() inlined -- a closure call per
        # emitted fragment was measurable on quote-dense lines.
        out: list[str] = []
        out_len = 0
        last = ""

        i = 0
        if in_quote:
            end = closing(0)
            if end is None:
                return "x", True
            out.append("x")
            out_len = 1
            last = "x"
            i = end + 1
        while i < n:
            if line[i] != '"':
                nxt = line.find('"', i)
                if nxt == -1:
                    out.append(line[i:])
                    break
                text = line[i:nxt]
                out.append(text)
                out_len += len(text)
                last = text[-1]
                i = nxt
                continue
            if out_len == 0:
                preceding = ""
                safe_context = True
            elif last in ",;\t|":
                preceding = last
                safe_context = True
            else:
                preceding = ""
                safe_context = False
            if safe_context:
                # Audit26 data-M2 simple span: the next quote
                # is a lone closing quote and the content is
                # empty or starts alphanumeric (segment not a
                # formula) -- the ordinary quoted cell. Its
                # verdict is decided without the segment
                # regex or a closing lookup.
                end = line.find('"', i + 1)
                if end != -1 and (end + 1 >= n
                                  or line[end + 1] != '"') \
                        and (end == i + 1 or line[i + 1]
                             in UploadJail._ASCII_ALNUM):
                    if not preceding or not \
                            span_has_other_delim(
                                i + 1, end, preceding):
                        out.append("x")
                        out_len += 1
                        last = "x"
                        i = end + 1
                        continue
                    # Other-delimiter span: not suppressed,
                    # exactly as the general path below finds.
                else:
                    stop = UploadJail._SEGMENT_STOP_RE.search(
                        line, i + 1)
                    segment = line[i + 1:stop.start() if stop else n]
                    if not segment \
                            or segment[0] in UploadJail._ASCII_ALNUM \
                            or not cell_is_formula(segment):
                        end = closing(i + 1)
                        # After a delimiter P, a different delimiter
                        # inside the span would split the cell under
                        # that delimiter's parsing (x;"a,=b" is a
                        # formula cell comma-parsed), so only spans
                        # containing P alone are suppressed. A
                        # multi-line span is suppressed only from
                        # line start, where every parsing agrees the
                        # quote opens a cell.
                        span_safe = end is not None and (
                            not preceding or not span_has_other_delim(
                                i + 1, end, preceding))
                        if span_safe or (end is None
                                         and not preceding):
                            if end is None:
                                return "".join(out) + "x", True
                            out.append("x")
                            out_len += 1
                            last = "x"
                            i = end + 1
                            continue
            out.append('"')
            out_len += 1
            last = '"'
            i += 1
        return "".join(out), False

    @staticmethod
    def _csv_stream_check(open_text, cr_lines=False) -> Optional[str]:
        """Stream a CSV in ONE bounded pass (Audit7 data-M6).

        Returns "formula" for any cell the shared cell_is_formula
        predicate flags under any delimiter (exactly the export
        rule, Audit5 M4), "too_large" when one cell passes Python
        csv's field limit (Audit6 L6b: that cell also passes the
        import cell cap, so say so honestly instead of blaming a
        formula), else None. Unreadable/non-UTF-8/NUL content:
        "formula" (refuse, do not guess). ``open_text`` is called
        exactly once.
        """
        try:
            # Audit25 data-M2: bounded chunks through the
            # bulk verdict, not a Python call per short line.
            return UploadJail._stream_lines_verdict(
                open_text, "csv", cr_lines=cr_lines)
        except UnicodeDecodeError:
            return "formula"

    @staticmethod
    def _csv_line_check(line: str, in_quote: bool,
                        _effective: bool = False,
                        _candidate_known: bool = False):
        """One CSV line -> (verdict, still_in_quote). Shared by the
        direct-upload stream check and inner-zip text validation
        (Audit9 data-L3) so both apply identical rules.
        ``_effective`` (Audit26 data-M2): the line is already
        the suppressor's effective line (bulk transform), so
        the raw gate and suppression are owed nothing."""
        if "\x00" in line:
            return "formula", in_quote
        # Audit13 data-L9: huge-cell refusal first -- it is one
        # linear scan and bounds the formula regex's input cells;
        # a line that is both huge-celled and formula-bearing is
        # refused either way, now with the too-long message.
        # Audit21 data-M1: the pattern needs a 131073-character
        # cell, so shorter lines skip the regex entirely.
        if UploadJail._csv_huge_cell_exists(line):
            return "too_large", in_quote
        # Audit28 data-M3: a long line with no quote and no
        # entering quote state owes no suppression, so its
        # verdict is exactly the lead-anchored candidate
        # judgement -- the delimiter-anchored formula regex
        # below re-scanned every delimiter of a many-column
        # line for one candidate cell at the end.
        if len(line) > 4096 and not in_quote \
                and '"' not in line:
            if _candidate_known or UploadJail \
                    ._csv_candidate_exists(line):
                return "formula", False
            return None, False
        # Audit21 data-M1: suppression is only needed to judge
        # a formula shape the raw line actually contains. The
        # suppressor replaces safe quoted spans with a single
        # x (and an entering quoted cell with a leading x);
        # x is neither a delimiter, a quote, lead junk nor a
        # formula lead, so it can only block a formula-regex
        # match, never create or join one -- every match in
        # the effective line is already a match in the raw
        # line. A line with no formula-lead character at all
        # (the ordinary fully-quoted spreadsheet export), or
        # whose raw formula regex finds nothing (quoted
        # "a=1","b=2" cells), is therefore clean without
        # suppression; only the quote-state transition is
        # owed, which _quote_transition computes directly.
        # The old order suppressed first and ran the memchr
        # gate after, paying per-line index builds on every
        # quoted line: ~17 s for 1.6 MB of "a","b" lines.
        if (UploadJail._FORMULA_CHARS.isdisjoint(line)
                if len(line) <= 1024
                else not any(c in line for c in "=@|+-")):
            # No formula lead anywhere: the first segment
            # cannot be a formula either.
            return None, UploadJail._quote_transition(
                line, in_quote, segment_may_be_formula=False)
        # Same argument one step further: an effective-line
        # formula match is already a raw match with the same
        # captured cell (a suppressed span's x can neither sit
        # between delimiter and formula lead nor inside a
        # +/- capture, whose opening quote would not be at a
        # cell start). So when every raw match is a signed
        # number the shared predicate clears -- the ordinary
        # "a",-5 spreadsheet line -- suppression is again
        # owed nothing but the quote transition.
        raw_formula = _effective
        if not _effective:
            for match in UploadJail._CSV_FORMULA_RE.finditer(
                    line):
                cell = match.group(1)
                if cell[0] in "=@|" or cell_is_formula(cell):
                    raw_formula = True
                    break
        if not raw_formula:
            return None, UploadJail._quote_transition(
                line, in_quote)
        effective = line
        if not _effective and (in_quote or '"' in line):
            effective, in_quote = UploadJail._suppress_safe_quoted(
                line, in_quote)
        if (UploadJail._FORMULA_CHARS.isdisjoint(effective)
                if len(effective) <= 1024
                else not any(c in effective for c in "=@|+-")):
            return None, in_quote  # Audit13 data-L9 memchr gate
        for match in UploadJail._CSV_FORMULA_RE.finditer(effective):
            cell = match.group(1)
            if cell[0] in "=@|" or cell_is_formula(cell):
                return "formula", in_quote
        return None, in_quote

    @staticmethod
    def _csv_stream_has_formula(open_text) -> bool:
        return UploadJail._csv_stream_check(open_text) is not None

    def _validate_csv(self, path: Path) -> None:
        # Audit5 M3: stream from disk; never read_bytes() whole.
        verdict = self._csv_stream_check(
            lambda: open(path, "r", encoding="utf-8-sig", newline=""),
            cr_lines=True)
        if verdict == "too_large":
            raise ValidationError(
                "CSV contains a cell that is too long for import "
                "(max 10,000 characters per cell)")
        if verdict is not None:
            raise ValidationError(
                "CSV contains a spreadsheet formula cell "
                "(=, +, -, @, |); formula injection is not allowed")

    # Audit12 data-L2: same shared lead-junk class as the CSV
    # regex and cell_is_formula (NBSP, word-joiner, ideographic
    # space etc. no longer slip a formula cell into .txt/.md).
    # Pattern string kept for the Audit12 data-M3 multiline twin.
    _TXT_FORMULA_PATTERN = (
        r"(?:^|[,;\t|])[\"']?" + _SCAN_LEAD_JUNK + r"*+([=@|])")
    _TXT_FORMULA_RE = re.compile(_TXT_FORMULA_PATTERN)
    _TXT_FORMULA_RE_ML = re.compile(
        _TXT_FORMULA_PATTERN, re.MULTILINE)

    # Audit25 data-M2: bulk verdict for a run of complete
    # lines. The Audit12 bulk path only ran when the run had
    # no quote (txt: also no tab), so one tab/quote per short
    # line fell back to a Python call chain per line, and
    # direct .txt/.csv streaming never had a bulk path at
    # all (2 MB of empty lines: 1.788 s vs 0.074 s one-line;
    # 136,600 B delim-tab zip: 3.093 s store). The bulk
    # verdict below is candidate-anchored: C regexes find
    # the lines that can carry a raw formula candidate;
    # every other line is proved clean by the same raw-line
    # argument _txt_line_check/_csv_line_check use, and its
    # only owed effect -- the quote-state transition -- is
    # summarised in bulk. Candidate lines themselves take
    # the exact per-line check with the summarised state,
    # so refusals are unchanged. A conservative safe-span
    # transform additionally proves dense benign quoted
    # candidates ("a,=b" per line) clean in C; when it
    # cannot, the exact candidate-line path decides.
    #
    # Lead-junk classes derived from _SCAN_LEAD_JUNK: the
    # line variant drops \n (a bulk match must not cross a
    # line boundary -- the per-line junk run cannot either,
    # and a lead on the next line is its own ^ candidate;
    # junk crossing newlines also made the multiline regex
    # quadratic over blank-line runs). The segment variant
    # also drops \r, a segment stop character.
    _JUNK_LINE = _SCAN_LEAD_JUNK.replace(
        r"\x0a-\x1f", r"\x0b-\x1f")
    _JUNK_SEGMENT = _SCAN_LEAD_JUNK.replace(
        r"\x0a-\x1f", r"\x0b\x0c\x0e-\x1f")
    # Plain signed number token, mirroring csv_import's
    # _REAL_RE (cell_is_formula's numeric exemption; \d is
    # Unicode in both, Devanagari digits included).
    _PLAIN_NUMBER = r"(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"
    # A quoted span's first segment (up to a stop character)
    # is a formula: junk-stripped it starts =/@ (a leading
    # | can never sit in a segment -- it is a stop), or +/-
    # with a non-numeric or over-64-char remainder, exactly
    # cell_is_formula(segment).
    _SEGMENT_FORMULA = (
        r"(?:(?:" + _JUNK_SEGMENT + r"*[=@])|(?:"
        + _JUNK_SEGMENT + r"*[+-](?:[^\",;\t|\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[\",;\t|\r\n]|$)))))")
    # Entering-quote line: starts with a quote, first
    # segment not a formula, no closing quote after it
    # (content quote runs all even, consumed possessively
    # in pairs -- the _closing_quote_exists parity rule).
    _ENTER_QUOTE_PATTERN = (
        r'"(?!' + _SEGMENT_FORMULA + r')(?:[^"\n]|"")*+')
    _ENTER_QUOTE_RE = re.compile(
        r"(?m)^" + _ENTER_QUOTE_PATTERN + r"$")
    # Exit-only line: contains an odd quote run (a closing
    # quote for an entering state) but does not itself
    # enter. Entering lines also contain an odd run (their
    # first run is odd), so transitions are: entering =
    # toggle, exit-only = set False, anything else = keep.
    _EXIT_ONLY_PATTERN = (
        r"(?!" + _ENTER_QUOTE_PATTERN + r"$)"
        r"[^\n]*?(?<!\")\"(?:\"{2})*+(?!\")[^\n]*")
    _EXIT_ONLY_RE = re.compile(
        r"(?m)^" + _EXIT_ONLY_PATTERN + r"$")
    _LAST_EXIT_ONLY_RE = re.compile(
        r"\A(?s:.*)(?m:^" + _EXIT_ONLY_PATTERN + r"$)")
    # Raw formula candidates, refined so a plain signed
    # number cell (the dense benign spreadsheet shape) is
    # not a candidate at all: +/- is a candidate only when
    # the cell remainder is non-numeric or over the
    # 64-char plain-number cap, exactly cell_is_formula on
    # the captured cell.
    _TXT_CANDIDATE_RE = re.compile(
        r"(?:(?m:^)|[,;\t|])[\"']?" + _JUNK_LINE + r"*+([=@|])")
    _TAB_CANDIDATE_RE = re.compile(
        r"(?:\t(?=" + _JUNK_LINE + r"*[+-](?:[^\t\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:\t|\r?\n|$))))"
        r"|(?m:^)(?=" + _JUNK_LINE
        + r"*[+-](?:[^\t\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:\t|\r?\n|$))))[^\t\n]*\t)")
    # Necessary-condition gates for the candidate passes:
    # a formula lead's immediate predecessor is a
    # delimiter, quote, newline or lead-junk character.
    # When the run's only lead junk is space/CR (plain
    # ASCII, no control junk), a lead-anchored lookbehind
    # search proves no candidate exists far cheaper than
    # the full candidate regex, whose delimiter-anchored
    # attempts dominate on delimiter-dense short lines
    # (the Audit25 delim-tab shape). A gate hit proves
    # nothing; the full pass decides.
    _RARE_JUNK_RE = re.compile(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
    _TXT_CANDIDATE_GATE_RE = re.compile(
        r"(?<=[,;\t|\"'\n\r ])[=@|]|(?m:^)[=@|]")
    _CSV_CANDIDATE_GATE_RE = re.compile(
        r"(?<=[,;\t|\"'\n\r ])[=@|+-]|(?m:^)[=@|+-]")
    _TAB_CANDIDATE_GATE_RE = re.compile(
        r"(?<=[\t\n\r ])[+-]|(?m:^)[+-]")
    _CSV_CANDIDATE_RE = re.compile(
        r"(?:(?m:^)|[,;\t|])[\"']?" + _JUNK_LINE + r"*+[\"']?"
        r"(?:[=@|]|[+-](?:[^,;\t|\"\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[,;\t|\"\r\n]|$))))")
    # Audit28 data-M3: a many-column long line with one
    # candidate cell at the end re-scanned every delimiter
    # through the delimiter-anchored candidate/formula
    # regexes (1 MiB benign 0.128 s store; formula end
    # 1.502 s, 12x, ~20 s at the 10 MiB cap; the stored
    # signed-number end paid too). Candidates are now
    # anchored on the formula lead itself: a C gate finds
    # leads whose predecessor could end a cell prefix
    # (delimiter, quote, newline or lead junk) and whose
    # +/- remainder is not a plain number -- exactly the
    # _CSV_CANDIDATE_RE refinement -- and each gate hit is
    # verified by its cell prefix (quote? junk* quote?
    # between the previous delimiter/line start and the
    # lead), which is short or absent in the dense shape.
    # The verified positions are exactly the candidate
    # regex's match ends minus one (the lead itself, or
    # the end of a 64-plus-character +/- remainder, which
    # that branch consumes): a candidate match's
    # lead passes the gate (its predecessor is a delimiter,
    # quote, junk or line start) and its prefix verifies,
    # and a verified gate hit spells a candidate match.
    _CSV_LEAD_CANDIDATE_RE = re.compile(
        r"(?<=[,;\t|\"'\n" + _JUNK_LINE[1:-1] + r"])"
        r"(?:[=@|]|[+-](?:[^,;\t|\"\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[,;\t|\"\r\n]|$))))"
        r"|(?m:^)(?:[=@|]|[+-](?:[^,;\t|\"\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[,;\t|\"\r\n]|$))))")
    # Plain-junk twin (only space/CR lead junk present):
    # the smaller lookbehind class scans cheaper on
    # lead-dense runs, as with the Audit25 gates.
    _CSV_LEAD_CANDIDATE_PLAIN_RE = re.compile(
        r"(?<=[,;\t|\"'\n\r ])"
        r"(?:[=@|]|[+-](?:[^,;\t|\"\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[,;\t|\"\r\n]|$))))"
        r"|(?m:^)(?:[=@|]|[+-](?:[^,;\t|\"\r\n]{64,}|(?!"
        + _PLAIN_NUMBER + r"(?:[,;\t|\"\r\n]|$))))")
    _CSV_LEAD_RE = re.compile(r"[=@|+-]")
    _CSV_CELL_STOP_RE = re.compile(r"[,;\t|\"\r\n]")
    _PLAIN_NUMBER_RE = re.compile(_PLAIN_NUMBER)
    _CSV_CANDIDATE_PREFIX_RE = re.compile(
        r"[\"']?" + _JUNK_LINE + r"*[\"']?")
    _CSV_CANDIDATE_PREFIX_ANCHOR_RE = re.compile(
        r"(?:(?m:^)|[,;\t|])[\"']?" + _JUNK_LINE
        + r"*[\"']?\Z")

    @staticmethod
    def _csv_candidate_prefix_ok(complete: str,
                                 pos: int) -> bool:
        """Cell prefix before the lead at ``pos`` is exactly
        quote? junk* quote? after a delimiter or line
        start (Audit28 data-M3)."""
        i = pos - 1
        steps = 0
        while i >= 0 and steps < 128:
            char = complete[i]
            if char in ",;\t|\n":
                return UploadJail._CSV_CANDIDATE_PREFIX_RE \
                    .fullmatch(complete[i + 1:pos]) is not None
            if char in "\"'" or char == " " \
                    or ord(char) < 32 or ord(char) >= 127:
                i -= 1
                steps += 1
                continue
            return False
        if i < 0:
            return UploadJail._CSV_CANDIDATE_PREFIX_RE \
                .fullmatch(complete[:pos]) is not None
        # A long junk/quote run: judge it in C over an
        # expanding window instead of walking it in Python.
        size = 8192
        while True:
            start = max(0, pos - size)
            window = complete[start:pos]
            match = UploadJail \
                ._CSV_CANDIDATE_PREFIX_ANCHOR_RE \
                .search(window)
            if match is not None and (
                    start == 0 or match.start() > 0
                    or window[:1] in (",", ";", "\t", "|")):
                return True
            if start == 0 or any(
                    delim in window
                    for delim in (",", ";", "\t", "|", "\n")):
                return False
            size *= 4

    @staticmethod
    def _csv_lead_candidate_position(complete: str,
                                     pos: int):
        """Candidate position for the formula lead at
        ``pos`` (the +/- plain-number refinement plus the
        cell prefix proof), or None (Audit28 data-M3)."""
        position = pos
        if complete[pos] in "+-":
            stop = UploadJail._CSV_CELL_STOP_RE.search(
                complete, pos + 1)
            segment = complete[pos + 1:
                               stop.start() if stop
                               else len(complete)]
            if len(segment) >= 64:
                position = pos + len(segment)
            elif UploadJail._PLAIN_NUMBER_RE \
                    .fullmatch(segment):
                return None
        return position if UploadJail \
            ._csv_candidate_prefix_ok(complete, pos) else None

    @staticmethod
    def _csv_gate_re(complete: str):
        if complete.isascii() and not UploadJail \
                ._RARE_JUNK_RE.search(complete):
            return UploadJail._CSV_LEAD_CANDIDATE_PLAIN_RE
        return UploadJail._CSV_LEAD_CANDIDATE_RE

    @staticmethod
    def _csv_candidate_positions(complete: str) -> list:
        """Lead positions of raw CSV formula candidates,
        exactly _CSV_CANDIDATE_RE's match ends minus one
        (Audit28 data-M3). Few leads verify directly over
        a memchr lead scan; lead-dense runs take the C
        gate so signed-number cells stay a regex scan."""
        if sum(complete.count(char)
               for char in "=@|+-") <= 4096:
            return [
                position
                for match in UploadJail._CSV_LEAD_RE
                .finditer(complete)
                if (position := UploadJail
                    ._csv_lead_candidate_position(
                        complete, match.start()))
                is not None]
        return [
            match.end() - 1
            for match in UploadJail._csv_gate_re(complete)
            .finditer(complete)
            if UploadJail._csv_candidate_prefix_ok(
                complete, match.start())]

    @staticmethod
    def _csv_candidate_exists(complete: str) -> bool:
        """Any verified CSV candidate lead (Audit28
        data-M3), without materialising every position."""
        if sum(complete.count(char)
               for char in "=@|+-") <= 4096:
            return any(
                UploadJail._csv_lead_candidate_position(
                    complete, match.start()) is not None
                for match in UploadJail._CSV_LEAD_RE
                .finditer(complete))
        return any(
            UploadJail._csv_candidate_prefix_ok(
                complete, match.start())
            for match in UploadJail._csv_gate_re(complete)
            .finditer(complete))

    @staticmethod
    def _csv_huge_cell_exists(text: str) -> bool:
        """A cell past the huge-cell bound (Audit28
        data-M3): a run of 131073 delimiter-free characters
        contains a whole aligned 65536 block with no
        delimiter or newline, so when every block carries
        one the exact regex is owed nothing; a clean block
        falls back to it for the verdict."""
        if len(text) <= 131072:
            return False
        for start in range(0, len(text), 65536):
            block = text[start:start + 65536]
            if "," not in block and ";" not in block \
                    and "\t" not in block and "|" not in block \
                    and "\n" not in block and "\r" not in block:
                return UploadJail._CSV_HUGE_CELL_RE \
                    .search(text) is not None
        return False
    # Audit26 data-L1: a .txt/.md first cell starting +/- was
    # stored even when formula-shaped (+2+2, the DDE shape
    # +2+2+cmd|' /C calc'!A0), while the tab-cell twin and the
    # .csv twin refused. Judging the first segment with the
    # full cell_is_formula (the audit hint) would also refuse
    # ordinary prose the txt rule deliberately keeps -- bullet
    # lists ("- item"), phone numbers ("+91 98765 43210"),
    # "-5 degrees" -- all pinned stored by earlier tests, and
    # cell_is_formula flags every one of them. So the first
    # cell is judged formula-SHAPED instead: after the same
    # quote/lead-junk strip the csv scan uses, a +/- lead
    # whose whole first segment (up to a delimiter, quote or
    # line end) parses as spreadsheet arithmetic, a function
    # call, a DDE/external/cell reference, a percent or an
    # over-64-digit number. Prose keeps a space and words
    # after the operand ("-5 degrees", "-well-known thing"),
    # so the terminator anchor is what separates it. This is
    # deliberately narrower than .csv (which refuses "- item"
    # and "-foo" outright) and than tab cells in the same
    # file (full cell_is_formula, unchanged); the refusal
    # message's (+, -) claim now covers the executable
    # shapes. One pattern string serves the per-line check
    # and the bulk candidate pass so they cannot drift.
    # Possessive tails / first-char dispatch / atomic
    # grammar: dense bullet lines and long arithmetic or
    # digit lines must not pay backtracking retries (the
    # Audit25 data-M2 bulk shapes). The prose discriminator
    # rejects the two common prose heads (bare name, number
    # + space + word) before the grammar runs; it only
    # blocks shapes the grammar could never match anyway
    # (a bare name is not strong, and space+word is not an
    # operator), with a cell-reference exception ("-A1").
    _F_NAME = r"[A-Za-z_][A-Za-z0-9_.]*+"
    _F_CELLREF = r"\$?[A-Za-z]{1,3}\$?\d++"
    _F_FUNC = _F_NAME + r"\((?:[^()\r\n]|\([^()\r\n]*+\))*+\)"
    _F_DDE = (_F_NAME
              + r"\|(?:'[^'\r\n]*+'|[^\s|!\r\n]++)"
              + r"![A-Za-z]++\d++")
    _F_SHEETREF = (r"(?:'[^'\r\n]*+'"
                   r"|\[[^\]\r\n]*+\][A-Za-z0-9_.]*+|"
                   + _F_NAME + r")!" + _F_CELLREF)
    _F_NUMBER = (r"(?:\d++(?:\.\d*+)?|\.\d++)"
                 r"(?:[eE][+-]?\d++)?")
    _F_NAMEISH = (r"(?:" + _F_FUNC + r"|" + _F_DDE + r"|"
                  + _F_SHEETREF + r"|" + _F_CELLREF + r"|"
                  + _F_NAME + r")")
    _F_BASE_OPERAND = (
        r"[+-]?(?:(?=[A-Za-z_])" + _F_NAMEISH
        + r"|(?=[\d.])" + _F_NUMBER + r"%?"
        + r"|(?=['\[])" + _F_SHEETREF
        + r"|\$[A-Za-z]{1,3}\$?\d++"
        + r"|\"[^\"\r\n]*+\")")
    _F_OPERATOR = r"(?:<=|>=|<>|[-+*/^&<>=])"
    _F_PAREN = (r"\([ ]*" + _F_BASE_OPERAND
                + r"(?:[ ]*" + _F_OPERATOR + r"[ ]*"
                + _F_BASE_OPERAND + r")++[ ]*\)")
    _F_OPERAND = r"(?:" + _F_BASE_OPERAND + r"|" + _F_PAREN + r")"
    _F_STRONG = (
        r"(?:(?=[A-Za-z_])(?:" + _F_FUNC + r"|" + _F_DDE
        + r"|" + _F_SHEETREF + r"|" + _F_CELLREF + r")"
        + r"|(?=[\d.])(?:\d{65,}(?:\.\d*+)?|"
        + _F_NUMBER + r"%)"
        + r"|(?=['\[])" + _F_SHEETREF
        + r"|\$[A-Za-z]{1,3}\$?\d++|" + _F_PAREN + r")")
    _F_GRAMMAR = (
        r"(?>" + _F_STRONG
        + r"(?:[ ]*" + _F_OPERATOR + r"[ ]*"
        + _F_OPERAND + r")*+|"
        + _F_OPERAND
        + r"(?:[ ]*" + _F_OPERATOR + r"[ ]*"
        + _F_OPERAND + r")++)")
    # No | in the discriminator terminators: name|... is
    # the DDE head, which the grammar must still judge.
    _F_PROSE_HEAD = (
        r"(?!(?![A-Za-z]{1,3}\$?\d++"
        r"(?:[ ]|$|[,;\t\"'\r\n]))"
        r"[A-Za-z_][A-Za-z0-9_.]*+"
        r"(?:[ ]|$|[,;\t\"'\r\n]))"
        r"(?!" + _F_NUMBER + r"[ ]+[A-Za-z0-9])")

    @staticmethod
    def _txt_first_formula_pattern(
            junk: str, _grammar=_F_GRAMMAR,
            _prose=_F_PROSE_HEAD) -> str:
        # Defaults: evaluated in the class body, where the
        # two regexes below are built.
        return (r"[\"']?" + junk + r"*+[\"']?[+-]" + junk
                + r"*+" + _prose + _grammar + junk
                + r"*+(?=$|[,;\t|\"'\r\n])")

    _TXT_FIRST_FORMULA_RE = re.compile(
        r"\A" + _txt_first_formula_pattern.__func__(
            _SCAN_LEAD_JUNK))
    # Audit28 data-L1: the same formula-shaped +/- grammar
    # after a comma/semicolon/pipe cell boundary, not only
    # the first cell -- a,+2+2 / a;-2-2 / a|+2+2 were stored
    # while a,=2+2 and the tab/.csv twins refused, and a .txt
    # imported as delimited data executes the second cell.
    # Same grammar, same prose discriminator and terminator,
    # so comma prose keeps storing exactly as first-cell
    # prose does ("a, -5 degrees", "a, +91 98765 43210",
    # "a, - item"): the terminator anchor, not the cell
    # position, separates prose from an executable shape.
    # Tab cells keep the full cell_is_formula predicate.
    _TXT_CELL_FORMULA_RE = re.compile(
        r"(?:\A|[,;|])"
        + _txt_first_formula_pattern.__func__(
            _SCAN_LEAD_JUNK))
    _TXT_CELL_CANDIDATE_RE = re.compile(
        r"(?:(?m:^)|[,;|])"
        + _txt_first_formula_pattern.__func__(_JUNK_LINE))
    # Back-compat aliases: the candidate/gate passes now
    # cover first and ,;| cells in one pass.
    _TXT_FIRST_CANDIDATE_RE = _TXT_CELL_CANDIDATE_RE
    # Necessary-condition gate, same plain-junk argument as
    # the candidate gates above: with only space/CR lead
    # junk possible, a formula cell starts at line start or
    # after ,;| (after an optional quote) with +/- and then
    # a grammar head (operand + operator/percent,
    # function/DDE/reference punctuation, cell reference,
    # paren, quoted operand, unary sign, or an over-64-digit
    # number). Dense bullet prose and signed-number comma
    # prose ("a,-5 degrees", phone numbers) fail the gate,
    # so the candidate pass is owed only when a formula
    # head actually appears.
    _TXT_CELL_GATE_RE = re.compile(
        r"(?:(?m:^)|(?<=[,;|]))[\"' \r]*[+-][ \r]*(?:"
        r"(?=[A-Za-z_])(?:[A-Za-z_][A-Za-z0-9_.]*+"
        r"[ ]*(?:\(|\||!|[-+*/^&<>=])"
        r"|[A-Za-z]{1,3}\$?\d++)"
        r"|(?=[\d.])(?:\d{65,}|" + _F_NUMBER
        + r"[ ]*(?:%|[-+*/^&<>=]))"
        r"|\$[A-Za-z]{1,3}\$?\d++"
        r"|\(|\"[^\"]*+\"[ ]*[-+*/^&<>=]"
        r"|'[^']*+'!|\[[^\]]*+\][A-Za-z0-9_.]*+!|[+-])")
    _TXT_FIRST_GATE_RE = _TXT_CELL_GATE_RE
    # Audit28 data-L2: arithmetic near-miss bulk proof.
    # Dense "-1+1+1...+1 degrees" lines are stored (prose
    # terminator), but the gate passes (number + operator)
    # and the candidate grammar re-parsed every chain only
    # to fail the terminator (~2.9x the bullet control).
    # A cell segment at line start or after ,;| whose
    # signed run of arithmetic/name characters (no ,;\t|
    # quote/@ inside, = only inside the run where no =/@/|
    # candidate can anchor) ends in an operand character,
    # then lead junk and a letter, then a tail with no
    # ,;\t| quote/@/=, cannot be a formula cell: the
    # grammar cannot cross the junk+letter juxtaposition
    # (no operator before the letter), so every grammar
    # prefix ends before that separator with a
    # non-terminator after its junk run, and no delimiter
    # or tab inside the segment starts another cell.
    # Replacing the segment with x therefore preserves the
    # +/- grammar verdict of the whole run/line (x neither
    # starts a cell nor joins one; a candidate after the
    # segment's stopping delimiter/quote/= is preserved,
    # and =/@/| and tab candidates are still judged on the
    # original text by the callers). The run is one
    # character class, so the strip is a C-speed scan
    # instead of a grammar parse per operand. The hint
    # (junk + letter, a necessary ingredient) keeps dense
    # true-formula text, which has no prose separator,
    # from paying the strip attempt at all.
    _TXT_NEAR_MISS_HINT_RE = re.compile(
        _JUNK_LINE + r"+[^\W\d_]")
    _TXT_NEAR_MISS_RE = re.compile(
        r"(?:(?m:^)|(?<=[,;|]))[\"']?" + _JUNK_LINE
        + r"*+[\"']?[+-]["
        + _JUNK_LINE[1:-1]
        + r"A-Za-z0-9_.%()!$:#\-+*/^&<>= \[\]]*"
        + r"[\d.%)A-Za-z_]" + _JUNK_LINE
        + r"+[^\W\d_][^,;\t|\"'=@\n]*")
    # Safe-span transform (clean proof only): a quoted span
    # at line start, or after a delimiter with no other
    # delimiter inside, whose first segment is not a
    # formula, is exactly a span _suppress_safe_quoted
    # replaces with x -- provided no line enters quote
    # state (checked by the caller), so every line starts
    # outside a quoted cell as the transform assumes.
    _LINE_START_SPAN_RE = re.compile(
        r'(?m)^"(?!' + _SEGMENT_FORMULA
        + r')(?:[^"\n]|"")*+"')
    # Audit27 data-M1: the multi-line twin. A line-start span
    # whose closing quote sits lines later is exactly the
    # entering-quote cell _suppress_safe_quoted suppresses
    # line by line (entering line, in-quote lines, and the
    # closing line's prefix each become x): the segment
    # lookahead is the same first-segment formula check, and
    # the possessive content pairs quote runs exactly as the
    # closing-quote parity rule does (even runs are escaped
    # pairs, an odd run's last quote closes), so the span
    # ends at the same quote the per-line walk exits on.
    # Replacing the whole span with x leaves the closing
    # line's remainder headed by x, as its effective line is.
    _ML_LINE_START_SPAN_RE = re.compile(
        r'(?m)^"(?!' + _SEGMENT_FORMULA
        + r')(?:[^"]|"")*+"')
    _DELIM_SPAN_RES = tuple(
        re.compile(
            r"(?<=" + re.escape(delim) + r')"(?!'
            + segment_formula + r')(?:[^"\n' + others
            + r']|"")*+"')
        for segment_formula in (_SEGMENT_FORMULA,)
        for delim, others in (
            (",", r";\t|"), (";", r",\t|"),
            ("\t", r",;|"), ("|", r",;\t")))

    @staticmethod
    def _quote_state_after(segment: str,
                           in_quote: bool) -> bool:
        """still_in_quote after a run of complete lines,
        summarising _quote_transition per line in bulk
        (Audit25 data-M2). Entering lines toggle the state,
        exit-only lines clear it, other lines keep it; so
        the result is the state after the last exit-only
        line (False, or the entering state when there is
        none) toggled by the entering-line parity after
        it."""
        if '"' not in segment:
            return in_quote
        if not UploadJail._ENTER_QUOTE_RE.search(segment):
            # No entering line: any odd quote run clears an
            # entering state, nothing sets it.
            return in_quote and UploadJail._ODD_QUOTE_RUN_RE \
                .search(segment) is None
        # Mark entering lines with a byte the segment does
        # not contain, so the exit-only search and the
        # parity count run over short marker lines instead
        # of re-judging every entering line.
        marker = None
        for candidate in ("\x01", "\x02", "\x03", "\x04"):
            if candidate not in segment:
                marker = candidate
                break
        if marker is None:  # pragma: no cover - contrived
            state = in_quote
            for line in segment.split("\n")[:-1]:
                state = UploadJail._quote_transition(
                    line + "\n", state)
            return state
        marked, total = UploadJail._ENTER_QUOTE_RE.subn(
            marker, segment)
        if UploadJail._EXIT_ONLY_RE.search(marked):
            last = UploadJail._LAST_EXIT_ONLY_RE.search(marked)
            return marked[last.end():].count(marker) % 2 == 1
        return in_quote ^ (total % 2 == 1)

    @staticmethod
    def _strip_txt_near_miss(text: str,
                             preserve_length: bool = False):
        """Replace provably-clean arithmetic near-miss cell
        segments with x (Audit28 data-L2; proof at
        _TXT_NEAR_MISS_RE). Only the +/- grammar verdict is
        preserved: callers judge =/@/| and tab candidates on
        the original text. ``preserve_length`` keeps every
        offset (candidate positions map back to the
        original run); it is owed only on the mixed
        near-miss-plus-candidate fallback path."""
        if not UploadJail._TXT_NEAR_MISS_HINT_RE.search(text):
            return text
        if preserve_length:
            return UploadJail._TXT_NEAR_MISS_RE.sub(
                lambda match: "x" * (match.end()
                                     - match.start()),
                text)
        return UploadJail._TXT_NEAR_MISS_RE.sub("x", text)

    # Audit29 data-L1: txt/md many-column long line. The
    # Audit28 candidate-position judging only covered the
    # CSV path; a .txt/.md line of many comma/semicolon/
    # tab/pipe cells with one formula cell at the end
    # re-scanned every delimiter through the candidate
    # regexes in _bulk_candidate_positions/_exists and
    # again (twice, plus a per-cell tab split) in
    # _txt_line_check, ~7-10x the benign control (tab
    # +/- far worse). Candidates are now anchored on the
    # formula lead itself, as in the CSV fix: few leads
    # verify directly over a memchr lead scan; lead-dense
    # runs take C gates that filter the dense benign
    # shapes (pipe delimiters, signed numbers, bullets,
    # a=b) before any Python verification, and a run
    # whose gate hits are themselves dense falls back to
    # the exact delimiter-anchored regex passes below,
    # so no dense shape regresses. A verified lead is
    # exactly a candidate of the old passes: =/@/| with
    # a quote?/junk* cell prefix after a delimiter or
    # line start (_TXT_CANDIDATE_RE), +/- tab-cell with
    # a junk* prefix after a tab or line start and the
    # _TAB_CANDIDATE_RE plain-number refinement, or
    # +/- after ,;|/line start with a quote?/junk*/
    # quote? prefix and the formula-shaped grammar
    # suffix (_TXT_CELL_CANDIDATE_RE, near-miss segments
    # excluded by the Audit28 data-L2 proof). The same
    # lead judging with line (not bulk) prefix/suffix
    # classes is exactly _txt_line_check's raw/effective
    # verdict, tab cells judged by cell_is_formula on
    # the whole cell as before.
    _TXT_LEAD_RE = re.compile(r"[@=|+-]")
    _TXT_A_LEAD_RE = re.compile(r"[@=|]")
    _TXT_SIGN_LEAD_RE = re.compile(r"[+-]")
    # Grammar-head refinement for the sign gates: a
    # formula-shaped +/- cell starts (after lead junk)
    # with a function/DDE/reference/cellref name, a
    # number with an operator/percent or 65+ digits, a
    # $cellref, a paren, a quoted/sheetref operand or a
    # unary sign -- the _TXT_CELL_GATE_RE head, so plain
    # signed numbers, bullets and bare names are not
    # gate hits at all.
    _TXT_CELL_HEAD = (
        r"(?:(?=[A-Za-z_])(?:[A-Za-z_][A-Za-z0-9_.]*+"
        r"[ ]*(?:\(|\||!|[-+*/^&<>=])"
        r"|[A-Za-z]{1,3}\$?\d++)"
        r"|(?=[\d.])(?:\d{65,}|" + _F_NUMBER
        + r"[ ]*(?:%|[-+*/^&<>=]))"
        r"|\$[A-Za-z]{1,3}\$?\d++|\(|\"[^\"]*+\""
        r"[ ]*[-+*/^&<>=]|'[^']*+'!"
        r"|\[[^\]]*+\][A-Za-z0-9_.]*+!|[+-])")
    # Tab-cell refinement: the remainder after the sign
    # is 64+ chars or not a plain number ending the
    # cell, exactly _TAB_CANDIDATE_RE's lookahead.
    _TXT_TAB_HEAD = (
        r"(?=[^\t\n]{64,}|(?!" + _PLAIN_NUMBER
        + r"(?:\t|\r?\n|$)))")
    # =/@/| gates: a candidate lead's predecessor is a
    # delimiter, quote or lead junk, or it starts a
    # line. The match ends at the lead in both branches
    # (predecessor consumed, lead only looked ahead to,
    # so an adjacent pipe lead is still found).
    _TXT_A_GATE_PLAIN_RE = re.compile(
        r"[,;\t|\"'\r ](?=[@=|])|(?m:^)(?=[@=|])")
    _TXT_A_GATE_RE = re.compile(
        r"[,;\t|\"'" + _JUNK_LINE[1:-1]
        + r"](?=[@=|])|(?m:^)(?=[@=|])")
    # +/- gates, predecessor-specific so a signed comma
    # cell is judged by the grammar head alone (the tab
    # refinement would call "-5,-5" non-plain) and a
    # signed tab cell by the tab refinement alone.
    # Without a tab anywhere the tab refinement is owed
    # nothing and every predecessor takes the head.
    _TXT_SIGN_GATE_PLAIN_NOTAB_RE = re.compile(
        r"[,;\t|\"' \r]([+-])[ \r]*" + _TXT_CELL_HEAD
        + r"|(?m:^)([+-])[ \r]*" + _TXT_CELL_HEAD)
    _TXT_SIGN_GATE_PLAIN_TAB_RE = re.compile(
        r"[,;|\"']([+-])[ \r]*" + _TXT_CELL_HEAD
        + r"|\t([+-])" + _TXT_TAB_HEAD
        + r"|[ \r]([+-])(?:[ \r]*" + _TXT_CELL_HEAD
        + r"|" + _TXT_TAB_HEAD + r")"
        + r"|(?m:^)([+-])(?:[ \r]*" + _TXT_CELL_HEAD
        + r"|" + _TXT_TAB_HEAD + r")")
    _TXT_SIGN_GATE_NOTAB_RE = re.compile(
        r"[,;\t|\"'" + _JUNK_LINE[1:-1] + r"]([+-])"
        + _SCAN_LEAD_JUNK + r"*" + _TXT_CELL_HEAD
        + r"|(?m:^)([+-])" + _SCAN_LEAD_JUNK + r"*"
        + _TXT_CELL_HEAD)
    _TXT_SIGN_GATE_TAB_RE = re.compile(
        r"[,;|\"']([+-])" + _SCAN_LEAD_JUNK + r"*"
        + _TXT_CELL_HEAD
        + r"|\t([+-])" + _TXT_TAB_HEAD
        + r"|[" + _JUNK_LINE[1:-1] + r"]([+-])(?:"
        + _SCAN_LEAD_JUNK + r"*" + _TXT_CELL_HEAD
        + r"|" + _TXT_TAB_HEAD + r")"
        + r"|(?m:^)([+-])(?:"
        + _SCAN_LEAD_JUNK + r"*" + _TXT_CELL_HEAD
        + r"|" + _TXT_TAB_HEAD + r")")
    # Cell prefixes before a lead, bulk (line-junk) and
    # line (scan/formula junk) spellings, with anchored
    # twins for the long-junk-run window proof.
    _TXT_A_PREFIX_RE = re.compile(
        r"[\"']?" + _JUNK_LINE + r"*")
    _TXT_A_PREFIX_LINE_RE = re.compile(
        r"[\"']?" + _SCAN_LEAD_JUNK + r"*")
    _TXT_B_PREFIX_RE = re.compile(_JUNK_LINE + r"*")
    _TXT_B_PREFIX_LINE_RE = re.compile(
        FORMULA_LEAD_JUNK + r"*")
    _TXT_C_PREFIX_RE = re.compile(
        r"[\"']?" + _JUNK_LINE + r"*[\"']?")
    _TXT_C_PREFIX_LINE_RE = re.compile(
        r"[\"']?" + _SCAN_LEAD_JUNK + r"*[\"']?")
    _TXT_A_ANCHOR_RE = re.compile(
        r"(?:(?m:^)|[,;\t|])([\"']?" + _JUNK_LINE
        + r"*)\Z")
    _TXT_A_ANCHOR_LINE_RE = re.compile(
        r"(?:\A|[,;\t|])([\"']?" + _SCAN_LEAD_JUNK
        + r"*)\Z")
    _TXT_B_ANCHOR_RE = re.compile(
        r"(?:(?m:^)|\t)(" + _JUNK_LINE + r"*)\Z")
    _TXT_B_ANCHOR_LINE_RE = re.compile(
        r"(?:\A|\t)(" + FORMULA_LEAD_JUNK + r"*)\Z")
    _TXT_C_ANCHOR_RE = re.compile(
        r"(?:(?m:^)|[,;|])([\"']?" + _JUNK_LINE
        + r"*[\"']?)\Z")
    _TXT_C_ANCHOR_LINE_RE = re.compile(
        r"(?:\A|[,;|])([\"']?" + _SCAN_LEAD_JUNK
        + r"*[\"']?)\Z")
    # Formula-shaped suffix from the sign itself, bulk
    # and line junk spellings (the tail of
    # _txt_first_formula_pattern).
    _TXT_CELL_SUFFIX_RE = re.compile(
        r"[+-]" + _JUNK_LINE + r"*+" + _F_PROSE_HEAD
        + _F_GRAMMAR + _JUNK_LINE
        + r"*+(?=$|[,;\t|\"'\r\n])")
    _TXT_CELL_SUFFIX_LINE_RE = re.compile(
        r"[+-]" + _SCAN_LEAD_JUNK + r"*+"
        + _F_PROSE_HEAD + _F_GRAMMAR
        + _SCAN_LEAD_JUNK + r"*+(?=$|[,;\t|\"'\r\n])")

    @staticmethod
    def _txt_prefix_cell_start(text: str, pos: int,
                               delims: str, prefix_re,
                               anchor_re, bulk: bool):
        """Cell start for the lead at ``pos`` when the
        text between it and the previous delimiter (or
        line/text start) is exactly the cell prefix, or
        None. Short prefix runs walk back in Python; a
        long junk/quote run is judged in C over an
        expanding window, as _csv_candidate_prefix_ok."""
        i = pos - 1
        steps = 0
        while i >= 0:
            char = text[i]
            if char in delims or (bulk and char == "\n"):
                cell_start = i + 1
                break
            if char == "\t":
                return None  # not junk, not this delimiter
            if char not in "\"' " and 32 <= ord(char) < 127:
                return None  # ordinary cell content
            if steps >= 128:
                # Long run: judge it in C over an
                # expanding window instead of walking it.
                size = 8192
                while True:
                    start = max(0, pos - size)
                    window = text[start:pos]
                    match = anchor_re.search(window)
                    if match is not None and (
                            start == 0 or match.start() > 0
                            or window[:1] in delims):
                        return start + match.start(1)
                    if start == 0 or any(
                            delim in window
                            for delim in delims) or (
                            bulk and "\n" in window):
                        return None
                    size *= 4
            i -= 1
            steps += 1
        else:
            cell_start = 0
        if prefix_re.fullmatch(text[cell_start:pos]):
            return cell_start
        return None

    @staticmethod
    def _txt_lead_candidate(text: str, pos: int,
                            bulk: bool,
                            has_tab: bool) -> bool:
        """The lead at ``pos`` is a txt formula candidate
        (bulk run) or a txt line verdict (single line),
        exactly the old regex/predicate passes."""
        char = text[pos]
        if char in "=@|":
            if bulk:
                prefix_re = UploadJail._TXT_A_PREFIX_RE
                anchor_re = UploadJail._TXT_A_ANCHOR_RE
            else:
                prefix_re = \
                    UploadJail._TXT_A_PREFIX_LINE_RE
                anchor_re = \
                    UploadJail._TXT_A_ANCHOR_LINE_RE
            return UploadJail._txt_prefix_cell_start(
                text, pos, ",;\t|", prefix_re, anchor_re,
                bulk) is not None
        # +/- after ,;| or at cell start: formula-shaped
        # grammar suffix (a long arithmetic near-miss
        # segment is proved clean by the Audit28 data-L2
        # strip pattern anchored at its cell, instead of
        # parsing the whole chain to fail the terminator).
        if bulk:
            prefix_re = UploadJail._TXT_C_PREFIX_RE
            anchor_re = UploadJail._TXT_C_ANCHOR_RE
            suffix_re = UploadJail._TXT_CELL_SUFFIX_RE
        else:
            prefix_re = UploadJail._TXT_C_PREFIX_LINE_RE
            anchor_re = UploadJail._TXT_C_ANCHOR_LINE_RE
            suffix_re = \
                UploadJail._TXT_CELL_SUFFIX_LINE_RE
        cell_start = UploadJail._txt_prefix_cell_start(
            text, pos, ",;|", prefix_re, anchor_re, bulk)
        if cell_start is not None and (
                len(text) - pos <= 4096
                or not UploadJail._TXT_NEAR_MISS_RE.match(
                    text, cell_start)) \
                and suffix_re.match(text, pos):
            return True
        if not has_tab:
            return False
        # +/- tab cell: full predicate in line mode, the
        # plain-number refinement in bulk mode, exactly
        # as the passes they replace.
        if bulk:
            prefix_re = UploadJail._TXT_B_PREFIX_RE
            anchor_re = UploadJail._TXT_B_ANCHOR_RE
        else:
            prefix_re = UploadJail._TXT_B_PREFIX_LINE_RE
            anchor_re = UploadJail._TXT_B_ANCHOR_LINE_RE
        cell_start = UploadJail._txt_prefix_cell_start(
            text, pos, "\t", prefix_re, anchor_re, bulk)
        if cell_start is None:
            return False
        if not bulk:
            end = text.find("\t", pos)
            cell = text[cell_start:
                        end if end >= 0 else len(text)]
            if end < 0:
                # The old split judged the line with its
                # trailing CR/LF stripped (last cell only).
                cell = cell.rstrip("\r\n")
            return bool(cell.strip()
                        and cell_is_formula(cell))
        tab_end = text.find("\t", pos + 1)
        line_end = text.find("\n", pos + 1)
        if tab_end < 0 or (0 <= line_end < tab_end):
            end = line_end
            tab_after = False
        else:
            end = tab_end
            tab_after = True
        if not tab_after and not (
                cell_start > 0
                and text[cell_start - 1] == "\t"):
            return False  # no tab on this line
        segment = text[pos + 1:
                       end if end >= 0 else len(text)]
        if len(segment) >= 64:
            return True
        if end >= 0 and text[end] == "\n" \
                and segment.endswith("\r"):
            segment = segment[:-1]
        return UploadJail._PLAIN_NUMBER_RE.fullmatch(
            segment) is None

    @staticmethod
    def _txt_lead_hits(text: str, has_tab: bool):
        """Lead positions worth verifying: every lead
        when leads are few, else the C-gate hits for a
        lead-dense type and direct leads for a sparse
        type (Audit29 data-L1)."""
        leads = []
        for match in UploadJail._TXT_LEAD_RE.finditer(text):
            leads.append(match.start())
            if len(leads) > 4096:
                break
        if len(leads) <= 4096:
            yield from leads
            return
        plain_junk = text.isascii() and not \
            UploadJail._RARE_JUNK_RE.search(text)
        a_count = text.count("=") + text.count("@") \
            + text.count("|")
        if a_count > 4096:
            gate = UploadJail._TXT_A_GATE_PLAIN_RE \
                if plain_junk else UploadJail._TXT_A_GATE_RE
            for match in gate.finditer(text):
                yield match.end()
        else:
            for match in UploadJail._TXT_A_LEAD_RE \
                    .finditer(text):
                yield match.start()
        s_count = text.count("+") + text.count("-")
        if s_count > 4096:
            if plain_junk:
                gate = UploadJail \
                    ._TXT_SIGN_GATE_PLAIN_TAB_RE \
                    if has_tab else UploadJail \
                    ._TXT_SIGN_GATE_PLAIN_NOTAB_RE
            else:
                gate = UploadJail._TXT_SIGN_GATE_TAB_RE \
                    if has_tab else UploadJail \
                    ._TXT_SIGN_GATE_NOTAB_RE
            for match in gate.finditer(text):
                yield next(match.start(group)
                           for group in range(
                               1, len(match.groups()) + 1)
                           if match.group(group)
                           is not None)
        else:
            for match in UploadJail._TXT_SIGN_LEAD_RE \
                    .finditer(text):
                yield match.start()

    @staticmethod
    def _txt_lead_exists(text: str, bulk: bool):
        """Any verified txt lead, or None when gate hits
        are dense enough that the exact old pass is the
        cheaper judge (the caller falls back to it)."""
        has_tab = "\t" in text
        rejects = 0
        for pos in UploadJail._txt_lead_hits(text, has_tab):
            if UploadJail._txt_lead_candidate(
                    text, pos, bulk, has_tab):
                return True
            rejects += 1
            if rejects > 4096:
                return None
        return False

    @staticmethod
    def _txt_candidate_positions_old(complete: str) -> list:
        """The pre-Audit29 delimiter-anchored candidate
        passes, kept as the dense-gate-hit fallback."""
        plain_junk = complete.isascii() and not \
            UploadJail._RARE_JUNK_RE.search(complete)
        positions = []
        if any(c in complete for c in "=@|") and (
                not plain_junk
                or UploadJail._TXT_CANDIDATE_GATE_RE
                .search(complete)):
            positions = [
                match.end() - 1 for match in
                UploadJail._TXT_CANDIDATE_RE
                .finditer(complete)]
        if "\t" in complete and ("+" in complete
                                  or "-" in complete) \
                and (not plain_junk
                     or UploadJail
                     ._TAB_CANDIDATE_GATE_RE
                     .search(complete)):
            positions += [
                match.end() - 1 for match in
                UploadJail._TAB_CANDIDATE_RE
                .finditer(complete)]
            positions.sort()
        if ("+" in complete or "-" in complete) \
                and (not plain_junk
                     or UploadJail._TXT_CELL_GATE_RE
                     .search(complete)):
            stripped = UploadJail._strip_txt_near_miss(
                complete, preserve_length=True)
            positions += [
                match.end() - 1 for match in
                UploadJail._TXT_CELL_CANDIDATE_RE
                .finditer(stripped)]
            positions.sort()
        return positions

    @staticmethod
    def _txt_candidate_exists_old(complete: str) -> bool:
        """Existence twin of the dense fallback above."""
        plain_junk = complete.isascii() and not \
            UploadJail._RARE_JUNK_RE.search(complete)
        if any(c in complete for c in "=@|") and (
                not plain_junk
                or UploadJail._TXT_CANDIDATE_GATE_RE
                .search(complete)) and \
                UploadJail._TXT_CANDIDATE_RE.search(complete):
            return True
        if "\t" in complete and ("+" in complete
                                 or "-" in complete) \
                and (not plain_junk
                     or UploadJail
                     ._TAB_CANDIDATE_GATE_RE
                     .search(complete)) and \
                UploadJail._TAB_CANDIDATE_RE.search(
                    complete) is not None:
            return True
        return bool(
            ("+" in complete or "-" in complete)
            and (not plain_junk
                 or UploadJail._TXT_CELL_GATE_RE
                 .search(complete))
            and UploadJail._TXT_CELL_CANDIDATE_RE.search(
                UploadJail._strip_txt_near_miss(
                    complete)) is not None)

    @staticmethod
    def _txt_candidate_positions(complete: str) -> list:
        """Lead positions of raw txt formula candidates
        (Audit29 data-L1); each lies on the same line as
        the old passes' match end for that candidate."""
        has_tab = "\t" in complete
        hits = []
        for pos in UploadJail._txt_lead_hits(
                complete, has_tab):
            hits.append(pos)
            if len(hits) > 4096:
                return UploadJail \
                    ._txt_candidate_positions_old(complete)
        return sorted(
            pos for pos in hits
            if UploadJail._txt_lead_candidate(
                complete, pos, True, has_tab))

    @staticmethod
    def _txt_candidate_exists(complete: str) -> bool:
        """Any raw txt formula candidate (Audit29
        data-L1), old pass only on dense gate hits."""
        exists = UploadJail._txt_lead_exists(complete, True)
        if exists is None:
            return UploadJail._txt_candidate_exists_old(
                complete)
        return exists

    @staticmethod
    def _txt_lead_suppressed(line: str, pos: int,
                             quotes: list) -> bool:
        """The candidate lead at ``pos`` sits inside a
        quoted span _suppress_safe_quoted replaces with
        x (entering outside a quoted cell). The
        suppressor walk is simulated over quote
        positions only; text between quotes only owes
        its last emitted character."""
        cur = 0
        last = ""
        out_len = 0
        for quote in quotes:
            if quote < cur:
                continue
            if quote > pos:
                break
            if quote > cur:
                last = line[quote - 1]
                out_len += quote - cur
            if out_len == 0:
                preceding = ""
            elif last in ",;\t|":
                preceding = last
            else:
                preceding = None
            if preceding is not None:
                # First segment not a formula?
                if quote + 1 >= len(line) \
                        or line[quote + 1] in \
                        UploadJail._ASCII_ALNUM \
                        or line[quote + 1] in ",;\t|\r\n\"":
                    segment_clean = True
                else:
                    stop = UploadJail._SEGMENT_STOP_RE \
                        .search(line, quote + 1)
                    segment = line[
                        quote + 1:
                        stop.start() if stop else len(line)]
                    segment_clean = not cell_is_formula(
                        segment)
                if segment_clean:
                    # First unescaped closing quote.
                    closing = None
                    i = line.find('"', quote + 1)
                    while i != -1:
                        if i + 1 >= len(line) \
                                or line[i + 1] != '"':
                            closing = i
                            break
                        j = i + 2
                        while j < len(line) \
                                and line[j] == '"':
                            j += 1
                        if (j - i) % 2 == 1:
                            closing = j - 1
                            break
                        i = line.find('"', j)
                    if closing is None and not preceding:
                        return pos > quote
                    if closing is not None and (
                            not preceding or not any(
                                delim != preceding and
                                line.find(delim, quote + 1,
                                          closing) >= 0
                                for delim in ",;\t|")):
                        if quote < pos < closing:
                            return True
                        cur = closing + 1
                        last = "x"
                        out_len += 1
                        continue
            last = '"'
            out_len += 1
            cur = quote + 1
        return False

    @staticmethod
    def _txt_long_quoted_verdict(line: str):
        """Verdict for a long quoted line entering
        outside a quoted cell, or None to fall back to
        suppression. With few quotes, each verified raw
        candidate lead is checked against the safe-span
        simulation instead of transforming the whole
        line (Audit29 data-L1: a quoted formula cell at
        the end of a many-column line paid the delimiter
        span regex over every cell). An effective-line
        candidate is already a raw candidate outside a
        suppressed span, so unsuppressed raw candidates
        decide the verdict exactly."""
        if line.count('"') > 64:
            return None
        has_tab = "\t" in line
        candidates = []
        hits = 0
        for pos in UploadJail._txt_lead_hits(line, has_tab):
            hits += 1
            if hits > 4096:
                return None
            if UploadJail._txt_lead_candidate(
                    line, pos, False, has_tab):
                candidates.append(pos)
        if not candidates:
            return False
        quotes = [match.start() for match in
                  re.finditer('"', line)]
        return any(
            not UploadJail._txt_lead_suppressed(
                line, pos, quotes)
            for pos in candidates)

    @staticmethod
    def _bulk_candidate_positions(complete: str,
                                  formula_kind: str) -> list:
        """End positions of raw formula candidates in a run
        of complete lines (Audit25 data-M2). The line
        holding a candidate is the line holding its end:
        a match may start at a delimiter on the line above
        only through junk, which the line-junk class no
        longer crosses, but mapping by end stays correct
        for every shape."""
        if formula_kind == "csv":
            # Audit28 data-M3 lead-anchored candidates.
            if any(c in complete for c in "=@|+-"):
                return UploadJail \
                    ._csv_candidate_positions(complete)
            return []
        # Audit29 data-L1 lead-anchored txt candidates.
        return UploadJail._txt_candidate_positions(complete)

    @staticmethod
    def _bulk_candidate_exists(complete: str,
                               formula_kind: str) -> bool:
        """Any raw formula candidate in the run, without
        materialising every candidate position -- dense
        benign candidates are proved clean by transform
        or refused on the first candidate line, so the
        position list is only owed on the fallback path
        (Audit25 data-M2)."""
        if formula_kind == "csv":
            # Audit28 data-M3 lead-anchored candidates.
            return any(c in complete for c in "=@|+-") and \
                UploadJail._csv_candidate_exists(complete)
        # Audit29 data-L1 lead-anchored txt candidates.
        return UploadJail._txt_candidate_exists(complete)

    @staticmethod
    def _bulk_transform_clean(complete: str,
                              formula_kind: str) -> bool:
        """True when suppressing every provably-safe quoted
        span (the _suppress_safe_quoted x replacement)
        leaves no raw candidate: the run is then clean
        exactly as the per-line checks would find it.
        Caller guarantees no line enters quote state.
        A False answer proves nothing; the exact
        candidate-line path decides (Audit25 data-M2)."""
        transformed = UploadJail._bulk_suppress_transform(
            complete)
        return not UploadJail._bulk_candidate_exists(
            transformed, formula_kind)

    @staticmethod
    def _bulk_transformed_verdict(transformed: str,
                                  formula_kind: str,
                                  state_after: bool):
        """Verdict for transformed (effective) lines, none of
        which enters quote state; ``state_after`` is the quote
        state owed after the run when it is clean (a verdict
        line itself always leaves the state False, as the
        per-line checks would report it)."""
        if transformed and not transformed.endswith("\n"):
            transformed += "\n"
        if transformed.count("\n") <= 64:
            for tline in transformed.split("\n")[:-1]:
                if formula_kind == "csv":
                    verdict, _state = \
                        UploadJail._csv_line_check(
                            tline + "\n", False,
                            _effective=True)
                    if verdict is not None:
                        return verdict, False
                else:
                    hit, _state = UploadJail._txt_line_check(
                        tline + "\n", False, _effective=True)
                    if hit:
                        return "formula", False
            return None, state_after
        # Audit28 data-M3: one candidate scan, not an
        # existence scan plus a positions scan over the
        # same delimiter-dense run.
        positions = UploadJail._bulk_candidate_positions(
            transformed, formula_kind)
        if not positions:
            return None, state_after
        seen = set()
        for cand in positions:
            line_start = transformed.rfind("\n", 0, cand) + 1
            if line_start in seen:
                continue
            seen.add(line_start)
            line_end = transformed.find("\n", line_start)
            line_end = len(transformed) \
                if line_end < 0 else line_end + 1
            tline = transformed[line_start:line_end]
            if formula_kind == "csv":
                verdict, _state = UploadJail._csv_line_check(
                    tline, False, _effective=True,
                    _candidate_known=True)
                if verdict is not None:
                    return verdict, False
            else:
                hit, _state = UploadJail._txt_line_check(
                    tline, False, _effective=True,
                    _candidate_known=True)
                if hit:
                    return "formula", False
        return None, state_after

    @staticmethod
    def _bulk_lines_verdict(complete: str, formula_kind: str,
                            in_quote: bool):
        """(verdict, still_in_quote) for a run of complete
        lines (each ending \\n), identical to running
        _csv_line_check/_txt_line_check per line
        (Audit25 data-M2)."""
        if formula_kind == "csv" and (
                "\x00" in complete
                or UploadJail._csv_huge_cell_exists(complete)):
            # NUL / huge-cell verdicts interleave with
            # formula verdicts in line order; that rare
            # shape takes the exact per-line path.
            state = in_quote
            for line in complete.split("\n")[:-1]:
                verdict, state = UploadJail._csv_line_check(
                    line + "\n", state)
                if verdict is not None:
                    return verdict, state
            return None, state
        if formula_kind == "txt" and len(complete) > 4096 \
                and complete.count("\n") == 1:
            # Audit29 data-L1: one long line is judged by
            # its leads in the per-line check directly;
            # the bulk candidate scan plus a candidate-line
            # re-judge paid the same scan twice, and the
            # quote transform path paid several more.
            hit, state = UploadJail._txt_line_check(
                complete, in_quote)
            return ("formula" if hit else None), state
        if in_quote and '"' not in complete:
            # The whole run sits inside a quoted cell: every
            # line's effective form is x, no formula shape in
            # it is judged, and the state stays entered.
            return None, True
        if '"' in complete:
            # Audit26 data-M2 transform path, widened by
            # Audit27 data-M1 past entering-quote lines.
            # Alternating enter/exit candidate lines (and one
            # entering line before a dense quoted-cells line)
            # used to defeat the transform and pay the exact
            # per-line check plus a quote-state summary per
            # candidate. Now: an entered run first exits at
            # its first unescaped quote (the closing line's
            # prefix becomes x, exactly the suppressor's
            # effective form; no closing quote at all means
            # the whole run is inside the cell), then the
            # multi-line line-start span transform suppresses
            # every entering cell that closes inside the run,
            # and the delimiter-span transform suppresses the
            # rest, leaving effective lines throughout. A
            # still-entering line can only remain when its
            # cell never closes inside the run (a later
            # closing quote is the multi-line span's end), so
            # the run is clean-or-verdict up to that line and
            # entered after it; lines past it sit inside the
            # cell and are owed no judgement.
            text = complete
            if in_quote:
                closing = UploadJail._ODD_QUOTE_RUN_RE \
                    .search(complete)
                if closing is None:
                    return None, True
                text = "x" + complete[closing.end():]
            transformed = UploadJail._bulk_suppress_transform(
                UploadJail._ML_LINE_START_SPAN_RE.sub(
                    "x", text))
            entering = UploadJail._ENTER_QUOTE_RE.search(
                transformed)
            if entering is not None:
                return UploadJail._bulk_transformed_verdict(
                    transformed[:entering.start()],
                    formula_kind, True)
            return UploadJail._bulk_transformed_verdict(
                transformed, formula_kind, False)
        # Audit28 data-M3: one candidate scan (see the
        # transformed verdict above).
        positions = UploadJail._bulk_candidate_positions(
            complete, formula_kind)
        if not positions:
            return None, UploadJail._quote_state_after(
                complete, in_quote)
        # Candidate lines take the exact per-line check;
        # inert lines between them only owe their quote
        # transition, summarised in bulk.
        state = in_quote
        pos = 0
        seen = set()
        for cand in positions:
            line_start = complete.rfind("\n", 0, cand) + 1
            if line_start in seen or line_start < pos:
                continue
            seen.add(line_start)
            line_end = complete.find("\n", line_start)
            line_end = len(complete) if line_end < 0 \
                else line_end + 1
            state = UploadJail._quote_state_after(
                complete[pos:line_start], state)
            line = complete[line_start:line_end]
            if formula_kind == "csv":
                verdict, state = UploadJail._csv_line_check(
                    line, state, _candidate_known=True)
                if verdict is not None:
                    return verdict, state
            else:
                hit, state = UploadJail._txt_line_check(
                    line, state,
                    _candidate_known=not state)
                if hit:
                    return "formula", state
            pos = line_end
        return None, UploadJail._quote_state_after(
            complete[pos:], state)

    @staticmethod
    def _stream_lines_verdict(open_text, formula_kind: str,
                              cr_lines: bool = False):
        """Stream a direct .txt/.md/.csv upload in bounded
        chunks through the bulk verdict (Audit25 data-M2:
        direct streaming had no bulk path, so short lines
        paid a Python call chain each). ``open_text`` is
        called exactly once; the final partial line takes
        the exact per-line check. With ``cr_lines`` (a
        direct file opened newline=""), iteration would
        split lines on \\r as well as \\n, so \\r is
        normalised to \\n chunk-wise first -- an empty
        line from a split \\r\\n pair is inert, and every
        other line is judged exactly as iteration would
        present it. Without it (an in-memory text whose
        iteration splits on \\n only) \\r stays inside
        its line, exactly as before."""
        in_quote = False
        pending_parts: list[str] = []
        with open_text() as handle:
            while True:
                chunk = handle.read(262144)
                if not chunk:
                    break
                if cr_lines and "\r" in chunk:
                    chunk = chunk.replace(
                        "\r\n", "\n").replace("\r", "\n")
                pending_parts.append(chunk)
                if "\n" not in chunk:
                    continue
                joined = "".join(pending_parts)
                cut = joined.rfind("\n") + 1
                complete, rest = joined[:cut], joined[cut:]
                pending_parts = [rest] if rest else []
                verdict, in_quote = \
                    UploadJail._bulk_lines_verdict(
                        complete, formula_kind, in_quote)
                if verdict is not None:
                    return verdict
        pending = "".join(pending_parts)
        if pending:
            if formula_kind == "csv":
                verdict, _state = UploadJail._csv_line_check(
                    pending, in_quote)
                return verdict
            hit, _state = UploadJail._txt_line_check(
                pending, in_quote)
            return "formula" if hit else None
        return None

    @staticmethod
    def _txt_stream_has_formula(open_text,
                               cr_lines=False) -> bool:
        """Audit6 L3: spreadsheet formula cells in a .txt upload,
        without refusing ordinary prose: ``=``/``@``/``|`` cells
        under any delimiter, plus the full predicate (incl.
        non-numeric ``+``/``-``) for tab-delimited (TSV paste)
        cells. Audit26 data-L1 + Audit28 data-L1: a
        formula-shaped ``+``/``-`` cell (+2+2, DDE) is refused
        too, in the first cell and after a comma/semicolon/
        pipe, judged by shape rather than the full predicate
        so a bullet list ("- item"), "-5 degrees" or a phone
        number in notes stays allowed in every cell position
        -- deliberately narrower than .csv, which refuses
        those prose shapes outright. Single bounded pass
        (Audit25 data-M2: chunked bulk verdict, not a call
        per short line; Audit28 data-L2: arithmetic
        near-miss prose proves clean in bulk, not by grammar
        parse per line)."""
        try:
            return UploadJail._stream_lines_verdict(
                open_text, "txt", cr_lines=cr_lines) is not None
        except UnicodeDecodeError:
            return True

    @staticmethod
    def _txt_line_check(line: str, in_quote: bool,
                        _effective: bool = False,
                        _candidate_known: bool = False):
        """One text line -> (has_formula, still_in_quote). Shared
        by direct .txt/.md validation and inner-zip text-shaped
        entries (Audit9 data-L3). ``_effective`` as in
        _csv_line_check (Audit26 data-M2)."""
        if _candidate_known:
            # A bulk candidate on this exact line, outside
            # a quoted cell (or on its effective form), is
            # a line verdict: bulk prefix/grammar classes
            # are subsets of the line classes, and the tab
            # refinement implies cell_is_formula.
            return True, in_quote
        # Audit29 data-L1: a long line is judged by its
        # formula leads alone (see _txt_lead_candidate),
        # not by delimiter-anchored regex scans over
        # every cell plus a per-cell tab split, repeated
        # on the effective line. Suppression is still
        # owed exactly when a raw candidate exists on a
        # quoted/entering line; the effective line is
        # then lead-judged the same way. Dense gate hits
        # fall through to the exact old path below.
        if len(line) > 4096:
            if _effective:
                if not any(c in line for c in "=@|+-"):
                    return False, UploadJail \
                        ._quote_transition(
                            line, in_quote,
                            segment_may_be_formula=False)
                hit = UploadJail._txt_lead_exists(
                    line, False)
                if hit is not None:
                    return hit, in_quote
            elif not in_quote and '"' not in line:
                hit = UploadJail._txt_lead_exists(
                    line, False)
                if hit is not None:
                    return hit, False
            else:
                if not in_quote:
                    verdict = UploadJail \
                        ._txt_long_quoted_verdict(line)
                    if verdict is not None:
                        return verdict, False if verdict \
                            else UploadJail \
                            ._quote_transition(line, False)
                raw_hit = UploadJail._txt_lead_exists(
                    line, False)
                if raw_hit is False:
                    return False, UploadJail \
                        ._quote_transition(line, in_quote)
                if raw_hit:
                    effective, state = UploadJail \
                        ._suppress_safe_quoted(
                            line, in_quote)
                    hit = UploadJail._txt_lead_exists(
                        effective, False)
                    if hit is not None:
                        return hit, state
        # Audit21 data-M1: same raw-line gate as _csv_line_check.
        # Suppression replaces safe quoted spans with x, which
        # blocks rather than creates a formula-regex match and
        # cannot head a tab cell as a formula (a merged cell
        # starts with the raw cell's first character or with
        # x), so a line whose raw formula regex finds nothing
        # and whose raw tab cells are all non-formulas is clean
        # without suppression. That is the tag-dense .txt shape:
        # one multi-megabyte line of <img srcset=...> tags paid
        # a full suppressor walk over every quote before the
        # regex ever ran. Only the quote transition is owed.
        if (UploadJail._FORMULA_CHARS.isdisjoint(line)
                if len(line) <= 1024
                else not any(c in line for c in "=@|+-")):
            return False, UploadJail._quote_transition(
                line, in_quote, segment_may_be_formula=False)
        raw_formula = _effective or (
            not (UploadJail._TXT_FORMULA_CHARS.isdisjoint(line)
                 if len(line) <= 1024
                 else not any(c in line for c in "=@|"))
            and UploadJail._TXT_FORMULA_RE.search(line))
        raw_tab_formula = False
        if not _effective and "\t" in line \
                and ("+" in line or "-" in line):
            raw_tab_formula = any(
                cell.strip() and cell_is_formula(cell)
                for cell in line.rstrip("\r\n").split("\t"))
        # Audit26 data-L1 + Audit28 data-L1: formula-shaped
        # +/- cell, first or after ,;|, tab or no tab. Same
        # raw-line argument: suppression can only block this
        # match (a suppressed span or an entering quoted
        # cell becomes an x, which neither heads a cell as
        # +/- nor joins one), never create one. Audit28
        # data-L2: a long arithmetic near-miss line (the
        # final-partial-line twin of the dense bulk shape)
        # strips its provably-clean segment before the
        # grammar search instead of parsing the whole chain
        # to fail the terminator; short lines keep the
        # direct search, whose cost is already trivial.
        raw_cell_formula = False
        if not raw_formula and not raw_tab_formula \
                and ("+" in line or "-" in line):
            raw_cell_formula = bool(
                UploadJail._TXT_CELL_FORMULA_RE.search(
                    UploadJail._strip_txt_near_miss(line)
                    if len(line) > 1024 else line))
        if not raw_formula and not raw_tab_formula \
                and not raw_cell_formula:
            return False, UploadJail._quote_transition(
                line, in_quote)
        effective = line
        if not _effective and (in_quote or '"' in line):
            effective, in_quote = UploadJail._suppress_safe_quoted(
                line, in_quote)
        # Audit13 data-L9: memchr gates -- a long junk/prose line
        # with no formula character never reaches the regex, whose
        # start-position scan over megabytes was the cost.
        if any(c in effective for c in "=@|") and \
                UploadJail._TXT_FORMULA_RE.search(effective):
            return True, in_quote
        if "\t" in effective and ("+" in effective
                                   or "-" in effective):
            for cell in effective.rstrip("\r\n").split("\t"):
                # Audit13 data-L9: a tab-run line splits into a
                # cell per tab; empty/whitespace cells are never
                # formulas, skip the predicate call for them.
                if cell.strip() and cell_is_formula(cell):
                    return True, in_quote
        # Audit26 data-L1 + Audit28 data-L1/L2: cell shape
        # on the effective line (a suppressed/entering span
        # becomes x, so quoted prose and multi-line quoted
        # cells stay clean exactly as the raw gate promised;
        # a long near-miss segment strips before the search,
        # as in the raw gate above).
        if ("+" in effective or "-" in effective) and \
                UploadJail._TXT_CELL_FORMULA_RE.search(
                    UploadJail._strip_txt_near_miss(effective)
                    if len(effective) > 1024 else effective):
            return True, in_quote
        return False, in_quote

    def _validate_txt_formula(self, path: Path) -> None:
        if self._txt_stream_has_formula(
                lambda: open(path, "r", encoding="utf-8-sig",
                             newline=""), cr_lines=True):
            raise ValidationError(
                "text file contains a spreadsheet formula cell "
                "(=, +, -, @, |); formula injection is not allowed")

    @staticmethod
    def _pdf_stream_has_active(handle) -> bool:
        """Audit6 L3: scan (bounded chunks, overlap tail) for PDF
        JavaScript/launch/embedded-file dictionary keys.
        Audit13 data-L1: the OpenAction action graph accumulates
        across chunks, so a catalog reference and its URI object
        in different chunks still meet."""
        tail = b""
        graph = _PdfActionGraph()
        # Audit35 data-L1/L3: Flate streams are
        # bounded-decompressed beside the window scan,
        # and the last window is re-judged at EOF so a
        # truncated box array cannot defer forever.
        flate = _PdfFlateJudge()
        last_window = b""
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                return flate.finish() or (
                    bool(last_window)
                    and _pdf_geometry_too_large(
                        last_window, final=True))
            if flate.feed(chunk):
                return True
            window = tail + chunk
            last_window = window
            if _pdf_window_has_active(window, graph):
                return True
            tail = window[-_PDF_SCAN_TAIL:]

    @staticmethod
    def _ooxml_active_entry(name: str) -> bool:
        folded = name.casefold()
        # Audit11 data-L3: xl/connections.xml (external DB/file
        # connections) by exact part name, wherever it sits.
        if folded.rsplit("/", 1)[-1] == "connections.xml":
            return True
        return any(fragment in folded
                   for fragment in _OOXML_ACTIVE_FRAGMENTS)

    @staticmethod
    def _iter_rel_tags(text: str):
        """Bounded, quote-aware Relationship-tag walk
        (Audit9 data-M4); see _ooxml_rel_tags."""
        yield from _ooxml_rel_tags(text)

    @staticmethod
    def _decode_rels_bytes(raw: bytes) -> Optional[str]:
        """Decode a part honouring its XML encoding
        (Audit10 data-M3 / Audit12 data-M1); see
        _decode_ooxml_bytes. None = undecodable, refuse."""
        return _decode_ooxml_bytes(raw)

    @classmethod
    def _ooxml_rels_refuse(cls, read_entry) -> bool:
        """True when a relationships part declares an active
        relationship type or a non-hyperlink external
        relationship (attached template, OLE, external
        link...). ``read_entry()`` returns the part bytes
        (already capped)."""
        try:
            text = cls._decode_rels_bytes(read_entry())
        except (OSError, RuntimeError, zipfile.BadZipFile):
            return True  # unreadable rels: refuse, do not guess
        if text is None:
            return True  # undecodable rels: refuse, do not guess
        return _ooxml_text_rels_refuse(text)

    def _validate_ooxml_parts(self, archive, entries,
                              xml_budget=None) -> None:
        """Audit6 L3: refuse OLE/ActiveX/externalLinks entries
        and external relationships in a direct .docx/.xlsx
        (the old check refused only vbaProject macros).

        Audit11 data-L3: also refuse external-data parts
        (connections/queryTables/pivotCache/macrosheets) and
        scan sheet/document XML bodies for DDE formulas and
        remote field instructions.

        Audit15 data-M1: none of that is name-gated any more.
        A part is resolved by its declared content types in
        [Content_Types].xml (Default + every Override) and by
        the relationship types targeting it, as an OPC parser
        resolves it: an active declared/relationship type
        refuses under any name; a part any signal calls XML
        (name, declared type, relationship type, missing
        declaration with XML-shaped bytes, or sniffed XML)
        gets the full active-element + external/active
        relationship scan; every other part gets the binary
        active-marker scan. ``xml_budget`` is a one-element
        list of remaining scanned bytes shared across inner
        documents in one top-level upload; every part read
        here charges it before decompression, binary media
        included, and past the cap the document is refused,
        never scan-skipped. A fresh budget is used when the
        caller does not supply one."""
        if xml_budget is None:
            xml_budget = [_MAX_OOXML_XML_TOTAL_BYTES]
        parts = [entry for entry in entries
                 if not entry.is_dir()]
        for entry in parts:
            if self._ooxml_active_entry(entry.filename):
                raise UnsafeArchiveError(
                    "document contains embedded objects or "
                    f"external links: {entry.filename!r}")
        raws: dict[int, bytes] = {}
        texts: dict[int, Optional[str]] = {}

        def read_part(index: int, entry) -> bytes:
            if index not in raws:
                # Charge before decompressing; past the cap
                # the document is refused, never scan-skipped.
                xml_budget[0] -= entry.file_size
                if xml_budget[0] < 0:
                    raise UnsafeArchiveError(
                        "too much document XML to validate "
                        "safely; split the document")
                try:
                    raws[index] = _read_entry_bounded(archive, entry)
                except (OSError, RuntimeError,
                        zipfile.BadZipFile):
                    raise UnsafeArchiveError(
                        "unreadable document part: "
                        f"{entry.filename!r}") from None
            return raws[index]

        def part_text(index: int, entry) -> Optional[str]:
            if index not in texts:
                texts[index] = _decode_ooxml_bytes(
                    read_part(index, entry))
            return texts[index]

        # Declared content types, from every root
        # [Content_Types].xml spelling present (duplicates
        # union, fail-closed). A content-types part that
        # cannot be decoded/parsed refuses: guessing its
        # declarations is how a renamed part hid.
        defaults: dict[str, list[str]] = {}
        overrides: dict[str, list[str]] = {}
        for index, entry in enumerate(parts):
            if _ooxml_part_key(entry.filename) \
                    != "[content_types].xml":
                continue
            text = part_text(index, entry)
            parsed = (_ooxml_parse_content_types(text)
                      if text is not None else None)
            if parsed is None:
                raise UnsafeArchiveError(
                    "unreadable document content types: "
                    f"{entry.filename!r}")
            for extension, types in parsed[0].items():
                defaults.setdefault(extension, []) \
                    .extend(types)
            for part_key, types in parsed[1].items():
                overrides.setdefault(part_key, []) \
                    .extend(types)
        declared = [
            _ooxml_declared_types(entry.filename, defaults,
                                  overrides)
            for entry in parts]
        for entry, types in zip(parts, declared):
            if any(_ooxml_content_type_active(content_type)
                   for content_type in types):
                raise UnsafeArchiveError(
                    "document contains embedded objects or "
                    "external links (active part type): "
                    f"{entry.filename!r}")
            # Audit38 data-L4 (above): refused part-name
            # segments, and generic .bin parts.
            part_basename = entry.filename.casefold() \
                .rsplit("/", 1)[-1]
            segments = part_basename.split(".")[1:]
            if any(segment in _OOXML_REFUSED_PART_SEGMENTS
                   for segment in segments):
                raise UnsafeArchiveError(
                    "document contains embedded objects or "
                    "external links (active part type): "
                    f"{entry.filename!r}")
            if "bin" in segments and not (
                    part_basename.startswith(
                        "printersettings")
                    or any("printersetting"
                           in content_type.casefold()
                           for content_type in types)):
                raise UnsafeArchiveError(
                    "document contains embedded objects or "
                    "external links (active part type): "
                    f"{entry.filename!r}")
        # Read every part once, charged to the budget; the
        # cache is therefore bounded by the budget itself.
        for index, entry in enumerate(parts):
            read_part(index, entry)
        # Relationship types by target part, parsed from any
        # part carrying Relationship tags -- a renamed
        # relationships part, or relationships smuggled into
        # a document part, still mark their targets. The
        # keyword gate keeps ordinary media out of the decode.
        rel_types: dict[str, list[str]] = {}
        for index, entry in enumerate(parts):
            raw = raws[index]
            # Audit26 data-M1: lower once -- the old gate
            # re-lowered the whole part up to three times.
            lowered_raw = raw.lower()
            if b"relationship" not in lowered_raw and not any(
                    "relationship".encode(encoding)
                    in lowered_raw
                    for encoding in ("utf-16-le", "utf-16-be")):
                continue
            text = part_text(index, entry)
            if text is None:
                continue  # scan phase refuses if XML-signalled
            rels = _ooxml_parse_rels(text)
            if rels is None:
                continue  # scan phase refuses the unclosed tag
            for rel_type, target, target_mode in rels:
                if target_mode.casefold() == "external":
                    continue
                for key in _ooxml_rel_target_keys(
                        entry.filename, target):
                    rel_types.setdefault(key, []) \
                        .append(rel_type)
        rels_total = 0
        for index, entry in enumerate(parts):
            types = declared[index]
            targeting = rel_types.get(
                _ooxml_part_key(entry.filename), [])
            if any(_ooxml_rel_type_active(rel_type)
                   for rel_type in targeting):
                raise UnsafeArchiveError(
                    "document contains embedded objects or "
                    "external links (active relationship): "
                    f"{entry.filename!r}")
            folded = entry.filename.casefold()
            is_rels = bool(_RELS_ENTRY_RE.search(folded)) \
                or any(_ooxml_content_type_is_rels(
                    content_type) for content_type in types)
            if is_rels:
                if entry.file_size > _MAX_RELS_BYTES:
                    raise UnsafeArchiveError(
                        "document relationship part is too "
                        "large")
                # Audit9 data-M4: cap total rels bytes
                # scanned per archive, not only per part.
                rels_total += entry.file_size
                if rels_total > _MAX_RELS_TOTAL_BYTES:
                    raise UnsafeArchiveError(
                        "too much relationship data in "
                        "document to validate safely")
            if raws[index].startswith(
                    _OOXML_BINARY_ACTIVE_MAGICS):
                raise UnsafeArchiveError(
                    "document contains active content in a "
                    f"binary part: {entry.filename!r}")
            # Audit34 data-L1: embedded-image geometry.
            # A docx/xlsx media part declaring 100000x100000
            # (PNG/GIF) or a 65535x65535 JPEG SOF stored,
            # while the same bytes direct or zip-inner
            # refuse. Judge every part whose bytes sniff
            # as a raster image -- by magic, not by part
            # name/extension -- with the same stream walk
            # (frame geometry, EXIF thumbnail, PNG
            # compressed-ancillary caps included). The raw
            # part is already read and budget-charged.
            media_ext = _sniffed_image_extension(raws[index])
            if media_ext is not None and (
                    _image_stream_too_large(
                        media_ext, io.BytesIO(raws[index]))
                    or _image_dimensions_too_large(
                        media_ext,
                        raws[index][:_IMAGE_HEAD_BYTES])):
                raise UnsafeArchiveError(
                    "document contains an embedded image "
                    "whose dimensions are too large: "
                    f"{entry.filename!r}")
            basename = folded.rsplit("/", 1)[-1]
            xml_signal = (
                _OOXML_XML_PART_RE.search(folded)
                or basename.endswith((".rels", ".vml", ".svg"))
                or any(_ooxml_content_type_is_xml(
                    content_type) for content_type in types)
                or any(_ooxml_rel_type_is_xml(rel_type)
                       for rel_type in targeting)
                or _ooxml_sniffs_xml(raws[index]))
            if xml_signal:
                text = part_text(index, entry)
                if text is None \
                        or _ooxml_xml_has_active(text):
                    raise UnsafeArchiveError(
                        "document contains active content "
                        "(DDE formula, remote field "
                        "instruction, OLE / control / "
                        "external-link / mail-merge / ribbon "
                        "/ add-in / pivot element): "
                        f"{entry.filename!r}")
                if _ooxml_text_rels_refuse(text):
                    raise UnsafeArchiveError(
                        "document contains an external or "
                        "active relationship (attached "
                        "template / OLE / external link): "
                        f"{entry.filename!r}")
            elif _ooxml_binary_has_active(raws[index]):
                raise UnsafeArchiveError(
                    "document contains active content in a "
                    f"binary part: {entry.filename!r}")

    @staticmethod
    def _magic_matches(extension: str, head: bytes) -> bool:
        """Magic-byte check shared by direct and inner-zip files
        (Audit9 data-L3): HTML renamed .png fails here wherever
        it sits."""
        if extension == ".png":
            return head.startswith(b"\x89PNG\r\n\x1a\n")
        if extension in (".jpg", ".jpeg"):
            return head.startswith(b"\xff\xd8\xff")
        if extension == ".gif":
            return head.startswith((b"GIF87a", b"GIF89a"))
        if extension == ".webp":
            return len(head) >= 12 and head[:4] == b"RIFF" \
                and head[8:12] == b"WEBP"
        if extension == ".pdf":
            return head.startswith(b"%PDF-")
        if extension in (".zip", ".docx", ".xlsx"):
            return head.startswith(b"PK\x03\x04")
        return False

    def _validate_inner_image(self, archive, entry,
                              extension: str) -> None:
        """Audit9 data-L3: inner image magic, same as direct."""
        try:
            with _open_entry_bounded(archive, entry) as handle:
                head = handle.read(512)
                # Audit19 data-L5: same whole-stream geometry
                # walk as a direct upload (chunk-buffered since
                # Audit22 data-M1, bounded by the archive caps
                # and the full-size scanned-inner charge); an
                # inner JPEG SOF / GIF frame / WebP frame past
                # the head window is judged, not waved through.
                stream_too_large = _image_stream_too_large(
                    extension, handle)
                if self._magic_matches(extension, head) \
                        and not stream_too_large \
                        and not _image_dimensions_too_large(
                            extension, head):
                    # Audit22 data-M1: on the pass path, drain
                    # the entry through the same bounded
                    # reader, verifying actual size/CRC/stream
                    # end in the pass that already decompressed
                    # the walk prefix. The caller marks the
                    # entry verified instead of decompressing
                    # it a second time in _verify_entry_actual.
                    # A lying entry refuses here, typed, as it
                    # did there; refusal paths above need no
                    # drain because the archive is refused.
                    while handle.read(_CHUNK):
                        pass
        except (RuntimeError, zipfile.BadZipFile, OSError):
            raise UnsafeArchiveError(
                f"unreadable image inside archive: "
                f"{entry.filename!r}") from None
        if not self._magic_matches(extension, head):
            raise UnsafeArchiveError(
                f"file content does not match its {extension} "
                f"extension inside archive: {entry.filename!r}")
        if stream_too_large or _image_dimensions_too_large(
                extension, head):
            raise UnsafeArchiveError(
                f"image dimensions too large inside archive: "
                f"{entry.filename!r}")

    def _validate_inner_pdf(self, archive, entry) -> None:
        """Audit9 data-L3: inner PDF gets the direct checks --
        %PDF- magic, %%EOF tail, no JavaScript/embedded actions --
        in one streaming pass (previously only the active scan
        ran, so HTML-as-.pdf stored)."""
        tail = b""
        overlap = b""
        first = True
        graph = _PdfActionGraph()  # Audit13 data-L1, as direct
        flate = _PdfFlateJudge()  # Audit35 data-L1, as direct
        last_window = b""
        try:
            with _open_entry_bounded(archive, entry) as handle:
                while True:
                    chunk = handle.read(_CHUNK)
                    if not chunk:
                        break
                    if first:
                        if not self._magic_matches(".pdf", chunk):
                            raise UnsafeArchiveError(
                                "file content does not match its "
                                f".pdf extension inside archive: "
                                f"{entry.filename!r}")
                        first = False
                    if flate.feed(chunk):
                        raise UnsafeArchiveError(
                            "active-action PDF inside archive: "
                            f"{entry.filename!r}")
                    window = overlap + chunk
                    last_window = window
                    if _pdf_window_has_active(window, graph):
                        raise UnsafeArchiveError(
                            "active-action PDF inside archive: "
                            f"{entry.filename!r}")
                    overlap = window[-_PDF_SCAN_TAIL:]
                    tail = (tail + chunk)[-2048:]
        except UnsafeArchiveError:
            raise
        except (RuntimeError, zipfile.BadZipFile, OSError):
            raise UnsafeArchiveError(
                f"unreadable PDF inside archive: "
                f"{entry.filename!r}") from None
        if flate.finish() or (last_window
                               and _pdf_geometry_too_large(
                                   last_window, final=True)):
            raise UnsafeArchiveError(
                "active-action PDF inside archive: "
                f"{entry.filename!r}")
        if first or b"%%EOF" not in tail:
            raise UnsafeArchiveError(
                f"truncated PDF inside archive (no %%EOF): "
                f"{entry.filename!r}")

    @staticmethod
    def _bulk_text_verdict(complete: str,
                           formula_kind: str) -> Optional[str]:
        """Audit12 data-M3 bulk twin of the per-line checks
        for a run of complete lines; Audit25 data-M2
        widened it past the old no-quote/no-tab gate to
        every run (see _bulk_lines_verdict). Semantics
        identical to _csv_line_check / _txt_line_check on
        each line, entering outside a quoted cell."""
        if complete and not complete.endswith("\n"):
            complete += "\n"
        verdict, _state = UploadJail._bulk_lines_verdict(
            complete, formula_kind, False)
        return verdict

    def _inner_text_verdict(self, archive, entry,
                            formula_kind: str) -> Optional[str]:
        """Audit9 data-L3: one streaming pass over a text-shaped
        inner entry applying the direct text rules (UTF-8, no
        NUL/control/binary, no shebang, no active HTML/SVG/script
        markers) plus the formula rule for its kind ("csv" or
        "txt"). Returns None when clean, else a verdict string:
        "formula", "too_large", "active", "binary", "control",
        "script" or "not_utf8". Empty entries are clean (a zip
        placeholder is not an empty upload)."""
        decoder = codecs.getincrementaldecoder("utf-8-sig")()
        active_tail = ""
        pending_parts: list[str] = []
        in_quote = False
        first = True

        def check_line(line: str) -> Optional[str]:
            nonlocal in_quote
            if formula_kind == "csv":
                verdict, in_quote = self._csv_line_check(
                    line, in_quote)
                return verdict
            verdict, in_quote = self._txt_line_check(line, in_quote)
            return "formula" if verdict else None

        try:
            with _open_entry_bounded(archive, entry) as handle:
                while True:
                    chunk = handle.read(_CHUNK)
                    if not chunk:
                        break
                    if b"\x00" in chunk:
                        return "binary"
                    try:
                        text = decoder.decode(chunk)
                    except UnicodeDecodeError:
                        return "not_utf8"
                    if first and text:
                        if text.lstrip().startswith("#!"):
                            return "script"
                        first = False
                    if _FORBIDDEN_CONTROL_RE.search(text):
                        return "control"
                    window = (active_tail + text).lower()
                    if _text_has_active(window):
                        return "active"
                    active_tail = window[-_MAX_ACTIVE_TAG_CHARS:]
                    # Audit12 data-M3: split lines in one pass.
                    # The old pending.split("\n", 1) loop copied
                    # the whole remainder of the chunk for every
                    # line -- quadratic on short lines (512 KiB
                    # of "a\n" took 6.78 s inner-zip vs 0.60 s
                    # direct). Fragments accumulate in a list so
                    # a long line spanning chunks is joined once,
                    # not re-copied per chunk either.
                    pending_parts.append(text)
                    if "\n" in text:
                        joined = "".join(pending_parts)
                        cut = joined.rfind("\n") + 1
                        complete, rest = joined[:cut], joined[cut:]
                        pending_parts = [rest] if rest else []
                        # Bulk verdict (Audit12 data-M3,
                        # widened Audit25 data-M2): candidate-
                        # anchored C passes over the complete
                        # lines, exact per-line checks only on
                        # candidate lines, quote state
                        # summarised in bulk. The old gate
                        # (no quote, txt also no tab) let one
                        # tab/quote per short line defeat the
                        # bulk path entirely.
                        verdict, in_quote = \
                            self._bulk_lines_verdict(
                                complete, formula_kind, in_quote)
                        if verdict is not None:
                            return verdict
                try:
                    text = decoder.decode(b"", final=True)
                except UnicodeDecodeError:
                    return "not_utf8"
        except (RuntimeError, zipfile.BadZipFile, OSError):
            raise UnsafeArchiveError(
                f"unreadable text file inside archive: "
                f"{entry.filename!r}") from None
        pending_parts.append(text)
        pending = "".join(pending_parts)
        if pending:
            if first and pending.lstrip().startswith("#!"):
                return "script"
            if _FORBIDDEN_CONTROL_RE.search(pending):
                return "control"
            # Audit23 data-M1: the streaming windows already
            # scanned every chunk with a _MAX_ACTIVE_TAG_CHARS
            # overlap tail, and the decoder flush emits no text
            # on success, so re-scanning the whole pending tail
            # here re-paid the full active scan on a newline-
            # free entry (the "<p>"-dense shape). The one shape
            # a streaming window can miss is a markdown link
            # whose lead/control run is longer than the overlap
            # tail, splitting anchor and scheme across windows;
            # that needs a pending line longer than one whole
            # window, and only the link rule re-runs on it,
            # gated on the same ingredients as the window scan.
            if len(pending) > _CHUNK + _MAX_ACTIVE_TAG_CHARS:
                lowered = pending.lower()
                if (_md_link_possible(lowered)
                        and _md_link_has_active(lowered)) \
                        or ("&" in lowered
                            and _entity_md_link_has_active(
                                lowered)):
                    return "active"
            return check_line(pending)
        return None

    def _check_entry_bound(self, stream, too_many: str,
                           malformed: str) -> int:
        """Audit17 data-M1: refuse over-cap / malformed central
        directories BEFORE ``zipfile.ZipFile`` materialises a
        ZipInfo per entry (its constructor reads the whole
        directory). The bounded walk stops at cap+1; the
        post-construction length checks stay as belt-and-braces.
        """
        try:
            return bounded_zip_entry_count(
                stream, self.max_zip_entries)
        except ZipBoundError as exc:
            raise UnsafeArchiveError(
                too_many if exc.kind == "too_many"
                else malformed) from None

    def _validate_inner_ooxml(self, archive, entry,
                              extension: str = ".docx",
                              xml_budget=None,
                              scanned_budget=None) -> None:
        """Audit6 L3 + Audit9 data-L3: a .docx/.xlsx inside a .zip
        gets the same checks as a direct upload -- PK magic,
        required parts, no macro/active/external parts (bounded
        inner size).

        Audit26 data-M1: ``scanned_budget`` is the caller's
        one-element remaining scanned-inner allowance, already
        charged the inner document's own file size. The
        expanded part total -- the bytes the part scans
        actually chew, which the outer zip's ratio and
        scanned-inner accounting never saw (a 3,958 B outer
        zip presented ~15.2 MiB of inner XML charged as
        ~54 KB) -- is charged against it here, from the
        inner central directory, before any part is
        decompressed or scanned; past the cap the archive
        is refused, never scan-skipped."""
        if entry.file_size > self.max_file_bytes:
            raise UnsafeArchiveError(
                f"document inside archive exceeds size cap: "
                f"{entry.filename!r}")
        try:
            data = _read_entry_bounded(archive, entry)
            if not self._magic_matches(extension, data[:512]):
                raise UnsafeArchiveError(
                    f"file content does not match its {extension} "
                    f"extension inside archive: {entry.filename!r}")
            # Audit17 data-M1: bound the inner part count before
            # ZipFile materialises every inner ZipInfo.
            self._check_entry_bound(
                io.BytesIO(data),
                "document inside archive has too many parts",
                f"unreadable document inside archive: "
                f"{entry.filename!r}")
            with zipfile.ZipFile(io.BytesIO(data)) as inner:
                inner_entries = inner.infolist()
                if len(inner_entries) > self.max_zip_entries:
                    raise UnsafeArchiveError(
                        "document inside archive has too many parts")
                required = (
                    {"[Content_Types].xml", "word/document.xml"}
                    if extension == ".docx"
                    else {"[Content_Types].xml", "xl/workbook.xml"})
                present = {e.filename.casefold()
                           for e in inner_entries}
                if not {n.casefold() for n in required} \
                        .issubset(present):
                    raise UnsafeArchiveError(
                        f"content is not a real {extension} "
                        f"document inside archive: "
                        f"{entry.filename!r}")
                if scanned_budget is not None:
                    parts_total = sum(
                        part.file_size
                        for part in inner_entries
                        if not part.is_dir())
                    scanned_budget[0] -= max(
                        0, parts_total - entry.file_size)
                    if scanned_budget[0] < 0:
                        raise UnsafeArchiveError(
                            "too much content inside archive "
                            "to validate safely; split the "
                            "archive")
                self._validate_ooxml_parts(inner, inner_entries,
                                           xml_budget)
        except UnsafeArchiveError:
            raise
        except (zipfile.BadZipFile, OSError, RuntimeError):
            raise UnsafeArchiveError(
                f"unreadable document inside archive: "
                f"{entry.filename!r}") from None

    def _validate_archive(self, path: Path, extension: str) -> list[zipfile.ZipInfo]:
        """Validate a zip-based upload; return its entries.

        Zip-slip, absolute/backslash paths, symlink and special-file
        entries, duplicate names, entry-count / uncompressed-size /
        compression-ratio caps (zip bombs), and -- for plain .zip --
        dangerous inner extensions are all rejected here, before any
        extraction is possible.
        """
        # Audit17 data-M1: bound the entry count on the raw
        # stream first -- ZipFile's constructor materialises
        # every central-directory record before infolist() could
        # be checked, so an over-cap archive must be refused
        # before it is constructed.
        try:
            with open(path, "rb") as handle:
                self._check_entry_bound(
                    handle, "archive has too many entries",
                    "not a valid zip archive")
        except UnsafeArchiveError:
            raise
        except OSError:
            raise UnsafeArchiveError(
                "not a valid zip archive") from None
        try:
            archive = zipfile.ZipFile(path)
        except zipfile.BadZipFile:
            raise UnsafeArchiveError("not a valid zip archive") from None
        with archive:
            entries = archive.infolist()
            if not entries:
                raise UnsafeArchiveError("empty archive")
            if len(entries) > self.max_zip_entries:
                raise UnsafeArchiveError("archive has too many entries")
            seen: set[str] = set()
            # Audit9 data-L4: file/dir collision detection walks a
            # component trie (O(total name bytes)) instead of
            # materialising every ancestor string per entry
            # (O(depth^2) -- 14.4 s on the Audit9 deep-path shape).
            path_trie = _PathTrie()
            total_uncompressed = 0
            total_compressed = 0
            # Audit7 data-M6 + Audit9 data-M5/L3: bound total inner
            # bytes the content scans must chew through per
            # archive, however many entries carry them. Refuse
            # (never skip the scan) past the cap, charged before
            # the entry is decompressed; split the archive instead.
            scanned_inner_bytes = 0
            max_scanned_inner = 4 * self.max_file_bytes
            # Audit26 data-M1: remaining scanned-inner
            # allowance as a shared one-element budget, so
            # _validate_inner_ooxml can charge the expanded
            # inner part total against the same cap (see
            # there); scanned_inner_bytes is re-synced from
            # it after each inner document.
            scanned_budget = [max_scanned_inner]
            # Audit20 data-H1: entries whose content scan read
            # them to verified EOF (text/PDF/inner OOXML, via
            # _BoundedZipEntryReader) need no second pass; every
            # other entry (unknown binary, directory) is
            # verified actual-vs-declared after the loop, so a
            # lying header never stores. Audit22 data-M1:
            # inner images join the verified set -- their
            # pass path drains the same bounded reader to
            # verified EOF instead of decompressing twice.
            verified_actual: set = set()
            # Audit11 data-L3: one scanned-XML budget for the
            # whole upload, shared by inner documents in a .zip.
            xml_budget = [_MAX_OOXML_XML_TOTAL_BYTES]
            # Audit12 data-M3: the total compression-ratio check
            # used to run only after the whole entry loop, so a
            # 2,270-byte zip carrying two 1 MiB short-line text
            # entries burned 20.2 s of inner scans before the
            # ratio refusal (per-entry ratio is exempt at
            # <= 1 MiB). The totals are known from the central
            # directory up front: refuse before any inner
            # content scan. Same verdict as the post-loop check
            # below (kept as a belt-and-braces re-check).
            pre_uncompressed = sum(e.file_size for e in entries)
            pre_compressed = sum(e.compress_size for e in entries)
            if (pre_uncompressed > 1024 * 1024
                    and pre_compressed > 0
                    and pre_uncompressed / pre_compressed
                    > self.max_zip_ratio):
                raise UnsafeArchiveError(
                    "suspicious compression ratio (zip bomb?)")
            for entry in entries:
                name = entry.filename
                if (
                    not name
                    or "\x00" in name
                    or "\\" in name
                    or name.startswith("/")
                    or re.match(r"^[A-Za-z]:", name)
                    # Audit12 data-L3: bidi/zero-width spoofing in
                    # an entry name (extension spoof in extract
                    # listings); ZWNJ/ZWJ stay allowed. Once per
                    # entry name, not per path part (deep paths).
                    or SPOOFING_CHARS_RE.search(name)
                ):
                    raise UnsafeArchiveError(f"unsafe entry name: {name!r}")
                parts = name.split("/")
                if any(part in ("..", ".") for part in parts if part):
                    raise UnsafeArchiveError(
                        f"path traversal in entry name: {name!r}"
                    )
                # Audit L4: Windows/macOS-hostile entry names. A name
                # that is safe on Linux can still bite when the admin
                # extracts on Windows: reserved device names (CON.txt),
                # trailing dots/spaces (silently stripped -> collision
                # or extension change), ':' alternate-data-stream
                # syntax, and other illegal characters.
                for part in parts:
                    if not part:
                        continue  # trailing slash of a directory entry
                    # Audit13 data-M1: a leading dot is a dotfile
                    # (the OOXML package root "_rels/.rels", a
                    # plain zip's ".gitignore"), not a hostile
                    # name -- the old strip(" .") comparison
                    # refused every real .docx/.xlsx. Leading
                    # space and trailing dot/space (silently
                    # stripped by Windows) still refuse, as do
                    # "." / ".." components above.
                    if (part.startswith(" ")
                            or part.endswith((" ", "."))
                            or any(ch in '<>:"|?*' for ch in part)
                            or any(unicodedata.category(ch) == "Cc"
                                   for ch in part)
                            or part.split(".")[0].lower()
                            in _WINDOWS_RESERVED):
                        raise UnsafeArchiveError(
                            f"unsafe entry name: {name!r}")
                # Duplicates under Unicode normalisation or case folding
                # collide on macOS/Windows filesystems even though the
                # raw names differ.
                folded = unicodedata.normalize("NFC", name).casefold()
                if folded in seen:
                    raise UnsafeArchiveError(f"duplicate entry: {name!r}")
                seen.add(folded)
                # Audit5 data-L3: file/dir prefix collisions ("a" file
                # plus "a/b") and overlong components must refuse HERE
                # as UnsafeArchiveError, not as a raw OSError mid-
                # extract. Component cap is the common 255-byte limit.
                for part in parts:
                    if part and len(part.encode("utf-8")) > 255:
                        raise UnsafeArchiveError(
                            f"entry name too long: {name!r}")
                if not path_trie.add(folded.split("/"),
                                     entry.is_dir()):
                    raise UnsafeArchiveError(
                        f"entry collides with another entry: {name!r}")
                mode = entry.external_attr >> 16
                if mode:
                    file_type = stat.S_IFMT(mode)
                    if file_type and not (
                        stat.S_ISREG(mode) or stat.S_ISDIR(mode)
                    ):
                        raise UnsafeArchiveError(
                            f"non-regular entry (symlink/device): {name!r}"
                        )
                if entry.flag_bits & 0x1:
                    raise UnsafeArchiveError("encrypted entries not allowed")
                # Audit7 data L2: refuse archives we can never
                # extract -- unsupported compression method or a
                # total path too long for the filesystem -- at
                # upload, not as a raw NotImplementedError/500 at
                # extract time.
                if entry.compress_type not in (
                        zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
                        zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
                    raise UnsafeArchiveError(
                        f"unsupported compression method in archive: "
                        f"{name!r}")
                if len(name.encode("utf-8")) > 1024:
                    raise UnsafeArchiveError(
                        f"entry path too long: {name!r}")
                total_uncompressed += entry.file_size
                total_compressed += entry.compress_size
                if entry.file_size > self.max_zip_uncompressed_bytes:
                    raise UnsafeArchiveError("entry exceeds size cap")
                # Audit9 data-M5: the running total is monotonic,
                # so refuse as soon as it crosses the cap --
                # before this entry's inner content scan, not
                # after the whole loop has decompressed it all.
                if total_uncompressed > \
                        self.max_zip_uncompressed_bytes:
                    raise UnsafeArchiveError(
                        "archive uncompressed size exceeds cap")
                if (
                    entry.file_size > 1024 * 1024
                    and entry.compress_size > 0
                    and entry.file_size / entry.compress_size
                    > self.max_zip_ratio
                ):
                    raise UnsafeArchiveError(
                        "suspicious compression ratio (zip bomb?)"
                    )
                if extension == ".zip" and not entry.is_dir():
                    basename = name.rsplit("/", 1)[-1]
                    inner_ext = "." + basename.rpartition(".")[2] \
                        .lower() if "." in basename else ""
                    # Audit21 data-L4: judge EVERY dotted suffix,
                    # not only the last -- a double-extension /
                    # versioned shape (x.so.1, x.php.123,
                    # x.html.bak) carries the dangerous type one
                    # suffix in, and a downstream extractor or
                    # rename can surface it. Ordinary dotted
                    # names whose suffixes are all benign
                    # (notes.v2.txt, data.backup.csv) stay
                    # allowed; archive.tar.gz was already refused
                    # on its last suffix and still is.
                    if _is_dangerous_inner_name(name.lower()) \
                            or any(
                                "." + segment in
                                _DANGEROUS_INNER_EXTENSIONS
                                for segment in
                                basename.lower().split(".")[1:]):
                        raise UnsafeArchiveError(
                            f"dangerous file inside archive: {name!r}"
                        )
                    # Audit16 data-L1: a stemless dotfile
                    # (.README/.notes/dir/.hidden) derived a
                    # pseudo-extension matching no scan set, so
                    # its payload stored unscanned while the
                    # extensionless spelling was refused. A
                    # leading dot drops the stem, not the
                    # payload: judge it extensionless (text
                    # scan), like README. A binary dotfile
                    # (.DS_Store) refuses fail-closed, as an
                    # extensionless binary already did.
                    if basename.startswith(".") \
                            and basename.count(".") == 1:
                        inner_ext = ""
                    # Audit9 data-L3: inner entries get the same
                    # content validation as direct uploads, by
                    # extension -- image/PDF/OOXML magic, PDF EOF
                    # + active scan, text + formula rules for
                    # text-shaped and extensionless entries. Every
                    # scanned entry charges the scanned-inner cap
                    # BEFORE it is decompressed, so the total
                    # validation work per archive is bounded
                    # however the entries are shaped; past the cap
                    # the archive is refused, never scan-skipped.
                    if inner_ext in _IMAGE_EXTENSIONS:
                        # Audit22 data-M1: the Audit19 geometry
                        # walk reads the whole inner image, so
                        # charge its full size like text/PDF/
                        # OOXML -- the old 512-byte head charge
                        # let ~90 segment-dense inner JPEGs
                        # under the per-entry ratio exemption
                        # burn ~170 s extrapolated at the caps.
                        scanned_inner_bytes += entry.file_size
                        scanned_budget[0] -= entry.file_size
                        if scanned_inner_bytes > max_scanned_inner:
                            raise UnsafeArchiveError(
                                "too much content inside archive to "
                                "validate safely; split the archive")
                        self._validate_inner_image(
                            archive, entry, inner_ext)
                        # Pass path drained to verified EOF
                        # (Audit22 data-M1, see above).
                        verified_actual.add(id(entry))
                    elif inner_ext in (".docx", ".xlsx", ".pdf") \
                            or inner_ext in \
                            _TEXT_SHAPED_INNER_EXTENSIONS \
                            or inner_ext == "":
                        scanned_inner_bytes += entry.file_size
                        scanned_budget[0] -= entry.file_size
                        if scanned_inner_bytes > max_scanned_inner:
                            raise UnsafeArchiveError(
                                "too much content inside archive to "
                                "validate safely; split the archive")
                        if entry.file_size > self.max_file_bytes:
                            raise UnsafeArchiveError(
                                f"file inside archive exceeds size "
                                f"cap: {name!r}")
                        if inner_ext in (".docx", ".xlsx"):
                            # Audit6 L3: macro/active document
                            # inside a zip = same refusal as
                            # direct upload.
                            self._validate_inner_ooxml(
                                archive, entry, inner_ext,
                                xml_budget, scanned_budget)
                            scanned_inner_bytes = \
                                max_scanned_inner \
                                - scanned_budget[0]
                            verified_actual.add(id(entry))
                        elif inner_ext == ".pdf":
                            self._validate_inner_pdf(archive, entry)
                            verified_actual.add(id(entry))
                        else:
                            verdict = self._inner_text_verdict(
                                archive, entry,
                                "csv" if inner_ext in (".csv", ".tsv")
                                else "txt")
                            if verdict == "formula":
                                raise UnsafeArchiveError(
                                    "spreadsheet formula in text "
                                    f"file inside archive: {name!r}")
                            if verdict == "too_large":
                                raise UnsafeArchiveError(
                                    "CSV inside archive contains a "
                                    "cell that is too long for "
                                    f"import: {name!r}")
                            if verdict is not None:
                                raise UnsafeArchiveError(
                                    "active or binary content in "
                                    "text file inside archive: "
                                    f"{name!r}")
                            verified_actual.add(id(entry))
            if total_uncompressed > self.max_zip_uncompressed_bytes:
                raise UnsafeArchiveError(
                    "archive uncompressed size exceeds cap"
                )
            if (
                total_uncompressed > 1024 * 1024
                and total_compressed > 0
                and total_uncompressed / total_compressed
                > self.max_zip_ratio
            ):
                raise UnsafeArchiveError(
                    "suspicious compression ratio (zip bomb?)"
                )
            # Audit20 data-H1: verify actual expansion of every
            # entry the scans did not already read to EOF. The
            # work is bounded by the declared-total cap above
            # (the reader refuses one byte past declared), and
            # direct OOXML parts are exempt here only because
            # _validate_ooxml_parts below reads every part
            # through the same bounded reader.
            for entry in entries:
                if id(entry) in verified_actual:
                    continue
                if extension in (".docx", ".xlsx") \
                        and not entry.is_dir():
                    continue
                _verify_entry_actual(archive, entry)
            if extension in (".docx", ".xlsx"):
                required = (
                    {"[Content_Types].xml", "word/document.xml"}
                    if extension == ".docx"
                    else {"[Content_Types].xml", "xl/workbook.xml"}
                )
                if not {n.casefold() for n in required}.issubset(seen):
                    raise UnsafeArchiveError(
                        f"content is not a real {extension} document"
                    )
                if any("vbaproject" in n.lower() for n in seen):
                    raise UnsafeArchiveError(
                        "macro-bearing documents are not allowed"
                    )
                # Audit6 L3: OLE embeddings, ActiveX, externalLinks
                # and external relationships (attachedTemplate...)
                # are active content too, not only macros.
                self._validate_ooxml_parts(archive, entries,
                                           xml_budget)
            return entries

    # -- public API -----------------------------------------------------

    def store(
        self,
        owner_id: str,
        original_name: str,
        data: Union[bytes, bytearray, BinaryIO],
        *,
        expected_size: Optional[int] = None,
        commit_guard=None,
    ) -> FileRecord:
        """Validate and store one upload; return its record.

        ``data`` may be bytes or a binary stream. Streams are copied to
        disk in chunks under a hard cap, never buffered whole in RAM.

        M2: the global lock is held only briefly for quota reservation
        and final metadata commit. Streaming, hashing and content
        validation run outside the lock, so a slow upload blocks
        neither other uploads nor get/list/delete. Quota stays exact
        under races because the in-flight upload holds a reservation
        (known size up front for bytes; grown chunk by chunk for
        streams) charged against the owner's quota from the start.

        Audit17 auth M1: ``commit_guard`` (optional zero-arg callable
        returning a context manager) is entered immediately before
        the commit section and held across it. The HTTP layer passes
        a guard that revalidates the acting session under the app
        write lock, so a file streamed by a session evicted
        mid-upload is refused at commit and never becomes a stored
        file (the temp file is cleaned up like any failed store).
        A guard that raises aborts the store with that error.
        """
        if commit_guard is not None and not callable(commit_guard):
            raise ValidationError("commit_guard must be callable")
        owner_id = _validate_owner(owner_id)
        display_name, extension = _sanitise_display_name(original_name)
        content_type = ALLOWED_EXTENSIONS[extension][0]
        deadline = time.monotonic() + self.quota_wait_seconds

        known_size: Optional[int] = None
        if expected_size is not None:
            # Caller knows the size up front (HTTP Content-Length):
            # reserve it all at once so quota refusal happens BEFORE
            # the body is streamed, and verify the stream delivers
            # exactly that many bytes.
            if not isinstance(expected_size, int) \
                    or isinstance(expected_size, bool) \
                    or expected_size < 0:
                raise ValidationError("expected_size must be >= 0")
            known_size = expected_size
        if isinstance(data, (bytes, bytearray)):
            if known_size is not None and known_size != len(data):
                raise ValidationError("upload size changed while storing")
            known_size = len(data)
        if known_size is not None:
            if known_size == 0:
                raise ValidationError("empty files are not allowed")
            if known_size > self.max_file_bytes:
                raise QuotaExceededError("file exceeds per-file quota")

        # Opportunistic TTL sweep (M3): expired extracts free quota
        # before this upload is judged. Best effort; never blocks the
        # upload on a cleanup failure.
        self._sweep_expired_extracts(best_effort=True)

        reservation = self._acquire_reservation(
            owner_id, "upload",
            needed_bytes=known_size or 0,
            needed_file_slots=1,
            needed_extract_slots=0,
            deadline=deadline,
        )
        tmp_path: Optional[Path] = None
        try:
            # --- streaming + validation: NO lock held (M2) ---
            while True:
                file_id = secrets.token_hex(16)
                tmp_path = self._tmp_dir / (file_id + ".tmp")
                try:
                    fd = os.open(
                        tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                    break
                except FileExistsError:
                    continue
            digest = hashlib.sha256()
            size = 0
            with os.fdopen(fd, "wb") as out:
                chunks: Iterable[bytes]
                if isinstance(data, (bytes, bytearray)):
                    view = memoryview(data)
                    chunks = (
                        view[i:i + _CHUNK]
                        for i in range(0, len(view), _CHUNK)
                    )
                else:
                    def _stream() -> Iterable[bytes]:
                        while True:
                            chunk = data.read(_CHUNK)
                            if not chunk:
                                return
                            yield chunk
                    chunks = _stream()
                for chunk in chunks:
                    if not isinstance(chunk, (bytes, bytearray,
                                              memoryview)):
                        raise ValidationError(
                            "upload stream must yield bytes"
                        )
                    size += len(chunk)
                    if known_size is not None and size > known_size:
                        # Audit2 Low 19: under-declared expected_size
                        # must not write past the reservation.
                        raise ValidationError(
                            "upload size changed while storing")
                    if size > self.max_file_bytes:
                        raise QuotaExceededError(
                            "file exceeds per-file quota"
                        )
                    if known_size is None:
                        # Charge this chunk to the reservation before
                        # writing it (brief lock; see _grow_reservation
                        # for the race/yield rules). Temp-disk use is
                        # therefore bounded by the owner's quota.
                        self._grow_reservation(
                            reservation, len(chunk), deadline
                        )
                    digest.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if size == 0:
                raise ValidationError("empty files are not allowed")
            if known_size is not None and size != known_size:
                raise ValidationError("upload size changed while storing")

            self._validate_content(tmp_path, extension)

            record = FileRecord(
                id=file_id,
                owner_id=owner_id,
                original_name=display_name,
                extension=extension,
                content_type=content_type,
                size=size,
                sha256=digest.hexdigest(),
                created_at=datetime.now(timezone.utc).isoformat(),
            )

            # --- commit: brief lock for metadata/quota only (M2) ---
            # The reservation already charges exactly `size` bytes and
            # one file slot, so converting it to a DB row cannot
            # over-admit; re-check anyway as defence in depth.
            # Audit17 auth M1: the caller's commit guard (session
            # revalidation under the app write lock) wraps this whole
            # section; it is entered BEFORE the storage lock, keeping
            # the app-wide write-lock -> storage-lock order.
            _guard = (commit_guard() if commit_guard is not None
                      else contextlib.nullcontext())
            with _guard, self._lock:
                if self._closed:
                    raise StorageError("storage is closed")
                violation = self._quota_violation_locked(
                    owner_id, "upload", 0, 0, 0,
                    include_reservations=True,
                )
                if violation is not None:  # pragma: no cover - invariant
                    raise QuotaExceededError(violation)
                final_path = self._stored_path(file_id, extension)
                final_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(final_path.parent, 0o700)
                except OSError:
                    pass
                os.replace(tmp_path, final_path)
                tmp_path = None  # moved; nothing left to clean up
                try:
                    os.chmod(final_path, 0o600)
                    # Audit9 data-L5: the orphan-reconciliation
                    # grace runs from the commit window, not from
                    # when a slow upload started staging.
                    os.utime(final_path, None)
                except OSError:
                    pass
                try:
                    self._db.execute(
                        "INSERT INTO files (id, owner_id, original_name, "
                        "extension, content_type, size, sha256, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            record.id, record.owner_id,
                            record.original_name, record.extension,
                            record.content_type, record.size,
                            record.sha256, record.created_at,
                        ),
                    )
                    self._db.commit()
                except BaseException:
                    self._db.rollback()
                    final_path.unlink(missing_ok=True)
                    raise
                # Reservation becomes the committed row: release it in
                # the same critical section so quota is never double-
                # counted or momentarily uncharged.
                self._release_reservation_locked(reservation)
            return record
        except BaseException:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            self._release_reservation(reservation)
            raise

    def get(self, owner_id: str, file_id: str) -> FileRecord:
        owner_id = _validate_owner(owner_id)
        file_id = _validate_file_id(file_id)
        with self._lock:
            return self._fetch_locked(owner_id, file_id)

    def list_files(
        self, owner_id: str, *, limit: int = 100, offset: int = 0
    ) -> list[FileRecord]:
        owner_id = _validate_owner(owner_id)
        if isinstance(limit, bool) or isinstance(offset, bool):
            raise ValidationError("limit/offset must be integers")
        try:
            limit = int(limit)
            offset = int(offset)
        except (TypeError, ValueError, OverflowError):
            raise ValidationError(
                "limit/offset must be integers") from None
        limit = max(1, min(limit, 500))
        # Audit6 L1: clamp offset -- 10**30 raised OverflowError at
        # SQLite bind (500 shape) via HTTP ?offset=.
        offset = max(0, min(offset, 1_000_000))
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM files WHERE owner_id = ? "
                "ORDER BY created_at, id LIMIT ? OFFSET ?",
                (owner_id, limit, offset),
            ).fetchall()
        return [
            FileRecord(
                id=row["id"], owner_id=row["owner_id"],
                original_name=row["original_name"],
                extension=row["extension"],
                content_type=row["content_type"], size=int(row["size"]),
                sha256=row["sha256"], created_at=row["created_at"],
            )
            for row in rows
        ]

    def usage(self, owner_id: str) -> tuple[int, int]:
        """Return (file_count, total_bytes) for an owner.

        ``total_bytes`` charges live extracts as well as files (M3):
        it is the byte total counted against ``max_owner_bytes``.
        In-flight reservations are not included; see
        ``extract_usage()`` for the extract breakdown.
        """
        owner_id = _validate_owner(owner_id)
        with self._lock:
            return self._owner_usage_locked(owner_id)

    def extract_usage(self, owner_id: str) -> tuple[int, int, int]:
        """Return (live_extracts, extract_bytes, extracted_files)."""
        owner_id = _validate_owner(owner_id)
        with self._lock:
            _f, _fb, extracts, extract_bytes, extracted_files = \
                self._committed_usage_locked(owner_id)
            return extracts, extract_bytes, extracted_files

    def read_bytes(self, owner_id: str, file_id: str) -> bytes:
        """Whole file in RAM; small-file convenience for tests/tools.

        The HTTP layer must use open_stream() instead (Task 53).
        """
        record, handle = self.open_stream(owner_id, file_id)
        with handle:
            return handle.read()

    def open_stream(self, owner_id: str, file_id: str):
        """Return (record, binary file object) for a jailed file.

        Caller owns and must close the handle. Ownership and jail
        checks are identical to read_bytes/serving_info; the file is
        never buffered whole in memory.
        """
        record = self.get(owner_id, file_id)
        path = self._checked_path(record.id, record.extension)
        if not path.is_file():
            raise NotFoundError("file not found")
        return record, open(path, "rb")

    def serving_info(self, owner_id: str, file_id: str) -> ServingInfo:
        """Path + safe headers for the HTTP layer to serve one file."""
        record = self.get(owner_id, file_id)
        path = self._checked_path(record.id, record.extension)
        if not path.is_file():
            raise NotFoundError("file not found")
        # Audit16 data-L7: serving headers derive from the
        # allowlist + the actual file, never verbatim from a
        # possibly poisoned/restored metadata row (a row
        # claiming text/html, a negative size, or CRLF in the
        # name/type emitted all three as headers). An
        # extension outside the allowlist fails closed.
        allowed = ALLOWED_EXTENSIONS.get(record.extension)
        if allowed is None:
            raise NotFoundError("file not found")
        content_type, inline = allowed
        disposition = "inline" if inline else "attachment"
        # Audit12 data-L3: never emit bidi/zero-width spoofing
        # characters in a download filename, including names
        # stored before the upload-side strip existed.
        # Audit16 data-L7: Cc controls (CR/LF included) never
        # reach the Content-Disposition header either.
        display_name = "".join(
            ch for ch in SPOOFING_CHARS_RE.sub(
                "", record.original_name)
            if unicodedata.category(ch) != "Cc"
        ) or ("file" + record.extension)
        ascii_name = (
            display_name.encode("ascii", "ignore")
            .decode("ascii")
            .replace('"', "_")
            .replace("\\", "_")
            .replace(";", "_")
            .strip()
        ) or ("file" + record.extension)
        try:
            actual_size = path.stat().st_size
        except OSError:
            raise NotFoundError("file not found") from None
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(actual_size),
            "Content-Disposition": (
                f'{disposition}; filename="{ascii_name}"; '
                f"filename*=UTF-8''{quote(display_name)}"
            ),
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "sandbox",
            "Cache-Control": "private, no-store",
        }
        return ServingInfo(record=record, path=path, headers=headers)

    def delete(self, owner_id: str, file_id: str) -> None:
        """Delete an owner's file and any extracts made from it (M3).

        Cascading to extracts means deleting a .zip does not leave an
        uncharged (or charged-but-forgotten) extracted copy behind.
        Freed quota wakes operations queued behind reservations.
        """
        owner_id = _validate_owner(owner_id)
        file_id = _validate_file_id(file_id)
        with self._lock:
            record = self._fetch_locked(owner_id, file_id)
            path = self._stored_path(record.id, record.extension)
            if path.is_symlink():
                # Remove the link itself, never follow it.
                unlink_path: Optional[Path] = path
            else:
                unlink_path = self._checked_path(
                    record.id, record.extension
                )
            extract_rows = self._db.execute(
                "SELECT * FROM extracts WHERE owner_id = ? AND file_id = ?",
                (owner_id, file_id),
            ).fetchall()
            extract_paths = [
                self._extract_removal_path(row["id"])
                for row in extract_rows
            ]
            self._db.execute(
                "DELETE FROM extracts WHERE owner_id = ? AND file_id = ?",
                (owner_id, file_id),
            )
            self._db.execute(
                "DELETE FROM files WHERE id = ? AND owner_id = ?",
                (file_id, owner_id),
            )
            self._db.commit()
            self._cond.notify_all()
        # Tree/file removal outside the lock (M2); rows are already
        # gone, so quota is freed and the file is NotFound meanwhile.
        if unlink_path is not None:
            unlink_path.unlink(missing_ok=True)
        for extract_path in extract_paths:
            self._remove_tree(extract_path)

    # -- extracts: quota-charged, TTL-cleaned (M3) ---------------------

    def list_extracts(self, owner_id: str) -> list[ExtractRecord]:
        """Live extracts for an owner, oldest first."""
        owner_id = _validate_owner(owner_id)
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM extracts WHERE owner_id = ? "
                "ORDER BY created_at, id",
                (owner_id,),
            ).fetchall()
        return [self._extract_record(row) for row in rows]

    def delete_extract(
        self, owner_id: str, extract_id: Union[str, Path]
    ) -> None:
        """Delete one live extract early, freeing its quota (M3).

        ``extract_id`` is the id from ``list_extracts()`` or the
        destination path returned by ``extract_zip()``. "Not yours"
        and "does not exist" raise the same ``NotFoundError``.
        """
        owner_id = _validate_owner(owner_id)
        if isinstance(extract_id, Path):
            extract_id = extract_id.name
        if not isinstance(extract_id, str) \
                or not _EXTRACT_ID_RE.match(extract_id):
            raise NotFoundError("extract not found")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM extracts WHERE id = ? AND owner_id = ?",
                (extract_id, owner_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("extract not found")
            path = self._extract_removal_path(extract_id)
            self._db.execute(
                "DELETE FROM extracts WHERE id = ? AND owner_id = ?",
                (extract_id, owner_id),
            )
            self._db.commit()
            self._cond.notify_all()
        self._remove_tree(path)

    def cleanup_expired_extracts(
        self, *, now: Optional[float] = None
    ) -> int:
        """Remove TTL-expired extracts; return how many were removed.

        Cleanup policy (M3): an extract lives at most
        ``extract_ttl_seconds`` from creation. Expired extracts are
        swept at startup, opportunistically at the start of
        ``store()``/``extract_zip()``, and whenever this is called
        (e.g. from a periodic job). Rows whose directory has already
        vanished are also dropped so their quota is freed. Removing a
        row frees quota immediately and wakes queued operations; the
        tree itself is deleted outside the lock.
        """
        return self._sweep_expired_extracts(now=now, best_effort=False)

    def _sweep_expired_extracts(
        self, *, now: Optional[float] = None, best_effort: bool
    ) -> int:
        moment = time.time() if now is None else now
        try:
            with self._lock:
                if self._closed:
                    return 0
                rows = self._db.execute(
                    "SELECT * FROM extracts WHERE expires_at <= ?",
                    (moment,),
                ).fetchall()
                rows = list(rows)
                if not best_effort:
                    # Explicit/startup cleanup also drops rows whose
                    # tree is already gone (crash or manual removal)
                    # so quota is not charged for nothing. The
                    # opportunistic sweep skips this scan so store()
                    # stays O(expired), not O(all extracts).
                    live_rows = self._db.execute(
                        "SELECT * FROM extracts WHERE expires_at > ?",
                        (moment,),
                    ).fetchall()
                    rows += [
                        row for row in live_rows
                        if not self._extract_path(row["id"]).exists()
                        and not self._extract_path(row["id"]).is_symlink()
                    ]
                paths: list[Path] = []
                for row in rows:
                    try:
                        paths.append(self._extract_removal_path(row["id"]))
                    except StorageError:
                        if not best_effort:
                            raise
                        # Tampered row id: drop the row (freeing
                        # quota) but never aim deletion at a path
                        # outside extracts/.
                        continue
                for row in rows:
                    self._db.execute(
                        "DELETE FROM extracts WHERE id = ?", (row["id"],)
                    )
                if rows:
                    self._db.commit()
                    self._cond.notify_all()
        except (StorageError, OSError, sqlite3.Error):
            if best_effort:
                return 0
            raise
        removed = 0
        for path in paths:
            try:
                self._remove_tree(path)
                removed += 1
            except OSError:
                if not best_effort:
                    raise
                # Row already gone; the orphan tree is reconciled at
                # next startup once it is older than the TTL.
        return removed

    def _reconcile_orphan_extracts(self) -> int:
        """Startup only: remove stale unregistered extract dirs (M3).

        A crash mid-extraction can leave a directory with no DB row
        (hence no quota charge). At startup there is no in-flight
        extraction in this process, so unregistered dirs older than
        the TTL are removed; younger ones are kept in case another
        process is mid-extraction (single-process MVP assumption).
        """
        with self._lock:
            registered = {
                row["id"]
                for row in self._db.execute("SELECT id FROM extracts")
            }
        cutoff = time.time() - self.extract_ttl_seconds
        removed = 0
        for entry in list(self._extracts_dir.iterdir()):
            if entry.name in registered:
                continue
            try:
                if entry.lstat().st_mtime > cutoff:
                    continue
                self._remove_tree(entry)
                removed += 1
            except OSError:
                continue
        return removed

    def _reconcile_orphan_files(
            self, *, now: Optional[float] = None) -> int:
        """Startup only (Audit9 data-L5): remove committed-file
        orphans under files/ that no metadata row registers.

        store() os.replace()s the staged upload into files/ before
        the DB insert commits, and delete() commits the row
        deletion before unlinking; a crash in either window left
        a stored file (<= per-file cap) with no row, no quota
        charge, and no sweep that would ever remove it. At
        startup no upload is in flight in this process, so any
        file under files/ whose (shard, filename) is not exactly
        a registered (id, extension) pair is an orphan -- but
        only once it is older than the grace period (same 1 h as
        the tmp/ staging sweep), so a sibling process mid-commit
        is never raced. Registered files are never touched,
        however old. Symlinked shard dirs are not descended into
        and directories are never removed; an unregistered
        symlink file is unlinked itself, never followed. If the
        registered set cannot be read, nothing is deleted (fail
        closed). Returns how many orphans were removed.
        """
        moment = time.time() if now is None else now
        cutoff = moment - _ORPHAN_FILE_GRACE_SECONDS
        with self._lock:
            if self._closed:
                return 0
            registered = {
                (row["id"][:2], row["id"] + row["extension"])
                for row in self._db.execute(
                    "SELECT id, extension FROM files")
            }
        removed = 0

        def sweep_file(path: Path, key) -> None:
            nonlocal removed
            if key in registered:
                return
            try:
                info = path.lstat()
            except OSError:
                return
            if not (stat.S_ISREG(info.st_mode)
                    or stat.S_ISLNK(info.st_mode)):
                return
            if info.st_mtime >= cutoff:
                return  # within grace: may be mid-commit elsewhere
            try:
                path.unlink()
                removed += 1
            except OSError:
                pass

        try:
            top = list(self._files_dir.iterdir())
        except OSError:
            return removed
        for entry in top:
            try:
                info = entry.lstat()
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode):
                # Real shard dir (lstat: a symlinked shard is not
                # descended into).
                try:
                    children = list(entry.iterdir())
                except OSError:
                    continue
                for child in children:
                    sweep_file(child, (entry.name, child.name))
            else:
                # Stray file directly under files/ registers under
                # no shard, so it can never be a committed file.
                sweep_file(entry, (None, entry.name))
        return removed

    def extract_zip(
        self, owner_id: str, file_id: str
    ) -> tuple[Path, list[str]]:
        """Safely extract an owner's .zip into a fresh jail directory.

        The destination is always server-chosen
        (``jail/extracts/<file_id>-<random>/``); callers cannot supply a
        path. Every entry is re-validated, actual bytes written are
        capped (headers can lie), files are created with O_EXCL and
        0600, and no permissions/executable bits are preserved.
        Returns (destination_dir, sorted relative file paths).

        M3: the extract is charged to the owner before anything is
        written -- declared uncompressed bytes against
        ``max_owner_bytes``, extracted file count against
        ``max_owner_files``, and one live-extract slot against
        ``max_owner_extracts`` -- via the same reservation mechanism
        as uploads, so concurrent/repeat extractions cannot over-admit
        or fill the disk. If actual bytes exceed the declared size,
        the reservation is grown (or the extract is rejected on
        quota). The extract expires after ``extract_ttl_seconds``
        (see ``cleanup_expired_extracts``) and can be freed early with
        ``delete_extract()``. Extraction itself runs outside the
        global lock (M2).
        """
        owner_id = _validate_owner(owner_id)
        record = self.get(owner_id, file_id)
        if record.extension != ".zip":
            raise ValidationError("only .zip files can be extracted")
        archive_path = self._checked_path(record.id, record.extension)
        entries = self._validate_archive(archive_path, ".zip")
        file_entries = [e for e in entries if not e.is_dir()]
        # Audit2 Low 19: directories (explicit + implicit parents)
        # are inodes too; charge them to the count quota.
        # Audit9 data-L4: count distinct dirs by walking a
        # component trie, not by materialising every ancestor
        # string (O(depth^2) on deep-path archives, before the
        # inode-quota refusal could even fire).
        dir_trie = _PathTrie()
        for e in entries:
            parts = e.filename.rstrip("/").split("/")
            dir_trie.add_dirs(parts if e.is_dir() else parts[:-1])
        inode_count = len(file_entries) + dir_trie.dir_count
        declared_bytes = sum(e.file_size for e in file_entries)
        deadline = time.monotonic() + self.quota_wait_seconds

        self._sweep_expired_extracts(best_effort=True)
        reservation = self._acquire_reservation(
            owner_id, "extract",
            needed_bytes=declared_bytes,
            needed_file_slots=inode_count,
            needed_extract_slots=1,
            deadline=deadline,
        )
        dest: Optional[Path] = None
        try:
            while True:
                extract_id = f"{record.id}-{secrets.token_hex(4)}"
                dest = self._extracts_dir / extract_id
                try:
                    dest.mkdir(parents=False)
                    break
                except FileExistsError:
                    continue
            try:
                os.chmod(dest, 0o700)
            except OSError:
                pass
            dest_resolved = dest.resolve()
            extracted: list[str] = []
            total_written = 0
            # Audit9 data-L4: parents already created+verified in
            # this extraction. Re-running mkdir(parents=True) +
            # resolve() per entry re-walks every ancestor (deep
            # shared prefixes: 1,000 entries x depth 300). A
            # verified parent cannot become a symlink mid-extract:
            # entries are regular files created O_EXCL by us and
            # directories created by us, nothing else writes here.
            verified_parents: set = set()
            # Audit17 data-M1: re-bound before re-opening, so a
            # file swapped after validation still cannot make
            # ZipFile materialise an unbounded directory here.
            with open(archive_path, "rb") as handle:
                self._check_entry_bound(
                    handle, "archive has too many entries",
                    "not a valid zip archive")
            with zipfile.ZipFile(archive_path) as archive:
                for entry in entries:
                    if entry.is_dir():
                        continue
                    parts = entry.filename.split("/")
                    target = dest.joinpath(*parts)
                    parent_key = tuple(p for p in parts[:-1] if p)
                    if parent_key not in verified_parents:
                        # Defence in depth on top of entry validation.
                        parent = target.parent
                        parent.mkdir(parents=True, exist_ok=True)
                        if not parent.resolve().is_relative_to(
                                dest_resolved):
                            raise UnsafeArchiveError(
                                "entry escapes destination: "
                                f"{entry.filename!r}")
                        verified_parents.add(parent_key)
                    if target.is_symlink() or target.exists():
                        raise UnsafeArchiveError(
                            f"refusing to overwrite: {entry.filename!r}"
                        )
                    written = 0
                    fd = os.open(
                        target,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                    with os.fdopen(fd, "wb") as out, \
                            _open_entry_bounded(archive, entry) as source:
                        while True:
                            chunk = source.read(_CHUNK)
                            if not chunk:
                                break
                            written += len(chunk)
                            total_written += len(chunk)
                            if (
                                written > self.max_zip_uncompressed_bytes
                                or total_written
                                > self.max_zip_uncompressed_bytes
                            ):
                                raise UnsafeArchiveError(
                                    "extracted size exceeds cap"
                                )
                            if total_written > reservation.reserved_bytes:
                                # Headers lied about the size: charge
                                # the extra bytes or reject on quota,
                                # before writing them (M3).
                                self._grow_reservation(
                                    reservation,
                                    total_written
                                    - reservation.reserved_bytes,
                                    deadline,
                                )
                            out.write(chunk)
                    extracted.append(entry.filename)

            created_at = datetime.now(timezone.utc).isoformat()
            expires_at = time.time() + self.extract_ttl_seconds
            # Commit: brief lock; reservation converts to the row.
            with self._lock:
                if self._closed:
                    raise StorageError("storage is closed")
                # Source file may have been deleted mid-extraction;
                # do not register an extract for a vanished source.
                self._fetch_locked(owner_id, record.id)
                try:
                    self._db.execute(
                        "INSERT INTO extracts (id, owner_id, file_id, "
                        "file_count, total_bytes, created_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (
                            extract_id, owner_id, record.id,
                            inode_count, total_written,
                            created_at, expires_at,
                        ),
                    )
                    self._db.commit()
                except BaseException:
                    self._db.rollback()
                    raise
                self._release_reservation_locked(reservation)
            return dest, sorted(extracted)
        except BaseException as exc:
            if dest is not None:
                try:
                    self._remove_tree(dest)
                except OSError:
                    pass
            self._release_reservation(reservation)
            if isinstance(exc, OSError) and not isinstance(
                    exc, StorageError):
                # Audit5 data-L3: filesystem refusal during extract
                # (collision, overlong name, vanished parent) is a
                # typed storage error, never a raw OSError leak.
                raise StorageError(
                    "archive extract nahi ho paya / extract failed"
                ) from None
            if isinstance(exc, (NotImplementedError, RuntimeError)):
                # Audit7 data L2: belt-and-braces typed mapping.
                raise UnsafeArchiveError(
                    "archive entry cannot be extracted") from None
            if isinstance(exc, zipfile.BadZipFile):
                # e.g. headers lying about uncompressed size: zipfile
                # CRC-checks actual bytes, so this fails closed with
                # no partial tree and no quota charge.
                raise UnsafeArchiveError(
                    "archive content does not match its headers"
                ) from None
            raise
