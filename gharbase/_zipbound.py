"""Bounded zip entry counting before any ``ZipFile`` is built.

Audit17 data-M1: the upload jail checked its entry-count cap only
after ``zipfile.ZipFile(...)`` / ``infolist()`` had materialised a
``ZipInfo`` object for every central-directory record, so a
100,000-entry archive (cap 1,000) burned seconds and tens of MB
before refusal. ``ZipFile``'s constructor itself reads the whole
central directory and builds every ``ZipInfo``, so the bound must
run on the raw stream *before* the constructor.

``bounded_zip_entry_count`` therefore:

* locates the End Of Central Directory record the same way
  ``zipfile`` does (fast path for no comment, else a search of the
  last 64 KiB + 22 bytes, archive comment included), and follows
  the ZIP64 locator/record when present;
* refuses immediately when the declared entry count exceeds the
  cap (honest over-cap archives cost one tail read);
* otherwise walks the central directory record by record --
  reading only each 46-byte fixed header and seeking over the
  name/extra/comment bytes -- stopping as soon as the count
  passes the cap. The walk, not the declared count, is the
  authority: a declared count that lies low is caught by the
  walk, and any disagreement between declared and walked counts
  (either direction) is refused fail-closed;
* validates the shapes ``zipfile`` would otherwise trip over or
  silently accept inconsistently: multi-disk fields, ZIP64
  sentinel values without a ZIP64 record, a central directory
  that overlaps/past the end record, truncated or bad-signature
  records, and record variable lengths running past the
  directory end.

No ``ZipInfo`` objects are built and nothing is allocated in
proportion to the total entry count: at most ``cap + 1`` fixed
headers are read, plus the bounded EOCD tail window. Callers map
``ZipBoundError`` onto their existing typed errors and only then
construct ``ZipFile`` (whose materialisation is now bounded by
the cap). This module judges entry *count* and directory shape
only; entry names, encryption flags, sizes and content remain
the callers' existing validation, unchanged.
"""

from __future__ import annotations

import struct

__all__ = ["ZipBoundError", "bounded_zip_entry_count"]

_EOCD_SIG = b"PK\x05\x06"
_EOCD = struct.Struct("<4sHHHHIIH")          # 22 bytes
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_ZIP64_LOCATOR = struct.Struct("<4sIQI")     # 20 bytes
_ZIP64_EOCD_SIG = b"PK\x06\x06"
_ZIP64_EOCD = struct.Struct("<4sQHHIIQQQQ")  # 56 bytes
_CD_SIG = b"PK\x01\x02"
_CD_HEADER = struct.Struct("<4sHHHHHHIIIHHHHHII")  # 46 bytes
# Central-directory fixed-header field indices used here.
_CD_NAME_LEN = 10
_CD_EXTRA_LEN = 11
_CD_COMMENT_LEN = 12
_CD_DISK_START = 13

_MAX_COMMENT = 0xFFFF
_SENTINEL_COUNT = 0xFFFF
_SENTINEL_SIZE = 0xFFFFFFFF


class ZipBoundError(ValueError):
    """Archive refused by the pre-materialisation bound.

    ``kind`` is ``"too_many"`` when the entry count (declared or
    walked) exceeds the cap, else ``"malformed"`` for every
    structural inconsistency. Callers map both onto their
    existing typed refusal; the distinction only preserves the
    existing user-facing messages.
    """

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


def _malformed(message: str) -> ZipBoundError:
    return ZipBoundError("malformed", message)


def _read_exactly(stream, count: int) -> bytes:
    """Read up to ``count`` bytes; short only at EOF. A stream
    returning non-bytes is malformed input, never a crash."""
    chunks = []
    remaining = count
    while remaining > 0:
        # Fuzz round 27 (Task 468): an evil stream raised raw
        # RuntimeError from read/seek/tell, and a chunk larger
        # than requested was joined whole (unbounded allocation
        # before the malformed verdict).
        try:
            chunk = stream.read(remaining)
        except Exception:
            raise _malformed(
                "archive stream is not readable") from None
        if not isinstance(chunk, (bytes, bytearray)) \
                or len(chunk) > remaining:
            raise _malformed("archive stream did not return bytes")
        if not chunk:
            break
        chunks.append(bytes(chunk))
        remaining -= len(chunk)
    return b"".join(chunks)


def _locate_eocd(stream, size: int):
    """Return ``(eocd_offset, fields)`` mirroring ``zipfile``'s
    record selection, then require the record + comment to end
    exactly at EOF (trailing junk / a comment-embedded fake
    record whose comment length does not reach EOF is refused,
    so the directory walked here is the one ``ZipFile`` would
    materialise)."""
    if size < _EOCD.size:
        raise _malformed("not a valid zip archive")
    stream.seek(size - _EOCD.size)
    tail = _read_exactly(stream, _EOCD.size)
    if len(tail) == _EOCD.size and tail[:4] == _EOCD_SIG \
            and tail[-2:] == b"\x00\x00":
        return size - _EOCD.size, _EOCD.unpack(tail)
    window = min(size, _EOCD.size + _MAX_COMMENT)
    stream.seek(size - window)
    data = _read_exactly(stream, window)
    start = data.rfind(_EOCD_SIG)
    if start < 0 or start + _EOCD.size > len(data):
        raise _malformed("not a valid zip archive")
    fields = _EOCD.unpack(data[start:start + _EOCD.size])
    eocd_offset = size - window + start
    if eocd_offset + _EOCD.size + fields[7] != size:
        raise _malformed("not a valid zip archive")
    return eocd_offset, fields


def _zip64_fields(stream, eocd_offset: int):
    """Return ``(location, disk, cd_disk, this_disk, total,
    cd_size, cd_offset)`` from the ZIP64 end records, or ``None``
    when no locator sits immediately before the EOCD. Mirrors
    ``zipfile._EndRecData64`` (including its prepended-data
    retry) so the directory judged here matches the one
    ``ZipFile`` would read."""
    locator_offset = eocd_offset - _ZIP64_LOCATOR.size
    if locator_offset < 0:
        return None
    stream.seek(locator_offset)
    raw = _read_exactly(stream, _ZIP64_LOCATOR.size)
    if len(raw) != _ZIP64_LOCATOR.size \
            or raw[:4] != _ZIP64_LOCATOR_SIG:
        return None
    _sig, disk_with_zip64, zip64_offset, total_disks = \
        _ZIP64_LOCATOR.unpack(raw)
    if disk_with_zip64 != 0 or total_disks > 1:
        raise _malformed("multi-disk archives are not supported")
    expected = locator_offset - _ZIP64_EOCD.size
    if expected < 0 or zip64_offset > expected:
        raise _malformed("corrupt zip64 end of central directory")
    stream.seek(zip64_offset)
    raw = _read_exactly(stream, _ZIP64_EOCD.size)
    extras = expected - zip64_offset
    if len(raw) == _ZIP64_EOCD.size \
            and raw[:4] != _ZIP64_EOCD_SIG and extras:
        # Prepended data: zipfile retries at the expected spot.
        stream.seek(expected)
        raw = _read_exactly(stream, _ZIP64_EOCD.size)
        extras = 0
    if len(raw) != _ZIP64_EOCD.size or raw[:4] != _ZIP64_EOCD_SIG:
        raise _malformed("zip64 end of central directory not found")
    (_sig, record_size, _made, _needed, disk, cd_disk, this_disk,
     total, cd_size, cd_offset) = _ZIP64_EOCD.unpack(raw)
    if record_size + 12 != _ZIP64_EOCD.size + extras \
            or cd_offset + cd_size != zip64_offset:
        raise _malformed("corrupt zip64 end of central directory")
    location = expected - extras
    return location, disk, cd_disk, this_disk, total, cd_size, \
        cd_offset


def bounded_zip_entry_count(stream, cap: int) -> int:
    """Count central-directory records in ``stream`` (seekable
    binary), refusing over ``cap`` before materialisation.

    Returns the exact entry count (``<= cap``). Raises
    ``ZipBoundError`` (``kind`` ``"too_many"`` / ``"malformed"``)
    fail-closed on over-cap, lying counts, multi-disk shapes,
    and truncated/corrupt directories. The stream position is
    left wherever the walk stopped; callers seek before use.
    """
    if not isinstance(cap, int) or isinstance(cap, bool) \
            or not 0 < cap <= 10 ** 7:
        raise ValueError("cap must be a positive integer")
    try:
        stream.seek(0, 2)
        size = stream.tell()
    except Exception:
        raise _malformed("archive stream is not seekable") from None
    if not isinstance(size, int) or isinstance(size, bool) \
            or size < 0:
        raise _malformed("archive stream size is not readable")
    try:
        eocd_offset, fields = _locate_eocd(stream, size)
        (_sig, disk, cd_disk, this_disk, total, cd_size,
         cd_offset, _comment_len) = fields
        location = eocd_offset
        zip64 = _zip64_fields(stream, eocd_offset)
        if zip64 is not None:
            (location, disk, cd_disk, this_disk, total, cd_size,
             cd_offset) = zip64
        elif this_disk == _SENTINEL_COUNT \
                or total == _SENTINEL_COUNT \
                or cd_size == _SENTINEL_SIZE \
                or cd_offset == _SENTINEL_SIZE:
            # ZIP64 sentinel values with no ZIP64 record to hold
            # the real ones: zipfile would chase a 4 GiB
            # directory; refuse instead.
            raise _malformed("zip64 sentinel without zip64 record")
        if disk != 0 or cd_disk != 0 or this_disk != total:
            raise _malformed("multi-disk archives are not supported")
        if total > cap:
            raise ZipBoundError(
                "too_many", "archive has too many entries")
        # concat = prepended bytes before the archive proper
        # (self-extracting shape zipfile accepts). Negative means
        # the directory claims to overlap the end records.
        concat = location - cd_size - cd_offset
        if concat < 0:
            raise _malformed("central directory offset is corrupt")
        start = cd_offset + concat
        end = start + cd_size
        count = 0
        pos = start
        while pos < end:
            if end - pos < _CD_HEADER.size:
                raise _malformed("truncated central directory")
            stream.seek(pos)
            raw = _read_exactly(stream, _CD_HEADER.size)
            if len(raw) != _CD_HEADER.size:
                raise _malformed("truncated central directory")
            header = _CD_HEADER.unpack(raw)
            if header[0] != _CD_SIG:
                raise _malformed("bad central directory signature")
            if header[_CD_DISK_START] != 0:
                raise _malformed(
                    "multi-disk archives are not supported")
            record_len = _CD_HEADER.size + header[_CD_NAME_LEN] \
                + header[_CD_EXTRA_LEN] + header[_CD_COMMENT_LEN]
            if pos + record_len > end:
                raise _malformed("truncated central directory")
            count += 1
            if count > cap:
                # Declared count lied low; stop at cap+1 without
                # reading or allocating for the remaining records.
                raise ZipBoundError(
                    "too_many", "archive has too many entries")
            pos += record_len
    except ZipBoundError:
        raise
    except Exception:
        # Fuzz round 27: evil seek/read raised raw RuntimeError
        # mid-walk; any stream failure is malformed input here.
        raise _malformed("not a valid zip archive") from None
    if count != total:
        raise _malformed(
            "declared entry count does not match central directory")
    return count
