"""Audit17 data-M1 (Task 459): zip entry-count cap must fire
BEFORE ``zipfile.ZipFile`` materialises every central-directory
record (its constructor builds a ZipInfo per entry), in upload
validation, inner-OOXML validation, and archive preview.

The guard tests patch ``zipfile.ZipFile`` to explode / count
constructions during a refusal, proving no materialisation
happens on the over-cap path. Placeholder data only, offline.
"""

from __future__ import annotations

import io
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase._zipbound import ZipBoundError, bounded_zip_entry_count
from gharbase.preview import MAX_ARCHIVE_ENTRIES, preview_metadata
from gharbase.storage import (FileRecord, UnsafeArchiveError,
                             UploadJail, ValidationError)

_EOCD = struct.Struct("<4sHHHHIIH")
_REAL_ZIPFILE = zipfile.ZipFile


def make_zip(count, *, comment=b"", prefix="f", suffix=".bin"):
    buffer = io.BytesIO()
    with _REAL_ZIPFILE(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for i in range(count):
            archive.writestr(f"{prefix}{i}{suffix}", b"")
        archive.comment = comment
    return buffer.getvalue()


def make_many_zip(count):
    """Valid stored-empty-entry zip built with struct directly:
    constructing tens of thousands of entries via writestr is
    the slow path this audit is about."""
    locals_ = bytearray()
    centrals = bytearray()
    for i in range(count):
        name = f"f{i}.bin".encode()
        offset = len(locals_)
        locals_ += struct.pack(
            "<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 33,
            0, 0, 0, len(name), 0) + name
        centrals += struct.pack(
            "<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0, 0,
            0, 33, 0, 0, 0, len(name), 0, 0, 0, 0, 0,
            offset) + name
    eocd = _EOCD.pack(b"PK\x05\x06", 0, 0, count, count,
                      len(centrals), len(locals_), 0)
    return bytes(locals_) + bytes(centrals) + eocd


def make_docx(extra_parts=0):
    buffer = io.BytesIO()
    with _REAL_ZIPFILE(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", b"<Types/>")
        archive.writestr("word/document.xml", b"<w:document/>")
        for i in range(extra_parts):
            archive.writestr(f"word/extra{i}.xml", b"<x/>")
    return buffer.getvalue()


def make_xlsx():
    buffer = io.BytesIO()
    with _REAL_ZIPFILE(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", b"<Types/>")
        archive.writestr("xl/workbook.xml", b"<workbook/>")
    return buffer.getvalue()


def patch_eocd(data, *, this_disk=None, total=None, disk=None,
               cd_disk=None, cd_size=None, cd_offset=None):
    """Rewrite EOCD fields (no-comment archives only)."""
    raw = bytearray(data)
    pos = len(raw) - _EOCD.size
    fields = list(_EOCD.unpack(raw[pos:]))
    assert fields[0] == b"PK\x05\x06" and fields[7] == 0
    for index, value in ((1, disk), (2, cd_disk), (3, this_disk),
                         (4, total), (5, cd_size), (6, cd_offset)):
        if value is not None:
            fields[index] = value
    raw[pos:] = _EOCD.pack(*fields)
    return bytes(raw)


def to_zip64(data, *, total=None, this_disk=None):
    """Re-express a small no-comment zip with ZIP64 end records
    and sentinel EOCD fields, as a large-archive writer would."""
    pos = len(data) - _EOCD.size
    fields = _EOCD.unpack(data[pos:])
    real_total = fields[4] if total is None else total
    real_this = fields[3] if this_disk is None else this_disk
    zip64 = struct.pack(
        "<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0,
        real_this, real_total, fields[5], fields[6])
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, pos, 1)
    eocd = _EOCD.pack(b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF,
                      0xFFFFFFFF, 0xFFFFFFFF, 0)
    return data[:pos] + zip64 + locator + eocd


def record(extension, size):
    return FileRecord(
        id="a" * 32, owner_id="1", original_name="x" + extension,
        extension=extension,
        content_type="application/octet-stream", size=size,
        sha256="0" * 64, created_at="2026-12-27T00:00:00+00:00")


def preview(extension, data):
    return preview_metadata(record(extension, len(data)),
                            io.BytesIO(data))


class CountingStream(io.BytesIO):
    """BytesIO that totals bytes actually read (seek is free)."""

    def __init__(self, data):
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size=-1):
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk


class JailCase(unittest.TestCase):
    cap = 10

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(Path(self._tmp.name) / "jail",
                               max_zip_entries=self.cap)

    def tearDown(self):
        self.jail.close()
        self._tmp.cleanup()

    def store_refused(self, name, data, message=None):
        with self.assertRaises(UnsafeArchiveError) as caught:
            self.jail.store("owner-a", name, data)
        if message is not None:
            self.assertEqual(str(caught.exception), message)
        return caught.exception


class TestUploadBound(JailCase):
    def test_exactly_cap_and_small_zip_accepted(self):
        self.jail.store("owner-a", "cap.zip", make_zip(self.cap))
        self.jail.store("owner-a", "small.zip", make_zip(3))

    def test_over_cap_refused_without_constructing_zipfile(self):
        data = make_zip(self.cap + 1)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            self.store_refused("over.zip", data,
                               "archive has too many entries")

    def test_large_over_cap_refused_without_constructing_zipfile(self):
        # 20x the default cap; refusal must not build ZipInfos.
        data = make_many_zip(20001)
        jail = UploadJail(Path(self._tmp.name) / "jail-default")
        try:
            with mock.patch.object(
                    zipfile, "ZipFile",
                    side_effect=AssertionError("materialised")):
                with self.assertRaises(UnsafeArchiveError) as caught:
                    jail.store("owner-a", "big.zip", data)
            self.assertEqual(str(caught.exception),
                             "archive has too many entries")
        finally:
            jail.close()

    def test_lying_eocd_count_low_walk_refuses(self):
        # Declared 5 (under cap), actually 50 central records.
        data = patch_eocd(make_zip(50), this_disk=5, total=5)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            self.store_refused("lying.zip", data,
                               "archive has too many entries")

    def test_lying_eocd_count_high_refused(self):
        # Declared over cap, actually few: fail closed.
        data = patch_eocd(make_zip(5), this_disk=50, total=50)
        self.store_refused("lying.zip", data,
                           "archive has too many entries")

    def test_lying_eocd_count_high_within_cap_refused(self):
        # Declared 8 (within cap), actually 5: counts must agree.
        data = patch_eocd(make_zip(5), this_disk=8, total=8)
        self.store_refused("lying.zip", data,
                           "not a valid zip archive")

    def test_lying_eocd_count_low_within_cap_refused(self):
        data = patch_eocd(make_zip(8), this_disk=5, total=5)
        self.store_refused("lying.zip", data,
                           "not a valid zip archive")

    def test_archive_comment_accepted(self):
        self.jail.store("owner-a", "comment.zip",
                        make_zip(3, comment=b"namaste comment"))

    def test_comment_embedded_fake_eocd_refused(self):
        # Comment carries a fake EOCD signature whose comment
        # length does not reach EOF: zipfile's rfind would pick
        # the fake record, so the bound must refuse, not walk
        # the real directory and then let ZipFile materialise
        # the fake one.
        fake = _EOCD.pack(b"PK\x05\x06", 0, 0, 1, 1, 46, 0, 0)
        data = make_zip(3, comment=b"x" + fake + b"trailing")
        self.store_refused("fake.zip", data,
                           "not a valid zip archive")

    def test_multi_disk_fields_refused(self):
        for kwargs in ({"disk": 1}, {"cd_disk": 1},
                       {"this_disk": 2, "total": 3}):
            with self.subTest(kwargs=kwargs):
                self.store_refused(
                    "multi.zip", patch_eocd(make_zip(3), **kwargs),
                    "not a valid zip archive")

    def test_malformed_central_directory_refused_typed(self):
        good = make_zip(3)
        cd_offset = _EOCD.unpack(good[-_EOCD.size:])[6]
        bad_sig = bytearray(good)
        bad_sig[cd_offset:cd_offset + 4] = b"PK\x01\x03"
        huge_name = bytearray(good)
        struct.pack_into("<H", huge_name, cd_offset + 28, 0xFFFF)
        cases = {
            "bad signature": bytes(bad_sig),
            "record overruns directory": bytes(huge_name),
            "directory size truncated": patch_eocd(
                good, cd_size=20),
            "directory offset overlaps end": patch_eocd(
                good, cd_offset=10 ** 6),
            "no eocd": good[:-10],
            "not a zip": b"PK\x03\x04" + b"\x00" * 64,
        }
        for label, data in cases.items():
            with self.subTest(label=label):
                self.store_refused("bad.zip", data,
                                   "not a valid zip archive")

    def test_encrypted_entry_still_refused(self):
        # Existing validation, unchanged: flag bit 0 in the
        # central directory refuses after the bound passes.
        data = bytearray(make_zip(2))
        cd_offset = _EOCD.unpack(bytes(data[-_EOCD.size:]))[6]
        struct.pack_into("<H", data, cd_offset + 8, 0x1)
        self.store_refused("enc.zip", bytes(data),
                           "encrypted entries not allowed")

    def test_empty_archive_still_refused(self):
        # Pre-existing shape: an empty zip has no local-header
        # magic, so the magic check refuses it before the bound.
        with self.assertRaises(ValidationError):
            self.jail.store("owner-a", "empty.zip", make_zip(0))

    def test_legit_docx_xlsx_accepted(self):
        self.jail.store("owner-a", "a.docx", make_docx())
        self.jail.store("owner-a", "a.xlsx", make_xlsx())

    def test_over_cap_docx_refused_before_materialising(self):
        data = make_docx(extra_parts=50)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            self.store_refused("big.docx", data,
                               "archive has too many entries")


class TestZip64(JailCase):
    def test_legit_zip64_accepted(self):
        data = to_zip64(make_zip(3))
        # Sanity: zipfile itself reads the crafted shape.
        with _REAL_ZIPFILE(io.BytesIO(data)) as archive:
            self.assertEqual(len(archive.infolist()), 3)
        self.jail.store("owner-a", "z64.zip", data)

    def test_zip64_declared_over_cap_refused(self):
        data = to_zip64(make_zip(3), total=50, this_disk=50)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            self.store_refused("z64.zip", data,
                               "archive has too many entries")

    def test_zip64_lying_low_walk_refuses(self):
        data = to_zip64(make_zip(50), total=5, this_disk=5)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            self.store_refused("z64.zip", data,
                               "archive has too many entries")

    def test_sentinel_without_zip64_record_refused(self):
        data = patch_eocd(make_zip(3), this_disk=0xFFFF,
                          total=0xFFFF)
        self.store_refused("sentinel.zip", data,
                           "not a valid zip archive")


class TestInnerOoxmlBound(JailCase):
    def test_inner_docx_over_cap_refused(self):
        outer_buffer = io.BytesIO()
        with _REAL_ZIPFILE(outer_buffer, "w") as outer:
            outer.writestr("inner.docx", make_docx(extra_parts=50))
        constructions = []

        def counting_zipfile(*args, **kwargs):
            constructions.append(1)
            return _REAL_ZIPFILE(*args, **kwargs)

        with mock.patch.object(zipfile, "ZipFile",
                               side_effect=counting_zipfile):
            self.store_refused(
                "outer.zip", outer_buffer.getvalue(),
                "document inside archive has too many parts")
        # Only the outer archive was materialised; the inner
        # document was refused on the raw stream.
        self.assertEqual(len(constructions), 1)

    def test_inner_docx_legit_accepted(self):
        outer_buffer = io.BytesIO()
        with _REAL_ZIPFILE(outer_buffer, "w") as outer:
            outer.writestr("inner.docx", make_docx())
            outer.writestr("sheet.xlsx", make_xlsx())
        self.jail.store("owner-a", "outer.zip",
                        outer_buffer.getvalue())


class TestPreviewBound(unittest.TestCase):
    def test_preview_cap_matches_storage_default(self):
        self.assertEqual(MAX_ARCHIVE_ENTRIES, 1000)

    def test_legit_zip_and_docx_previewed(self):
        result = preview(".zip", make_zip(3))
        self.assertEqual(result["entry_count"], 3)
        self.assertEqual(result["uncompressed_bytes"], 0)
        result = preview(".docx", make_docx())
        self.assertEqual(result["entry_count"], 2)

    def test_over_cap_preview_bounded_without_zipfile(self):
        data = make_zip(MAX_ARCHIVE_ENTRIES + 1)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            result = preview(".zip", data)
        self.assertIsNone(result["entry_count"])
        self.assertIn("too many entries", result["note"])

    def test_lying_low_preview_bounded_without_zipfile(self):
        data = patch_eocd(make_many_zip(5000), this_disk=5, total=5)
        with mock.patch.object(
                zipfile, "ZipFile",
                side_effect=AssertionError("materialised")):
            result = preview(".zip", data)
        self.assertIsNone(result["entry_count"])
        self.assertIn("too many entries", result["note"])

    def test_malformed_preview_typed_note(self):
        result = preview(".zip", b"PK\x03\x04" + b"\x00" * 64)
        self.assertIsNone(result["entry_count"])
        self.assertEqual(result["note"],
                         "archive listing could not be read")

    def test_prepended_archive_previewed(self):
        # Self-extracting shape zipfile accepts (concat offset):
        # the walk must judge the same shifted directory.
        result = preview(".zip", b"PREPENDED-JUNK" + make_zip(3))
        self.assertEqual(result["entry_count"], 3)

    def test_entry_comment_and_extra_previewed(self):
        buffer = io.BytesIO()
        with _REAL_ZIPFILE(buffer, "w") as archive:
            info = zipfile.ZipInfo("a.bin")
            info.comment = b"entry comment"
            info.extra = b"\x55\x54\x05\x00\x01\x00\x00\x00\x00"
            archive.writestr(info, b"")
            archive.writestr("b.bin", b"")
        result = preview(".zip", buffer.getvalue())
        self.assertEqual(result["entry_count"], 2)

    def test_empty_zip_previewed(self):
        result = preview(".zip", make_zip(0))
        self.assertEqual(result["entry_count"], 0)


class TestBoundedWalkEfficiency(unittest.TestCase):
    def test_walk_stops_at_cap_plus_one(self):
        # Lying-low 20,001-entry archive, cap 1,000: the walk
        # reads the EOCD tail plus cap+1 fixed headers, not the
        # whole ~1.9 MB directory, and builds no ZipInfo.
        data = patch_eocd(make_many_zip(20001), this_disk=5, total=5)
        stream = CountingStream(data)
        with self.assertRaises(ZipBoundError) as caught:
            bounded_zip_entry_count(stream, 1000)
        self.assertEqual(caught.exception.kind, "too_many")
        self.assertLess(stream.bytes_read, 128 * 1024)
        self.assertLess(stream.bytes_read, len(data) // 8)

    def test_honest_over_cap_reads_only_tail(self):
        data = make_many_zip(20001)
        stream = CountingStream(data)
        with self.assertRaises(ZipBoundError) as caught:
            bounded_zip_entry_count(stream, 1000)
        self.assertEqual(caught.exception.kind, "too_many")
        self.assertLess(stream.bytes_read, 1024)

    def test_manual_many_zip_is_a_real_archive(self):
        with _REAL_ZIPFILE(io.BytesIO(make_many_zip(25))) as archive:
            self.assertEqual(len(archive.infolist()), 25)

    def test_count_returned_for_legit_archive(self):
        self.assertEqual(
            bounded_zip_entry_count(io.BytesIO(make_zip(7)), 10), 7)
        self.assertEqual(
            bounded_zip_entry_count(
                io.BytesIO(make_zip(7, comment=b"hi")), 10), 7)


if __name__ == "__main__":
    unittest.main()
