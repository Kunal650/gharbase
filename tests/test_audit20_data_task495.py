"""Task 495: Audit20 data High + Mediums regression pins.

H1 Lying zip declared size + unbounded bzip2/lzma
   decompression: actual expansion is bounded by our own
   decompressors for every method; lying archives refuse
   typed, legit archives (all methods, docx) store/extract.
M1 CSS comment-strip quadratic: linear strip, fuzz-identical
   verdicts to the old regex.
M2 PDF OpenAction obj/dict scan quadratic: span-work budget
   refuses dict soup fail-closed fast; legit PDFs unchanged.
M3 Exact-FTS candidate probe burns before scan budget:
   single-trigram probe, needle-500 shape bounded + charged.
M4 search_hi FTS global, charge per-partition: small
   partitions verify on their own shadow rows (private rows
   elsewhere neither slow nor charge); large partitions
   charge global matches honestly.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit20_data_task495 -v
"""

from __future__ import annotations

import binascii
import io
import os
import random
import re
import struct
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase import table_api as T
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("admin", "admin")
MEMBER = Actor("m1", "member")
METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
           zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)


def make_zip(entries, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def patch_declared(raw: bytes, declared: int, data: bytes,
                   local=True, central=True) -> bytes:
    """Lie about file_size (CRC of the declared prefix)."""
    raw = bytearray(raw)
    crc = binascii.crc32(data[:declared]) & 0xFFFFFFFF
    if local:
        struct.pack_into("<I", raw, 14, crc)
        struct.pack_into("<I", raw, 22, declared)
    if central:
        i = raw.find(b"PK\x01\x02")
        struct.pack_into("<I", raw, i + 16, crc)
        struct.pack_into("<I", raw, i + 24, declared)
    return bytes(raw)


def minimal_docx(method=zipfile.ZIP_DEFLATED):
    return make_zip([
        ("[Content_Types].xml",
         '<?xml version="1.0"?><Types xmlns="http://schemas.'
         'openxmlformats.org/package/2006/content-types">'
         '<Default Extension="rels" ContentType="application/'
         'vnd.openxmlformats-package.relationships+xml"/>'
         '<Default Extension="xml" ContentType="application/'
         'xml"/><Override PartName="/word/document.xml" '
         'ContentType="application/vnd.openxmlformats-'
         'officedocument.wordprocessingml.document.main+xml"/>'
         '</Types>'),
        ("word/document.xml",
         '<?xml version="1.0"?><w:document xmlns:w="http://'
         'schemas.openxmlformats.org/wordprocessingml/2006/main">'
         '<w:body><w:p><w:r><w:t>namaste</w:t></w:r></w:p>'
         '</w:body></w:document>'),
    ], method)


class JailCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(os.path.join(self._tmp.name, "j"))
        self.addCleanup(self.jail.close)


class TestH1LyingZip(JailCase):
    def test_lying_declared_size_refused_all_methods(self):
        data = b"a" * (2 * 1024 * 1024)
        for method in METHODS:
            with self.subTest(method=method):
                raw = patch_declared(
                    make_zip([("x.txt", data)], method), 100, data)
                start = time.time()
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store("o1", "x.zip", raw)
                # Bounded: refusal after declared+1 bytes, not
                # after expanding the real 2 MiB stream.
                self.assertLess(time.time() - start, 2.0)

    def test_lying_unknown_binary_and_image_refused(self):
        # Entries the content scans do not read to EOF (unknown
        # binary, image head-only) are verified actual-vs-
        # declared after the scan loop.
        data = b"\x00\x01\x02\x03" * (256 * 1024)
        raw = patch_declared(
            make_zip([("x.bin", data)], zipfile.ZIP_BZIP2),
            100, data)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", raw)
        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 92 + b"a" * (
            1024 * 1024)
        raw = patch_declared(
            make_zip([("x.png", png)], zipfile.ZIP_LZMA), 100, png)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", raw)

    def test_declared_larger_than_actual_refused(self):
        data = b"hello\n" * 20
        raw = bytearray(make_zip([("x.txt", data)],
                                 zipfile.ZIP_BZIP2))
        struct.pack_into("<I", raw, 22, 100000)
        i = raw.find(b"PK\x01\x02")
        struct.pack_into("<I", raw, i + 24, 100000)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", bytes(raw))

    def test_local_central_disagreement_refused(self):
        data = b"a" * 100000
        raw = patch_declared(
            make_zip([("x.txt", data)], zipfile.ZIP_DEFLATED),
            100, data, local=False)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", raw)

    def test_crc_lie_refused(self):
        raw = bytearray(make_zip([("x.txt", b"hello\n" * 50)],
                                 zipfile.ZIP_LZMA))
        struct.pack_into("<I", raw, 14, 12345)
        i = raw.find(b"PK\x01\x02")
        struct.pack_into("<I", raw, i + 16, 12345)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", bytes(raw))

    def test_lzma_huge_dictionary_refused(self):
        raw = bytearray(make_zip([("x.txt", b"hello\n" * 50)],
                                 zipfile.ZIP_LZMA))
        name_len, extra_len = struct.unpack_from("<HH", raw, 26)
        dict_off = 30 + name_len + extra_len + 5
        struct.pack_into("<I", raw, dict_off, 0xFFFFFFFF)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.zip", bytes(raw))

    def test_legit_all_methods_store_and_extract(self):
        payload = ("namaste duniya\n" * 200).encode()
        for method in METHODS:
            with self.subTest(method=method):
                rec = self.jail.store(
                    "o1", "x.zip",
                    make_zip([("x.txt", payload)], method))
                dest, names = self.jail.extract_zip("o1", rec.id)
                self.assertEqual(names, ["x.txt"])
                self.assertEqual(
                    (dest / "x.txt").read_bytes(), payload)

    def test_bounded_reader_small_reads_and_seek(self):
        # Image-geometry style access: head read, rewind, then
        # small reads/skips to EOF, for every method. (zlib
        # buffers output past an output cap; the reader must
        # drain it, not call the entry truncated.)
        payload = b"RIFF" + b"\x40\x00\x00\x00" + b"WEBP" \
            + b"\x00" * 5000
        for method in METHODS:
            with self.subTest(method=method):
                buf = io.BytesIO(make_zip(
                    [("d.webp", payload)], method))
                with zipfile.ZipFile(buf) as archive:
                    entry = archive.infolist()[0]
                    with S._open_entry_bounded(
                            archive, entry) as handle:
                        self.assertEqual(
                            len(handle.read(512)), 512)
                        handle.seek(0)
                        got = b""
                        while True:
                            chunk = handle.read(8)
                            if not chunk:
                                break
                            got += chunk
                        self.assertEqual(got, payload)
                        handle.seek(10)
                        self.assertEqual(handle.read(4),
                                         payload[10:14])
                        handle.seek(100, os.SEEK_CUR)
                        self.assertEqual(handle.tell(), 114)

    def test_legit_docx_bzip2_and_lzma_store(self):
        for method in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA,
                       zipfile.ZIP_DEFLATED):
            with self.subTest(method=method):
                rec = self.jail.store(
                    "o1", "x.docx", minimal_docx(method))
                self.assertEqual(rec.extension, ".docx")

    def test_extract_tampered_stored_file_refused_uncharged(self):
        # Extract revalidates through the bounded reader: a
        # stored file tampered into a lying archive after store
        # refuses at extract, no partial tree, no quota charge.
        rec = self.jail.store(
            "o1", "x.zip",
            make_zip([("a.bin", b"x" * 5000)], zipfile.ZIP_BZIP2))
        stored = list(
            (Path(self._tmp.name) / "j" / "files").rglob("*.zip"))
        self.assertEqual(len(stored), 1)
        data = b"x" * 5000
        stored[0].write_bytes(patch_declared(
            make_zip([("a.bin", data)], zipfile.ZIP_BZIP2),
            10, data))
        with self.assertRaises(UnsafeArchiveError):
            self.jail.extract_zip("o1", rec.id)
        self.assertEqual(self.jail.extract_usage("o1"), (0, 0, 0))

    def test_lying_docx_part_refused(self):
        # A docx whose document part lies about its size: the
        # OOXML part read is bounded the same way.
        doc = minimal_docx(zipfile.ZIP_BZIP2)
        # Patch the first entry (content types) declared size.
        raw = patch_declared(doc, 10, b"x" * 10)
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("o1", "x.docx", raw)


class TestM1CssCommentStrip(unittest.TestCase):
    def test_fuzz_identical_to_old_regex(self):
        old = re.compile(r"/\*.*?\*/", re.DOTALL)
        rng = random.Random(495)
        alphabet = list("/*ab ;:{}()url expressionbehavior-")
        for _ in range(4000):
            value = "".join(
                rng.choice(alphabet)
                for _ in range(rng.randrange(0, 80)))
            self.assertEqual(S._css_strip_comments(value),
                             old.sub("", value), repr(value))
        pieces = ["/*", "*/", "/", "*", "a", "/**/", "/*a*/",
                  "expression(", "url(javascript:"]
        for _ in range(4000):
            value = "".join(
                rng.choice(pieces)
                for _ in range(rng.randrange(0, 20)))
            self.assertEqual(S._css_strip_comments(value),
                             old.sub("", value), repr(value))

    def test_unterminated_comment_soup_fast(self):
        value = "/*a" * 5300
        start = time.time()
        self.assertFalse(S._style_value_has_active(value))
        self.assertLess(time.time() - start, 1.0)
        tag = '<a style="' + "/*a" * 5300 + '">x</a>'
        start = time.time()
        self.assertFalse(S._text_has_active((tag * 4).lower()))
        self.assertLess(time.time() - start, 1.0)

    def test_active_shapes_unchanged(self):
        self.assertTrue(S._style_value_has_active(
            "width: expression(alert(1))"))
        self.assertTrue(S._style_value_has_active(
            "behav/**/ior: url(x)"))
        self.assertTrue(S._style_value_has_active(
            "background: url(javascript:alert(1))"))
        # Unterminated comment does not hide what follows.
        self.assertTrue(S._style_value_has_active(
            "/* expression(alert(1))"))
        self.assertFalse(S._style_value_has_active(
            "color: red; /* comment */ width: 10px"))
        self.assertFalse(S._style_value_has_active(
            "content: '/* not active */'"))


class TestM2PdfDictSoup(unittest.TestCase):
    def test_unclosed_dict_soup_refused_fast(self):
        for n in (100, 800, 4000):
            window = b"/URI " + (b"1 0 obj <<" + b"a" * 20) * n
            start = time.time()
            # Fail-closed refusal (True = active/refuse), fast.
            self.assertTrue(S._pdf_window_has_active(window))
            self.assertLess(time.time() - start, 1.0)

    def test_legit_many_objects_allowed(self):
        window = (b"1 0 obj << /Type /Page >> endobj\n" * 2000
                  + b"2 0 obj << /S /URI /URI (https://example."
                    b"invalid/) >> endobj\n")
        self.assertFalse(S._pdf_window_has_active(window))

    def test_openaction_uri_still_refused(self):
        window = (b"1 0 obj << /OpenAction 2 0 R >> endobj\n"
                  b"2 0 obj << /S /URI /URI (https://example."
                  b"invalid/) >> endobj\n")
        self.assertTrue(S._pdf_window_has_active(window))
        direct = (b"1 0 obj << /OpenAction << /S /URI >> >>"
                  b" endobj\n")
        self.assertTrue(S._pdf_window_has_active(direct))

    def test_openaction_page_destination_allowed(self):
        window = (b"1 0 obj << /OpenAction [3 0 R /XYZ] >>"
                  b" endobj\n"
                  b"3 0 obj << /Type /Page >> endobj\n")
        self.assertFalse(S._pdf_window_has_active(window))

    def test_next_array_soup_bounded(self):
        span = b"<< " + b"/Next [ " * 2000 + b"1 0 R"
        start = time.time()
        refs = S._pdf_next_refs(span)
        self.assertIn((1, 0), refs)
        self.assertLess(time.time() - start, 1.0)


class TableCase(unittest.TestCase):
    def make_api(self):
        api = TableAPI(":memory:", max_owner_bytes=None,
                       max_table_bytes=None, max_owner_rows=None,
                       max_table_rows=None)
        self.addCleanup(api.close)
        return api


class TestM3FtsPhraseProbe(TableCase):
    def setUp(self):
        self.api = self.make_api()
        self.api.create_table(
            "t", [Column("body", "text", searchable=True,
                         indexed=False)], ADMIN)
        self.api.set_permissions(
            "t", ADMIN, read_rule="public", write_rule="admin",
            owner_only=False)
        self.api.insert_many(
            "t", [{"body": "a" * 2000}] * 1000, ADMIN)

    def test_long_repetitive_needle_bounded(self):
        for nlen in (100, 500):
            start = time.time()
            result = self.api.list_rows(
                "t", ADMIN,
                filters=[("body", "contains", "a" * nlen)],
                limit=10)
            self.assertEqual(result["total"], 1000)
            # Was 1.79 s / 8.78 s of uncharged phrase probing.
            self.assertLess(time.time() - start, 2.0)

    def test_rare_phrase_and_search_exact(self):
        self.api.insert(
            "t", {"body": "prefix Zqxjkvb Unique Phrase suffix"},
            ADMIN)
        result = self.api.list_rows(
            "t", ADMIN,
            filters=[("body", "contains",
                      "zqxjkvb unique phrase")], limit=10)
        self.assertEqual(result["total"], 1)
        result = self.api.list_rows(
            "t", ADMIN,
            filters=[("body", "search", "unique zqxjkvb")],
            limit=10)
        self.assertEqual(result["total"], 1)
        result = self.api.list_rows(
            "t", ADMIN,
            filters=[("body", "contains", "zqxjkvb absent")],
            limit=10)
        self.assertEqual(result["total"], 0)

    def test_best_trigram(self):
        self.assertEqual(T._best_trigram(["aaaaa"]), "aaa")
        tri = T._best_trigram(["the quick brown"])
        self.assertEqual(len(set(tri)), 3)


class TestM4HiFtsGlobal(TableCase):
    def build(self, private_rows):
        api = self.make_api()
        api.create_table(
            "pub", [Column("title", "text", searchable=True,
                           indexed=False)], ADMIN)
        api.set_permissions(
            "pub", ADMIN, read_rule="public", write_rule="admin",
            owner_only=False)
        api.insert_many(
            "pub", [{"title": "zqxj hello"}] * 10, ADMIN)
        if private_rows:
            api.create_table(
                "priv",
                [Column(f"c{i}", "text", searchable=True,
                        indexed=False) for i in range(8)], ADMIN)
            api.insert_many(
                "priv",
                [{f"c{i}": "zqxj " + "x" * 100
                  for i in range(8)}] * private_rows, ADMIN)
        return api

    def test_private_shadow_rows_do_not_slow_public_query(self):
        api = self.build(2000)  # 16k private shadow rows
        start = time.time()
        result = api.list_rows(
            "pub", MEMBER,
            filters=[("title", "search_hi", "zqxj")], limit=10)
        elapsed = time.time() - start
        self.assertEqual(result["total"], 10)
        self.assertEqual(len(result["rows"]), 10)
        # Small partition verifies on its own shadow rows; the
        # private postings are never scanned.
        self.assertLess(elapsed, 0.5)

    def test_hindi_search_correct(self):
        api = self.make_api()
        api.create_table(
            "pub", [Column("title", "text", searchable=True,
                           indexed=False)], ADMIN)
        api.set_permissions(
            "pub", ADMIN, read_rule="public", write_rule="admin",
            owner_only=False)
        api.insert_many("pub", [
            {"title": "किताब घर में है"},
            {"title": "मेज़ पर पानी"},
            {"title": "kitab shelf par"},
        ], ADMIN)
        result = api.list_rows(
            "pub", MEMBER,
            filters=[("title", "search_hi", "किताब")], limit=10)
        self.assertGreaterEqual(result["total"], 1)
        titles = [r["title"] for r in result["rows"]]
        self.assertIn("किताब घर में है", titles)

    def test_large_partition_charges_global_matches(self):
        api = self.build(2000)
        # Force the FTS branch (as a large partition would take)
        # and shrink the budget: the global-match charge must
        # refuse honestly instead of scanning 16k private
        # postings for a 10-row answer.
        old = (T.HI_FTS_SHADOW_MAX_ROWS,
               T.HI_FTS_SHADOW_MAX_BYTES,
               T.MAX_AGGREGATE_SCAN_BYTES)
        T.HI_FTS_SHADOW_MAX_ROWS = 0
        T.HI_FTS_SHADOW_MAX_BYTES = 0
        T.MAX_AGGREGATE_SCAN_BYTES = 1024 * 1024
        try:
            with self.assertRaises(T.ValidationError):
                api.list_rows(
                    "pub", MEMBER,
                    filters=[("title", "search_hi", "zqxj")],
                    limit=10)
        finally:
            (T.HI_FTS_SHADOW_MAX_ROWS,
             T.HI_FTS_SHADOW_MAX_BYTES,
             T.MAX_AGGREGATE_SCAN_BYTES) = old


if __name__ == "__main__":
    unittest.main()
