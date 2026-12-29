"""Task 483 slice-data: Audit19 data Mediums M1-M3.

M1 OOXML DTD scan was quadratic on repeated ``<!DOCTYPE``
with no ``>``/``[``; M2 PDF preview stream-strip regex and
``_pdf_object_body`` were superlinear on dict/object soup
inside the 512 KiB window; M3 ``search_hi`` short-Latin
word-boundary verify was a per-candidate Python loop charged
as an instr verify. All three are now linear/C-speed with
the same verdicts, and short-Latin needles charge
SHORT_LATIN_WORD_SCAN_FACTOR. Legit docx/PDF/Hindi shapes
keep passing. Fake data only, offline.

Timing bounds are generous for a loaded shared VM but far
below the pre-fix shapes (M1 202k chars ~0.5-2.5 s and
quadrupling per doubling; M2 n=64000 >30 s; M3 100 dense
rows ~1.4 s unit / 2.5 s live).
"""
from __future__ import annotations

import io
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import hindi_search, preview, storage  # noqa: E402
from gharbase.storage import (UnsafeArchiveError,  # noqa: E402
                              UploadJail)
from gharbase.table_api import Actor, Column, TableAPI  # noqa: E402
from gharbase.table_api import ValidationError as TableError  # noqa: E402
import gharbase.table_api as ta  # noqa: E402

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")


def best_of(fn, runs=3):
    best = None
    result = None
    for _ in range(runs):
        start = time.perf_counter()
        result = fn()
        elapsed = time.perf_counter() - start
        best = elapsed if best is None else min(best, elapsed)
    return result, best


def docx(document):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/'
            'package/2006/content-types">'
            '<Default Extension="xml" '
            'ContentType="application/xml"/>'
            '<Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>")
        z.writestr("word/document.xml", document)
    return buf.getvalue()


MAIN = ('<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
        "<w:t>namaste</w:t></w:r></w:p></w:body></w:document>")


def record(ext, size):
    return SimpleNamespace(
        id="a" * 32, original_name="x" + ext, extension=ext,
        content_type="application/octet-stream", size=size,
        created_at="")


class TestM1OoxmlDtdLinear(unittest.TestCase):
    def test_verdicts_unchanged(self):
        active = [
            '<!DOCTYPE r [<!ENTITY x SYSTEM '
            '"file:///etc/passwd">]><r>&x;</r>',
            '<!DOCTYPE r SYSTEM "https://evil.example/x.dtd">'
            "<r/>",
            "<!DOCTYPE r PUBLIC '-//X//DTD//EN' 'x.dtd'><r/>",
            "<!ENTITY x 'y'>",
            "<!doctype r [ ]><r/>",
            "<!DOCTYPE r system 'x.dtd'><r/>",
            # SYSTEM in the unterminated remainder still
            # belongs to the first DOCTYPE's preamble.
            "<!DOCTYPE aaaa <!DOCTYPE bbbb SYSTEM 'x'",
            # Internal subset after a long preamble.
            "<!DOCTYPE " + "a" * 5000 + " [ <!ENTITY x 'y'> ]>",
        ]
        for text in active:
            with self.subTest(text=text[:40]):
                self.assertTrue(
                    storage._ooxml_dtd_has_active(text))
        allowed = [
            "<!DOCTYPE greeting><greeting>hi</greeting>",
            "<!DOCTYPE svg><svg></svg>",
            # SYSTEM/PUBLIC after the DOCTYPE closes is data.
            "<!DOCTYPE greeting><x>SYSTEM PUBLIC</x>",
            # No word boundary: not an external-DTD keyword.
            "<!DOCTYPESYSTEM><x/>",
            "<!DOCTYPE xSYSTEMx><x/>",
            "<!DOCTYPE " + "a" * 5000 + "><x/>",
            "plain text, no declarations",
            "",
        ]
        for text in allowed:
            with self.subTest(text=text[:40]):
                self.assertFalse(
                    storage._ooxml_dtd_has_active(text))
        # Fail closed on absurd input, like the other judges.
        self.assertTrue(storage._ooxml_dtd_has_active(None))
        self.assertTrue(storage._ooxml_dtd_has_active(b"x"))

    def test_audit_shape_fast_and_linear(self):
        # Audit19 shape: repeated <!DOCTYPE, no > or [.
        small = ("<!DOCTYPE " + "a" * 1000) * 200
        large = ("<!DOCTYPE " + "a" * 1000) * 800
        self.assertEqual(len(small), 202_000)
        result, small_t = best_of(
            lambda: storage._ooxml_dtd_has_active(small))
        self.assertFalse(result)
        self.assertLess(small_t, 0.5)
        result, large_t = best_of(
            lambda: storage._ooxml_dtd_has_active(large))
        self.assertFalse(result)
        # 4x input: linear ~4x time, quadratic ~16x.
        self.assertLess(large_t, max(0.5, small_t * 8))
        # Closed-DOCTYPE soup with no "[" anywhere: the
        # bracket probe must not rescan per DOCTYPE either.
        closed = "<!DOCTYPE a>" * 20_000
        result, closed_t = best_of(
            lambda: storage._ooxml_dtd_has_active(closed))
        self.assertFalse(result)
        self.assertLess(closed_t, 0.5)

    def test_legit_docx_stores_xxe_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(str(Path(tmp) / "jail"))
            self.addCleanup(jail.close)
            stored = jail.store("1", "ok.docx", docx(MAIN))
            self.assertEqual(stored.original_name, "ok.docx")
            stored = jail.store(
                "1", "bare.docx",
                docx("<!DOCTYPE w:document>" + MAIN))
            self.assertEqual(stored.original_name, "bare.docx")
            with self.assertRaises(UnsafeArchiveError):
                jail.store(
                    "1", "xxe.docx",
                    docx('<?xml version="1.0"?>'
                         '<!DOCTYPE r [<!ENTITY x SYSTEM '
                         '"file:///etc/passwd">]>'
                         '<w:document xmlns:w="urn:x">'
                         "&x;</w:document>"))


class TestM2PdfPreviewLinear(unittest.TestCase):
    def test_strip_verdicts(self):
        strip = preview._pdf_strip_streams
        # Stream dict + content go; real info dict stays.
        self.assertEqual(
            strip(b"1 0 obj << /Length 5 >> stream\nhello "
                  b"endstream endobj "
                  b"9 0 obj << /Title (Real) >> endobj"),
            b"1 0 obj   endobj "
            b"9 0 obj << /Title (Real) >> endobj")
        # Nested stream dict (old regex: one level) goes too.
        self.assertEqual(
            strip(b"<< /Length 5 /DecodeParms "
                  b"<< /Predictor 12 >> /Title (Fake) >> "
                  b"stream\nx endstream tail"),
            b"  tail")
        # Dict soup / open dict before stream: stripped
        # fail-closed, no planted title survives.
        self.assertNotIn(
            b"Fake",
            strip(b"<< /Title (Fake) << << stream\nx "
                  b"endstream tail"))
        self.assertNotIn(
            b"Fake",
            strip(b"<< /Title (<<) >> stream\nx endstream"))
        # No dict, no endstream: strip to end of window.
        self.assertEqual(strip(b"stream\nxyz"), b" ")
        # "stream" inside a word is not a keyword.
        self.assertEqual(
            strip(b"upstream\nxyz endstream"),
            b"upstream\nxyz endstream")
        self.assertEqual(strip(None), b"")

    def test_audit_shapes_fast(self):
        # Dict soup: << x n + stream (n=64000 was >30 s).
        soup = b"<< " * 64_000 + b"stream\n" + b"x" * 10_000
        result, soup_t = best_of(
            lambda: preview._pdf_strip_streams(soup))
        self.assertEqual(result, b" ")
        self.assertLess(soup_t, 1.0)
        # Object soup with no endobj.
        objs = b"1 0 obj x " * 64_000
        result, objs_t = best_of(
            lambda: preview._pdf_object_body(objs, b"1", b"0"))
        self.assertEqual(result, b" x ")
        self.assertLess(objs_t, 1.0)

    def test_object_body_last_definition_wins(self):
        data = (b"1 0 obj << /Count 1 >> endobj "
                b"1 0 obj << /Count 2 >> endobj")
        self.assertEqual(
            preview._pdf_object_body(data, b"1", b"0"),
            b" << /Count 2 >> ")
        self.assertIsNone(
            preview._pdf_object_body(b"2 0 obj x endobj",
                                     b"1", b"0"))

    def test_legit_pdf_preview_still_works(self):
        data = (
            b"%PDF-1.7\n"
            b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>"
            b"endobj\n"
            b"3 0 obj<</Type/Page/MediaBox[0 0 595 842]>>"
            b"endobj\n"
            b"4 0 obj<</Length 44/Title (Fake)>>stream\n"
            b"/Title (Also Fake) /Count 99999\nendstream\n"
            b"endobj\n"
            b"9 0 obj<</Title (Real Title)/Author (Kunal)>>"
            b"endobj\n"
            b"trailer<</Root 1 0 R/Info 9 0 R>>\n%%EOF")
        out = preview.preview_metadata(
            record(".pdf", len(data)), io.BytesIO(data))
        self.assertEqual(out["title"], "Real Title")
        self.assertEqual(out["author"], "Kunal")
        self.assertEqual(out["page_count"], 1)
        self.assertIsNone(out["page_count_note"])
        self.assertEqual(out["first_page"]["width_pt"], 595.0)

    def test_crafted_pdf_preview_fast(self):
        soup = (b"%PDF-1.7\n" + b"<< " * 64_000
                + b"stream\n" + b"x" * 10_000 + b"\n%%EOF")
        start = time.perf_counter()
        out = preview.preview_metadata(
            record(".pdf", len(soup)), io.BytesIO(soup))
        self.assertLess(time.perf_counter() - start, 1.0)
        self.assertNotIn("title", out)
        objs = b"%PDF-1.7\n" + b"1 0 obj x " * 40_000 + b"%%EOF"
        start = time.perf_counter()
        preview.preview_metadata(
            record(".pdf", len(objs)), io.BytesIO(objs))
        self.assertLess(time.perf_counter() - start, 1.0)


class TestM3SearchHiWordBoundary(unittest.TestCase):
    def test_verdicts_unchanged(self):
        word = hindi_search.contains_word_boundary
        self.assertEqual(word("bus stop", "bus"), 1)
        self.assertEqual(word("business centre", "bus"), 0)
        self.assertEqual(word("hotel", "tel"), 0)
        self.assertEqual(word("a bus.", "bus"), 1)
        self.assertEqual(word("bus", "bus"), 1)
        self.assertEqual(word("2bus", "bus"), 0)
        self.assertEqual(word("bus2", "bus"), 0)
        self.assertEqual(word("aaa", "aaa"), 1)
        self.assertEqual(word("aaaa", "aaa"), 0)
        self.assertEqual(word("a aaa a", "aaa"), 1)
        # Needle stays literal, never a regex.
        self.assertEqual(word("a.c", "a.c"), 1)
        self.assertEqual(word("abc", "a.c"), 0)
        self.assertEqual(word(None, "bus"), 0)
        self.assertEqual(word("bus", None), 0)
        self.assertEqual(word("bus", ""), 0)

    def test_dense_near_match_fast(self):
        text = "a" * 10_000
        result, elapsed = best_of(lambda: sum(
            hindi_search.contains_word_boundary(text, "aaa")
            for _ in range(100)))
        self.assertEqual(result, 0)
        self.assertLess(elapsed, 0.5)

    def test_short_latin_charge_factor(self):
        self.assertEqual(ta._hi_needles_scan_factor(["aaa"]),
                         ta.SHORT_LATIN_WORD_SCAN_FACTOR)
        self.assertEqual(ta._hi_needles_scan_factor(["kitab"]),
                         1)
        self.assertEqual(
            ta._hi_needles_scan_factor(["bus", "बस"]),
            ta.SHORT_LATIN_WORD_SCAN_FACTOR + 1)
        # Plain substring charges are untouched.
        self.assertEqual(ta._needles_scan_factor(["aaa"]), 1)

    def test_live_dense_rows_fast_and_charged(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table(
            "notes",
            [Column("title", "text", searchable=True,
                    indexed=False)], ADMIN)
        api.set_permissions("notes", ADMIN, read_rule="member",
                            write_rule="member")
        for _ in range(100):
            api.insert("notes", {"title": "a" * 10_000}, RAM)
        start = time.perf_counter()
        total = api.list_rows(
            "notes", RAM,
            filters=[("title", "search_hi", "aaa")],
            limit=5)["total"]
        elapsed = time.perf_counter() - start
        self.assertEqual(total, 0)
        # Pre-fix live shape: 2.5 s. Generous bound.
        self.assertLess(elapsed, 2.0)
        # Exact contains still finds every row.
        self.assertEqual(
            api.list_rows(
                "notes", RAM,
                filters=[("title", "contains", "aaa")],
                limit=5)["total"], 100)
        # Charge reflects the word-boundary verify: shadow
        # 1,000,000 bytes x factor 4 x weight 2 + 100 x 1024
        # = 8,102,400, so a 5 MB budget refuses honestly
        # (the old instr charge, 2,102,400, would pass).
        old = ta.MAX_AGGREGATE_SCAN_BYTES
        ta.MAX_AGGREGATE_SCAN_BYTES = 5_000_000
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", old)
        with self.assertRaises(TableError) as ctx:
            api.list_rows(
                "notes", RAM,
                filters=[("title", "search_hi", "aaa")],
                limit=5)
        self.assertIn("8102400", str(ctx.exception))

    def test_legit_hindi_search_still_correct(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table(
            "notes",
            [Column("title", "text", searchable=True,
                    indexed=False)], ADMIN)
        api.set_permissions("notes", ADMIN, read_rule="member",
                            write_rule="member")
        for title in ("मेरी किताब", "kitab ghar",
                      "business centre", "bus stop",
                      "दुकान खुली है"):
            api.insert("notes", {"title": title}, RAM)

        def total(term):
            return api.list_rows(
                "notes", RAM,
                filters=[("title", "search_hi", term)],
                limit=10)["total"]

        self.assertEqual(total("kitab"), 2)
        self.assertEqual(total("किताब"), 2)
        # Short Latin synonym matches whole words only.
        self.assertEqual(total("bus"), 1)
        self.assertEqual(total("shop"), 1)


if __name__ == "__main__":
    unittest.main()
