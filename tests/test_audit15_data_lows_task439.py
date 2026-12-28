"""Task 439: Audit15 Data Lows L1-L6 regressions.

L1 remote-fetch formulas IMAGE/STOCKHISTORY/TRANSLATE refused
   like WEBSERVICE; ordinary formulas and the names as data pass.
L2 PDF FileAttachment / /EF embedded files refused, including
   hex-escaped names; benign page/link PDFs pass.
L3 zip inner .shtml/.htaccess refused; benign inner files pass.
L4 preview id is the real 32-hex record id, not always 0;
   poisoned ids still report 0.
L5 CSV JSON cell duplicate keys refused typed (also nested and
   escape-spelled); distinct keys pass.
L6 text <a ping> beacon refused like an on* handler; plain
   links, prose ping= and quoted ping= captions pass.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit15_data_lows_task439 -v
"""
from __future__ import annotations

import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.csv_import import _CellError, coerce_cell  # noqa: E402
from gharbase.preview import preview_metadata  # noqa: E402
from gharbase.storage import (  # noqa: E402
    StorageError, UnsafeArchiveError, UploadJail,
    _formula_has_active, _pdf_window_has_active, _text_has_active)

PDF_OK = (b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
          b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
          b"3 0 obj<</Type/Page/Parent 2 0 R"
          b"/MediaBox[0 0 612 792]/Annots[4 0 R]>>endobj\n"
          b"4 0 obj<</Type/Annot/Subtype/Link/Rect[0 0 100 20]"
          b"/A<</S/URI/URI(https://example.invalid/)>>>>endobj\n"
          b"%%EOF")


def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


def make_xlsx(formula):
    return make_zip({
        "[Content_Types].xml": "<Types/>",
        "_rels/.rels": "<Relationships/>",
        "xl/workbook.xml": "<workbook><sheets/></workbook>",
        "xl/worksheets/sheet1.xml": (
            "<worksheet><sheetData><row><c><f>" + formula
            + "</f></c></row></sheetData></worksheet>"),
    })


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jail = UploadJail(Path(self.tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def store(self, name, data):
        return self.jail.store("owner-a", name, data)


class L1RemoteFetchFormulas(JailCase):
    def test_remote_fetch_functions_refused(self):
        for formula in (
                'IMAGE("https://example.invalid/x.png")',
                "_xlfn.IMAGE(A1)",
                'STOCKHISTORY("MSFT",TODAY()-1,TODAY())',
                '_xlfn.STOCKHISTORY("MSFT")',
                'TRANSLATE(A1,"en","hi")',
                "image(A1)", "SUM(TRANSLATE(A1))"):
            with self.subTest(formula=formula):
                self.assertTrue(_formula_has_active(formula))

    def test_legit_formulas_accepted(self):
        for formula in (
                "SUM(A1:A9)", '"IMAGE(x) is data"',
                "MyImage(A1)", "SUM(Table1[Image])",
                "CONCAT(A1,\" translate stockhistory\")"):
            with self.subTest(formula=formula):
                self.assertFalse(_formula_has_active(formula))

    def test_end_to_end_xlsx(self):
        with self.assertRaises(UnsafeArchiveError):
            self.store("bad.xlsx", make_xlsx(
                'IMAGE("https://example.invalid/x.png")'))
        self.store("ok.xlsx", make_xlsx("SUM(A1:A9)"))


class L2PdfEmbeddedFile(JailCase):
    def test_file_attachment_and_ef_refused(self):
        for window in (
                b"<</Type/Annot/Subtype/FileAttachment"
                b"/FS<</Type/Filespec/F(x.txt)"
                b"/EF<</F 5 0 R>>>>>>",
                b"<</EF<</F 5 0 R>>>>",
                b"<</Subtype/File#41ttachment>>",
                b"<</#45#46<</F 5 0 R>>>>",
                b"<</E#46<</F 5 0 R>>>>"):
            with self.subTest(window=window):
                self.assertTrue(_pdf_window_has_active(window))

    def test_benign_pdf_accepted(self):
        self.assertFalse(_pdf_window_has_active(PDF_OK))
        self.store("ok.pdf", PDF_OK)

    def test_end_to_end_attachment_pdf_refused(self):
        bad = PDF_OK.replace(
            b"/Subtype/Link", b"/Subtype/FileAttachment"
            b"/FS<</EF<</F 4 0 R>>>>")
        with self.assertRaises(StorageError):
            self.store("bad.pdf", bad)


class L3ZipInnerActive(JailCase):
    def test_shtml_and_htaccess_refused(self):
        for name in ("page.shtml", "sub/page.SHTML", ".htaccess",
                     "sub/.htaccess"):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeArchiveError):
                    self.store("bad.zip", make_zip(
                        {name: "namaste", "ok.txt": "chai"}))

    def test_benign_zip_accepted(self):
        self.store("ok.zip", make_zip({
            "notes.txt": "namaste duniya",
            "data.csv": "naam,rakam\nchai,10\n",
            ".gitignore": "*.pyc\n"}))


class L4PreviewId(unittest.TestCase):
    def _preview(self, record_id):
        record = SimpleNamespace(
            id=record_id, original_name="kitab.txt",
            extension=".txt", content_type="text/plain", size=5,
            created_at="2026-12-28T00:00:00+00:00")
        return preview_metadata(record, io.BytesIO(b"kitab"))

    def test_real_32_hex_id_reported(self):
        record_id = "0123456789abcdef" * 2
        self.assertEqual(self._preview(record_id)["id"], record_id)

    def test_int_id_still_reported(self):
        self.assertEqual(self._preview(7)["id"], 7)

    def test_poisoned_id_reports_zero(self):
        for bad in (None, True, "xyz", "a" * 31, "g" * 32,
                    "a" * 32 + " ", 1.5):
            with self.subTest(bad=bad):
                self.assertEqual(self._preview(bad)["id"], 0)


class L5CsvJsonDuplicateKeys(unittest.TestCase):
    def test_duplicate_keys_refused_typed(self):
        for cell in ('{"a":1,"a":2}',
                     '{"a":{"b":1,"b":2}}',
                     '[{"x":1,"x":2}]',
                     '{"a":1,"\\u0061":2}'):
            with self.subTest(cell=cell):
                with self.assertRaises(_CellError) as caught:
                    coerce_cell("json", cell, "data")
                self.assertIn("duplicate key", caught.exception.en)

    def test_distinct_keys_accepted(self):
        self.assertEqual(
            coerce_cell("json", '{"a":1,"b":{"a":2}}', "data"),
            {"a": 1, "b": {"a": 2}})
        self.assertEqual(
            coerce_cell("json", '[{"a":1},{"a":2}]', "data"),
            [{"a": 1}, {"a": 2}])


class L6TextPingBeacon(JailCase):
    def test_ping_attribute_refused(self):
        for text in (
                '<a ping="https://example.invalid/track" '
                'href="https://example.invalid/">x</a>',
                "<area ping = 'https://example.invalid/'>",
                '<a href="https://example.invalid/"'
                'ping="https://example.invalid/">x</a>',
                '<a p&#105;ng="https://example.invalid/">x</a>'):
            with self.subTest(text=text):
                self.assertTrue(_text_has_active(text.lower()))

    def test_legit_text_accepted(self):
        for text in (
                '<a href="https://example.invalid/">x</a>',
                "ping=1 is a prose setting, not a tag",
                '<img alt="ping=x caption">',
                "the word ping alone"):
            with self.subTest(text=text):
                self.assertFalse(_text_has_active(text.lower()))

    def test_end_to_end_text_upload(self):
        with self.assertRaises(StorageError):
            self.store("bad.txt",
                       b'<a ping="https://example.invalid/t">x</a>')
        self.store("ok.txt", b"namaste duniya\n")


if __name__ == "__main__":
    unittest.main()
