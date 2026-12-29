"""Task 499: Audit20 data Lows (L1-L5) regression pins.

L1 Slash-separated handler/ping attributes pass text scan.
L2 HYPERLINK javascript: via CHAR/CONCAT/TEXTJOIN/UNICHAR.
L3 OOXML remote/info vocabulary next shapes (PY/COPILOT/
   FIELDVALUE, CELL("filename")/INFO("directory"), Word
   FILENAME/USERNAME/USERADDRESS/USERINITIALS fields,
   a:hlinkMouseOver, w:updateFields).
L4 Zip dangerous inner extensions, next set.
L5 CSV header width cap fires after materialising millions
   of cells.

Legitimate text/docx/xlsx/zip/csv shapes are pinned stored.
Fake data only, offline. Run:
python3 -m unittest tests.test_audit20_data_lows_task499 -v
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.csv_import import CsvImportError, parse_csv_bytes
from gharbase.storage import UploadJail, ValidationError


def docx(instr=None, extra=None, body=""):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.'
            'openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/'
            'xml"/><Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/>'
            '</Types>')
        z.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://'
            'schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="word/document.xml"/>'
            '</Relationships>')
        field = ""
        if instr:
            field = (
                '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
                '<w:r><w:instrText xml:space="preserve"> '
                f'{escape(instr)} </w:instrText></w:r>'
                '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
                '<w:r><w:t>Click</w:t></w:r>'
                '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://'
            'schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:a="http://schemas.openxmlformats.org/drawingml/'
            '2006/main" xmlns:r="http://schemas.openxmlformats.'
            'org/officeDocument/2006/relationships"><w:body>'
            f'{field}{body}<w:p><w:r><w:t>hello</w:t></w:r></w:p>'
            '</w:body></w:document>')
        for key, value in (extra or {}).items():
            z.writestr(key, value)
    return bio.getvalue()


def xlsx(formula):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.'
            'openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/'
            'xml"/><Override PartName="/xl/workbook.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.spreadsheetml.worksheet+xml"/></Types>')
        z.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://'
            'schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/'
            'officeDocument" Target="xl/workbook.xml"/>'
            '</Relationships>')
        z.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0"?><workbook xmlns="http://schemas.'
            'openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/office'
            'Document/2006/relationships"><sheets><sheet name="S" '
            'sheetId="1" r:id="rId1"/></sheets></workbook>')
        z.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://'
            'schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/'
            'worksheet" Target="worksheets/sheet1.xml"/>'
            '</Relationships>')
        z.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0"?><worksheet xmlns="http://schemas.'
            'openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
            '<row r="1"><c r="A1"><f>' + escape(formula) +
            '</f><v>1</v></c></row></sheetData></worksheet>')
    return bio.getvalue()


def zip_of(name, data=b"hello"):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr(name, data)
    return bio.getvalue()


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(os.path.join(self.td.name, "jail"))

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))


class TestL1SlashHandler(JailCase):
    def test_slash_separated_handlers_refused(self):
        for text in (
                '<img src="x"/onerror=alert(1)>',
                '<details open/ontoggle=alert(1)>',
                '<a href="x"/onclick=alert(1)>',
                '<img src="x"//onerror=alert(1)>',
                "<img src='x'/onerror=alert(1)>",
                '<input disabled/onclick=alert(1)>',
                '<a href="https://example.invalid"'
                '/ping="https://example.invalid">x</a>'):
            with self.subTest(text=text):
                self.assertTrue(S._text_has_active(text.lower()))
                self.assertRefused("notes.txt", text.encode())

    def test_legit_slash_shapes_stored(self):
        for text in (
                '<img src="photo.png" alt="onerror=x caption">',
                '<img src="a.png"/>',
                '<details open><summary>hi</summary></details>',
                '<a href="https://example.invalid/path">x</a>',
                # Slash inside an unquoted value is value text,
                # not an attribute separator.
                '<img src=photo/onerror=x>',
                '<a href=/online=1>x</a>',
                "plain notes, onerror and ping= mentioned\n"):
            with self.subTest(text=text):
                self.assertFalse(S._text_has_active(text.lower()))
                self.assertStored("notes.txt", text.encode())


class TestL2HyperlinkStatic(JailCase):
    def test_static_scheme_constructors_refused(self):
        for formula in (
                'HYPERLINK(CHAR(106)&"avascript:alert(1)","x")',
                'HYPERLINK("java"&CHAR(115)&"cript:alert(1)","x")',
                'HYPERLINK(CONCAT("java","script:alert(1)"),"x")',
                'HYPERLINK(TEXTJOIN("",TRUE,"java",'
                '"script:alert(1)"),"x")',
                'HYPERLINK(UNICHAR(106)&"avascript:alert(1)","x")',
                'HYPERLINK(CONCATENATE("java","script:x"),"x")',
                'HYPERLINK(_xlfn.CONCAT("java","script:x"),"x")',
                'HYPERLINK(_xlfn.TEXTJOIN("",TRUE,"java",'
                '"script:x"),"x")',
                'HYPERLINK(CONCAT(CHAR(106),"avascript:x"),"x")',
                'HYPERLINK(CHAR(50+14*4)&"avascript:x","x")',
                'HYPERLINK("vbscript:x","x")',
                'HYPERLINK(CONCAT("data:text/html",A1),"x")',
                # Known active prefix, unknown tail.
                'HYPERLINK(CONCAT("javascript:",A1),"x")'):
            with self.subTest(formula=formula):
                self.assertTrue(S._formula_has_active(formula))
                self.assertRefused("a.xlsx", xlsx(formula))

    def test_legit_and_unknown_targets_stored(self):
        for formula in (
                'HYPERLINK("https://example.invalid","x")',
                'HYPERLINK(CONCAT("https://","example.invalid"),'
                '"x")',
                'HYPERLINK(CHAR(104)&"ttps://example.invalid",'
                '"x")',
                'HYPERLINK(TEXTJOIN("",TRUE,"https://",'
                '"example.invalid"),"x")',
                # Cell-reference targets stay unjudgeable.
                'HYPERLINK(A1,"x")',
                'HYPERLINK("java"&A1,"x")',
                'HYPERLINK(CONCAT(A1,"script:x"),"x")',
                'SUM(A1:A9)'):
            with self.subTest(formula=formula):
                self.assertFalse(S._formula_has_active(formula))
                self.assertStored("a.xlsx", xlsx(formula))


class TestL3OoxmlVocab(JailCase):
    def test_remote_formulas_refused(self):
        for formula in (
                'PY("import os")', '_xlfn.PY("x")',
                'COPILOT("summarize",A1)',
                'FIELDVALUE(A1,"Price")',
                'CELL("filename",A1)', 'INFO("directory")',
                'CELL(CHAR(102)&"ilename",A1)',
                'WEBSERVICE("https://example.invalid")'):
            with self.subTest(formula=formula):
                self.assertTrue(S._formula_has_active(formula))
                self.assertRefused("a.xlsx", xlsx(formula))

    def test_ordinary_info_formulas_stored(self):
        for formula in (
                'CELL("width",A1)', 'CELL("address",A1)',
                'INFO("system")', 'INFO("numfile")',
                'CONCAT(A1," translate stockhistory")'):
            with self.subTest(formula=formula):
                self.assertFalse(S._formula_has_active(formula))
                self.assertStored("a.xlsx", xlsx(formula))

    def test_identity_fields_refused_page_stored(self):
        for instr in (r"FILENAME \p", "FILENAME", "USERNAME",
                      "USERADDRESS", "USERINITIALS"):
            with self.subTest(instr=instr):
                self.assertTrue(
                    S._field_instruction_has_active(instr))
                self.assertRefused("a.docx", docx(instr))
        self.assertStored("a.docx", docx("PAGE"))
        self.assertStored("a.docx", docx())

    def test_hlink_mouseover_refused_click_stored(self):
        hover = ('<w:p><w:r><a:hlinkMouseOver r:id="rId1"/>'
                 '</w:r></w:p>')
        click = ('<w:p><w:r><a:hlinkClick r:id="rId1"/>'
                 '</w:r></w:p>')
        self.assertTrue(S._ooxml_xml_has_active(hover))
        self.assertTrue(S._ooxml_marker_text_has_active(hover))
        self.assertRefused("a.docx", docx(body=hover))
        self.assertStored("a.docx", docx(body=click))

    def test_update_fields_on_refused_off_stored(self):
        def settings(val):
            attr = f' w:val="{val}"' if val is not None else ""
            return {
                "word/settings.xml":
                '<?xml version="1.0"?><w:settings xmlns:w="http://'
                'schemas.openxmlformats.org/wordprocessingml/2006/'
                f'main"><w:updateFields{attr}/></w:settings>'}
        for val in ("true", "1", "on", None):
            with self.subTest(val=val):
                self.assertRefused(
                    "a.docx", docx(extra=settings(val)))
        for val in ("false", "0", "off"):
            with self.subTest(val=val):
                self.assertStored(
                    "a.docx", docx(extra=settings(val)))


class TestL4ZipInnerExt(JailCase):
    def test_next_set_refused(self):
        for ext in ("iqy", "oqy", "dqy", "odc", "udl", "dsn",
                    "xll", "xlc", "ahk", "au3", "msix", "appx",
                    "wim", "webloc", "pem", "key", "p12",
                    # Audit19 twins pinned again.
                    "wsc", "qcow2", "vdi", "ova"):
            with self.subTest(ext=ext):
                self.assertRefused("a.zip", zip_of(f"x.{ext}"))
                self.assertRefused(
                    "a.zip", zip_of(f"folder/X.{ext.upper()}"))

    def test_legit_zip_stored(self):
        self.assertStored("a.zip", zip_of("notes.txt"))
        self.assertStored("a.zip", zip_of("data.csv", b"a,b\n1,2\n"))


class TestL5CsvHeaderWidth(unittest.TestCase):
    def test_million_cell_header_refused_fast(self):
        data = b"x," * 1_000_000 + b"\n1\n"
        start = time.time()
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(data)
        self.assertEqual(ctx.exception.code, "csv_too_wide")
        # Was ~4.2 s (materialise + strip + per-header checks)
        # before the cap moved into the first-record scan.
        self.assertLess(time.time() - start, 2.0)

    def test_wide_header_behind_blank_row_refused_fast(self):
        data = b",,\n" + b"x," * 200_000 + b"\n1\n"
        start = time.time()
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(data)
        self.assertEqual(ctx.exception.code, "csv_too_wide")
        self.assertLess(time.time() - start, 2.0)

    def test_width_boundary_and_delimiters(self):
        ok = (b",".join(b"h%d" % i for i in range(64)) + b"\n"
              + b",".join(b"1" for _ in range(64)) + b"\n")
        parsed = parse_csv_bytes(ok)
        self.assertEqual(len(parsed["headers"]), 64)
        self.assertEqual(len(parsed["rows"]), 1)
        wide = b",".join(b"h%d" % i for i in range(65)) + b"\n"
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(wide)
        self.assertEqual(ctx.exception.code, "csv_too_wide")
        # Quoted delimiters do not count towards width, and
        # delimiter detection is unchanged.
        parsed = parse_csv_bytes(b'"a,b,c";d\nx;y\n')
        self.assertEqual(parsed["headers"], ["a,b,c", "d"])
        self.assertEqual(parsed["delimiter"], ";")
        parsed = parse_csv_bytes(b'"a\nb",c\nx,y\n')
        self.assertEqual(parsed["headers"], ["a\nb", "c"])
        # A narrow all-blank first row is still skipped.
        parsed = parse_csv_bytes(b",,,\na,b\n1,2\n")
        self.assertEqual(parsed["headers"], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
