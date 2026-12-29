"""Task 475 slice-data: Audit18 data Lows L1-L4 fixes.

L1 text active-scan URL-attribute vocabulary (background/dynsrc/
srcset/style-url), L2 Word HYPERLINK javascript: field (the
MACROBUTTON field and external hyperlink-rel scheme checks
landed with Audit17 in canonical v63 and are pinned here),
L3 formula lead-junk invisible chars (U+034F/U+061C/tag chars),
L4 JSON shared-reference DAG string-byte budget (table_api and
the realtime publish/format_sse twin). The Audit18 Mediums are
a parallel branch and are not touched here. Legitimate
docx/xlsx/pdf/csv/zip/text shapes and normal hyperlinks keep
passing. Fake data only, offline.
"""
from __future__ import annotations

import io
import json
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import realtime, storage  # noqa: E402
from gharbase.csv_import import cell_is_formula, formula_safe_cell  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402
from gharbase.table_api import (MAX_JSON_LEN, Actor, TableAPI,  # noqa: E402
                               _json_depth_exceeded,
                               _json_has_forbidden_control)
from gharbase.table_api import ValidationError as TableError  # noqa: E402

CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/package/'
      '2006/content-types">'
      '<Default Extension="rels" ContentType="application/vnd.'
      'openxmlformats-package.relationships+xml"/>'
      '<Default Extension="xml" ContentType="application/xml"/>'
      '<Override PartName="/word/document.xml" ContentType='
      '"application/vnd.openxmlformats-officedocument.'
      'wordprocessingml.document.main+xml"/></Types>')
RELS = ('<?xml version="1.0"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.'
        'org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.'
        'openxmlformats.org/officeDocument/2006/relationships/'
        'officeDocument" Target="word/document.xml"/>'
        '</Relationships>')
HYPERLINK_REL = (
    '<Relationships xmlns="http://schemas.openxmlformats.org/'
    'package/2006/relationships">'
    '<Relationship Id="rId9" Type="http://schemas.'
    'openxmlformats.org/officeDocument/2006/relationships/'
    'hyperlink" Target="{target}" TargetMode="External"/>'
    '</Relationships>')


def make_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_docx(document=None, extra=None):
    entries = {
        "[Content_Types].xml": CT,
        "_rels/.rels": RELS,
        "word/document.xml": document or (
            '<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
            "<w:t>namaste</w:t></w:r></w:p></w:body>"
            "</w:document>"),
    }
    entries.update(extra or {})
    return make_zip(entries)


def field_docx(instruction):
    return make_docx(
        '<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
        f"<w:instrText> {instruction} </w:instrText>"
        "</w:r></w:p></w:body></w:document>")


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
        self.jail = UploadJail(str(Path(self.tmp.name) / "jail"))
        self.addCleanup(self.jail.close)

    def store(self, name, data):
        return self.jail.store("owner-a", name, io.BytesIO(data))


class TestL1TextUrlAttributes(JailCase):
    def test_active_url_attributes_refused(self):
        for shape in (
                '<body background="javascript:alert(1)">hi',
                '<img dynsrc="javascript:alert(1)">',
                '<img lowsrc="vbscript:alert(1)">',
                '<img srcset="javascript:alert(1)">',
                '<img srcset="a.png 1x, javascript:alert(1) 2x">',
                '<video poster="data:text/html;base64,PHNjcmlwdD4=">'
                "</video>",
                '<blockquote cite="javascript:alert(1)">q'
                "</blockquote>",
                '<div style="background:url(javascript:alert(1))">'
                "x</div>",
                "<div style=\"background: url( 'javascript:x' )\">"
                "x</div>",
                '<div style="width:expression(alert(1))">x</div>',
                r'<div style="background:url(\6a avascript:x)">x'
                "</div>",
                r'<div style="background:url(\00006aavascript:x)">'
                "x</div>",
                '<div style="background:url(/*x*/javascript:x)">'
                "x</div>",
                '<a href="&#74;avascript:alert(1)">x</a>'):
            with self.subTest(shape=shape):
                self.assertTrue(storage._text_has_active(shape))
                with self.assertRaises(ValidationError):
                    self.store("x.txt", shape.encode())

    def test_active_shape_in_inner_zip_txt_refused(self):
        data = make_zip({
            "notes.txt": '<img dynsrc="javascript:alert(1)">'})
        with self.assertRaises(ValidationError):
            self.store("x.zip", data)

    def test_legit_attributes_and_style_still_store(self):
        text = (
            '<img src="a.png" srcset="a.png 1x, b.png 2x" '
            'alt="chai">\n'
            '<video poster="https://example.com/p.png"></video>\n'
            '<blockquote cite="https://example.com/q">q'
            "</blockquote>\n"
            '<div style="color:red;'
            'background:url(https://example.com/a.png)">x</div>\n'
            '<div style="background:'
            'url(data:image/png;base64,AAAA)">x</div>\n'
            '<p style="font-weight:bold">namaste</p>\n'
            '<a href="https://example.com">link</a>\n'
            "prose: javascript: and background=javascript: "
            "outside a tag\n")
        stored = self.store("ok.md", text.encode())
        self.assertEqual(stored.original_name, "ok.md")


class TestL2WordHyperlinkField(JailCase):
    def test_hyperlink_active_scheme_field_refused(self):
        for instruction in (
                'HYPERLINK "javascript:alert(1)"',
                "HYPERLINK javascript:alert(1)",
                'HYPERLINK "vbscript:alert(1)"',
                'HYPERLINK "data:text/html;base64,PHNjcmlwdD4="',
                r'HYPERLINK \o "tip" "javascript:alert(1)"',
                r'HYPERLINK \o"tip" "javascript:alert(1)"',
                'HYPERLINK " JaVaScRiPt:alert(1)"'):
            with self.subTest(instruction=instruction):
                with self.assertRaises(ValidationError):
                    self.store("x.docx", field_docx(instruction))

    def test_fldsimple_hyperlink_refused(self):
        doc = make_docx(
            '<w:document xmlns:w="urn:x"><w:body><w:p>'
            '<w:fldSimple w:instr=" HYPERLINK '
            '&quot;javascript:alert(1)&quot; ">'
            "<w:r><w:t>x</w:t></w:r></w:fldSimple>"
            "</w:p></w:body></w:document>")
        with self.assertRaises(ValidationError):
            self.store("x.docx", doc)

    def test_macrobutton_and_external_rel_pinned(self):
        # Landed with Audit17 (in v63); Audit18 L2 pins them.
        with self.assertRaises(ValidationError):
            self.store("x.docx", field_docx("MACROBUTTON Evil Click"))
        with self.assertRaises(ValidationError):
            self.store("x.docx", make_docx(extra={
                "word/_rels/document.xml.rels":
                HYPERLINK_REL.format(target="javascript:alert(1)")}))

    def test_excel_hyperlink_formula_active_refused(self):
        with self.assertRaises(ValidationError):
            self.store("x.xlsx", make_xlsx(
                'HYPERLINK("javascript:alert(1)","x")'))
        with self.assertRaises(ValidationError):
            self.store("x.xlsx", make_xlsx(
                'HYPERLINK("java"&amp;"script:alert(1)","x")'))

    def test_legit_hyperlinks_still_store(self):
        for instruction in (
                'HYPERLINK "https://example.com"',
                'HYPERLINK "mailto:chai@example.com"',
                r'HYPERLINK \l "_Toc123"',
                r'HYPERLINK "https://example.com" \o "tip"',
                "PAGE"):
            with self.subTest(instruction=instruction):
                stored = self.store(
                    "ok.docx", field_docx(instruction))
                self.assertEqual(stored.original_name, "ok.docx")
        stored = self.store("ok.docx", make_docx(extra={
            "word/_rels/document.xml.rels":
            HYPERLINK_REL.format(target="https://example.com")}))
        self.assertEqual(stored.original_name, "ok.docx")
        stored = self.store("ok.xlsx", make_xlsx(
            'HYPERLINK("https://example.com","x")'))
        self.assertEqual(stored.original_name, "ok.xlsx")
        stored = self.store("ok.xlsx", make_xlsx("SUM(A1:A9)"))
        self.assertEqual(stored.original_name, "ok.xlsx")


class TestL3FormulaLeadJunk(JailCase):
    CHARS = ("\u034f", "\u061c", "\u180e", "\U000e0001",
             "\U000e0041", "\U000e007f")

    def test_invisible_prefixed_formula_judged(self):
        for ch in self.CHARS:
            with self.subTest(ch=hex(ord(ch))):
                self.assertTrue(cell_is_formula(ch + "=cmd"))
                self.assertTrue(cell_is_formula(ch + "+cmd"))
                self.assertEqual(
                    formula_safe_cell(ch + "=cmd"),
                    "'" + ch + "=cmd")
                with self.assertRaises(ValidationError):
                    self.store(
                        "x.csv",
                        ("a,b\n" + ch + "=cmd,2\n").encode())
                with self.assertRaises(ValidationError):
                    self.store(
                        "x.txt",
                        ("a,b\n" + ch + "=cmd,2\n").encode())

    def test_legit_csv_and_text_still_store(self):
        stored = self.store(
            "ok.csv", "name,amount\nchai,10\n-5,2\n".encode())
        self.assertEqual(stored.original_name, "ok.csv")
        # Invisible char before ordinary data is not a formula.
        self.assertFalse(cell_is_formula("\u034fchai"))
        self.assertEqual(formula_safe_cell("\u061cchai"),
                         "\u061cchai")


class TestL4JsonDagStringBudget(unittest.TestCase):
    def test_shared_string_dag_refused_on_budget(self):
        dag = ["x" * 10000] * 6000
        self.assertTrue(_json_depth_exceeded(dag))
        self.assertTrue(_json_has_forbidden_control(dag))
        # Shared dict: keys expand on dumps too.
        shared = {"k" * 5000: 1}
        self.assertTrue(_json_depth_exceeded([shared] * 100))
        # Shared huge ints: digit expansion charged.
        self.assertTrue(_json_depth_exceeded([10 ** 5000] * 20))
        cycle = []
        cycle.append(cycle)
        self.assertTrue(_json_depth_exceeded(cycle))

    def test_insert_refuses_fast(self):
        admin = Actor("admin1", "admin")
        alice = Actor("alice", "member")
        api = TableAPI(":memory:")
        api.create_table(
            "t", [{"name": "data", "type": "json"}], admin)
        api.set_permissions(
            "t", admin, read_rule="member", write_rule="member",
            owner_only=True)
        start = time.time()
        with self.assertRaises(TableError):
            api.insert("t", {"data": ["x" * 10000] * 6000}, alice)
        # Was ~4.8 s (scan + dumps before the size refusal).
        self.assertLess(time.time() - start, 2.0)

    def test_within_cap_values_not_refused(self):
        for value in (
                "x" * (MAX_JSON_LEN - 2),
                ["a"] * 16000,
                [1] * 30000,
                {"a": [1, {"b": 2}], "naam": "chai"},
                {"k" * 100: "v" * 100}):
            encoded = json.dumps(
                value, ensure_ascii=False,
                separators=(",", ":"), sort_keys=True)
            self.assertLessEqual(len(encoded), MAX_JSON_LEN)
            self.assertFalse(_json_depth_exceeded(value))
            self.assertFalse(_json_has_forbidden_control(value))

    def test_realtime_publish_and_sse_refuse_before_dumps(self):
        dag = ["x" * 10000] * 6000
        bus = realtime.EventBus()
        start = time.time()
        with self.assertRaises(realtime.RealtimeError):
            bus.publish("t.x", dag)
        self.assertLess(time.time() - start, 2.0)
        event = realtime.Event(
            id=1, topic="t.x", type="message", data=dag,
            published_at=0)
        with self.assertRaises(realtime.RealtimeError):
            realtime.format_sse(event)
        # Legit payloads at/under the cap still publish/render.
        result = bus.publish("t.x", {"a": "x" * 60000})
        self.assertEqual(result.delivered, 0)
        ok = realtime.Event(
            id=2, topic="t.x", type="message",
            data={"a": "chai"}, published_at=0)
        self.assertIn('"chai"', realtime.format_sse(ok))


class TestLegitFilesStillStore(JailCase):
    def test_docx_xlsx_pdf_csv_zip(self):
        stored = self.store("ok.docx", make_docx())
        self.assertEqual(stored.original_name, "ok.docx")
        stored = self.store("ok.xlsx", make_xlsx("SUM(A1:A9)"))
        self.assertEqual(stored.original_name, "ok.xlsx")
        stored = self.store(
            "ok.pdf",
            b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n"
            b"trailer<<>>\n%%EOF")
        self.assertEqual(stored.original_name, "ok.pdf")
        stored = self.store("ok.csv", b"a,b\n1,2\n")
        self.assertEqual(stored.original_name, "ok.csv")
        stored = self.store("ok.zip", make_zip({
            "notes.txt": "namaste duniya",
            "data.csv": "a,b\n1,2\n"}))
        self.assertEqual(stored.original_name, "ok.zip")


if __name__ == "__main__":
    unittest.main()
