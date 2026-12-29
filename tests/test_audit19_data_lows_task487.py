"""Task 487: Audit19 data Lows (L1-L8) regression pins.

L1 OOXML active vocabulary next shapes (GOTOBUTTON, VML href,
   frameset frame src, dataConsolidate external dataRef,
   webPublishItem destinationFile, hyperlink location scheme).
L2 Text active-scan poster/cite/lowsrc javascript: (Audit18
   completion pinned) + style expression()/behavior:/
   -moz-binding.
L3 Zip dangerous inner extensions, next set.
L4 PDF external stream /F + /FFilter, bounded MediaBox /
   CropBox / UserUnit geometry.
L5 Image frame/canvas geometry (GIF frame, WebP VP8/ANMF
   frame) + JPEG SOF past the 256 KiB head window.
L6 Table quota physical undercount (plain/json factor), empty
   searchable-table schema charge + table-count cap.
L7 Realtime trailing-newline topic/event_type (\\Z).
L8 Spoofing-character next set in preview/filename/CSV header
   (and formula lead junk).

Legitimate docx/xlsx/pdf/csv/zip/images are pinned stored.
Fake data only, offline. Run:
python3 -m unittest tests.test_audit19_data_lows_task487 -v
"""

from __future__ import annotations

import io
import os
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import csv_import as C
from gharbase import preview as P
from gharbase import realtime as R
from gharbase import table_api as T
from gharbase.storage import UploadJail, ValidationError
from gharbase.table_api import Actor, QuotaExceededError, TableAPI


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
                f'{instr} </w:instrText></w:r>'
                '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
                '<w:r><w:t>Click</w:t></w:r>'
                '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://'
            'schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:v="urn:schemas-microsoft-com:vml"><w:body>'
            f'{field}{body}<w:p><w:r><w:t>hello</w:t></w:r></w:p>'
            '</w:body></w:document>')
        for key, value in (extra or {}).items():
            z.writestr(key, value)
    return bio.getvalue()


def xlsx(sheet="", book=""):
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
            f'sheetId="1" r:id="rId1"/></sheets>{book}</workbook>')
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
            '<row r="1"><c r="A1"><v>1</v></c></row></sheetData>'
            f'{sheet}</worksheet>')
    return bio.getvalue()


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return bio.getvalue()


def gif(canvas_w, canvas_h, frame_w, frame_h):
    return (b"GIF89a" + struct.pack("<HH", canvas_w, canvas_h)
            + bytes([0, 0, 0]) + b","
            + struct.pack("<HHHH", 0, 0, frame_w, frame_h)
            + bytes([0]) + bytes([2, 2, 0x44, 0x01, 0]) + b";")


def jpeg(pad, width, height):
    out, rem = b"\xff\xd8", pad
    while rem > 0:
        seg = min(rem, 65533)
        out += b"\xff\xe0" + struct.pack(">H", seg + 2) + b"A" * seg
        rem -= seg
    return (out + b"\xff\xc0" + struct.pack(">H", 17) + bytes([8])
            + struct.pack(">HH", height, width)
            + bytes([3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1])
            + b"\xff\xd9")


def webp(canvas_w, canvas_h, frame_w, frame_h, anmf=False):
    vp8x = (bytes(4) + (canvas_w - 1).to_bytes(3, "little")
            + (canvas_h - 1).to_bytes(3, "little"))
    vp8 = (b"\x00\x00\x00\x9d\x01\x2a"
           + struct.pack("<HH", frame_w, frame_h) + b"\x00" * 10)
    body = (b"WEBP" + b"VP8X" + struct.pack("<I", len(vp8x))
            + vp8x)
    if anmf:
        header = (bytes(6) + (frame_w - 1).to_bytes(3, "little")
                  + (frame_h - 1).to_bytes(3, "little")
                  + bytes(4))
        payload = header + b"VP8 " + struct.pack("<I", len(vp8)) + vp8
        body += b"ANMF" + struct.pack("<I", len(payload)) + payload
    else:
        body += b"VP8 " + struct.pack("<I", len(vp8)) + vp8
    return b"RIFF" + struct.pack("<I", len(body)) + body


def pdf(page_dict=b"", extra_obj=b""):
    return (b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\n"
            b"endobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] "
            b"/Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page "
            b"/Parent 2 0 R " + page_dict + b" >>\nendobj\n"
            + extra_obj
            + b"trailer\n<< /Root 1 0 R >>\n%%EOF\n")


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


class TestL1Ooxml(JailCase):
    def test_gotobutton_refused_page_field_stored(self):
        self.assertRefused("a.docx", docx("GOTOBUTTON Macro1 Click"))
        self.assertRefused("a.docx", docx("MACROBUTTON Macro1 Click"))
        self.assertStored("a.docx", docx("PAGE"))
        self.assertStored("a.docx", docx())

    def test_vml_shape_href_scheme(self):
        body = ('<w:p><w:r><w:pict><v:shape '
                'href="javascript:alert(1)" '
                'style="width:10pt;height:10pt">'
                '<v:textbox>click</v:textbox></v:shape>'
                '</w:pict></w:r></w:p>')
        self.assertRefused("a.docx", docx(body=body))
        self.assertStored(
            "a.docx",
            docx(body=body.replace("javascript:alert(1)",
                                   "https://example.com/x")))

    def test_frameset_frame_src(self):
        settings = (
            '<?xml version="1.0"?><w:settings xmlns:w="http://'
            'schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:frameset><w:frame '
            'w:src="https://example.invalid/evil"/></w:frameset>'
            '</w:settings>')
        self.assertRefused(
            "a.docx", docx(extra={"word/settings.xml": settings}))

    def test_data_consolidate_external_vs_internal(self):
        external = (
            '<dataConsolidate function="sum"><dataRefs count="1">'
            '<dataRef ref="[Book.xlsx]Sheet1!A1:B2">'
            '<name>Sheet1</name></dataRef></dataRefs>'
            '</dataConsolidate>')
        internal = external.replace("[Book.xlsx]Sheet1", "Sheet1")
        self.assertRefused("a.xlsx", xlsx(sheet=external))
        self.assertStored("a.xlsx", xlsx(sheet=internal))

    def test_web_publish_destination(self):
        book = ('<webPublishObjects count="1"><webPublishItem '
                'id="1" sourceObject="Sheet1" '
                'destinationFile="https://example.invalid/x.htm"/>'
                '</webPublishObjects>')
        self.assertRefused("a.xlsx", xlsx(book=book))

    def test_hyperlink_location_scheme(self):
        evil = ('<hyperlinks><hyperlink ref="A1" '
                'location="javascript:alert(1)" display="click"/>'
                '</hyperlinks>')
        legit = evil.replace("javascript:alert(1)", "Sheet1!A1")
        self.assertRefused("a.xlsx", xlsx(sheet=evil))
        self.assertStored("a.xlsx", xlsx(sheet=legit))
        self.assertStored("a.xlsx", xlsx())


class TestL2TextScan(JailCase):
    def test_url_attrs_javascript_refused_https_stored(self):
        for label, evil, legit in [
                ("poster", b'<video poster="javascript:alert(1)">'
                 b'</video>',
                 b'<video poster="https://example.com/p.jpg">'
                 b'</video>'),
                ("cite", b'<blockquote cite="javascript:alert(1)">'
                 b'x</blockquote>',
                 b'<blockquote cite="https://example.com/q">x'
                 b'</blockquote>'),
                ("lowsrc", b'<img lowsrc="javascript:alert(1)">',
                 b'<img lowsrc="https://example.com/i.jpg">'),
                ("usemap", b'<img usemap="javascript:alert(1)">',
                 b'<img usemap="#map">')]:
            with self.subTest(label=label):
                self.assertRefused("a.txt", evil)
                self.assertStored("a.txt", legit)

    def test_style_legacy_script_refused(self):
        for data in [
                b'<p style="xss:expression(alert(1))">x</p>',
                b'<p style="behavior:url(evil.htc)">x</p>',
                b'<p style="color:red; behavior : url(evil.htc)">'
                b'x</p>',
                b'<p style="-moz-binding:url(https://example.'
                b'invalid/x.xml#x)">x</p>',
                b'<p style="behav/**/ior:url(evil.htc)">x</p>']:
            with self.subTest(data=data):
                self.assertRefused("a.txt", data)

    def test_style_legit_stored(self):
        self.assertStored(
            "a.txt",
            b'<p style="color:red;background:url(https://'
            b'example.com/i.png)">x</p>')
        self.assertStored(
            "a.txt", b'<p style="--behavior: calm">x</p>')
        self.assertStored("a.txt", b"plain notes\nsecond line\n")
        self.assertStored("a.csv", b"name,qty\nchai,2\n")


class TestL3ZipExtensions(JailCase):
    def test_next_set_refused(self):
        for ext in (
                "pkl", "pickle", "joblib", "pt", "pth", "ps", "eps",
                "xsl", "xslt", "sct", "wsc", "msc",
                "settingcontent-ms", "search-ms", "library-ms",
                "cjs", "php3", "php4", "php5", "phar", "fish",
                "ksh", "csh", "lua", "tcl", "groovy", "cab", "tgz",
                "xz", "bz2", "zst", "cpio", "vmdk", "qcow2", "vdi",
                "ova", "emf", "wmf", "sqlite", "db", "class",
                "dex", "ko", "efi", "ax", "applescript", "terminal",
                "psd1", "xht", "dhtml", "kml", "svgz", "rss",
                "atom", "dtd", "ent", "npy", "npz", "h5", "hdf5",
                "onnx", "gguf", "ttf", "otf"):
            with self.subTest(ext=ext):
                self.assertRefused(
                    "a.zip", zip_of({f"evil.{ext}": b"hello world"}))

    def test_legit_zip_stored(self):
        self.assertStored("a.zip", zip_of({
            "notes.txt": b"hello\n",
            "data.csv": b"name,qty\nchai,2\n",
            "photo.gif": gif(10, 10, 10, 10),
        }))


class TestL4Pdf(JailCase):
    def test_external_stream_refused(self):
        self.assertRefused("a.pdf", pdf(extra_obj=(
            b"4 0 obj\n<< /Length 0 /F (external.dat) "
            b"/FFilter /FlateDecode >>\nstream\n\nendstream\n"
            b"endobj\n")))
        self.assertRefused("a.pdf", pdf(extra_obj=(
            b"4 0 obj\n<< /Length 0 /FDecodeParms << >> >>\n"
            b"stream\n\nendstream\nendobj\n")))
        # Hex-escaped /F spelling.
        self.assertRefused("a.pdf", pdf(extra_obj=(
            b"4 0 obj\n<< /Length 0 /#46 (external.dat) >>\n"
            b"stream\n\nendstream\nendobj\n")))

    def test_huge_geometry_refused(self):
        self.assertRefused("a.pdf", pdf(
            b"/MediaBox [0 0 10000000 10000000] /UserUnit 1000"))
        self.assertRefused("a.pdf", pdf(
            b"/MediaBox [0 0 100000 100000]"))
        self.assertRefused("a.pdf", pdf(
            b"/CropBox [0 0 612 100000]"))
        self.assertRefused("a.pdf", pdf(
            b"/MediaBox [0 0 612 792] /UserUnit 1000"))
        # Effective size: small box x large unit still absurd.
        self.assertRefused("a.pdf", pdf(
            b"/MediaBox [0 0 1000 1000] /UserUnit 100"))

    def test_legit_pdf_stored(self):
        self.assertStored("a.pdf", pdf(
            b"/MediaBox [0 0 595 842] /CropBox [0 0 595 842]"))
        self.assertStored("a.pdf", pdf(
            b"/MediaBox [0 0 200 200] /UserUnit 2"))
        # Annotation /F print-flag integer is not a filespec.
        self.assertStored("a.pdf", pdf(
            b"/MediaBox [0 0 612 792] /Annots "
            b"[<< /Type /Annot /Subtype /Link /F 4 "
            b"/Rect [0 0 10 10] >>]"))


class TestL5ImageGeometry(JailCase):
    def test_gif_frame_vs_canvas(self):
        self.assertRefused("a.gif", gif(1, 1, 20000, 20000))
        # Within pixel caps, still larger than its canvas.
        self.assertRefused("a.gif", gif(100, 100, 20000, 4000))
        self.assertStored("a.gif", gif(100, 80, 100, 80))
        self.assertStored("a.gif", gif(100, 80, 50, 40))

    def test_jpeg_sof_past_head(self):
        self.assertRefused("a.jpg", jpeg(300000, 60000, 60000))
        self.assertStored("a.jpg", jpeg(300000, 800, 600))
        self.assertStored("a.jpg", jpeg(0, 800, 600))

    def test_webp_frame_vs_canvas(self):
        self.assertRefused("a.webp", webp(1, 1, 16383, 16383))
        self.assertRefused("a.webp", webp(100, 100, 16383, 6000))
        self.assertRefused(
            "a.webp", webp(100, 100, 16383, 6000, anmf=True))
        self.assertStored("a.webp", webp(100, 80, 100, 80))
        self.assertStored(
            "a.webp", webp(100, 80, 100, 80, anmf=True))

    def test_inner_zip_image_geometry(self):
        self.assertRefused("a.zip", zip_of(
            {"photo.jpg": jpeg(300000, 60000, 60000)}))
        self.assertRefused("a.zip", zip_of(
            {"anim.gif": gif(1, 1, 20000, 20000)}))
        self.assertStored("a.zip", zip_of(
            {"photo.jpg": jpeg(300000, 800, 600)}))

    def test_preview_frame_mismatch_no_dims(self):
        class Rec:
            id = "a" * 32
            original_name = "x.gif"
            extension = ".gif"
            content_type = "image/gif"
            size = 30
            created_at = "2026-01-01"
        meta = P.preview_metadata(
            Rec(), io.BytesIO(gif(1, 1, 20000, 20000)))
        self.assertNotIn("width", meta)
        meta = P.preview_metadata(
            Rec(), io.BytesIO(gif(100, 80, 100, 80)))
        self.assertEqual(meta["width"], 100)


class TestL6Quota(unittest.TestCase):
    def setUp(self):
        self.admin = Actor("admin1", "admin")

    def test_plain_json_factor_unit(self):
        plain = T.Column(name="c", type="text", searchable=False,
                         indexed=False)
        # ceil(100*5/4)+16 = 141, was 100 before Audit19 L6.
        self.assertEqual(
            TableAPI._value_bytes(plain, "x" * 100), 141)
        js = T.Column(name="c", type="json", searchable=False,
                      indexed=False)
        self.assertEqual(TableAPI._value_bytes(js, "x" * 100), 141)

    def test_accounted_meets_physical_wide_plain(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            db = os.path.join(td, "db.sqlite")
            api = TableAPI(db)
            cols = [{"name": f"c{i}", "type": "text",
                     "searchable": False, "indexed": False}
                    for i in range(64)]
            api.create_table("t", cols, self.admin)
            base = os.path.getsize(db)
            row = {f"c{i}": "x" * 100 for i in range(64)}
            api.insert_many("t", [dict(row) for _ in range(300)],
                            self.admin, return_ids_only=True)
            accounted = api.usage_summary(self.admin)["own"]["bytes"]
            api.close()
            physical = os.path.getsize(db) - base
            self.assertGreaterEqual(accounted, physical)

    def test_table_count_cap(self):
        api = TableAPI(":memory:", max_tables=3)
        try:
            for i in range(3):
                api.create_table(
                    f"t{i}", [{"name": "c", "type": "text"}],
                    self.admin)
            with self.assertRaises(QuotaExceededError):
                api.create_table(
                    "t3", [{"name": "c", "type": "text"}],
                    self.admin)
            # Legit use under the cap still works end to end.
            api.insert("t0", {"c": "chai"}, self.admin)
            self.assertEqual(
                api.usage_summary(self.admin)["caps"]["max_tables"],
                3)
        finally:
            api.close()

    def test_empty_searchable_schema_charge(self):
        # Measured empty searchable+indexed table: 45,793 bytes.
        charge = (T.EMPTY_TABLE_BASE_BYTES
                  + T.EMPTY_TABLE_COLUMN_BYTES
                  + T.EMPTY_TABLE_SEARCHABLE_BYTES
                  + T.EMPTY_TABLE_INDEXED_BYTES)
        self.assertGreaterEqual(charge, 45793)
        api = TableAPI(":memory:")
        try:
            old = T.MAX_TABLE_SCHEMA_BYTES
            T.MAX_TABLE_SCHEMA_BYTES = charge + 1
            try:
                api.create_table(
                    "one", [{"name": "c", "type": "text",
                             "searchable": True, "indexed": True}],
                    self.admin)
                with self.assertRaises(QuotaExceededError):
                    api.create_table(
                        "two", [{"name": "c", "type": "text",
                                 "searchable": True,
                                 "indexed": True}], self.admin)
            finally:
                T.MAX_TABLE_SCHEMA_BYTES = old
        finally:
            api.close()

    def test_member_cannot_create_tables(self):
        api = TableAPI(":memory:")
        try:
            with self.assertRaises(Exception):
                api.create_table(
                    "t", [{"name": "c", "type": "text"}],
                    Actor("mem1", "member"))
        finally:
            api.close()


class TestL7Realtime(unittest.TestCase):
    def test_trailing_newline_refused(self):
        bus = R.EventBus()
        with self.assertRaises(R.RealtimeError):
            R.EventBus.validate_topic("abc\n")
        with self.assertRaises(R.RealtimeError):
            bus.subscribe("abc\n")
        with self.assertRaises(R.RealtimeError):
            bus.publish("abc\n", {"x": 1})
        with self.assertRaises(R.RealtimeError):
            bus.publish("abc", {"x": 1}, "msg\n")
        with self.assertRaises(R.RealtimeError):
            R.format_sse(R.Event(1, "abc", "msg\n", {"x": 1}, 0))

    def test_legit_topic_event_still_work(self):
        bus = R.EventBus()
        sub = bus.subscribe("abc")
        result = bus.publish("abc", {"x": 1}, "msg")
        self.assertEqual(result.delivered, 1)
        frame = R.format_sse(R.Event(1, "abc", "msg", {"x": 1}, 0))
        self.assertIn("event: msg\ndata:", frame)
        sub.close()


SPOOF_CHARS = (
    "\u206a", "\u206f", "\u2065", "\ufff9", "\ufffb", "\u2800",
    "\u3164", "\uffa0", "\u115f", "\u1160", "\u17b4", "\u17b5",
    "\U0001bca0", "\U0001d173")


class TestL8Spoofing(JailCase):
    def test_preview_strips_next_set(self):
        class Rec:
            id = "a" * 32
            original_name = "x.txt"
            extension = ".txt"
            content_type = "text/plain"
            size = 10
            created_at = "2026-01-01"
        for ch in SPOOF_CHARS:
            with self.subTest(char=hex(ord(ch))):
                meta = P.preview_metadata(
                    Rec(), io.BytesIO(("a" + ch + "b").encode()))
                self.assertEqual(meta["text"], "ab")

    def test_csv_header_refused(self):
        for ch in SPOOF_CHARS:
            with self.subTest(char=hex(ord(ch))):
                with self.assertRaises(Exception):
                    C.parse_csv_bytes(
                        ("na" + ch + "me\n1\n").encode())

    def test_filename_stripped_and_formula_lead(self):
        for ch in SPOOF_CHARS:
            with self.subTest(char=hex(ord(ch))):
                record = self.jail.store(
                    "owner1", "re" + ch + "port.txt",
                    io.BytesIO(b"hello\n"))
                self.assertNotIn(ch, record.original_name)
                self.assertTrue(C.cell_is_formula(ch + "=1+1"))
                self.assertTrue(
                    C.formula_safe_cell(ch + "=1+1").startswith("'"))

    def test_hindi_text_still_stored(self):
        # ZWNJ/ZWJ stay allowed for Indic conjuncts.
        self.assertStored(
            "a.txt", "क्\u200dषत्रिय\n".encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
