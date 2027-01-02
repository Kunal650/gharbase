"""Task 463 slice-data: Audit17 data Lows L1-L14 fixes.

L2 (markdown reference-definition destination on the next line)
was already fixed in canonical v60 -- the Audit16 C0 lead-junk
class in the link regex accepts the line ending -- and is
pinned here. The other thirteen reproduce on v60 and are
fixed in this slice; the Audit17 data Medium (zip infolist)
is Task 459's parallel branch and is not touched here.
Legitimate docx/xlsx/pdf/csv/zip/text shapes keep passing.
Fake data only, offline.
"""
from __future__ import annotations

import io
import sqlite3
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import (csv_export, csv_import, hindi_search,  # noqa: E402
                      preview, realtime, storage)
from gharbase.storage import (UnsafeArchiveError, UploadJail,  # noqa: E402
                              ValidationError)
from gharbase.table_api import (Actor, Column, NotFound,  # noqa: E402
                               TableAPI)
from gharbase.table_api import ValidationError as TableError  # noqa: E402

ADMIN = Actor(1, "admin")
ANON = Actor()


def docx(document, extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/'
            'package/2006/content-types">'
            '<Default Extension="xml" '
            'ContentType="application/xml"/>'
            '<Default Extension="svg" '
            'ContentType="image/svg+xml"/>'
            '<Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>")
        z.writestr("word/document.xml", document)
        for key, value in (extra or {}).items():
            z.writestr(key, value)
    return buf.getvalue()


MAIN = ('<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
        "<w:t>namaste</w:t></w:r></w:p></w:body></w:document>")
LEGIT_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" '
             'viewBox="0 0 10 10"><rect width="10" height="10" '
             'fill="red"/><a href="https://example.com">'
             "<text>x</text></a>"
             '<image href="data:image/png;base64,AAAA"/></svg>')


def record(ext, size):
    return SimpleNamespace(
        id="a" * 32, original_name="x" + ext, extension=ext,
        content_type="application/octet-stream", size=size,
        created_at="")


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(str(Path(self.tmp.name) / "jail"))
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.jail.close)


class TestL1TextTagPadding(JailCase):
    def test_padded_handler_and_href_refused(self):
        pad = " " * 20000
        self.assertTrue(storage._text_has_active(
            f'<a href="x"{pad}onmouseover="alert(1)">y</a>'))
        self.assertTrue(storage._text_has_active(
            f'<a{pad}href="javascript:alert(1)">y</a>'))
        self.assertTrue(storage._text_has_active(
            f'<a{pad}ping="https://evil.example/">y</a>'))
        with self.assertRaises(ValidationError):
            self.jail.store(
                "1", "b.txt",
                f'<a href="x"{pad}onmouseover="alert(1)">y</a>'
                .encode())

    def test_legit_text_still_stores(self):
        text = ("# Report\n\n<a href=\"https://example.com\">"
                "link</a> and <details>ok</details>\n"
                + "word " * 10000)
        stored = self.jail.store("1", "a.md", text.encode())
        self.assertEqual(stored.original_name, "a.md")
        self.assertFalse(storage._text_has_active(
            '<img src="photo.png" alt="onerror=x caption">'))

    def test_overlong_legit_tag_refused_fail_closed(self):
        # Documented trade: one tag over 16 KiB refuses.
        self.assertTrue(storage._text_has_active(
            '<img src="data:image/png;base64,' + "A" * 20000
            + '">'))


class TestL2MarkdownRefDefNextLine(JailCase):
    """Already fixed in v60; pinned."""

    def test_next_line_destination_refused(self):
        self.assertTrue(storage._text_has_active(
            "[x]:\n javascript:alert(1)\n\n[x]"))
        self.assertTrue(storage._text_has_active(
            "[x]:\n\tdata:text/html,hi\n\n[x]"))
        with self.assertRaises(ValidationError):
            self.jail.store(
                "1", "c.md",
                b"[x]:\n javascript:alert(1)\n\n[x]")

    def test_legit_ref_def_still_stores(self):
        stored = self.jail.store(
            "1", "ok.md",
            b"[x]:\n https://example.com\n\n[x]")
        self.assertEqual(stored.original_name, "ok.md")


class TestL3OoxmlSvg(JailCase):
    def test_svg_handlers_and_links_refused(self):
        bad = [
            '<svg xmlns="http://www.w3.org/2000/svg">'
            '<animate onbegin="alert(1)"/></svg>',
            '<svg><a href="javascript:alert(1)">'
            "<text>x</text></a></svg>",
            '<svg><image href="https://evil.example/x.png"/>'
            "</svg>",
            '<svg><use href="//evil.example/x.svg#a"/></svg>',
            "<svg><style>@import 'https://evil.example/x.css';"
            "</style></svg>",
            '<svg><foreignObject><body>hi</body>'
            "</foreignObject></svg>",
            '<svg><rect onclick="alert(1)"/></svg>',
        ]
        for svg in bad:
            with self.subTest(svg=svg[:40]):
                self.assertTrue(
                    storage._ooxml_xml_has_active(svg))
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store(
                        "1", "b.docx",
                        docx(MAIN, {"word/media/i.svg": svg}))

    def test_legit_svg_docx_refused(self):
        # Audit38 data-L4: .svg parts refuse by segment
        # like the zip-inner set, benign or not (stronger
        # than the old XML-scanned acceptance); the XML
        # judge itself still reads the benign body inert.
        self.assertFalse(
            storage._ooxml_xml_has_active(LEGIT_SVG))
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "1", "ok.docx",
                docx(MAIN, {"word/media/i.svg": LEGIT_SVG}))

    def test_javascript_hyperlink_rel_refused_https_ok(self):
        def rels(target):
            return (
                '<Relationships xmlns="http://schemas.'
                'openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.'
                'openxmlformats.org/officeDocument/2006/'
                'relationships/hyperlink" '
                f'Target="{target}" TargetMode="External"/>'
                "</Relationships>")
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "1", "bad.docx",
                docx(MAIN, {"word/_rels/document.xml.rels":
                            rels("javascript:alert(1)")}))
        stored = self.jail.store(
            "1", "ok.docx",
            docx(MAIN, {"word/_rels/document.xml.rels":
                        rels("https://example.com")}))
        self.assertEqual(stored.original_name, "ok.docx")


class TestL4OoxmlDtdXinclude(JailCase):
    def test_xxe_and_xinclude_refused(self):
        docs = [
            '<?xml version="1.0"?>'
            '<!DOCTYPE r [<!ENTITY x SYSTEM '
            '"file:///etc/passwd">]>'
            '<w:document xmlns:w="urn:x">&x;</w:document>',
            '<!DOCTYPE r SYSTEM "https://evil.example/x.dtd">'
            '<w:document xmlns:w="urn:x"/>',
            '<w:document xmlns:w="urn:x" '
            'xmlns:xi="http://www.w3.org/2001/XInclude">'
            '<xi:include href="file:///etc/passwd" '
            'parse="text"/></w:document>',
        ]
        for document in docs:
            with self.subTest(document=document[:40]):
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store("1", "c.docx", docx(document))

    def test_bare_doctype_and_legit_docx_store(self):
        self.assertFalse(storage._ooxml_xml_has_active(
            "<!DOCTYPE svg>" + LEGIT_SVG))
        stored = self.jail.store("1", "ok.docx", docx(MAIN))
        self.assertEqual(stored.original_name, "ok.docx")


class TestL5WordFields(unittest.TestCase):
    def test_database_macrobutton_print_refused(self):
        for instr in (
                r'DATABASE \d "C:\data.mdb" \c "DSN=evil"',
                r'DATABASE \d "data.mdb"',
                'MACROBUTTON EvilMacro "Click"',
                r'PRINT \p page'):
            with self.subTest(instr=instr):
                self.assertTrue(
                    storage._field_instruction_has_active(instr))

    def test_forward_slash_unc_and_data_targets_refused(self):
        self.assertTrue(storage._field_instruction_has_active(
            'INCLUDEPICTURE "//evil.example/share/x.png"'))
        self.assertTrue(storage._field_instruction_has_active(
            'INCLUDETEXT "data:text/html,hi"'))

    def test_legit_fields_allowed(self):
        for instr in ("PAGE", "TOC \\o \"1-3\"",
                      'HYPERLINK "https://example.com"',
                      'INCLUDEPICTURE "images/logo.png"',
                      'INCLUDEPICTURE "folder//logo.png"',
                      "REF bookmark", "ASK prompt"):
            with self.subTest(instr=instr):
                self.assertFalse(
                    storage._field_instruction_has_active(instr))


class TestL6PdfVocabulary(JailCase):
    def test_named_3d_collection_refused(self):
        for body in (
                b"/OpenAction<</S/Named/N/Print>>",
                b"1 0 obj<</OpenAction 2 0 R>>endobj "
                b"2 0 obj<</S/Named/N/Print>>endobj",
                b"/Subtype/3D/3DD 5 0 R",
                b"/Subtype/3#44",
                b"/Collection<</Schema<<>>>>",
                b"/Collect#69on<<>>"):
            with self.subTest(body=body[:40]):
                self.assertTrue(
                    storage._pdf_window_has_active(body))

    def test_legit_pdf_shapes_allowed(self):
        for body in (
                b"5 0 obj<</Type/Annot/Subtype/Link/A"
                b"<</S/Named/N/NextPage>>>>endobj",
                b"1 0 obj<</Type/Catalog/Pages 2 0 R"
                b"/OpenAction[3 0 R/XYZ]>>endobj",
                b"1 0 obj<</Type/Page/MediaBox[0 0 595 842]>>"
                b"endobj"):
            with self.subTest(body=body[:40]):
                self.assertFalse(
                    storage._pdf_window_has_active(body))

    def test_legit_pdf_stores_portfolio_refused(self):
        legit = (b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>"
                 b"endobj\n2 0 obj<</Type/Pages/Count 1/Kids"
                 b"[3 0 R]>>endobj\n3 0 obj<</Type/Page/Parent "
                 b"2 0 R/MediaBox[0 0 595 842]>>endobj\n"
                 b"trailer<</Root 1 0 R>>\n%%EOF")
        stored = self.jail.store("1", "ok.pdf", legit)
        self.assertEqual(stored.original_name, "ok.pdf")
        portfolio = legit.replace(
            b"/Type/Catalog", b"/Type/Catalog/Collection<<>>")
        with self.assertRaises(ValidationError):
            self.jail.store("1", "bad.pdf", portfolio)


class TestL7CrOnlyCsv(unittest.TestCase):
    def test_cr_only_parses_with_physical_lines(self):
        parsed = csv_import.parse_csv_bytes(b"a,b\r1,2\r3,4\r")
        self.assertEqual(parsed["headers"], ["a", "b"])
        self.assertEqual(parsed["rows"],
                         [(2, ["1", "2"]), (3, ["3", "4"])])

    def test_cr_leading_blanks_and_quoted_cr(self):
        parsed = csv_import.parse_csv_bytes(
            b'\r\ra,b\r"x\ry",2\r')
        # 2 blank lines + header: data row starts on line 4
        # (the quoted CR spans it onto line 5).
        self.assertEqual(parsed["rows"], [(4, ["x\ry", "2"])])

    def test_crlf_lf_unchanged(self):
        for data in (b"a,b\r\n1,2\r\n", b"a,b\n1,2\n"):
            self.assertEqual(
                csv_import.parse_csv_bytes(data)["rows"],
                [(2, ["1", "2"])])

    def test_cr_csv_preview_rows(self):
        data = b"a,b\r1,2\r"
        out = preview.preview_metadata(
            record(".csv", len(data)), io.BytesIO(data))
        self.assertEqual(out["rows"], [["a", "b"], ["1", "2"]])


class TestL8NfcDuplicateHeaders(unittest.TestCase):
    def test_nfc_nfd_duplicate_refused(self):
        with self.assertRaises(csv_import.CsvImportError):
            csv_import.parse_csv_bytes(
                "café,cafe\u0301\n1,2\n".encode())

    def test_nfd_header_maps_to_column(self):
        cols = [{"name": "café", "type": "text",
                 "writable": True, "hidden": False}]
        mapping = csv_import.suggest_mapping(
            ["cafe\u0301"], cols)
        self.assertEqual(mapping, {"cafe\u0301": "café"})

    def test_distinct_headers_still_parse(self):
        parsed = csv_import.parse_csv_bytes(
            "café,chai\n1,2\n".encode())
        self.assertEqual(parsed["headers"], ["café", "chai"])


class TestL9SampleJsonKeys(unittest.TestCase):
    def test_long_json_key_capped_in_sample(self):
        cols = [{"name": "data", "type": "json",
                 "writable": True, "hidden": False,
                 "required": False, "unique": False,
                 "has_default": False}]
        data = ('data\n"{""' + "k" * 9000 + '"":1}"\n').encode()
        out = csv_import.preview_csv(data, cols)
        self.assertLess(len(str(out["sample"])), 300)
        # Import data itself is untouched.
        self.assertEqual(
            len(next(iter(
                out["valid_rows"][0][1]["data"]))), 9000)


class TestL10PreviewMetadata(unittest.TestCase):
    def _pdf(self, data):
        return preview.preview_metadata(
            record(".pdf", len(data)), io.BytesIO(data))

    def test_stream_planted_title_count_ignored(self):
        data = (b"%PDF-1.7\n<< /Title (Fake) >> stream "
                b"/Title (Real) endstream "
                b"/Type/Pages/Count 99999 %%EOF")
        out = self._pdf(data)
        self.assertNotIn("title", out)
        self.assertIsNone(out["page_count"])

    def test_octal_and_hex_strings_decoded(self):
        data = (b"%PDF-1.7\n9 0 obj << /Title "
                b"(Hello\\040World) /Author <FEFF00410075> >> "
                b"endobj\n%%EOF")
        out = self._pdf(data)
        self.assertEqual(out["title"], "Hello World")
        self.assertEqual(out["author"], "Au")

    def test_info_and_root_chain_win(self):
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
                b"2 0 obj<</Type/Pages/Count 2/Kids[3 0 R]>>"
                b"endobj\n"
                b"3 0 obj<</Type/Page/MediaBox[0 0 595 842]>>"
                b"endobj\n"
                b"4 0 obj<</Type/Pages/Count 99999>>endobj\n"
                b"5 0 obj<</Title (Planted)>>endobj\n"
                b"9 0 obj<</Title (Real Title)/Author (Kunal)>>"
                b"endobj\n"
                b"trailer<</Root 1 0 R/Info 9 0 R>>\n%%EOF")
        out = self._pdf(data)
        self.assertEqual(out["title"], "Real Title")
        self.assertEqual(out["author"], "Kunal")
        self.assertEqual(out["page_count"], 2)
        self.assertIsNone(out["page_count_note"])

    def test_declared_count_labelled_unverified(self):
        data = (b"%PDF-1.7\n1 0 obj<</Type/Pages/Count 3>>"
                b"endobj\n%%EOF")
        out = self._pdf(data)
        self.assertEqual(out["page_count"], 3)
        self.assertIn("not verified", out["page_count_note"])

    def test_exif_only_from_app1(self):
        exif = (b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x01\x00"
                b"\x12\x01\x03\x00\x01\x00\x00\x00\x06\x00"
                b"\x00\x00\x00\x00\x00\x00")
        sof = (b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01"
               b"\x01\x11\x00")
        com = (b"\xff\xd8\xff\xfe"
               + (len(exif) + 2).to_bytes(2, "big") + exif + sof)
        out = preview.preview_metadata(
            record(".jpg", len(com)), io.BytesIO(com))
        self.assertNotIn("exif_orientation", out)
        app1 = (b"\xff\xd8\xff\xe1"
                + (len(exif) + 2).to_bytes(2, "big") + exif + sof)
        out = preview.preview_metadata(
            record(".jpg", len(app1)), io.BytesIO(app1))
        self.assertEqual(out["exif_orientation"], 6)


class TestL11Realtime(unittest.TestCase):
    def test_publish_racing_close_not_delivered(self):
        bus = realtime.EventBus()
        sub = bus.subscribe("t.one")
        orig_put = sub._queue.put_nowait
        sub._queue.put_nowait = lambda ev: (
            sub.close(reason="revoked"), orig_put(ev))[1]
        result = bus.publish("t.one", {"secret": 1})
        self.assertEqual(result.delivered, 0)
        self.assertTrue(sub.closed)
        self.assertEqual(sub._queue.qsize(), 0)

    def test_non_callable_transform_refused_at_subscribe(self):
        bus = realtime.EventBus()
        with self.assertRaises(realtime.RealtimeError):
            bus.subscribe("t.one", transform="not-callable")
        sub = bus.subscribe(
            "t.one", transform=lambda event: event)
        self.assertEqual(
            bus.publish("t.one", {"a": 1}).delivered, 1)
        self.assertEqual(sub.get(timeout=1).data, {"a": 1})


class TestL12PoisonedRegistry(unittest.TestCase):
    def _api(self):
        api = TableAPI(":memory:")
        api.create_table("notes", [Column("title", "text")],
                         ADMIN)
        return api

    def test_bogus_rule_name_not_leaked(self):
        api = self._api()
        api._conn.execute(
            "UPDATE gb_tables SET read_rule='bogus', "
            "owner_only=0 WHERE name='notes'")
        api._conn.commit()
        self.assertEqual(api.list_tables(ANON), [])
        self.assertEqual(api.list_tables(Actor(2, "member")),
                         [])
        # Admin still sees it listed for repair; load refuses.
        self.assertEqual(api.list_tables(ADMIN), ["notes"])
        with self.assertRaises(TableError):
            api.describe_table("notes", ADMIN)

    def test_owner_only_coercion_refused_typed(self):
        api = self._api()
        for value in (0.5, "abc", 2, -1):
            api._conn.execute(
                "UPDATE gb_tables SET owner_only=? "
                "WHERE name='notes'", (value,))
            api._conn.commit()
            with self.subTest(value=value):
                with self.assertRaises(TableError):
                    api.describe_table("notes", ADMIN)
                self.assertEqual(api.list_tables(ANON), [])

    def test_reopen_poisoned_db_does_not_brick(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite3")
            api = TableAPI(path)
            api.create_table("t", [Column("x", "text")], ADMIN)
            api.create_table("ok", [Column("x", "text")], ADMIN)
            api.close()
            conn = sqlite3.connect(path)
            conn.execute(
                "UPDATE gb_tables SET owner_only='abc' "
                "WHERE name='t'")
            conn.commit()
            conn.close()
            reopened = TableAPI(path)  # must not raise raw
            self.assertEqual(reopened.list_tables(ANON), [])
            with self.assertRaises(TableError):
                reopened.describe_table("t", ADMIN)
            self.assertEqual(
                reopened.describe_table("ok", ADMIN)["name"],
                "ok")
            reopened.close()


class TestL13DeleteEffectsOut(unittest.TestCase):
    def test_non_list_effects_out_refused_before_delete(self):
        api = TableAPI(":memory:")
        api.create_table("parents", [Column("name", "text")],
                         ADMIN)
        api.create_table(
            "children",
            [Column("parent", "reference",
                    references="parents", on_delete="set_null")],
            ADMIN)
        parent = api.insert("parents", {"name": "p"}, ADMIN)
        child = api.insert(
            "children", {"parent": parent["id"]}, ADMIN)
        with self.assertRaises(TableError):
            api.delete("parents", parent["id"], ADMIN,
                       effects_out=())
        # Nothing was deleted or nullified.
        self.assertEqual(
            api.get("parents", parent["id"], ADMIN)["name"],
            "p")
        self.assertEqual(
            api.get("children", child["id"], ADMIN)["parent"],
            parent["id"])
        effects = []
        self.assertTrue(api.delete(
            "parents", parent["id"], ADMIN, effects_out=effects))
        self.assertEqual(len(effects), 1)
        with self.assertRaises(NotFound):
            api.get("parents", parent["id"], ADMIN)


class TestL14AbsurdInputs(unittest.TestCase):
    def test_reference_options_and_insert_many_typed(self):
        api = TableAPI(":memory:")
        api.create_table("parents", [Column("name", "text")],
                         ADMIN)
        api.create_table(
            "children",
            [Column("parent", "reference",
                    references="parents")], ADMIN)
        with self.assertRaises(TableError):
            api.reference_options("children", ["parent"], ADMIN)
        with self.assertRaises(TableError):
            api.insert_many("parents", None, ADMIN)
        with self.assertRaises(TableError):
            api.insert_many("parents", "name", ADMIN)
        rows = api.insert_many(
            "parents", [{"name": "a"}, {"name": "b"}], ADMIN)
        self.assertEqual(len(rows), 2)

    def test_filters_generator_capped_consumption(self):
        api = TableAPI(":memory:")
        api.create_table("notes", [Column("title", "text")],
                         ADMIN)
        consumed = []

        def gen():
            for i in range(100000):
                consumed.append(i)
                yield ("title", "contains", "x")

        with self.assertRaises(TableError):
            api.list_rows("notes", ADMIN, filters=gen())
        self.assertLessEqual(len(consumed), 21)
        with self.assertRaises(TableError):
            api.list_rows("notes", ADMIN, filters=42)

    def test_fold_and_formula_safe_huge_int(self):
        self.assertIsNone(hindi_search.fold_text(10 ** 5000))
        self.assertIsNone(hindi_search.fold_text(float("inf")))
        self.assertEqual(hindi_search.fold_text(100), "100")
        out = csv_export.render_csv(["a"], [{"a": 10 ** 5000}])
        self.assertEqual(out["exported_rows"], 1)
        out = csv_export.render_csv(
            ["a"], [{"a": {"k": 10 ** 5000}}])
        self.assertEqual(out["exported_rows"], 1)

    def test_preview_closed_handle(self):
        for ext, data in (
                (".png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 30),
                (".pdf", b"%PDF-1.7\n%%EOF"),
                (".jpg", b"\xff\xd8\xff\xd9")):
            handle = io.BytesIO(data)
            handle.close()
            out = preview.preview_metadata(
                record(ext, len(data)), handle)
            self.assertFalse(out["preview_available"], ext)


class TestLegitFixtures(JailCase):
    def test_legit_xlsx_csv_zip_text_store(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(
                "[Content_Types].xml",
                '<Types xmlns="http://schemas.openxmlformats.'
                'org/package/2006/content-types">'
                '<Default Extension="xml" ContentType='
                '"application/xml"/>'
                '<Override PartName="/xl/workbook.xml" '
                'ContentType="application/vnd.openxmlformats-'
                'officedocument.spreadsheetml.sheet.main+xml"/>'
                "</Types>")
            z.writestr(
                "xl/workbook.xml",
                '<workbook xmlns="urn:x"><sheets/></workbook>')
            z.writestr(
                "xl/worksheets/sheet1.xml",
                "<worksheet><sheetData><row><c>"
                "<f>SUM(A1:A9)</f></c></row></sheetData>"
                "</worksheet>")
        stored = self.jail.store("1", "ok.xlsx", buf.getvalue())
        self.assertEqual(stored.original_name, "ok.xlsx")

        stored = self.jail.store(
            "1", "ok.csv", "name,amount\nchai,10\n".encode())
        self.assertEqual(stored.original_name, "ok.csv")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("notes.txt", "namaste duniya")
            z.writestr("data.csv", "a,b\n1,2\n")
        stored = self.jail.store("1", "ok.zip", buf.getvalue())
        self.assertEqual(stored.original_name, "ok.zip")

        stored = self.jail.store(
            "1", "ok.txt", "plain notes, onerror mentioned\n"
            .encode())
        self.assertEqual(stored.original_name, "ok.txt")


if __name__ == "__main__":
    unittest.main()
