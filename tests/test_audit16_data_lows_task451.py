"""Task 451: Audit16 Data Lows L1-L12 regressions.

L1 stemless dotfile zip entries (.README/.notes/dir/.hidden)
   are text-scanned like extensionless entries; .env/.user.ini
   refused by name (.htaccess was Audit15, pinned again).
L2 PDF /AF, /Filespec, /AFRelationship refused like the
   Audit15 /EF + FileAttachment shapes (pinned again).
L3 entity-encoded leading C0 controls (&#1;javascript:) no
   longer evade the active-scheme text scan.
L4 unhashable filter column/operator refuses typed
   ValidationError, never raw TypeError.
L5 csv_export header alone over max_bytes reports
   truncated=True even with zero rows.
L6 spoofing charset covers U+061C/U+034F/U+180E/tag chars
   (zip names, CSV headers, display names, preview).
L7 poisoned storage metadata cannot inject serving headers:
   Content-Type from the allowlist, Content-Length from the
   file, Cc stripped from the download name.
L8 poisoned registry default_json refuses typed
   "corrupt table registry", never raw JSON errors.
L9 DETECTLANGUAGE + Sheets IMPORT*/GOOGLEFINANCE formulas
   refused like WEBSERVICE (IMAGE/STOCKHISTORY/TRANSLATE
   were Audit15, pinned again); HYPERLINK stays allowed.
L10 UploadJail caps must be finite/bounded/typed; NaN/inf/
   string caps refuse ValueError before creating anything.
L11 nested JSON values/keys with NUL/C0 controls refused
   typed on write and fail clean on poisoned read.
L12 zip inner server-template/launcher/mount-image/config
   extensions refused (.shtml was Audit15, pinned again).

Legitimate docx/xlsx/pdf/csv/zip uploads still pass.
Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit16_data_lows_task451 -v
"""
from __future__ import annotations

import io
import math
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.csv_export import render_csv  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    CsvImportError, SPOOFING_CHARS_RE, parse_csv_bytes)
from gharbase.preview import _SPOOF_RE  # noqa: E402
from gharbase.storage import (  # noqa: E402
    NotFoundError, StorageError, UnsafeArchiveError, UploadJail,
    _formula_has_active, _pdf_window_has_active,
    _sanitise_display_name, _text_has_active)
from gharbase.table_api import (  # noqa: E402
    Actor, Column, TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
PDF_OK = (b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
          b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
          b"3 0 obj<</Type/Page/Parent 2 0 R"
          b"/MediaBox[0 0 612 792]/Annots[4 0 R]>>endobj\n"
          b"4 0 obj<</Type/Annot/Subtype/Link/Rect[0 0 100 20]"
          b"/A<</S/URI/URI(https://example.invalid/)>>>>endobj\n"
          b"%%EOF")
SCRIPT = "<" + "script>alert(1)</" + "script>"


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


def make_docx():
    return make_zip({
        "[Content_Types].xml": "<Types/>",
        "_rels/.rels": "<Relationships/>",
        "word/document.xml": (
            "<w:document><w:body><w:p><w:r><w:t>namaste"
            "</w:t></w:r></w:p></w:body></w:document>"),
    })


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jail_dir = Path(self.tmp.name) / "jail"
        self.jail = UploadJail(self.jail_dir)
        self.addCleanup(self.jail.close)

    def store(self, name, data):
        return self.jail.store("owner-a", name, data)


class L1StemlessDotfiles(JailCase):
    def test_active_dotfile_entries_refused(self):
        for name in (".README", ".notes", "dir/.hidden"):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeArchiveError):
                    self.store("bad.zip", make_zip({name: SCRIPT}))

    def test_config_dotfiles_refused_by_name(self):
        for name in (".env", "sub/.env", ".user.ini",
                     "sub/.user.ini", ".htaccess"):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeArchiveError):
                    self.store("bad.zip", make_zip(
                        {name: "naam=chai\n"}))

    def test_benign_dotfiles_and_legit_files_pass(self):
        self.store("ok.zip", make_zip({
            ".gitignore": "*.pyc\n",
            ".notes": "namaste duniya\n",
            "README": "chai ki dukaan\n",
            "data.csv": "naam,rakam\nchai,10\n",
            "notes.txt": "theek hai\n"}))
        self.store("ok.docx", make_docx())
        self.store("ok.xlsx", make_xlsx("SUM(A1:A9)"))
        self.store("ok.pdf", PDF_OK)
        self.store("ok.csv", b"naam,rakam\nchai,10\n")


class L2PdfAssociatedFiles(JailCase):
    def test_af_filespec_shapes_refused(self):
        for window in (
                b"<</Type/Catalog/AF[2 0 R]>>",
                b"<</Type/Filespec/F(\\\\server\\\\share\\\\x.txt)>>",
                b"<</AFRelationship/Source>>",
                b"<</A#46[2 0 R]>>",
                b"<</#41F[2 0 R]>>",
                b"<</Type/File#73pec/F(x.txt)>>",
                b"<</AFRelationshi#70/Source>>",
                # Audit15 shapes, pinned: already fixed in v57.
                b"<</EF<</F 5 0 R>>>>",
                b"<</Subtype/FileAttachment>>"):
            with self.subTest(window=window):
                self.assertTrue(_pdf_window_has_active(window))

    def test_benign_pdf_passes(self):
        # /AFoo is a different name, not /AF.
        self.assertFalse(_pdf_window_has_active(
            b"<</AFoo 1/FilespecX 2>>"))
        self.assertFalse(_pdf_window_has_active(PDF_OK))
        self.store("ok.pdf", PDF_OK)

    def test_end_to_end_af_pdf_refused(self):
        bad = PDF_OK.replace(b"/Pages 2 0 R",
                             b"/Pages 2 0 R/AF[4 0 R]")
        with self.assertRaises(StorageError):
            self.store("bad.pdf", bad)


class L3EntityC0Scheme(JailCase):
    def test_entity_c0_schemes_refused(self):
        for text in (
                "[x](&#1;javascript:alert(1))",
                "[x](&#x0e;javascript:alert(1))",
                "[x](&#1;data:text/html;base64,eA==)",
                "[x](&#2;vbscript:msgbox)",
                '<a href="&#14;javascript:alert(1)">x</a>',
                "<a href=&#1;javascript:alert(1)>x</a>",
                "[x]: &#1;javascript:alert(1)",
                "<&#1;javascript:alert(1)>"):
            with self.subTest(text=text):
                self.assertTrue(_text_has_active(text.lower()))

    def test_legit_text_passes(self):
        for text in (
                "[x](https://example.invalid/)",
                '<a href="https://example.invalid/">x</a>',
                "the word javascript: in prose is fine",
                "[x](&#1;https://example.invalid/)"):
            with self.subTest(text=text):
                self.assertFalse(_text_has_active(text.lower()))

    def test_end_to_end_uploads(self):
        with self.assertRaises(StorageError):
            self.store("bad.md",
                       b"[x](&#1;javascript:alert(1))\n")
        with self.assertRaises(StorageError):
            self.store(
                "bad.txt",
                b'<a href="&#14;javascript:alert(1)">x</a>\n')
        self.store("ok.md", b"[x](https://example.invalid/)\n")


class TableCase(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table(
            "t", [Column("title", "text"),
                  Column("data", "json")], ADMIN)


class L4UnhashableFilter(TableCase):
    def test_unhashable_column_and_op_refused_typed(self):
        for filters in (
                [(["title"], "eq", "x")],
                [({"a": 1}, "eq", "x")],
                [(["title"], "contains", "x")],
                [(["title"], "in", ["x"])],
                [("title", ["eq"], "x")],
                [(None, "eq", "x")],
                [(42, "eq", "x")]):
            with self.subTest(filters=filters):
                with self.assertRaises(ValidationError):
                    self.api.list_rows("t", ADMIN, filters=filters)

    def test_legit_filter_passes(self):
        self.api.insert("t", {"title": "chai"}, ADMIN)
        rows = self.api.list_rows(
            "t", ADMIN, filters=[("title", "eq", "chai")])["rows"]
        self.assertEqual(len(rows), 1)


class L5CsvHeaderTruncation(unittest.TestCase):
    def test_header_over_cap_reports_truncated(self):
        result = render_csv(["a" * 200, "b" * 200], [],
                            max_bytes=64)
        self.assertEqual(result["exported_rows"], 0)
        self.assertTrue(result["truncated"])
        self.assertGreater(len(result["body"]), 64)

    def test_header_under_cap_not_truncated(self):
        result = render_csv(["naam"], [{"naam": "chai"}])
        self.assertEqual(result["exported_rows"], 1)
        self.assertFalse(result["truncated"])
        empty = render_csv(["naam"], [], max_bytes=64)
        self.assertFalse(empty["truncated"])


class L6SpoofingCharset(JailCase):
    CHARS = ("\u061c", "\u034f", "\u180e",
             "\U000e0001", "\U000e0020", "\U000e0041",
             "\U000e007f")

    def test_shared_and_preview_sets_cover_chars(self):
        for ch in self.CHARS:
            with self.subTest(ch=hex(ord(ch))):
                self.assertTrue(SPOOFING_CHARS_RE.search(ch))
                self.assertTrue(_SPOOF_RE.search(ch))
        # ZWNJ/ZWJ stay allowed for Indic text.
        self.assertFalse(SPOOFING_CHARS_RE.search("\u200c\u200d"))

    def test_zip_entry_and_csv_header_refused(self):
        for ch in self.CHARS:
            with self.subTest(ch=hex(ord(ch))):
                with self.assertRaises(UnsafeArchiveError):
                    self.store("bad.zip", make_zip(
                        {"report" + ch + "gnp.txt": "chai"}))
                with self.assertRaises(CsvImportError):
                    parse_csv_bytes(
                        ("naam" + ch + ",rakam\nchai,10\n")
                        .encode("utf-8"))

    def test_display_name_strips_chars(self):
        for ch in self.CHARS:
            name, _ext = _sanitise_display_name(
                "report" + ch + "gnp.txt")
            self.assertNotIn(ch, name)


class L7PoisonedServingMetadata(JailCase):
    def _poison(self, record_id, **fields):
        db = sqlite3.connect(self.jail_dir / "metadata.sqlite3")
        try:
            for key, value in fields.items():
                db.execute(
                    f"UPDATE files SET {key} = ? WHERE id = ?",
                    (value, record_id))
            db.commit()
        finally:
            db.close()

    def test_poisoned_row_cannot_inject_headers(self):
        record = self.store("note.txt", b"namaste\n")
        injected = "x\r\nX-Injected: 1"
        self._poison(record.id,
                     content_type="text/html\r\nX-Injected: 1",
                     original_name="evil" + injected + ".txt",
                     size=-5)
        info = self.jail.serving_info("owner-a", record.id)
        self.assertEqual(info.headers["Content-Type"],
                         "text/plain; charset=utf-8")
        self.assertEqual(info.headers["Content-Length"], "8")
        for value in info.headers.values():
            self.assertNotIn("\r", value)
            self.assertNotIn("\n", value)

    def test_poisoned_extension_fails_closed(self):
        record = self.store("note.txt", b"namaste\n")
        stored = (self.jail_dir / "files" / record.id[:2]
                  / (record.id + ".txt"))
        (self.jail_dir / "files" / record.id[:2]
         / (record.id + ".html")).write_bytes(stored.read_bytes())
        self._poison(record.id, extension=".html")
        with self.assertRaises(NotFoundError):
            self.jail.serving_info("owner-a", record.id)

    def test_legit_serving_unchanged(self):
        record = self.store("note.txt", b"namaste\n")
        info = self.jail.serving_info("owner-a", record.id)
        self.assertEqual(info.headers["Content-Length"], "8")
        self.assertIn('filename="note.txt"',
                      info.headers["Content-Disposition"])


class L8PoisonedDefaultJson(TableCase):
    def _poison(self, value):
        self.api._conn.execute(
            "UPDATE gb_columns SET default_json = ? "
            "WHERE table_name = 't' AND name = 'title'", (value,))
        self.api._conn.commit()

    def test_poisoned_default_refused_typed(self):
        for value in ("{not json", "NaN", "1e999", b"{not json"):
            with self.subTest(value=value):
                self._poison(value)
                with self.assertRaises(ValidationError) as caught:
                    self.api.describe_table("t", ADMIN)
                self.assertIn("corrupt table registry",
                              str(caught.exception))
                with self.assertRaises(ValidationError):
                    self.api.insert("t", {"title": "x"}, ADMIN)

    def test_legit_default_passes(self):
        self.api.create_table(
            "u", [Column("title", "text", default="chai")], ADMIN)
        row = self.api.insert("u", {}, ADMIN)
        self.assertEqual(row["title"], "chai")


class L9RemoteFetchFormulas(JailCase):
    def test_remote_fetch_functions_refused(self):
        for formula in (
                'DETECTLANGUAGE(A1)',
                '_xlfn.DETECTLANGUAGE(A1)',
                'IMPORTDATA("https://example.invalid/x.csv")',
                'IMPORTXML(A1,"//x")',
                'IMPORTHTML(A1,"table",1)',
                'IMPORTFEED(A1)',
                'IMPORTRANGE("sheet-id","A1")',
                'GOOGLEFINANCE("NSE:EXAMPLE")',
                'importdata(A1)',
                # Audit15 shapes, pinned: already fixed in v57.
                'IMAGE("https://example.invalid/x.png")',
                'STOCKHISTORY("EXAMPLE",TODAY()-1,TODAY())',
                'TRANSLATE(A1,"en","hi")'):
            with self.subTest(formula=formula):
                self.assertTrue(_formula_has_active(formula))

    def test_legit_formulas_pass(self):
        for formula in (
                "SUM(A1:A9)",
                'HYPERLINK("https://example.invalid/","x")',
                '"IMPORTDATA(x) is data"',
                "MyImportData(A1)",
                "SUM(Table1[Import])"):
            with self.subTest(formula=formula):
                self.assertFalse(_formula_has_active(formula))

    def test_end_to_end_xlsx(self):
        with self.assertRaises(UnsafeArchiveError):
            self.store("bad.xlsx", make_xlsx(
                'IMPORTDATA("https://example.invalid/x.csv")'))
        self.store("ok.xlsx", make_xlsx("SUM(A1:A9)"))


class L10JailCaps(unittest.TestCase):
    def test_bad_caps_refused_typed_and_create_nothing(self):
        bad = (
            {"max_zip_ratio": math.nan},
            {"max_zip_ratio": math.inf},
            {"max_zip_ratio": "100"},
            {"max_zip_ratio": True},
            {"max_zip_ratio": 1},
            {"extract_ttl_seconds": math.nan},
            {"extract_ttl_seconds": math.inf},
            {"extract_ttl_seconds": "60"},
            {"quota_wait_seconds": math.nan},
            {"quota_wait_seconds": math.inf},
            {"max_zip_uncompressed_bytes": math.nan},
            {"max_zip_uncompressed_bytes": math.inf},
            {"max_zip_uncompressed_bytes": 1.5},
            {"max_zip_uncompressed_bytes": "1024"},
            {"max_zip_uncompressed_bytes": 0},
            {"max_zip_uncompressed_bytes": True},
        )
        with tempfile.TemporaryDirectory() as tmp:
            for index, kwargs in enumerate(bad):
                with self.subTest(kwargs=kwargs):
                    jail_dir = Path(tmp) / f"jail{index}"
                    with self.assertRaises(ValueError):
                        UploadJail(jail_dir, **kwargs)
                    self.assertFalse(jail_dir.exists())

    def test_legit_caps_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            with UploadJail(
                    Path(tmp) / "jail", max_zip_ratio=50,
                    extract_ttl_seconds=60,
                    quota_wait_seconds=0,
                    max_zip_uncompressed_bytes=1024 * 1024) as jail:
                jail.store("owner-a", "note.txt", b"namaste\n")


class L11JsonControls(TableCase):
    def test_nested_controls_refused_typed(self):
        for value in (
                {"a": "x\x00y"},
                {"x\x00y": 1},
                {"a": ["ok", {"b": "\x01\x1b"}]},
                {"a": "\x7f"},
                ["\x85"]):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValidationError):
                    self.api.insert(
                        "t", {"title": "x", "data": value}, ADMIN)

    def test_legit_json_passes(self):
        for value in (
                {"a": "chai\ttab\nline\r\nnext\fform"},
                {"a": "\\u0000 literal text"},
                {"naam": "chai", "rakam": [1, 2]}):
            with self.subTest(value=repr(value)):
                row = self.api.insert(
                    "t", {"title": "x", "data": value}, ADMIN)
                self.assertEqual(row["data"], value)

    def test_poisoned_stored_json_fails_clean_on_read(self):
        row = self.api.insert(
            "t", {"title": "x", "data": {"a": "ok"}}, ADMIN)
        self.api._conn.execute(
            "UPDATE t SET data = ? WHERE id = ?",
            ('{"a":"x\\u0000y"}', row["id"]))
        self.api._conn.commit()
        with self.assertRaises(ValidationError):
            self.api.list_rows("t", ADMIN)


class L12DangerousInnerExtensions(JailCase):
    def test_template_launcher_image_config_refused(self):
        for name in ("x.shtm", "x.stm", "x.cshtml", "x.vbhtml",
                     "x.razor", "x.cfm", "x.erb", "x.jspx",
                     "x.ashx", "x.asmx", "x.axd", "x.config",
                     "web.config", "sub/web.config", "x.pyw",
                     "x.pyz", "x.iso", "x.img", "x.vhd",
                     "x.vhdx", "X.CSHTML",
                     # Audit15 shape, pinned: fixed in v57.
                     "x.shtml"):
            with self.subTest(name=name):
                with self.assertRaises(UnsafeArchiveError):
                    self.store("bad.zip", make_zip(
                        {name: "namaste", "ok.txt": "chai"}))

    def test_benign_zip_passes(self):
        self.store("ok.zip", make_zip({
            "notes.txt": "namaste",
            "data.csv": "naam,rakam\nchai,10\n",
            "photo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 64}))


if __name__ == "__main__":
    unittest.main()
