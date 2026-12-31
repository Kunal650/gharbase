"""Task 404: Audit13 data Mediums M1-M5 fixes. Fake data only.

M1 every real .docx/.xlsx refused (package root ``_rels/.rels``
and any dotfile entry failed the entry-name check; root rels
also unscanned);
M2 OOXML active-content scan keyed to conventional part paths
only (DDE/formula in custom or nested parts, mailMerge
connectString, customUI, webExtensions, pivotTables accepted);
M3 OOXML formula scan quadratic in ``[`` runs;
M4 contains/search scan charge ignored needle length;
M5 delete/force-preview scanned unindexed reference columns
under the writer lock (reference after 8 auto-indexed columns
unindexed by default).
"""
from __future__ import annotations

import io
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import table_api as ta  # noqa: E402
from gharbase.storage import (UnsafeArchiveError, UploadJail,  # noqa: E402
                             _formula_has_active)
from gharbase.table_api import (Actor, Column, TableAPI,  # noqa: E402
                               ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")

CONTENT_TYPES = (
    '<Types xmlns="http://schemas.openxmlformats.org/package/'
    '2006/content-types">'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Default Extension="rels" ContentType="application/vnd.'
    'openxmlformats-package.relationships+xml"/>'
    '<Override PartName="/word/document.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.'
    'wordprocessingml.document.main+xml"/>'
    '<Override PartName="/xl/workbook.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.'
    'spreadsheetml.sheet.main+xml"/></Types>')
ROOT_RELS_WORD = (
    '<Relationships xmlns="http://schemas.openxmlformats.org/'
    'package/2006/relationships"><Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/'
    '2006/relationships/officeDocument" '
    'Target="word/document.xml"/></Relationships>')
ROOT_RELS_EXCEL = ROOT_RELS_WORD.replace(
    "word/document.xml", "xl/workbook.xml")
DDE_FIELD = (
    '<w:document xmlns:w="urn:w"><w:p><w:r>'
    '<w:instrText>DDEAUTO c:\\\\evil.exe</w:instrText>'
    '</w:r></w:p></w:document>')
DDE_FORMULA = (
    "<worksheet><sheetData><row><c>"
    "<f>cmd|'/C calc'!A1</f>"
    "</c></row></sheetData></worksheet>")


def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


def realistic_docx(extra=None):
    entries = {
        "[Content_Types].xml": CONTENT_TYPES,
        "_rels/.rels": ROOT_RELS_WORD,
        "word/document.xml": (
            '<w:document xmlns:w="urn:w"><w:body><w:p><w:r>'
            "<w:t>namaste duniya</w:t></w:r></w:p>"
            "</w:body></w:document>"),
        "word/_rels/document.xml.rels":
            '<Relationships xmlns="urn:x"/>',
        "word/styles.xml": "<w:styles/>",
        "word/settings.xml":
            '<w:settings xmlns:w="urn:w">'
            '<w:zoom w:percent="100"/></w:settings>',
        "docProps/core.xml": "<cp:coreProperties/>",
    }
    entries.update(extra or {})
    return make_zip(entries)


def realistic_xlsx(extra=None):
    entries = {
        "[Content_Types].xml": CONTENT_TYPES,
        "_rels/.rels": ROOT_RELS_EXCEL,
        "xl/workbook.xml": "<workbook><sheets/></workbook>",
        "xl/_rels/workbook.xml.rels":
            '<Relationships xmlns="urn:x"/>',
        "xl/worksheets/sheet1.xml": (
            "<worksheet><sheetData><row><c><f>SUM(A1:A9)</f>"
            "</c></row></sheetData></worksheet>"),
        "xl/sharedStrings.xml":
            "<sst><si><t>chai</t></si></sst>",
        "xl/styles.xml": "<styleSheet/>",
    }
    entries.update(extra or {})
    return make_zip(entries)


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jail = UploadJail(Path(self.tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def store(self, name, data):
        return self.jail.store("owner-a", name, data)

    def assertRefused(self, name, data):
        with self.assertRaises(UnsafeArchiveError):
            self.store(name, data)


# ---------------------------------------------------------------- M1
class RealPackagesM1(JailCase):
    def test_realistic_docx_and_xlsx_accepted(self):
        self.store("report.docx", realistic_docx())
        self.store("sheet.xlsx", realistic_xlsx())

    def test_realistic_docx_inside_zip_accepted(self):
        self.store("bundle.zip",
                   make_zip({"report.docx": realistic_docx()}))

    def test_dotfile_entries_accepted(self):
        self.store("plain.zip", make_zip({
            ".gitignore": "*.pyc\n",
            ".config/a.txt": "hi\n",
            "a.txt": "hi\n",
        }))

    def test_hostile_entry_names_still_refused(self):
        for name in ("a.txt.", "a.txt ", " a.txt", "dir /a.txt",
                     "dir./a.txt", "../a.txt", "./a.txt",
                     "a/./b.txt", "a/../b.txt", ".../a.txt"):
            with self.subTest(name=name):
                self.assertRefused(
                    "plain.zip", make_zip({name: "hi\n"}))

    def test_root_rels_external_template_refused(self):
        ext = (
            '<Relationships xmlns="urn:x"><Relationship Id="r9" '
            'Type="http://schemas.microsoft.com/office/2006/'
            'relationships/attachedTemplate" '
            'Target="file:///tmp/evil.dotm" '
            'TargetMode="External"/></Relationships>')
        self.assertRefused("bad.docx", make_zip({
            "[Content_Types].xml": CONTENT_TYPES,
            "_rels/.rels": ext,
            "word/document.xml": "<w:document/>",
        }))
        # Same shape inside a plain zip (inner-document route).
        self.assertRefused("bundle.zip", make_zip({
            "bad.docx": make_zip({
                "[Content_Types].xml": CONTENT_TYPES,
                "_rels/.rels": ext,
                "word/document.xml": "<w:document/>",
            })}))


# ---------------------------------------------------------------- M2
class ActivePartsAnywhereM2(JailCase):
    def test_dde_in_custom_and_nested_parts_refused(self):
        self.assertRefused("bad.docx", realistic_docx(
            {"custom/main.xml": DDE_FIELD}))
        self.assertRefused("bad.docx", realistic_docx(
            {"word/sub/document.xml": DDE_FIELD}))

    def test_formula_in_custom_and_nested_parts_refused(self):
        self.assertRefused("bad.xlsx", realistic_xlsx(
            {"xl/custom/sheet1.xml": DDE_FORMULA}))
        self.assertRefused("bad.xlsx", realistic_xlsx(
            {"xl/worksheets/sub/sheet1.xml": DDE_FORMULA}))

    def test_mailmerge_connect_string_refused(self):
        self.assertRefused("bad.docx", realistic_docx({
            "word/settings.xml": (
                '<w:settings xmlns:w="urn:w"><w:mailMerge>'
                '<w:connectString w:val="Provider=X;'
                'Data Source=https://example.invalid/x.accdb"/>'
                "</w:mailMerge></w:settings>")}))

    def test_customui_webextension_pivot_refused(self):
        self.assertRefused("bad.docx", realistic_docx({
            "customUI/customUI.xml": (
                '<customUI xmlns="urn:x"><ribbon><button '
                'id="b" onAction="EvilMacro"/></ribbon>'
                "</customUI>")}))
        # Renamed part: the customUI element itself refuses.
        self.assertRefused("bad.docx", realistic_docx({
            "word/ribbon.xml": (
                '<customUI xmlns="urn:x"><ribbon><button '
                'id="b" onAction="EvilMacro"/></ribbon>'
                "</customUI>")}))
        self.assertRefused("bad.docx", realistic_docx({
            "word/webextensions/taskpane.xml": (
                '<we:webextension xmlns:we="urn:x">'
                '<we:reference id="x" store="en-US"/>'
                "</we:webextension>")}))
        self.assertRefused("bad.xlsx", realistic_xlsx({
            "xl/pivotTables/pivotTable1.xml":
                '<pivotTableDefinition cacheId="0"/>'}))
        # Renamed part: the pivotTableDefinition element refuses.
        self.assertRefused("bad.xlsx", realistic_xlsx({
            "xl/custom/pivot.xml":
                '<pivotTableDefinition cacheId="0"/>'}))

    def test_legit_text_and_formula_shapes_accepted(self):
        # DDE as ordinary document text is prose, not a field.
        self.store("ok.docx", realistic_docx({
            "word/document.xml": (
                '<w:document xmlns:w="urn:w"><w:body><w:p><w:r>'
                "<w:t>DDEAUTO aur onAction par lekh</w:t>"
                "</w:r></w:p></w:body></w:document>")}))
        # Structured reference + quoted sheet-name pipe are data.
        self.store("ok.xlsx", realistic_xlsx({
            "xl/worksheets/sheet1.xml": (
                "<worksheet><sheetData><row>"
                "<c><f>SUM(Table1[[#All],[Amount]])</f></c>"
                "<c><f>'a|b'!A1</f></c>"
                "</row></sheetData></worksheet>")}))


# ---------------------------------------------------------------- M3
class FormulaScanLinearM3(JailCase):
    def test_bracket_run_validates_fast(self):
        formula = "[" * 60000
        start = time.monotonic()
        self.assertFalse(_formula_has_active(formula))
        self.assertLess(time.monotonic() - start, 0.5)
        # End to end: the Audit13 522-byte shape is accepted
        # quickly instead of burning seconds in validation.
        sheet = ("<worksheet><sheetData><row><c><f>"
                 + formula + "</f></c></row></sheetData>"
                 "</worksheet>")
        start = time.monotonic()
        self.store("brackets.xlsx", realistic_xlsx(
            {"xl/worksheets/sheet1.xml": sheet}))
        self.assertLess(time.monotonic() - start, 0.5)

    def test_sheet_name_pipe_run_validates_fast(self):
        # Same quadratic class in the 'a|b'! sheet-name strip.
        start = time.monotonic()
        self.assertTrue(_formula_has_active("'" + "a|" * 30000))
        self.assertLess(time.monotonic() - start, 0.5)

    def test_external_book_still_refused(self):
        for formula in ("[Book.xlsx]Sheet1!A1",
                        "[[Book.xlsx]Sheet1!A1",
                        "[data.csv]Sheet1!A1",
                        "'[Book.xlsx]Sheet1'!A1"):
            with self.subTest(formula=formula):
                self.assertTrue(_formula_has_active(formula))
        sheet = ("<worksheet><sheetData><row><c>"
                 "<f>[Book.xlsx]Sheet1!A1</f>"
                 "</c></row></sheetData></worksheet>")
        self.assertRefused("bad.xlsx", realistic_xlsx(
            {"xl/worksheets/sheet1.xml": sheet}))


# ---------------------------------------------------------------- M4
class NeedleLengthChargeM4(unittest.TestCase):
    def setUp(self):
        self.old = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", self.old)
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("notes", [
            Column("plain", "text", searchable=False,
                   indexed=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN,
                                 read_rule="member",
                                 write_rule="member")
        for _ in range(5):
            self.api.insert(
                "notes", {"plain": "kitab " + "x" * 1000}, RAM)
        # Visible bytes 5030. Short-needle substring charge is
        # the pre-Audit13 arithmetic pin (5030 by 4, plus 5 by 128)60.

    def total(self, filters):
        return self.api.list_rows(
            "notes", RAM, filters=filters, limit=100)["total"]

    def test_factor_values(self):
        self.assertEqual(ta._needle_scan_factor("x" * 63), 1)
        self.assertEqual(ta._needle_scan_factor("x" * 64), 2)
        self.assertEqual(ta._needle_scan_factor("x" * 1000), 16)

    def test_short_needle_charge_unchanged(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 20760
        self.assertEqual(
            self.total([("plain", "contains", "kitab")]), 5)

    def test_long_needle_charged_by_factor(self):
        # 100-char needle: factor 2, charge 41520 exactly.
        ta.MAX_AGGREGATE_SCAN_BYTES = 20760
        with self.assertRaises(ValidationError) as ctx:
            self.total([("plain", "contains", "x" * 100)])
        self.assertIn("41520 scan bytes", str(ctx.exception))
        ta.MAX_AGGREGATE_SCAN_BYTES = 41520
        self.assertEqual(
            self.total([("plain", "contains", "x" * 100)]), 5)

    def test_search_terms_each_factored(self):
        # Two terms, one short + one 100-char: factors 1 + 2.
        ta.MAX_AGGREGATE_SCAN_BYTES = 20760 * 2
        with self.assertRaises(ValidationError) as ctx:
            self.total([("plain", "search",
                         "kitab " + "x" * 100)])
        self.assertIn("62280 scan bytes", str(ctx.exception))

    def test_search_hi_shadow_long_needle(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("hi", [
            Column("txt", "text", searchable=True, indexed=False),
        ], ADMIN)
        api.set_permissions("hi", ADMIN, read_rule="member",
                            write_rule="member")
        for _ in range(5):
            api.insert("hi", {"txt": "kitab " + "x" * 1000}, RAM)
        # Owner-scoped shadow verify. 63-char needle (factor 1)
        # charges 15180; 200-char needle (factor 4) charges
        # (15180 - 5x1024 row term) x 4 + 5120 = 45360.
        ta.MAX_AGGREGATE_SCAN_BYTES = 15180
        self.assertEqual(api.list_rows(
            "hi", RAM,
            filters=[("txt", "search_hi", "x" * 63)])["total"], 5)
        with self.assertRaises(ValidationError) as ctx:
            api.list_rows(
                "hi", RAM,
                filters=[("txt", "search_hi", "x" * 200)])
        self.assertIn("45360 scan bytes", str(ctx.exception))

    def test_search_hi_fallback_long_needle(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("hi", [
            Column("txt", "text", searchable=False,
                   indexed=False),
        ], ADMIN)
        api.set_permissions("hi", ADMIN, read_rule="member",
                            write_rule="member")
        for _ in range(5):
            api.insert("hi", {"txt": "kitab " + "x" * 1000}, RAM)
        # Fallback fold: 5030 bytes x 32 + 5 x 1024 = 166080 at
        # factor 1; 200-char needle (factor 4) charges
        # 5030 x 128 + 5120 = 648960.
        ta.MAX_AGGREGATE_SCAN_BYTES = 166080
        self.assertEqual(api.list_rows(
            "hi", RAM,
            filters=[("txt", "search_hi", "x" * 63)])["total"], 5)
        with self.assertRaises(ValidationError) as ctx:
            api.list_rows(
                "hi", RAM,
                filters=[("txt", "search_hi", "x" * 200)])
        self.assertIn("648960 scan bytes", str(ctx.exception))

    def test_picker_long_query_factored(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("target", [
            Column("label", "text", searchable=False,
                   indexed=False),
        ], ADMIN)
        api.set_permissions("target", ADMIN, read_rule="member",
                            write_rule="member", owner_only=False)
        api.create_table("child", [
            Column("ref", "reference", references="target"),
        ], ADMIN)
        api.set_permissions("child", ADMIN, read_rule="member",
                            write_rule="member")
        for _ in range(5):
            api.insert("target",
                       {"label": "kitab " + "x" * 1000}, RAM)
        # Short query charge ~20160 (label+id bytes x 4 + row
        # term); a 128-char query pays factor 3 on top.
        ta.MAX_AGGREGATE_SCAN_BYTES = 30000
        out = api.reference_options("child", "ref", RAM,
                                    query="kitab")
        self.assertEqual(len(out["options"]), 5)
        with self.assertRaises(ValidationError):
            api.reference_options("child", "ref", RAM,
                                  query="x" * 128)


# ---------------------------------------------------------------- M5
def index_names(api, table):
    return {r[0] for r in api._conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' "
        "AND tbl_name=?", (table,))}


class ReferenceAlwaysIndexedM5(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table(
            "parent", [Column("name", "text")], ADMIN)
        self.api.set_permissions(
            "parent", ADMIN, read_rule="member",
            write_rule="member", owner_only=False)

    def test_reference_after_auto_budget_indexed(self):
        cols = [Column(f"c{i}", "int") for i in range(8)]
        cols.append(Column("parent", "reference",
                           references="parent"))
        cols.append(Column("late", "int"))
        self.api.create_table("child", cols, ADMIN)
        desc = {c["name"]: c["indexed"] for c in
                self.api.describe_table("child", ADMIN)["columns"]}
        self.assertTrue(all(desc[f"c{i}"] for i in range(8)))
        self.assertTrue(desc["parent"])   # exempt from budget
        self.assertFalse(desc["late"])    # budget still applies
        names = index_names(self.api, "child")
        self.assertIn("gb_idx_child_o_parent", names)
        self.assertIn("gb_idx_child_g_parent", names)

    def test_reference_opt_out_and_hidden_overridden(self):
        self.api.create_table("child", [
            Column("parent", "reference", references="parent",
                   indexed=False),
            Column("secret_parent", "reference",
                   references="parent", hidden=True),
        ], ADMIN)
        desc = {c["name"]: c["indexed"] for c in
                self.api.describe_table("child", ADMIN)["columns"]}
        self.assertTrue(desc["parent"])
        self.assertTrue(desc["secret_parent"])
        names = index_names(self.api, "child")
        self.assertIn("gb_idx_child_g_parent", names)
        self.assertIn("gb_idx_child_g_secret_parent", names)

    def test_reference_exempt_from_explicit_cap(self):
        cols = [Column(f"c{i}", "int", indexed=True)
                for i in range(ta.MAX_INDEXED_COLUMNS)]
        cols.append(Column("parent", "reference",
                           references="parent", indexed=True))
        self.api.create_table("child", cols, ADMIN)
        desc = {c["name"]: c["indexed"] for c in
                self.api.describe_table("child", ADMIN)["columns"]}
        self.assertTrue(desc["parent"])

    def test_delete_probe_uses_index(self):
        cols = [Column(f"c{i}", "int") for i in range(8)]
        cols.append(Column("parent", "reference",
                           references="parent"))
        self.api.create_table("child", cols, ADMIN)
        self.api.set_permissions(
            "child", ADMIN, read_rule="member",
            write_rule="member", owner_only=False)
        parent = self.api.insert(
            "parent", {"name": "p1"}, RAM)
        orphan = self.api.insert(
            "parent", {"name": "p2"}, RAM)
        for _ in range(200):
            self.api.insert("child", {"parent": parent["id"]},
                            RAM)
        plan = " ".join(
            str(r[-1]) for r in self.api._conn.execute(
                'EXPLAIN QUERY PLAN SELECT COUNT(*) FROM "child" '
                'WHERE "parent" = ?', (parent["id"],)))
        self.assertIn("SEARCH child USING", plan)
        self.assertIn("INDEX gb_idx_child_g_parent", plan)
        # Restrict delete still refuses with children, preview
        # counts them, and a childless parent deletes cleanly.
        preview = self.api.force_delete_preview(
            "parent", parent["id"], ADMIN)
        self.assertTrue(preview)
        with self.assertRaises(Exception):
            self.api.delete("parent", parent["id"], RAM)
        self.api.delete("parent", orphan["id"], RAM)

    def test_existing_unindexed_reference_migrated_on_open(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "gb.db")
            api = TableAPI(path)
            api.create_table(
                "parent", [Column("name", "text")], ADMIN)
            cols = [Column(f"c{i}", "int") for i in range(8)]
            cols.append(Column("parent", "reference",
                               references="parent"))
            api.create_table("child", cols, ADMIN)
            api.close()
            # Simulate a pre-fix database: registry says
            # unindexed and the indexes do not exist.
            raw = sqlite3.connect(path)
            raw.execute(
                'UPDATE "gb_columns" SET "indexed" = 0 '
                'WHERE "table_name" = ? AND "name" = ?',
                ("child", "parent"))
            raw.execute(
                'DROP INDEX IF EXISTS "gb_idx_child_o_parent"')
            raw.execute(
                'DROP INDEX IF EXISTS "gb_idx_child_g_parent"')
            raw.commit()
            raw.close()
            api = TableAPI(path)
            try:
                desc = {c["name"]: c["indexed"] for c in
                        api.describe_table(
                            "child", ADMIN)["columns"]}
                self.assertTrue(desc["parent"])
                names = index_names(api, "child")
                self.assertIn("gb_idx_child_o_parent", names)
                self.assertIn("gb_idx_child_g_parent", names)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
