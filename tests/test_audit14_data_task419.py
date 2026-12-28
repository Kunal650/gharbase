"""Task 419 slice-data: Audit14 data Mediums M1-M2 fixes.

M1 descending sort + deep offset was scan-budget-exempt while
   ORDER BY col DESC, id ASC cannot ride the ASC (col, id)
   indexes and forces a temp B-tree over the wide rows. DESC
   sorts (except -id) now charge the aggregate scan budget, at
   whole visible-row width when ASC would have been exempt;
   ordering and cursor semantics are unchanged.
M2 OOXML active-element vocabulary was narrower than the
   entry-name fragments, so renamed parts carrying oleObject /
   control / activeXControl / externalLink / connections /
   queryTable / oleObjects / mailMerge / ddeLink /
   externalReference evaded, and external formula shapes
   ([Book], [Book.txt], [1]Sheet, quoted path/URL, INDIRECT)
   passed. Both vocabularies are widened fail-closed;
   legitimate docx/xlsx (real _rels/.rels included) and
   structured references stay accepted.
Fake data only.
"""
from __future__ import annotations

import io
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
SITA = Actor("3", "member")


# ---------------------------------------------------------------- M1
class DescSortBudgetM1(unittest.TestCase):
    """5 RAM rows: narrow indexed title, wide unindexed body
    (1006 chars each), unique+indexed code. The DESC charge at
    whole-row width is roughly (5030 body + small columns +
    timestamps + 5*64) / 4 ~= 1400 scan bytes; a sort-column-only
    charge for the narrow title would be under 100."""

    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("notes", [
            Column("title", "text", indexed=True, searchable=False),
            Column("body", "text", indexed=False, searchable=False),
            Column("code", "text", unique=True, indexed=True,
                   searchable=False),
            Column("amount", "int", indexed=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        self.ids = []
        for i in range(5):
            row = self.api.insert("notes", {
                "title": f"t{i}",
                "body": "b" * 1000 + f"{i:06d}",
                "code": f"c{i}",
                "amount": i,
            }, RAM)
            self.ids.append(row["id"])
        self.old_budget = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", self.old_budget)

    def total(self, actor=RAM, **kw):
        return self.api.list_rows("notes", actor, limit=100,
                                  **kw)["total"]

    def test_desc_charged_asc_and_minus_id_exempt(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 10
        # ASC sorts ride (owner, col, id) / the PK: exempt.
        self.assertEqual(self.total(sort="title"), 5)
        self.assertEqual(self.total(sort="code"), 5)
        self.assertEqual(self.total(sort="created_at"), 5)
        self.assertEqual(self.total(sort="-id"), 5)
        # Every other DESC sort temp-B-trees: charged, refused
        # at a budget no real charge fits.
        for sort in ("-title", "-code", "-created_at",
                     "-updated_at"):
            with self.subTest(sort=sort):
                with self.assertRaises(ValidationError) as ctx:
                    self.total(sort=sort)
                self.assertIn("search budget khatam",
                              str(ctx.exception))
        # Admin global sorts: owner_id ASC rides its index,
        # -owner_id does not; global timestamp ASC was already
        # charged before this fix and stays charged.
        self.assertEqual(self.total(actor=ADMIN, sort="owner_id"), 5)
        self.assertEqual(self.total(actor=ADMIN, sort="-id"), 5)
        for sort in ("-owner_id", "-title", "created_at",
                     "-created_at"):
            with self.subTest(sort=sort):
                with self.assertRaises(ValidationError):
                    self.total(actor=ADMIN, sort=sort)

    def test_desc_charge_counts_wide_other_columns(self):
        # 500 fits a sort-column-only charge for the narrow
        # title (~83) but not the whole-row charge (~1400):
        # the wide body the temp B-tree materialises is counted.
        ta.MAX_AGGREGATE_SCAN_BYTES = 500
        with self.assertRaises(ValidationError):
            self.total(sort="-title")
        # Deep offset is the audited shape; same refusal, while
        # the ASC deep-offset page stays index-ordered and free.
        with self.assertRaises(ValidationError):
            self.api.list_rows("notes", RAM, sort="-title",
                               limit=1, offset=4)
        page = self.api.list_rows("notes", RAM, sort="title",
                                  limit=1, offset=4)
        self.assertEqual([r["code"] for r in page["rows"]], ["c4"])
        # At a budget that fits the charge the DESC page is
        # exactly the reverse order, deep offset included.
        ta.MAX_AGGREGATE_SCAN_BYTES = 100_000
        page = self.api.list_rows("notes", RAM, sort="-title",
                                  limit=2, offset=3)
        self.assertEqual([r["code"] for r in page["rows"]],
                         ["c1", "c0"])

    def test_desc_id_eq_narrows_and_other_owner_not_charged(self):
        for i in range(5):
            self.api.insert("notes", {
                "title": f"s{i}", "body": "z" * 5000,
                "code": f"s{i}", "amount": 0}, SITA)
        # RAM's whole-row DESC charge (~1400) fits; SITA's much
        # wider rows are not charged to RAM. The admin sees all
        # rows, so the same budget refuses the admin DESC sort.
        ta.MAX_AGGREGATE_SCAN_BYTES = 1500
        self.assertEqual(self.total(sort="-title"), 5)
        with self.assertRaises(ValidationError):
            self.total(actor=ADMIN, sort="-title")
        # An id equality narrows the charged set to one row.
        ta.MAX_AGGREGATE_SCAN_BYTES = 500
        with self.assertRaises(ValidationError):
            self.total(sort="-title")
        self.assertEqual(
            self.total(sort="-title",
                       filters=[("id", "eq", self.ids[0])]), 1)

    def test_desc_cursor_paging_ties_and_nulls(self):
        self.api.create_table("ties", [
            Column("k", "text", indexed=True, searchable=False),
            Column("v", "text", searchable=False),
        ], ADMIN)
        self.api.set_permissions("ties", ADMIN, read_rule="member",
                                 write_rule="member")
        for k in ("b", "b", "a", None, "b", "a", None):
            self.api.insert("ties", {"k": k, "v": "x"}, RAM)
        full = self.api.list_rows("ties", RAM, sort="-k",
                                  limit=100)["rows"]
        # DESC keys, id ASC within ties, NULLs last.
        self.assertEqual(
            [(r["k"], r["id"]) for r in full],
            [("b", 1), ("b", 2), ("b", 5), ("a", 3), ("a", 6),
             (None, 4), (None, 7)])
        seen, cursor = [], None
        while True:
            page = self.api.list_rows("ties", RAM, sort="-k",
                                      limit=2, cursor=cursor)
            seen.extend(page["rows"])
            cursor = page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual([(r["k"], r["id"]) for r in seen],
                         [(r["k"], r["id"]) for r in full])


# ---------------------------------------------------------------- M2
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
        "word/_rels/document.xml.rels": (
            '<Relationships xmlns="urn:x"><Relationship Id="rId5" '
            'Type="http://schemas.openxmlformats.org/'
            'officeDocument/2006/relationships/hyperlink" '
            'Target="https://example.invalid/" '
            'TargetMode="External"/></Relationships>'),
        "word/styles.xml": "<w:styles/>",
        "word/settings.xml": (
            '<w:settings xmlns:w="urn:w">'
            '<w:zoom w:percent="100"/></w:settings>'),
        "docProps/core.xml": "<cp:coreProperties/>",
    }
    entries.update(extra or {})
    return make_zip(entries)


def realistic_xlsx(extra=None):
    entries = {
        "[Content_Types].xml": CONTENT_TYPES,
        "_rels/.rels": ROOT_RELS_EXCEL,
        "xl/workbook.xml": (
            "<workbook><sheets/><definedNames>"
            '<definedName name="MeraNaam">Sheet1!$A$1</definedName>'
            "</definedNames></workbook>"),
        "xl/_rels/workbook.xml.rels":
            '<Relationships xmlns="urn:x"/>',
        "xl/worksheets/sheet1.xml": (
            "<worksheet><sheetData><row><c><f>SUM(A1:A9)</f>"
            "</c></row></sheetData>"
            '<tableParts count="1"><tablePart r:id="rId1"/>'
            "</tableParts></worksheet>"),
        "xl/sharedStrings.xml": "<sst><si><t>chai</t></si></sst>",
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


# Every element the audit named, plus the singular/plural
# containers of the same parts and the ActiveX persistence root.
REFUSE_TAGS = (
    "oleObject", "OLEObject", "oleObjects", "control", "controls",
    "activeXControl", "ocx", "externalLink", "externalLinks",
    "externalReference", "externalReferences", "connections",
    "connection", "queryTable", "queryTables", "mailMerge",
    "ddeLink", "ddeItem", "ddeItems",
)


class RenamedActivePartsM2(JailCase):
    def test_renamed_part_elements_refused_docx_and_xlsx(self):
        for tag in REFUSE_TAGS:
            for name, package in (
                    ("bad.docx", realistic_docx),
                    ("bad.xlsx", realistic_xlsx)):
                with self.subTest(tag=tag, name=name):
                    # Renamed part, prefixed and unprefixed
                    # spellings: the element itself refuses.
                    self.assertRefused(name, package({
                        "custom/part.xml": (
                            f'<root><x:{tag} xmlns:x="urn:x"/>'
                            "</root>")}))
                    self.assertRefused(name, package({
                        "custom/part.xml": f"<{tag}/>" }))

    def test_active_element_nested_in_legit_part_refused(self):
        # mailMerge with no connectString child, and an OLE
        # object inside the main document part.
        self.assertRefused("bad.docx", realistic_docx({
            "word/settings.xml": (
                '<w:settings xmlns:w="urn:w"><w:mailMerge>'
                "<w:mainDocumentType w:val=\"formLetters\"/>"
                "</w:mailMerge></w:settings>")}))
        self.assertRefused("bad.docx", realistic_docx({
            "word/document.xml": (
                '<w:document xmlns:w="urn:w" xmlns:o="urn:o">'
                "<w:body><w:p><w:r><w:object>"
                '<o:OLEObject Type="Embed" ProgID="Package"/>'
                "</w:object></w:r></w:p></w:body></w:document>")}))
        self.assertRefused("bad.xlsx", realistic_xlsx({
            "xl/workbook.xml": (
                "<workbook><externalReferences>"
                '<externalReference r:id="rId9"/>'
                "</externalReferences><sheets/></workbook>")}))

    def test_legit_packages_accepted(self):
        # Real _rels/.rels, external hyperlink rel, internal
        # defined name, tableParts: all ordinary.
        self.store("report.docx", realistic_docx())
        self.store("sheet.xlsx", realistic_xlsx())
        # The refused words as ordinary prose, and ordinary
        # content-control / drawing vocabulary, stay allowed.
        self.store("ok.docx", realistic_docx({
            "word/document.xml": (
                '<w:document xmlns:w="urn:w"><w:body>'
                "<w:p><w:r><w:t>mailMerge oleObject control "
                "par lekh</w:t></w:r></w:p>"
                "<w:sdt><w:sdtContent><w:p/></w:sdtContent></w:sdt>"
                "</w:body></w:document>")}))


ACTIVE_FORMULAS = (
    "[Book]Sheet1!A1", "[Book.txt]Sheet1!A1", "[Book.xlsx]Sheet1!A1",
    "[1]Sheet1!A1", "[1]!MyName", "[Book]MyName",
    "[Book.txt]MyName", "[My Book]Sheet1!A1",
    "SUM([Book]Sheet1!A1:A9)", "'[Book]Sheet1'!A1",
    "'C:\\folder\\Book'!A1", "'C:\\folder\\[Book.xlsx]Sheet1'!A1",
    "'\\\\server\\share\\Book'!A1",
    "'https://example.invalid/Book'!A1",
    "'https://example.invalid/[Book.xlsx]Sheet1'!A1",
    "'/home/user/Book'!A1", "'../Book'!A1",
    "INDIRECT(\"[Book.xlsx]Sheet1!A1\")", "INDIRECT(A1)",
    "_xlfn.INDIRECT(A1)",
)
LEGIT_FORMULAS = (
    "SUM(A1:A9)", "SUM(Table1[Amount])",
    "SUM(Table1[[#All],[Amount]])", "SUM(Table1[@Amount])",
    "[@Amount]*2", "[@[Unit Price]]*[@Qty]",
    "'My Sheet'!A1", "'a|b'!A1", "'O''Brien'!A1", "Sheet1!A1",
    "'Sheet1'!MyName", "SUM(Table1[Amount],Sheet1!A1)",
    "Table1[Amount]+Sheet1!A1", "INDEX(Table1[Amount],1)",
    "HYPERLINK(\"https://example.invalid\",\"x\")",
    "\"[Book]Sheet!A1\"", "LET(x,1,x+1)",
)


class ExternalFormulaShapesM2(JailCase):
    def test_external_shapes_refused(self):
        for formula in ACTIVE_FORMULAS:
            with self.subTest(formula=formula):
                self.assertTrue(_formula_has_active(formula))

    def test_legit_shapes_accepted(self):
        for formula in LEGIT_FORMULAS:
            with self.subTest(formula=formula):
                self.assertFalse(_formula_has_active(formula))

    def test_external_formula_end_to_end_refused(self):
        for formula in ("[Book]Sheet1!A1", "[1]Sheet1!A1",
                        "'https://example.invalid/Book'!A1",
                        "INDIRECT(A1)"):
            with self.subTest(formula=formula):
                sheet = ("<worksheet><sheetData><row><c><f>"
                         + formula
                         + "</f></c></row></sheetData></worksheet>")
                self.assertRefused("bad.xlsx", realistic_xlsx(
                    {"xl/worksheets/sheet1.xml": sheet}))
        # External defined name in the workbook part.
        self.assertRefused("bad.xlsx", realistic_xlsx({
            "xl/workbook.xml": (
                "<workbook><sheets/><definedNames>"
                '<definedName name="X">[1]!MyName</definedName>'
                "</definedNames></workbook>")}))
        # Legit structured reference + quoted sheet end to end.
        sheet = ("<worksheet><sheetData><row>"
                 "<c><f>SUM(Table1[[#All],[Amount]])</f></c>"
                 "<c><f>'My Sheet'!A1</f></c>"
                 "</row></sheetData></worksheet>")
        self.store("ok.xlsx", realistic_xlsx(
            {"xl/worksheets/sheet1.xml": sheet}))

    def test_formula_scan_stays_linear(self):
        for formula in ("[" * 60000, "[a]" * 20000,
                        "'" * 60000, "'a" * 30000):
            start = time.monotonic()
            _formula_has_active(formula)
            self.assertLess(time.monotonic() - start, 0.5)


if __name__ == "__main__":
    unittest.main()
