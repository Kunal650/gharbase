"""Task 235: Audit6 data Lows L1-L9 fixes. Fake data only.

    python3 -m unittest tests.test_audit6_lows1_data_task235 -v
"""
from __future__ import annotations

import base64
import io
import json
import sqlite3
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.csv_import import (cell_is_formula, formula_safe_cell,  # noqa: E402
                                parse_csv_bytes, preview_csv)
from gharbase.preview import preview_metadata  # noqa: E402
from gharbase.storage import (UnsafeArchiveError, UploadJail,  # noqa: E402
                              ValidationError as StorageValidation)
from gharbase.table_api import (Actor, Column, TableAPI,  # noqa: E402
                                ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
HUGE = 10 ** 30

TEXT_COL = [{"name": "t", "type": "text", "required": True,
             "unique": False, "writable": True, "hidden": False,
             "has_default": False}]


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buf.getvalue()


DOCX_OK = {"[Content_Types].xml": "<Types/>",
           "word/document.xml": "<w:document/>"}
XLSX_OK = {"[Content_Types].xml": "<Types/>",
           "xl/workbook.xml": "<workbook/>"}
RELS_ATTACHED = (
    '<?xml version="1.0"?><Relationships><Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/attachedTemplate" Target="file:///evil.dotm" '
    'TargetMode="External"/></Relationships>')
RELS_HYPERLINK = (
    '<?xml version="1.0"?><Relationships><Relationship Id="rId1" '
    'Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/hyperlink" Target="https://example.com" '
    'TargetMode="External"/></Relationships>')
PDF_JS = (b"%PDF-1.7\n1 0 obj<</OpenAction<</S/JavaScript"
          b"/JS(app.alert(1))>>>>endobj\n%%EOF")
PDF_OK = b"%PDF-1.7\n1 0 obj<</Type/Pages/Count 1>>endobj\n%%EOF"


class TableBase(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("grahak", [
            Column("naam", "text", required=True),
            Column("rakam", "real"),
            Column("kab", "datetime"),
            Column("meta", "json"),
        ], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member")
        self.api.create_table("udhaar", [
            Column("grahak_id", "reference", references="grahak"),
            Column("note", "text", searchable=False),
        ], ADMIN)
        self.api.set_permissions("udhaar", ADMIN, read_rule="member",
                                 write_rule="member")

    def tearDown(self):
        self.api.close()


class L1UnboundedInputs(TableBase):
    def test_huge_ids_are_validation_errors(self):
        self.api.insert("grahak", {"naam": "Ram"}, RAM)
        calls = [
            lambda: self.api.get("grahak", HUGE, RAM),
            lambda: self.api.update("grahak", HUGE, {"naam": "x"}, RAM),
            lambda: self.api.delete("grahak", HUGE, RAM),
            lambda: self.api.insert(
                "udhaar", {"grahak_id": HUGE}, RAM),
            lambda: self.api.list_rows(
                "udhaar", RAM,
                filters=[("grahak_id", "eq", HUGE)]),
            lambda: self.api.list_rows(
                "grahak", RAM, filters=[("id", "in", [HUGE])]),
            lambda: self.api.reference_options(
                "udhaar", "grahak_id", RAM, selected=HUGE),
        ]
        for call in calls:
            with self.assertRaises(ValidationError):
                call()

    def test_crafted_cursor_huge_id(self):
        self.api.insert("grahak", {"naam": "Ram"}, RAM)
        raw = json.dumps({"v": 1, "t": "grahak", "c": "id",
                          "d": "ASC", "x": 1, "i": HUGE}).encode()
        cursor = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        with self.assertRaises(ValidationError):
            self.api.list_rows("grahak", RAM, cursor=cursor)

    def test_huge_real_and_surrogates(self):
        calls = [
            lambda: self.api.insert(
                "grahak", {"naam": "x", "rakam": 10 ** 400}, RAM),
            lambda: self.api.list_rows(
                "grahak", RAM,
                filters=[("rakam", "eq", 10 ** 400)]),
            lambda: self.api.insert(
                "grahak", {"naam": "\ud800"}, RAM),
            lambda: self.api.insert(
                "grahak", {"naam": "x", "meta": {"a": "\ud800"}}, RAM),
            lambda: self.api.list_rows(
                "grahak", RAM,
                filters=[("naam", "contains", "\ud800")]),
            lambda: self.api.list_rows(
                "grahak", RAM,
                filters=[("naam", "search_hi", "\ud800")]),
            lambda: self.api.reference_options(
                "udhaar", "grahak_id", RAM, query="\ud800"),
        ]
        for call in calls:
            with self.assertRaises(ValidationError):
                call()
        # Normal values still work.
        row = self.api.insert(
            "grahak", {"naam": "Ram", "rakam": 12.5}, RAM)
        self.assertEqual(row["rakam"], 12.5)

    def test_storage_list_files_huge_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "jail")
            try:
                jail.store("owner-a", "note.txt", b"namaste\n")
                self.assertEqual(
                    jail.list_files("owner-a", offset=HUGE), [])
                self.assertEqual(
                    len(jail.list_files("owner-a", limit=HUGE)), 1)
                with self.assertRaises(StorageValidation):
                    jail.list_files("owner-a", offset="galat")
            finally:
                jail.close()


class L2PdfCount(unittest.TestCase):
    def _record(self, ext, size):
        return types.SimpleNamespace(
            id="x", original_name=f"a{ext}", extension=ext,
            content_type="application/pdf", size=size, created_at="")

    def test_huge_count_digits_return_metadata(self):
        data = b"%PDF-1.7\n/Type /Pages /Count " + b"9" * 5000 \
            + b"\n%%EOF"
        out = preview_metadata(self._record(".pdf", len(data)),
                               io.BytesIO(data))
        self.assertTrue(out["preview_available"])
        self.assertIsNone(out["page_count"])

    def test_normal_count_still_read(self):
        out = preview_metadata(self._record(".pdf", len(PDF_OK)),
                               io.BytesIO(PDF_OK))
        self.assertEqual(out["page_count"], 1)


class L3ActiveContent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(Path(self.tmp.name) / "jail")

    def tearDown(self):
        self.jail.close()
        self.tmp.cleanup()

    def assert_refused(self, name, data):
        with self.assertRaises(StorageValidation, msg=name):
            self.jail.store("owner-a", name, data)

    def assert_accepted(self, name, data):
        record = self.jail.store("owner-a", name, data)
        self.assertTrue(record.id)

    def test_ooxml_external_and_ole_refused(self):
        self.assert_refused("a.docx", zip_bytes({
            **DOCX_OK,
            "word/_rels/settings.xml.rels": RELS_ATTACHED}))
        self.assert_refused("a.docx", zip_bytes({
            **DOCX_OK, "word/embeddings/oleObject1.bin": b"MZ"}))
        self.assert_refused("a.xlsx", zip_bytes({
            **XLSX_OK,
            "xl/externalLinks/externalLink1.xml": "<x/>"}))
        self.assert_refused("a.xlsx", zip_bytes({
            **XLSX_OK, "xl/embeddings/oleObject1.bin": b"MZ"}))

    def test_ooxml_normal_and_hyperlink_accepted(self):
        self.assert_accepted("a.docx", zip_bytes(DOCX_OK))
        self.assert_accepted("a.docx", zip_bytes({
            **DOCX_OK,
            "word/_rels/document.xml.rels": RELS_HYPERLINK}))
        self.assert_accepted("a.xlsx", zip_bytes(XLSX_OK))

    def test_zip_inner_active_content_refused(self):
        macro_docx = zip_bytes({**DOCX_OK, "word/vbaProject.bin": b"x"})
        self.assert_refused("a.zip", zip_bytes({"inner.docx": macro_docx}))
        self.assert_refused("a.zip", zip_bytes({"n.txt": "=cmd\t2\n"}))
        self.assert_refused("a.zip", zip_bytes({"n.pdf": PDF_JS}))
        # Clean inner documents still pass.
        self.assert_accepted(
            "a.zip", zip_bytes({"inner.docx": zip_bytes(DOCX_OK)}))
        self.assert_accepted("a.zip", zip_bytes({"n.pdf": PDF_OK}))

    def test_direct_pdf_js_and_txt_formula_refused(self):
        self.assert_refused("a.pdf", PDF_JS)
        self.assert_accepted("a.pdf", PDF_OK)
        self.assert_refused("a.txt", b"=cmd\t2\n")
        # Ordinary prose is not a formula payload.
        self.assert_accepted(
            "a.txt", "- item one\n- item two\n+91 98765 43210\n"
                     .encode())


class L4Datetime(TableBase):
    def test_undocumented_shapes_refused(self):
        for bad in ("2026-W01-1", "20260101", "27/12/2026",
                    "2026-12-27T10:30:00.1234567"):
            with self.assertRaises(ValidationError, msg=bad):
                self.api.insert(
                    "grahak", {"naam": "x", "kab": bad}, RAM)

    def test_naive_is_utc_and_matches_aware(self):
        row = self.api.insert(
            "grahak",
            {"naam": "x", "kab": "2026-12-27T05:30:00"}, RAM)
        self.assertEqual(row["kab"],
                         "2026-12-27T05:30:00.000000+00:00")
        # Same instant written with an IST offset matches exactly.
        total = self.api.list_rows(
            "grahak", RAM,
            filters=[("kab", "eq", "2026-12-27T11:00:00+05:30")]
        )["total"]
        self.assertEqual(total, 1)
        # Date-only and Z forms still work.
        row = self.api.insert(
            "grahak", {"naam": "y", "kab": "2026-12-28"}, RAM)
        self.assertTrue(row["kab"].endswith("+00:00"))

    def test_pre_fix_naive_rows_migrated_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path)
            api.create_table("grahak", [
                Column("naam", "text", required=True),
                Column("kab", "datetime")], ADMIN)
            api.set_permissions("grahak", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("grahak",
                       {"naam": "x", "kab": "2026-12-27T05:30:00"},
                       RAM)
            api.close()
            # Simulate a pre-fix database: naive stored value, no
            # migration marker.
            raw = sqlite3.connect(path)
            raw.execute(
                'UPDATE "grahak" SET "kab" = ?',
                ("2026-12-27T05:30:00.000000",))
            raw.execute(
                'DELETE FROM "gb_meta" WHERE "key" = ?',
                ("audit6_datetime_utc_v1",))
            raw.commit()
            raw.close()
            api = TableAPI(path)
            try:
                rows = api.list_rows("grahak", RAM)["rows"]
                self.assertEqual(
                    rows[0]["kab"],
                    "2026-12-27T05:30:00.000000+00:00")
            finally:
                api.close()


class L5SearchHiBudget(TableBase):
    def test_four_term_query_matches(self):
        self.api.insert(
            "grahak", {"naam": "paisa bachcha shaadi purana"}, RAM)
        for query in ("paisa bachcha shaadi",
                      "paisa bachcha shaadi purana"):
            total = self.api.list_rows(
                "grahak", RAM,
                filters=[("naam", "search_hi", query)])["total"]
            self.assertEqual(total, 1, query)


class L6CsvEdges(unittest.TestCase):
    def test_quoted_delimiter_detection(self):
        parsed = parse_csv_bytes(b'"a,b,c";d\nx;y\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ["a,b,c", "d"])
        self.assertEqual(parsed["rows"], [(2, ["x", "y"])])
        # Plain comma files still detect as comma.
        self.assertEqual(
            parse_csv_bytes(b"a,b\n1,2\n")["delimiter"], ",")

    def test_field_limit_is_row_error_not_fatal(self):
        parsed = parse_csv_bytes(
            b"a,b\n" + b"x" * 200_000 + b",2\nok,3\n")
        self.assertEqual(parsed["rows"], [(3, ["ok", "3"])])
        self.assertEqual(len(parsed["shape_errors"]), 1)
        self.assertEqual(parsed["shape_errors"][0]["row"], 2)
        self.assertIn("too long",
                      parsed["shape_errors"][0]["message_en"])

    def test_whitespace_only_text_preserved(self):
        plan = preview_csv(b't\n"   "\n', TEXT_COL)
        self.assertEqual(plan["valid_rows"], [(2, {"t": "   "})])
        self.assertEqual(plan["error_count"], 0)
        # Truly empty required cell still errors (in a data row).
        cols = TEXT_COL + [{**TEXT_COL[0], "name": "u",
                            "required": False}]
        plan = preview_csv(b't,u\n"",x\n', cols)
        self.assertEqual(plan["error_count"], 1)


class L7ImportPublishDefer(unittest.TestCase):
    def test_bulk_publish_enqueues_deliver_job_once(self):
        from gharbase.app import GharBaseApp
        calls = []
        jobs = []

        def publish(table, event, row, actor="", defer_deliver_job=False):
            calls.append((row["id"], defer_deliver_job))
            return {"enqueued": 1, "dropped": 0}

        fake = types.SimpleNamespace(
            publish_row_event=publish,
            enqueue_webhook_deliver_job=lambda: jobs.append(1))
        rows = [{"id": i} for i in range(5)]
        enqueued = GharBaseApp.publish_rows_bulk(
            fake, "grahak", "row.created", rows, actor="2")
        self.assertEqual(enqueued, 5)
        self.assertEqual(calls, [(i, True) for i in range(5)])
        self.assertEqual(jobs, [1])  # once, not per row
        # No deliveries enqueued -> no deliver job.
        fake.publish_row_event = (
            lambda *a, **k: {"enqueued": 0, "dropped": 0})
        GharBaseApp.publish_rows_bulk(
            fake, "grahak", "row.created", rows, actor="2")
        self.assertEqual(jobs, [1])


class L8SubstringScanCap(unittest.TestCase):
    def test_non_searchable_contains_and_picker_q_capped(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("badi", [
                Column("naam", "text", required=True,
                       searchable=False)], ADMIN)
            api.set_permissions("badi", ADMIN, read_rule="member",
                                write_rule="member")
            api.create_table("udhaar", [
                Column("grahak_id", "reference", references="badi"),
            ], ADMIN)
            api.set_permissions("udhaar", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert_many(
                "badi",
                [{"naam": f"item {i}"} for i in range(10_001)], RAM)
            with self.assertRaises(ValidationError):
                api.list_rows(
                    "badi", RAM,
                    filters=[("naam", "contains", "item")])
            with self.assertRaises(ValidationError):
                api.reference_options(
                    "udhaar", "grahak_id", RAM, query="item")
            # Exact filters and un-searched picker still work.
            self.assertEqual(
                api.list_rows(
                    "badi", RAM,
                    filters=[("naam", "eq", "item 5")])["total"], 1)
            self.assertTrue(
                api.reference_options(
                    "udhaar", "grahak_id", RAM)["options"])
        finally:
            api.close()

    def test_small_table_contains_still_works(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("chhoti", [
                Column("naam", "text", required=True,
                       searchable=False)], ADMIN)
            api.set_permissions("chhoti", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("chhoti", {"naam": "kitab ghar"}, RAM)
            self.assertEqual(
                api.list_rows(
                    "chhoti", RAM,
                    filters=[("naam", "contains", "kitab")]
                )["total"], 1)
        finally:
            api.close()


class L9Spoofing(unittest.TestCase):
    def test_formula_predicate_zero_width_bidi_lead(self):
        for cell in ("\u200b=cmd", "\u202e=cmd", chr(0x2066) + "@SUM(A1)",
                     "\ufeff|cmd"):
            self.assertTrue(cell_is_formula(cell), repr(cell))
            self.assertTrue(
                formula_safe_cell(cell).startswith("'"), repr(cell))
        self.assertFalse(cell_is_formula("namaste"))

    def test_preview_strips_bidi_zero_width_keeps_zwj(self):
        text = "hello \u202eevil\u202c \u200bworld क्\u200dष"
        record = types.SimpleNamespace(
            id="x", original_name="a.txt", extension=".txt",
            content_type="text/plain",
            size=len(text.encode()), created_at="")
        out = preview_metadata(record, io.BytesIO(text.encode()))
        self.assertNotIn("\u202e", out["text"])
        self.assertNotIn("\u202c", out["text"])
        self.assertNotIn("\u200b", out["text"])
        self.assertIn("\u200d", out["text"])  # Hindi conjunct kept


if __name__ == "__main__":
    unittest.main()
