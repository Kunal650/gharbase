"""Task 283: Audit8 Lows batch 1 (data L1-L6).

Auth L1/L2 were already fixed in the Task 275 branch (backup
download step-up/rate, step-up audit cap) and are not duplicated
here; this tree is canonical v31, which predates that branch.
"""

import io
import unittest
import zipfile

import gharbase.table_api as ta
from gharbase.csv_import import preview_csv
from gharbase.realtime import EventBus
from gharbase.storage import UploadJail, ValidationError
from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")


class CsvQuotedFormulaScan(unittest.TestCase):
    """L1: benign quoted cells containing ,= / ;= are data."""

    def test_benign_quoted_cells_allowed(self):
        for text in ('name,note\n"a,=b",ok', '"a;=b"', 'a,"b,=c"',
                     '"a\n,=b",ok', '"pata, =ghar"'):
            self.assertFalse(UploadJail._csv_has_formula(text), text)

    def test_formula_shapes_still_refused(self):
        for text in ('"=cmd"', '" =cmd"', '"+abc"', 'a,=cmd',
                     # Different delimiter inside the span splits
                     # the cell under that delimiter's parsing.
                     'x;"a,=b"', 'a,"b;=c"', 'a,"b\n,=c"'):
            self.assertTrue(UploadJail._csv_has_formula(text), text)


class SearchHiBudgetDedupe(unittest.TestCase):
    """L2: duplicate filters charge once; id eq narrows charge."""

    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("notes", [
            Column("title", "text", required=True),
            Column("plain", "text", searchable=False)], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        self.old = ta.MAX_SEARCH_HI_FALLBACK_BYTES
        for _ in range(5):
            self.api.insert("notes", {"title": "kitab",
                                      "plain": "kitab " + "x" * 1000},
                            RAM)

    def tearDown(self):
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = self.old
        self.api.close()

    def test_duplicate_filter_not_double_counted(self):
        # Column is ~5,030 bytes; budget fits it once, not twice.
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 6000
        result = self.api.list_rows("notes", RAM, filters=[
            ("plain", "search_hi", "kitab"),
            ("plain", "search_hi", "kitab")], limit=100)
        self.assertEqual(result["total"], 5)

    def test_id_eq_narrows_budget_charge(self):
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 2000
        with self.assertRaises(ta.ValidationError):
            self.api.list_rows("notes", RAM, filters=[
                ("plain", "search_hi", "kitab")], limit=100)
        result = self.api.list_rows("notes", RAM, filters=[
            ("id", "eq", 1),
            ("plain", "search_hi", "kitab")], limit=100)
        self.assertEqual(result["total"], 1)


class TopicIdsBounded(unittest.TestCase):
    """L3: publishing to unsubscribed topics retains nothing."""

    def test_unsubscribed_publish_creates_no_entry(self):
        bus = EventBus()
        for i in range(500):
            bus.publish(f"table.notes.owner.{i}", {"x": 1})
        self.assertEqual(len(bus._topic_ids), 0)

    def test_sequence_entries_capped(self):
        bus = EventBus(max_topics=4)
        for i in range(20):
            sub = bus.subscribe(f"topic.{i}")
            bus.publish(f"topic.{i}", {"x": 1})
            sub.close()
        self.assertLessEqual(len(bus._topic_ids), 4)

    def test_subscribed_sequence_still_monotonic(self):
        bus = EventBus()
        sub = bus.subscribe("topic.a")
        bus.publish("topic.a", {"x": 1})
        bus.publish("topic.a", {"x": 2})
        self.assertEqual(sub.get(timeout=1).id, 1)
        self.assertEqual(sub.get(timeout=1).id, 2)
        sub.close()


class RowIdNotReused(unittest.TestCase):
    """L4: new tables use AUTOINCREMENT."""

    def test_deleted_highest_id_not_reused(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("items", [Column("name", "text")], ADMIN)
            api.insert("items", {"name": "a"}, ADMIN)
            second = api.insert("items", {"name": "b"}, ADMIN)
            api.delete("items", second["id"], ADMIN)
            third = api.insert("items", {"name": "c"}, ADMIN)
            self.assertGreater(third["id"], second["id"])
        finally:
            api.close()


class CsvPreviewSparse(unittest.TestCase):
    """L5: empty optional columns omitted from plan rows."""

    def test_empty_optional_omitted(self):
        columns = [
            {"name": n, "type": t, "required": n == "naam",
             "unique": False, "writable": True, "hidden": False,
             "has_default": False}
            for n, t in (("naam", "text"), ("note", "text"),
                         ("rakam", "int"))]
        plan = preview_csv("naam,note,rakam\nkitab,,\n".encode(),
                           columns)
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["valid_rows"][0][1], {"naam": "kitab"})
        self.assertEqual(plan["sample"][0], {"naam": "kitab"})


class MarkdownFormulaScan(unittest.TestCase):
    """L6: .md gets the .txt formula scan, direct and in zip."""

    def test_md_formula_refused_direct_and_inner(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "jail")
            with self.assertRaises(ValidationError):
                jail.store("1", "x.md", b"a,=cmd\n")
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("x.md", "a,=cmd\n")
            with self.assertRaises(Exception):
                jail.store("1", "x.zip", buf.getvalue())
            # Benign markdown still stores.
            record = jail.store("1", "note.md",
                                "# Namaste\ndukaan khuli hai\n".encode())
            self.assertTrue(record.id)


if __name__ == "__main__":
    unittest.main()
