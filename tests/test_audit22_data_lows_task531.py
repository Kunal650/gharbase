#!/usr/bin/env python3
"""Task 531 (Audit22 data Lows L1-L5, data slice).

L1 CSV import wide data row materialised millions of cells
before any width check (leading ``,,`` row bypassed the header
scan too). L2 CSV export per-char surrogate join. L3 starter-
pack name collision silently adopted a widened/different table.
L4 delete with many set_null children held the writer lock
unboundedly. L5 search_hi fold missed café/cafe, ॐ/ओम and
Arabic-Indic digits. Fake data only.
"""
from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import gharbase.table_api as ta  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    CsvImportError, formula_safe_cell, parse_csv_bytes)
from gharbase.hindi_search import fold_text  # noqa: E402
from gharbase.table_api import (  # noqa: E402
    Actor, Column, ConflictError, NotFound, TableAPI)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SHYAM = Actor("3", "member")
JS = (HERE.parent / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


class L1WideCsvRow(unittest.TestCase):
    def test_wide_data_row_shape_error_not_materialised(self):
        data = b"a,b\n" + b"x," * 2_000_000 + b"\n1,2\n"
        start = time.time()
        parsed = parse_csv_bytes(data)
        # Was ~0.2-0.6 s and ~115 MB of cells; generous bound,
        # the point is no materialisation, not a tight clock.
        self.assertLess(time.time() - start, 2.0)
        self.assertEqual(parsed["rows"], [(3, ["1", "2"])])
        self.assertEqual(parsed["skipped_empty_rows"], 0)
        self.assertEqual(len(parsed["shape_errors"]), 1)
        err = parsed["shape_errors"][0]
        self.assertEqual(err["row"], 2)
        self.assertIn("more than 64 cells", err["message_en"])

    def test_wide_empty_data_row_still_skipped_empty(self):
        parsed = parse_csv_bytes(
            b"a,b\n" + b"," * 1_000_000 + b"\n1,2\n")
        self.assertEqual(parsed["rows"], [(3, ["1", "2"])])
        self.assertEqual(parsed["skipped_empty_rows"], 1)
        self.assertEqual(parsed["shape_errors"], [])

    def test_wide_quoted_empty_row_skipped_whitespace_is_data(self):
        parsed = parse_csv_bytes(
            b"a,b\n" + b'"",' * 100 + b"\n1,2\n")
        self.assertEqual(parsed["skipped_empty_rows"], 1)
        self.assertEqual(parsed["shape_errors"], [])
        parsed = parse_csv_bytes(b"a,b\n" + b" ," * 100 + b"\n")
        self.assertEqual(parsed["skipped_empty_rows"], 0)
        self.assertEqual(len(parsed["shape_errors"]), 1)

    def test_leading_blank_then_wide_header_refused(self):
        for prefix in (b",,\n", b"\n", b",,,\r\n"):
            with self.subTest(prefix=prefix):
                start = time.time()
                with self.assertRaises(CsvImportError) as ctx:
                    parse_csv_bytes(
                        prefix + b"x," * 500_000 + b"\n1\n")
                self.assertEqual(ctx.exception.code, "csv_too_wide")
                self.assertLess(time.time() - start, 2.0)

    def test_quoted_commas_and_newlines_still_legit(self):
        parsed = parse_csv_bytes(
            b'a,b\n"x,y\nz",2\n"p""q",3\n')
        self.assertEqual(parsed["rows"],
                         [(2, ["x,y\nz", "2"]), (4, ['p"q', "3"])])
        # A quoted cell full of commas is one cell, never wide.
        parsed = parse_csv_bytes(
            b'a,b\n"' + b"," * 5000 + b'",2\n')
        self.assertEqual(len(parsed["rows"]), 1)
        self.assertEqual(parsed["shape_errors"], [])
        # Semicolon file: commas are ordinary text.
        parsed = parse_csv_bytes(b"a;b\n" + b"x," * 100 + b";y\n")
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(len(parsed["rows"]), 1)

    def test_wide_row_bad_quoting_still_fatal(self):
        for data in (b"a,b\n" + b"x," * 100 + b'"unclosed\n',
                     b"a,b\n" + b'"x"y,' * 100 + b"\n"):
            with self.subTest(data=data[:12]):
                with self.assertRaises(CsvImportError) as ctx:
                    parse_csv_bytes(data)
                self.assertEqual(ctx.exception.code, "csv_invalid")

    def test_width_boundary_and_normal_rows_unchanged(self):
        ok = (b",".join(b"h%d" % i for i in range(64)) + b"\n"
              + b",".join(b"1" for _ in range(64)) + b"\n")
        parsed = parse_csv_bytes(ok)
        self.assertEqual(len(parsed["headers"]), 64)
        self.assertEqual(len(parsed["rows"]), 1)
        # 65-cell data row: one shape error, exact accounting.
        parsed = parse_csv_bytes(
            b"a,b\n" + b",".join(b"x" for _ in range(65)) + b"\n")
        self.assertEqual(len(parsed["shape_errors"]), 1)
        self.assertEqual(parsed["rows"], [])
        # CR-only and CRLF endings keep physical line numbers.
        parsed = parse_csv_bytes(b"a,b\r1,2\r\n3,4\n")
        self.assertEqual(parsed["rows"],
                         [(2, ["1", "2"]), (3, ["3", "4"])])


class L2FormulaSafeCell(unittest.TestCase):
    def test_equivalence_clean_and_poisoned(self):
        cases = {
            "hello": "hello",
            "=1+1": "'=1+1",
            "@SUM(A1)": "'@SUM(A1)",
            "|cmd": "'|cmd",
            "+5": "+5",
            "-5": "-5",
            "+abc": "'+abc",
            "  =evil": "'  =evil",
            "किताब": "किताब",
            "a\ud800b\udfff": "a\ufffdb\ufffd",
            "\ud800=evil": "\ufffd=evil",
            "\udfff": "\ufffd",
            "": "",
        }
        for value, expected in cases.items():
            with self.subTest(value=repr(value)):
                self.assertEqual(formula_safe_cell(value), expected)
        self.assertEqual(formula_safe_cell(None), "")
        self.assertEqual(formula_safe_cell(True), "true")
        self.assertEqual(formula_safe_cell(42), "42")

    def test_big_clean_cells_fast_enough(self):
        big = "x" * 9900
        start = time.time()
        for _ in range(30 * 64):
            self.assertEqual(formula_safe_cell(big), big)
        # Audit22 shape was ~4 s for this volume via the
        # per-char join; bound is deliberately loose.
        self.assertLess(time.time() - start, 2.0)


class L3StarterPackCollision(unittest.TestCase):
    def test_trilingual_warning_strings(self):
        for key in ("start_exists_warn", "start_exists_schema",
                    "start_exists_perms", "start_exists_unknown",
                    "start_result_warn"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)

    def test_conflict_describes_and_compares(self):
        # The conflict path fetches the existing table and
        # compares schema + permissions against the pack; it
        # never widens or overwrites.
        block = JS.split("Audit22 data-L3: describe", 1)[1]
        block = block.split("start-backup-btn", 1)[0]
        self.assertIn('api("GET", "/api/v1/tables/"', block)
        self.assertIn('existing.read_rule !== "admin"', block)
        self.assertIn('existing.write_rule !== "admin"', block)
        self.assertIn("existing.owner_only !== true", block)
        self.assertIn("start_exists_warn", block)
        self.assertIn("start_exists_unknown", block)
        self.assertIn("start_result_warn", block)
        # Describe-only: no widening/overwrite call in this path.
        self.assertNotIn("/permissions", block)
        self.assertNotIn('api("POST"', block)
        self.assertNotIn('api("PATCH"', block)
        self.assertNotIn('api("PUT"', block)

    def test_widened_lookalike_describe_shows_difference(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        # Pre-existing widened, different-schema kirana_udhaar,
        # exactly the Audit22 probe shape.
        api.create_table("kirana_udhaar",
                         [{"name": "note", "type": "text"}], ADMIN)
        api.set_permissions("kirana_udhaar", ADMIN,
                            read_rule="public", write_rule="public",
                            owner_only=False)
        pack_columns = [
            {"name": "grahak_naam", "type": "text", "required": True},
            {"name": "rakam_paise", "type": "int", "required": True},
            {"name": "tareekh", "type": "datetime"}]
        with self.assertRaises(ConflictError):
            api.create_table("kirana_udhaar", pack_columns, ADMIN)
        described = api.describe_table("kirana_udhaar", ADMIN)
        # What app.js compares: both differences are visible.
        self.assertEqual([c["name"] for c in described["columns"]],
                         ["note"])
        self.assertEqual(described["read_rule"], "public")
        self.assertEqual(described["write_rule"], "public")
        self.assertIs(described["owner_only"], False)
        # A pack-identical admin-only table compares equal, so a
        # plain re-run stays a plain "skipped".
        api.create_table("kirana_saaman", [
            {"name": "naam", "type": "text", "required": True},
            {"name": "daam_paise", "type": "int"},
            {"name": "stock", "type": "int"}], ADMIN)
        same = api.describe_table("kirana_saaman", ADMIN)
        self.assertEqual(same["read_rule"], "admin")
        self.assertEqual(same["write_rule"], "admin")
        self.assertIs(same["owner_only"], True)
        self.assertEqual(
            [(c["name"], c["type"], c["required"])
             for c in same["columns"]],
            [("naam", "text", True), ("daam_paise", "int", False),
             ("stock", "int", False)])


class L4DeleteChildBudget(unittest.TestCase):
    def setUp(self):
        self.old_budget = ta.MAX_DELETE_CHILDREN
        self.api = TableAPI(":memory:")
        self.api.create_table("parent", [Column("name", "text")],
                              ADMIN)
        self.api.set_permissions("parent", ADMIN,
                                 read_rule="member",
                                 write_rule="member",
                                 owner_only=False)
        self.api.create_table("child", [
            Column("pid", "reference", references="parent",
                   on_delete="set_null", indexed=False)], ADMIN)
        self.api.set_permissions("child", ADMIN, read_rule="member",
                                 write_rule="member",
                                 owner_only=False)

    def tearDown(self):
        ta.MAX_DELETE_CHILDREN = self.old_budget
        self.api.close()

    def seed(self, parent_id, count, actor=RAM):
        self.api.insert_many("child", [{"pid": parent_id}] * count,
                             actor, return_ids_only=True)

    def child_pids(self):
        return [r[0] for r in self.api._conn.execute(
            'SELECT "pid" FROM "child" ORDER BY "id"')]

    def test_budget_value_sane_vs_table_cap(self):
        self.assertEqual(ta.MAX_DELETE_CHILDREN, 10_000)
        self.assertLess(ta.MAX_DELETE_CHILDREN,
                        ta.MAX_TABLE_ROWS // 10)

    def test_under_budget_delete_set_null_works(self):
        ta.MAX_DELETE_CHILDREN = 5
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed(parent["id"], 5)
        effects = []
        self.assertTrue(self.api.delete(
            "parent", parent["id"], RAM, effects_out=effects))
        self.assertEqual(self.child_pids(), [None] * 5)
        self.assertEqual(sum(e["count"] for e in effects), 5)

    def test_over_budget_refused_nothing_deleted(self):
        ta.MAX_DELETE_CHILDREN = 5
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed(parent["id"], 6)
        effects = []
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("parent", parent["id"], RAM,
                            effects_out=effects)
        message = str(ctx.exception)
        self.assertIn("too many linked rows", message)
        self.assertIn("limit 5", message)
        # No exact count / table leak to a non-admin.
        self.assertNotIn("6 linked", message)
        self.assertNotIn("child", message)
        # Nothing mutated: parent and children intact.
        self.assertEqual(self.child_pids(), [parent["id"]] * 6)
        self.assertEqual(
            self.api.get("parent", parent["id"], RAM)["name"], "p")
        self.assertEqual(effects, [])
        # Removing one linked row brings it under budget.
        kid = self.api._conn.execute(
            'SELECT "id" FROM "child" LIMIT 1').fetchone()[0]
        self.api.delete("child", kid, RAM)
        self.assertTrue(self.api.delete("parent", parent["id"], RAM))
        self.assertEqual(self.child_pids(), [None] * 5)

    def test_budget_counts_across_groups_and_force(self):
        ta.MAX_DELETE_CHILDREN = 5
        self.api.create_table("child_b", [
            Column("pid", "reference", references="parent",
                   on_delete="restrict", indexed=False)], ADMIN)
        self.api.set_permissions("child_b", ADMIN,
                                 read_rule="member",
                                 write_rule="member",
                                 owner_only=False)
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed(parent["id"], 3)
        self.api.insert_many("child_b", [{"pid": parent["id"]}] * 3,
                             RAM, return_ids_only=True)
        # Restrict still refused first for a member (generic).
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("parent", parent["id"], RAM)
        self.assertIn("still referenced", str(ctx.exception))
        # Admin force: 3 set_null + 3 force-nullified = 6 > 5.
        preview = self.api.force_delete_preview(
            "parent", parent["id"], ADMIN)
        self.assertEqual(preview["children_to_nullify"], 6)
        self.assertEqual(preview["delete_child_budget"], 5)
        self.assertTrue(preview["over_child_budget"])
        self.assertFalse(preview["can_force"])
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("parent", parent["id"], ADMIN,
                            force=True)
        self.assertIn("too many linked rows", str(ctx.exception))
        self.assertIn("6 linked rows", str(ctx.exception))
        self.assertEqual(self.child_pids(), [parent["id"]] * 3)

    def test_over_budget_other_owner_is_notfound(self):
        ta.MAX_DELETE_CHILDREN = 5
        self.api.set_permissions("parent", ADMIN,
                                 read_rule="member",
                                 write_rule="member",
                                 owner_only=True)
        parent = self.api.insert("parent", {"name": "p"}, RAM)
        self.seed(parent["id"], 6)
        with self.assertRaises(NotFound):
            self.api.delete("parent", parent["id"], SHYAM)
        self.assertEqual(self.child_pids(), [parent["id"]] * 6)


class L5HindiFold(unittest.TestCase):
    def test_new_folds_equivalent(self):
        pairs = [("café", "cafe"), ("cafe\u0301", "cafe"),
                 ("CAFÉ", "cafe"), ("naïve", "naive"),
                 ("résumé", "resume"), ("ॐ", "ओम"),
                 ("ॐ नमः", "ओम नमः"), ("١٠٠", "100"),
                 ("۱۰۰", "100"), ("१००", "100"),
                 ("١٢٣٤٥٦٧٨٩٠", "1234567890")]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                self.assertEqual(fold_text(a), fold_text(b))

    def test_devanagari_marks_not_stripped(self):
        # Nukta fold unchanged; matras still distinct; a Latin
        # combining mark after a Devanagari base is kept (only
        # Latin-base diacritics strip).
        self.assertEqual(fold_text("क़िला"), fold_text("किला"))
        self.assertNotEqual(fold_text("कि"), fold_text("की"))
        self.assertNotEqual(fold_text("क\u0301"), fold_text("क"))
        self.assertEqual(fold_text("गाँव"), fold_text("गांव"))
        # Greek diacritic is not Latin: kept distinct.
        self.assertNotEqual(fold_text("ά"), fold_text("α"))
        # Mixed text folds each part.
        self.assertEqual(fold_text("café क़िला ١٠٠ ॐ"),
                         "cafe किला 100 ओम")


if __name__ == "__main__":
    unittest.main()
