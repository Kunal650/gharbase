"""Task 228: Audit6 data Mediums M1-M3 fixes. Fake data only."""
import json
import math
import tempfile
import unittest
from pathlib import Path

from gharbase.csv_export import render_csv
from gharbase.csv_import import coerce_cell, formula_safe_cell, preview_csv
from gharbase.table_api import (Actor, Column, QuotaExceededError,
                               TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def make_api(**kw):
    api = TableAPI(":memory:", **kw)
    api.create_table("samaan", [
        Column("name", "text", required=True),
        Column("data", "json"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


class JsonPoisonM1(unittest.TestCase):
    def test_csv_json_constants_rejected(self):
        for cell in ('{"v": NaN}', '{"v": Infinity}',
                     '{"v": -Infinity}', '{"v": 1e999}', '[NaN]'):
            with self.assertRaises(Exception, msg=cell):
                coerce_cell("json", cell, "data")

    def test_csv_preview_nan_row_is_error_not_valid(self):
        cols = [{"name": "data", "type": "json", "required": False,
                 "writable": True, "hidden": False, "default": None}]
        plan = preview_csv(b'data\n"{""v"": NaN}"\n', cols)
        self.assertEqual(plan["valid_count"], 0)
        self.assertEqual(plan["error_count"], 1)

    def test_table_json_nan_insert_refused(self):
        api = make_api()
        try:
            for bad in ({"v": float("nan")}, {"v": float("inf")},
                        [float("-inf")]):
                with self.assertRaises(ValidationError):
                    api.insert("samaan", {"name": "x", "data": bad}, RAM)
            row = api.insert("samaan",
                             {"name": "x", "data": {"v": 1.5}}, RAM)
            self.assertEqual(row["data"], {"v": 1.5})
            # Strict dumps of the API row must succeed.
            json.dumps(row, allow_nan=False)
        finally:
            api.close()

    def test_poisoned_stored_row_fails_clean_not_invalid_json(self):
        api = make_api()
        try:
            row = api.insert("samaan", {"name": "x", "data": {"v": 1}}, RAM)
            api._conn.execute(
                'UPDATE "samaan" SET "data" = ? WHERE "id" = ?',
                ('{"v": NaN}', row["id"]))
            api._conn.commit()
            with self.assertRaises(ValidationError):
                api.get("samaan", row["id"], RAM)
        finally:
            api.close()

    def test_formula_safe_cell_sanitises_poison(self):
        self.assertEqual(formula_safe_cell({"v": float("nan")}),
                         '{"v": null}')
        self.assertEqual(formula_safe_cell(float("inf")), "")


class TableQuotaM2(unittest.TestCase):
    def test_owner_row_quota_and_delete_frees(self):
        api = make_api(max_owner_rows=2)
        try:
            api.insert("samaan", {"name": "a"}, RAM)
            api.insert("samaan", {"name": "b"}, RAM)
            with self.assertRaises(QuotaExceededError):
                api.insert("samaan", {"name": "c"}, RAM)
            # Another owner is unaffected.
            api.insert("samaan", {"name": "c"}, SITA)
            api.delete("samaan", 1, RAM)
            api.insert("samaan", {"name": "d"}, RAM)
        finally:
            api.close()

    def test_owner_byte_quota_counts_searchable_amplification(self):
        # Audit7 data-M2: name is searchable+indexed: 100 chars
        # charged 16x + 96 fixed + 128 overhead + 18 NULL json
        # (Audit19 data-L6 plain charge)
        # + Audit10 data-L2 identity charges (7 owner-index
        # entries x 1-char owner + 130 contributor) = 1979.
        api = make_api(max_owner_bytes=2000)
        try:
            api.insert("samaan", {"name": "x" * 100}, RAM)  # 1979
            with self.assertRaises(QuotaExceededError):
                api.insert("samaan", {"name": "y" * 100}, RAM)
        finally:
            api.close()

    def test_insert_many_atomic_quota(self):
        api = make_api(max_owner_rows=3)
        try:
            with self.assertRaises(QuotaExceededError):
                api.insert_many(
                    "samaan", [{"name": str(i)} for i in range(4)], RAM)
            self.assertEqual(
                api.list_rows("samaan", RAM)["total"], 0)
            api.insert_many(
                "samaan", [{"name": str(i)} for i in range(3)], RAM)
        finally:
            api.close()

    def test_update_growth_refused_shrink_allowed(self):
        # Cap raised 2200 -> 2400 for Audit10 data-L2 identity
        # charges (row is 1969 accounted, shrink frees 1584).
        api = make_api(max_owner_bytes=2400)
        try:
            row = api.insert("samaan", {"name": "x" * 100}, RAM)
            with self.assertRaises(QuotaExceededError):
                api.update("samaan", row["id"], {"name": "y" * 200}, RAM)
            api.update("samaan", row["id"], {"name": "z"}, RAM)
            api.insert("samaan", {"name": "w" * 100}, RAM)
        finally:
            api.close()

    def test_table_row_quota_across_owners(self):
        api = make_api(max_table_rows=2)
        try:
            api.insert("samaan", {"name": "a"}, RAM)
            api.insert("samaan", {"name": "b"}, SITA)
            with self.assertRaises(QuotaExceededError):
                api.insert("samaan", {"name": "c"}, ADMIN)
        finally:
            api.close()

    def test_usage_recomputed_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path, max_owner_rows=2)
            api.create_table("samaan", [
                Column("name", "text", required=True)], ADMIN)
            api.set_permissions("samaan", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("samaan", {"name": "a"}, RAM)
            api.insert("samaan", {"name": "b"}, RAM)
            # Tamper accounting to zero; reopen must recompute.
            api._conn.execute('DELETE FROM "gb_usage"')
            api._conn.commit()
            api.close()
            api = TableAPI(path, max_owner_rows=2)
            try:
                with self.assertRaises(QuotaExceededError):
                    api.insert("samaan", {"name": "c"}, RAM)
            finally:
                api.close()

    def test_bad_quota_config_refused(self):
        for kw in ({"max_owner_rows": 0}, {"max_owner_bytes": -1},
                   {"max_table_rows": True}):
            with self.assertRaises(ValueError):
                TableAPI(":memory:", **kw)


class ExportStreamingM3(unittest.TestCase):
    def test_render_csv_stops_pulling_past_byte_cap(self):
        pulled = []

        def rows():
            for i in range(10_000):
                pulled.append(i)
                yield {"id": i, "name": "x" * 10_000}

        rendered = render_csv(["id", "name"], rows(),
                              max_bytes=100_000)
        self.assertTrue(rendered["truncated"])
        self.assertLessEqual(len(rendered["body"]), 100_000)
        # Only ~cap/row-size rows pulled, not all 10,000.
        self.assertLess(len(pulled), 20)

    def test_render_csv_lazy_generator_normal(self):
        rendered = render_csv(
            ["id", "name"],
            ({"id": i, "name": "पुस्तक"} for i in range(3)))
        self.assertEqual(rendered["exported_rows"], 3)
        self.assertFalse(rendered["truncated"])
        self.assertIn("पुस्तक".encode(), rendered["body"])


if __name__ == "__main__":
    unittest.main()
