"""Task 52: indexes + keyset cursor pagination.

Proves: strategy indexes created with tables (caps/opt-outs), cursor walk
returns exactly the offset order (asc/desc/default, NULLs, duplicates),
permission isolation with crafted/borrowed cursors, migration of a
pre-Task-52 database, and invalid-cursor rejection.
"""
import os
import sqlite3
import tempfile
import unittest

from gharbase.table_api import Actor, Column, TableAPI, ValidationError

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def index_names(api, table):
    return {r[0] for r in api._conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=?",
        (table,))}


def seed(api, n=60):
    """Duplicates, NULLs, two owners -- the cursor edge cases."""
    api.create_table("samaan", [
        Column("name", "text"),
        Column("price", "int"),
        Column("category", "text"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member", owner_only=True)
    for i in range(n):
        actor = RAM if i % 3 else SITA
        api.insert("samaan", {
            "name": f"item-{i % 7}",
            "price": None if i % 5 == 0 else (i % 9) * 100,
            "category": f"cat-{i % 4}",
        }, actor)


def offset_walk(api, actor, sort=None, filters=None, page=7):
    out, offset = [], 0
    while True:
        res = api.list_rows("samaan", actor, sort=sort, filters=filters,
                            limit=page, offset=offset)
        out += [r["id"] for r in res["rows"]]
        offset += len(res["rows"])
        if not res["rows"] or offset >= res["total"]:
            return out, res["total"]


def cursor_walk(api, actor, sort=None, filters=None, page=7):
    out, cursor = [], None
    while True:
        res = api.list_rows("samaan", actor, sort=sort, filters=filters,
                            limit=page, cursor=cursor)
        out += [r["id"] for r in res["rows"]]
        cursor = res["next_cursor"]
        if cursor is None:
            return out, res["total"]


class IndexStrategy(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")

    def tearDown(self):
        self.api.close()

    def test_strategy_indexes_created_with_table(self):
        seed(self.api, 3)
        names = index_names(self.api, "samaan")
        for expected in ("gb_idx_samaan_owner_id",
                         "gb_idx_samaan_owner_created",
                         "gb_idx_samaan_owner_updated",
                         "gb_idx_samaan_o_name", "gb_idx_samaan_g_name",
                         "gb_idx_samaan_o_price", "gb_idx_samaan_g_price",
                         "gb_idx_samaan_o_category",
                         "gb_idx_samaan_g_category"):
            self.assertIn(expected, names)
        self.assertNotIn("gb_idx_samaan_owner", names)  # superseded
        desc = self.api.describe_table("samaan", ADMIN)
        self.assertTrue(all(c["indexed"] for c in desc["columns"]))

    def test_opt_out_json_hidden_and_cap(self):
        cols = [Column(f"c{i}", "int") for i in range(10)]
        cols += [Column("blob", "json"), Column("secret", "text", hidden=True),
                 Column("skip_me", "text", indexed=False),
                 Column("force_me", "json", indexed=True)]
        self.api.create_table("wide", cols, ADMIN)
        desc = {c["name"]: c["indexed"]
                for c in self.api.describe_table("wide", ADMIN)["columns"]}
        self.assertEqual([desc[f"c{i}"] for i in range(10)],
                         [True] * 8 + [False] * 2)  # auto cap, declared order
        self.assertFalse(desc["blob"])       # json not auto-indexed
        self.assertFalse(desc["secret"])     # hidden not auto-indexed
        self.assertFalse(desc["skip_me"])    # explicit opt-out
        self.assertTrue(desc["force_me"])    # explicit opt-in beats type rule
        names = index_names(self.api, "wide")
        self.assertNotIn("gb_idx_wide_o_skip_me", names)
        self.assertIn("gb_idx_wide_o_force_me", names)

    def test_unique_column_skips_redundant_global_index(self):
        self.api.create_table("u", [Column("code", "text", unique=True)], ADMIN)
        names = index_names(self.api, "u")
        self.assertIn("gb_idx_u_o_code", names)
        self.assertNotIn("gb_idx_u_g_code", names)

    def test_indexed_must_be_bool(self):
        with self.assertRaises(ValidationError):
            self.api.create_table(
                "bad", [{"name": "a", "type": "int", "indexed": "yes"}], ADMIN)


class CursorCorrectness(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_cursor_order_identical_to_offset(self):
        for actor in (ADMIN, RAM, SITA):
            for sort in (None, "price", "-price", "name", "-name",
                         "created_at", "-id"):
                off, total = offset_walk(self.api, actor, sort)
                cur, ctotal = cursor_walk(self.api, actor, sort)
                self.assertEqual(off, cur, f"{actor} sort={sort}")
                self.assertEqual(total, ctotal)
                self.assertEqual(len(cur), len(set(cur)))  # no dupes/skips

    def test_cursor_with_filters(self):
        filters = [("category", "eq", "cat-2"), ("price", "gte", 200)]
        off, _ = offset_walk(self.api, RAM, "-price", filters)
        cur, _ = cursor_walk(self.api, RAM, "-price", filters)
        self.assertEqual(off, cur)
        self.assertTrue(cur)

    def test_contains_still_correct(self):
        res = self.api.list_rows(
            "samaan", RAM, filters=[("name", "contains", "item-3")], limit=100)
        self.assertTrue(res["rows"])
        self.assertTrue(all("item-3" in r["name"] for r in res["rows"]))
        self.assertTrue(all(r["owner_id"] == "2" for r in res["rows"]))

    def test_next_cursor_none_at_end_and_total_unchanged(self):
        first = self.api.list_rows("samaan", RAM, limit=5)
        self.assertIsNotNone(first["next_cursor"])
        self.assertEqual(first["total"], 40)
        seen, cursor = [], first["next_cursor"]
        seen += [r["id"] for r in first["rows"]]
        while cursor:
            page = self.api.list_rows("samaan", RAM, limit=5, cursor=cursor)
            self.assertEqual(page["total"], 40)
            seen += [r["id"] for r in page["rows"]]
            cursor = page["next_cursor"]
        self.assertEqual(len(seen), 40)


class CursorIsolation(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_borrowed_cursor_cannot_widen_visibility(self):
        # Sita's cursor position used by Ram: only Ram rows may come back.
        sita_page = self.api.list_rows("samaan", SITA, limit=5)
        res = self.api.list_rows("samaan", RAM, limit=100,
                                 cursor=sita_page["next_cursor"])
        self.assertTrue(all(r["owner_id"] == "2" for r in res["rows"]))

    def test_crafted_cursor_cannot_widen_visibility(self):
        forged = TableAPI._encode_cursor("samaan", "id", "ASC", 0, 1)
        res = self.api.list_rows("samaan", RAM, limit=100, cursor=forged)
        self.assertTrue(all(r["owner_id"] == "2" for r in res["rows"]))
        self.assertEqual(res["total"], 40)

    def test_invalid_cursors_rejected(self):
        good = self.api.list_rows("samaan", RAM, limit=5)["next_cursor"]
        for bad in ("garbage!!", "", "a" * 5000, 123):
            with self.assertRaises(ValidationError):
                self.api.list_rows("samaan", RAM, cursor=bad)
        # Cursor minted for another sort / table must restart, not mis-page.
        with self.assertRaises(ValidationError):
            self.api.list_rows("samaan", RAM, sort="-price", cursor=good)
        self.api.create_table("other", [Column("x", "int")], ADMIN)
        with self.assertRaises(ValidationError):
            self.api.list_rows("other", ADMIN, cursor=good)
        with self.assertRaises(ValidationError):  # offset + cursor ambiguous
            self.api.list_rows("samaan", RAM, offset=5, cursor=good)


class Migration(unittest.TestCase):
    def test_pre_task52_database_gains_indexes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "old.db")
            conn = sqlite3.connect(path)
            conn.executescript("""
                CREATE TABLE "gb_tables" ("name" TEXT PRIMARY KEY,
                    "read_rule" TEXT NOT NULL, "write_rule" TEXT NOT NULL,
                    "owner_only" INTEGER NOT NULL, "created_at" TEXT NOT NULL);
                CREATE TABLE "gb_columns" ("table_name" TEXT NOT NULL,
                    "name" TEXT NOT NULL, "type" TEXT NOT NULL,
                    "required" INTEGER NOT NULL, "unique_flag" INTEGER NOT NULL,
                    "writable" INTEGER NOT NULL, "hidden" INTEGER NOT NULL,
                    "default_json" TEXT, "position" INTEGER NOT NULL,
                    PRIMARY KEY ("table_name", "name"));
                CREATE TABLE "samaan" ("id" INTEGER PRIMARY KEY,
                    "owner_id" TEXT NOT NULL, "name" TEXT, "price" INTEGER,
                    "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL);
                CREATE INDEX "gb_idx_samaan_owner" ON "samaan" ("owner_id");
                INSERT INTO "gb_tables" VALUES
                    ('samaan','member','member',1,'2026-01-01');
                INSERT INTO "gb_columns" VALUES
                    ('samaan','name','text',0,0,1,0,NULL,0),
                    ('samaan','price','int',0,0,1,0,NULL,1);
            """)
            for i in range(30):
                conn.execute(
                    "INSERT INTO samaan VALUES (?,?,?,?,?,?)",
                    (i + 1, "2", f"item-{i % 5}", i * 10,
                     "2026-01-01", "2026-01-01"))
            conn.commit()
            conn.close()

            api = TableAPI(path)  # migration runs on open
            try:
                names = index_names(api, "samaan")
                self.assertIn("gb_idx_samaan_owner_id", names)
                self.assertIn("gb_idx_samaan_o_price", names)
                self.assertIn("gb_idx_samaan_g_price", names)
                self.assertNotIn("gb_idx_samaan_owner", names)
                desc = api.describe_table("samaan", ADMIN)
                self.assertTrue(all(c["indexed"] for c in desc["columns"]))
                ids, total = cursor_walk(api, RAM, "-price", page=7)
                self.assertEqual(total, 30)
                self.assertEqual(len(ids), 30)
            finally:
                api.close()
            # Reopen: idempotent, flags trusted, no error.
            api = TableAPI(path)
            try:
                self.assertEqual(
                    api.list_rows("samaan", RAM, limit=1)["total"], 30)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
