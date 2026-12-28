"""Task 60: FTS5 trigram search for text columns.

contains semantics must be unchanged (exact substring, LIKE-verified);
the FTS index only narrows candidates. Owner isolation, Hindi
tokenisation behaviour, trigger sync, migration and the no-FTS5
fallback are all pinned here.
"""

import os
import sqlite3
import tempfile
import unittest

from gharbase.table_api import (
    Actor, Column, PermissionDenied, TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")
ANON = Actor()


def make_api():
    api = TableAPI(":memory:")
    api.create_table("samaan", [
        Column("name", "text", required=True),
        Column("note", "text"),
        Column("price", "int"),
        Column("secret", "text", hidden=True, writable=False,
               default="chhupa-shabd"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def seed(api):
    api.insert("samaan", {"name": "किताब घर", "note": "purani dukaan",
                          "price": 10}, RAM)
    api.insert("samaan", {"name": "किताब घर", "note": "sita ki dukaan",
                          "price": 20}, SITA)
    api.insert("samaan", {"name": "क़िला मैदान", "note": "nukta wala",
                          "price": 30}, RAM)
    api.insert("samaan", {"name": "Ram Kumar", "note": "100% pakka_aata",
                          "price": 40}, RAM)


def total(api, actor, col, op, value):
    return api.list_rows("samaan", actor,
                         filters=[(col, op, value)], limit=100)["total"]


class SearchableResolution(unittest.TestCase):
    def test_auto_text_only_hidden_never(self):
        api = make_api()
        try:
            desc = api.describe_table("samaan", ADMIN)
            flags = {c["name"]: c["searchable"] for c in desc["columns"]}
            self.assertEqual(flags, {"name": True, "note": True,
                                     "price": False, "secret": False})
        finally:
            api.close()

    def test_explicit_overrides_and_validation(self):
        api = TableAPI(":memory:")
        try:
            desc = api.create_table("t", [
                Column("a", "text", searchable=False),
                Column("b", "text", searchable=True),
                Column("c", "int"),
            ], ADMIN)
            flags = {c["name"]: c["searchable"] for c in desc["columns"]}
            self.assertEqual(flags, {"a": False, "b": True, "c": False})
            with self.assertRaises(ValidationError):
                api.create_table("t2", [Column("n", "int", searchable=True)],
                                 ADMIN)
            with self.assertRaises(ValidationError):
                api.create_table("t3", [Column("h", "text", hidden=True,
                                               searchable=True)], ADMIN)
            with self.assertRaises(ValidationError):
                api.create_table("t4", [Column("x", "text",
                                               searchable="yes")], ADMIN)
        finally:
            api.close()

    def test_auto_cap_eight(self):
        api = TableAPI(":memory:")
        try:
            cols = [Column(f"c{i}", "text") for i in range(10)]
            desc = api.create_table("wide", cols, ADMIN)
            flags = [c["searchable"] for c in desc["columns"]]
            self.assertEqual(flags, [True] * 8 + [False] * 2)
        finally:
            api.close()


class ContainsSemantics(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_hindi_substring_and_nukta_exact(self):
        self.assertEqual(total(self.api, RAM, "name", "contains", "किता"), 1)
        self.assertEqual(total(self.api, ADMIN, "name", "contains", "किता"), 2)
        # Nukta is a real distinction: किला must not match क़िला.
        self.assertEqual(total(self.api, RAM, "name", "contains", "किला"), 0)
        self.assertEqual(total(self.api, RAM, "name", "contains", "क़िला"), 1)
        # Audit13 data-L6: precomposed U+0958 and decomposed
        # क + U+093C are canonically equivalent; stored text and
        # needles are NFC-normalised, so both spellings match.
        self.assertEqual(
            total(self.api, RAM, "name", "contains", "क़िला"), 1)

    def test_short_needle_fallback_correct(self):
        # घर is 2 codepoints: no trigram, LIKE scan, same answer.
        self.assertEqual(total(self.api, RAM, "name", "contains", "घर"), 1)
        self.assertEqual(total(self.api, ADMIN, "name", "contains", "घर"), 2)
        self.assertEqual(total(self.api, RAM, "name", "contains", "कि"), 1)

    def test_ascii_case_and_literal_wildcards(self):
        self.assertEqual(total(self.api, RAM, "name", "contains", "RAM"), 1)
        self.assertEqual(total(self.api, RAM, "name", "contains", "kumar"), 1)
        self.assertEqual(total(self.api, RAM, "note", "contains", "100%"), 1)
        self.assertEqual(total(self.api, RAM, "note", "contains", "pakka_aata"), 1)
        # _ is literal, not a wildcard: pakkaXaata does not exist.
        self.assertEqual(total(self.api, RAM, "note", "contains", "pakkaXaata"), 0)

    def test_fts_fast_path_actually_taken(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable in this SQLite build")
        sqls = []
        self.api._conn.set_trace_callback(sqls.append)
        try:
            # Audit9 data-L1: RAM is owner-scoped, so his contains
            # must NOT probe the all-owner FTS index (timing
            # oracle); he scans only his own rows.
            self.assertEqual(
                total(self.api, RAM, "name", "contains", "किता"), 1)
            member_sql = list(sqls)
            sqls.clear()
            total(self.api, ADMIN, "name", "contains", "किता")
            long_sql = list(sqls)
            sqls.clear()
            total(self.api, ADMIN, "name", "contains", "घर")
            short_sql = list(sqls)
        finally:
            self.api._conn.set_trace_callback(None)
        self.assertFalse(any("MATCH" in s for s in member_sql))
        # Admin sees the whole table: long needle takes one MATCH
        # probe, then candidate ids in the query.
        self.assertTrue(any("MATCH" in s for s in long_sql))
        self.assertTrue(any('"id" IN (' in s for s in long_sql))
        self.assertFalse(any("MATCH" in s for s in short_sql))

    def test_common_term_over_cap_falls_back_to_like(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable in this SQLite build")
        import gharbase.table_api as table_api
        old = table_api.MAX_FTS_CANDIDATES
        table_api.MAX_FTS_CANDIDATES = 0  # every term is "too common"
        sqls = []
        self.api._conn.set_trace_callback(sqls.append)
        try:
            # Result unchanged; only the capped probe touches MATCH,
            # the count/page queries themselves are plain LIKE.
            self.assertEqual(
                total(self.api, ADMIN, "name", "contains", "किता"), 2)
        finally:
            self.api._conn.set_trace_callback(None)
            table_api.MAX_FTS_CANDIDATES = old
        main = [s for s in sqls if "FROM \"samaan\"" in s]
        self.assertTrue(main)
        self.assertFalse(any("MATCH" in s for s in main))

    def test_hidden_column_not_searchable_oracle(self):
        # Members cannot filter by hidden columns at all (existing rule),
        # and hidden text is never in the FTS index.
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "secret", "contains", "chhupa")
        # Admin can, via LIKE fallback (not FTS).
        self.assertEqual(total(self.api, ADMIN, "secret", "contains",
                               "chhupa"), 4)


class SearchOperator(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_multi_term_any_order(self):
        self.assertEqual(total(self.api, RAM, "name", "search", "घर किताब"), 1)
        self.assertEqual(total(self.api, RAM, "name", "search", "किताब घर"), 1)
        self.assertEqual(total(self.api, ADMIN, "name", "search", "घर किताब"), 2)
        self.assertEqual(total(self.api, RAM, "name", "search", "घर क़िला"), 0)
        self.assertEqual(total(self.api, RAM, "note", "search", "dukaan purani"), 1)

    def test_search_validation(self):
        for bad in ("", "   ", " ".join(["shabd"] * 11), "x" * 1001):
            with self.assertRaises(ValidationError):
                total(self.api, RAM, "name", "search", bad)
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "price", "search", "10")
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "name", "search", 42)


class OwnerIsolation(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_member_never_sees_other_owner_via_search(self):
        for op, value in (("contains", "किता"), ("search", "घर किताब"),
                          ("contains", "dukaan"), ("search", "dukaan")):
            col = "note" if value == "dukaan" else "name"
            res = self.api.list_rows("samaan", RAM,
                                     filters=[(col, op, value)], limit=100)
            self.assertEqual(res["total"], 1, (op, value))
            self.assertTrue(all(r["owner_id"] == "2" for r in res["rows"]))
            res = self.api.list_rows("samaan", SITA,
                                     filters=[(col, op, value)], limit=100)
            self.assertEqual(res["total"], 1, (op, value))
            self.assertTrue(all(r["owner_id"] == "3" for r in res["rows"]))

    def test_private_table_and_public_table(self):
        self.api.create_table("band", [Column("name", "text")], ADMIN)
        self.api.insert("band", {"name": "gupt dukaan"}, ADMIN)
        with self.assertRaises(PermissionDenied):
            self.api.list_rows("band", RAM,
                               filters=[("name", "search", "dukaan")])
        self.api.create_table("catalogue", [Column("name", "text")], ADMIN)
        self.api.set_permissions("catalogue", ADMIN, read_rule="public",
                                 write_rule="admin", owner_only=False)
        self.api.insert("catalogue", {"name": "khuli dukaan"}, ADMIN)
        res = self.api.list_rows("catalogue", ANON,
                                 filters=[("name", "search", "dukaan")])
        self.assertEqual(res["total"], 1)


class IndexSync(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_insert_update_delete_sync(self):
        row = self.api.insert("samaan", {"name": "naya bazaar",
                                         "note": None, "price": 1}, RAM)
        self.assertEqual(total(self.api, RAM, "name", "search", "bazaar"), 1)
        self.api.update("samaan", row["id"], {"name": "purana mohalla"}, RAM)
        self.assertEqual(total(self.api, RAM, "name", "search", "bazaar"), 0)
        self.assertEqual(total(self.api, RAM, "name", "search", "mohalla"), 1)
        self.api.delete("samaan", row["id"], RAM)
        self.assertEqual(total(self.api, RAM, "name", "search", "mohalla"), 0)

    def test_update_to_null_and_back(self):
        row = self.api.insert("samaan", {"name": "x", "note": "galla mandi",
                                         "price": 1}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "search", "mandi"), 1)
        self.api.update("samaan", row["id"], {"note": None}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "search", "mandi"), 0)
        self.api.update("samaan", row["id"], {"note": "galla mandi"}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "search", "mandi"), 1)

    def test_rebuild_admin_only(self):
        out = self.api.rebuild_search_index("samaan", ADMIN)
        self.assertEqual(out["searchable_columns"], ["name", "note"])
        self.assertEqual(total(self.api, RAM, "name", "contains", "किता"), 1)
        with self.assertRaises(PermissionDenied):
            self.api.rebuild_search_index("samaan", RAM)


class MigrationAndFallback(unittest.TestCase):
    def test_pre_task60_database_gains_search(self):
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
                    "indexed" INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY ("table_name", "name"));
                CREATE TABLE "samaan" ("id" INTEGER PRIMARY KEY,
                    "owner_id" TEXT NOT NULL, "name" TEXT, "price" INTEGER,
                    "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL);
                INSERT INTO "gb_tables" VALUES
                    ('samaan','member','member',1,'2026-01-01');
                INSERT INTO "gb_columns" VALUES
                    ('samaan','name','text',0,0,1,0,NULL,0,1),
                    ('samaan','price','int',0,0,1,0,NULL,1,1);
            """)
            for i in range(10):
                conn.execute(
                    "INSERT INTO samaan VALUES (?,?,?,?,?,?)",
                    (i + 1, "2", f"purani dukaan {i}", i,
                     "2026-01-01", "2026-01-01"))
            conn.commit()
            conn.close()

            api = TableAPI(path)  # migration runs on open
            try:
                desc = api.describe_table("samaan", ADMIN)
                flags = {c["name"]: c["searchable"] for c in desc["columns"]}
                self.assertEqual(flags, {"name": True, "price": False})
                # Rows that predate the index are found (rebuild).
                self.assertEqual(
                    total(api, RAM, "name", "search", "dukaan"), 10)
                self.assertEqual(
                    total(api, RAM, "name", "contains", "purani"), 10)
            finally:
                api.close()
            api = TableAPI(path)  # reopen: idempotent
            try:
                self.assertEqual(
                    total(api, RAM, "name", "search", "dukaan"), 10)
            finally:
                api.close()

    def test_no_fts5_fallback_still_correct(self):
        api = make_api()
        try:
            seed(api)
            api._fts_available = False  # simulate a build without FTS5
            self.assertEqual(total(api, RAM, "name", "contains", "किता"), 1)
            self.assertEqual(total(api, RAM, "name", "search", "घर किताब"), 1)
            self.assertEqual(total(api, ADMIN, "name", "contains", "किता"), 2)
            with self.assertRaises(Exception):
                api.rebuild_search_index("samaan", ADMIN)
        finally:
            api.close()

    def test_created_without_fts5_gains_index_on_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.db")
            api = TableAPI(path)
            api._fts_available = False
            api.create_table("samaan", [Column("name", "text")], ADMIN)
            api.set_permissions("samaan", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("samaan", {"name": "bina index dukaan"}, RAM)
            api.close()
            api = TableAPI(path)  # FTS5 present here: migration builds it
            try:
                self.assertEqual(
                    total(api, RAM, "name", "search", "dukaan"), 1)
                if api.fts_available:
                    row = api._conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE name = "
                        "'gb_fts_samaan'").fetchone()
                    self.assertIsNotNone(row)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
