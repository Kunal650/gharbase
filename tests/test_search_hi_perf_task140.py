"""Task 140: search_hi folded shadow + FTS index.

Semantics must be identical to the pre-index folded scan (nukta fold
only in search_hi, synonyms, short-Latin whole words, owner
isolation, hidden columns unfilterable for members); only the
execution path changes. The fallback path (searchable=False column)
is the oracle for the indexed path here.
"""

import os
import sqlite3
import tempfile
import threading
import unittest

import gharbase.table_api as ta
from gharbase.table_api import Actor, Column, TableAPI, ValidationError

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")

ROWS = [
    "क़िला मैदान", "पुस्तक घर", "Ram ki dukaan", "business centre",
    "bus stand", "१०० रुपये उधार", "लड़के खेल रहे हैं",
    "गाँव की पाठशाला", "100% pakka_aata", "hotel wala khana",
]


def make_api(path=":memory:"):
    api = TableAPI(path)
    api.create_table("samaan", [
        Column("name", "text", required=True),          # searchable
        Column("note", "text"),                          # searchable
        Column("plain", "text", searchable=False),       # fallback
        Column("secret", "text", hidden=True, writable=False,
               default="chhupa kitab"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def seed(api):
    for name in ROWS:
        api.insert("samaan", {"name": name, "plain": name}, RAM)
    api.insert("samaan", {"name": "पुस्तक घर", "plain": "पुस्तक घर"}, SITA)


def total(api, actor, col, value):
    return api.list_rows("samaan", actor,
                         filters=[(col, "search_hi", value)],
                         limit=100)["total"]


class IndexedEqualsFallback(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_same_totals_indexed_and_fallback(self):
        for term in ("kitab", "किताब", "book", "किला", "क़िला", "qila",
                     "shop", "दुकान", "बस", "bus", "घर", "100", "१००",
                     "100%", "pakka_aata", "pakkaXaata", "लड़का",
                     "ladka", "गांव", "udhaar", "tel", "qila maidan",
                     "kitab dukaan", "xyzzy"):
            self.assertEqual(total(self.api, RAM, "name", term),
                             total(self.api, RAM, "plain", term), term)

    def test_short_latin_whole_word_indexed(self):
        # बस -> bus must not match "business centre" (Audit3 S-2),
        # and तेल -> tel must not match "hotel".
        self.assertEqual(total(self.api, RAM, "name", "बस"), 1)
        self.assertEqual(total(self.api, RAM, "name", "तेल"), 0)

    def test_owner_isolation_indexed(self):
        for actor, owner in ((RAM, "2"), (SITA, "3")):
            res = self.api.list_rows(
                "samaan", actor,
                filters=[("name", "search_hi", "kitab")], limit=100)
            self.assertEqual(res["total"], 1)
            self.assertTrue(
                all(r["owner_id"] == owner for r in res["rows"]))
        self.assertEqual(total(self.api, ADMIN, "name", "kitab"), 2)

    def test_hidden_and_optout_not_shadowed(self):
        shadow_cols = {r[0] for r in self.api._conn.execute(
            "SELECT DISTINCT column_name FROM gb_hi_shadow "
            "WHERE table_name = 'samaan'")}
        self.assertEqual(shadow_cols, {"name", "note"})
        with self.assertRaises(ValidationError):
            total(self.api, RAM, "secret", "chhupa")
        # Admin hidden search still works via the fallback scan.
        self.assertEqual(total(self.api, ADMIN, "secret", "chhupa"), 11)

    def test_exact_modes_still_nukta_exact(self):
        res = self.api.list_rows(
            "samaan", RAM, filters=[("name", "contains", "किला")])
        self.assertEqual(res["total"], 0)
        res = self.api.list_rows(
            "samaan", RAM, filters=[("name", "search", "किला")])
        self.assertEqual(res["total"], 0)


class ShadowSync(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        seed(self.api)

    def tearDown(self):
        self.api.close()

    def test_update_and_delete_sync(self):
        row = self.api.list_rows(
            "samaan", RAM,
            filters=[("name", "search_hi", "kitab")])["rows"][0]
        self.api.update("samaan", row["id"], {"name": "नई दुकान"}, RAM)
        self.assertEqual(total(self.api, RAM, "name", "kitab"), 0)
        self.assertEqual(total(self.api, RAM, "name", "shop"), 2)
        self.api.delete("samaan", row["id"], RAM)
        self.assertEqual(total(self.api, RAM, "name", "shop"), 1)
        orphans = self.api._conn.execute(
            "SELECT COUNT(*) FROM gb_hi_shadow s WHERE "
            "s.table_name = 'samaan' AND s.row_id NOT IN "
            "(SELECT id FROM samaan)").fetchone()[0]
        self.assertEqual(orphans, 0)

    def test_null_then_value(self):
        row = self.api.insert("samaan", {"name": "khaali"}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "kitab"), 0)
        self.api.update("samaan", row["id"],
                        {"note": "purani पुस्तक"}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "kitab"), 1)
        self.api.update("samaan", row["id"], {"note": None}, RAM)
        self.assertEqual(total(self.api, RAM, "note", "kitab"), 0)

    def test_rebuild_repairs_tampered_shadow(self):
        with self.api._conn:
            self.api._conn.execute(
                "UPDATE gb_hi_shadow SET folded = 'galat' "
                "WHERE table_name = 'samaan' AND column_name = 'name'")
        self.assertEqual(total(self.api, RAM, "name", "kitab"), 0)
        self.api.rebuild_search_index("samaan", ADMIN)
        self.assertEqual(total(self.api, RAM, "name", "kitab"), 1)


class MigrationAndCaps(unittest.TestCase):
    def test_pre_index_database_gains_index_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "old.db")
            api = make_api(path)
            seed(api)
            api.close()
            # Simulate a pre-Task-140 backup: no shadow, no triggers.
            raw = sqlite3.connect(path)
            for (name,) in raw.execute(
                    "SELECT name FROM sqlite_master WHERE "
                    "type = 'trigger' AND name LIKE 'gb_hi_%'").fetchall():
                raw.execute(f'DROP TRIGGER "{name}"')
            raw.execute("DROP TABLE gb_hi_fts")
            raw.execute("DROP TABLE gb_hi_shadow")
            raw.commit()
            raw.close()
            api = TableAPI(path)
            try:
                self.assertEqual(total(api, RAM, "name", "kitab"), 1)
                self.assertEqual(total(api, RAM, "name", "किला"), 1)
                self.assertEqual(total(api, ADMIN, "name", "kitab"), 2)
            finally:
                api.close()

    def test_caps_indexed_vs_fallback(self):
        api = make_api()
        try:
            seed(api)
            old_rows, old_indexed = (ta.MAX_SEARCH_HI_ROWS,
                                     ta.MAX_SEARCH_HI_INDEXED_ROWS)
            try:
                # Fallback cap does not block the indexed path.
                ta.MAX_SEARCH_HI_ROWS = 0
                self.assertEqual(total(api, RAM, "name", "kitab"), 1)
                with self.assertRaises(ValidationError):
                    total(api, RAM, "plain", "kitab")
                # Indexed cap still refuses when exceeded.
                ta.MAX_SEARCH_HI_INDEXED_ROWS = 0
                with self.assertRaises(ValidationError):
                    total(api, RAM, "name", "kitab")
            finally:
                ta.MAX_SEARCH_HI_ROWS = old_rows
                ta.MAX_SEARCH_HI_INDEXED_ROWS = old_indexed
        finally:
            api.close()

    def test_table_named_shadow(self):
        # Trigger-name collision guard: a user table literally named
        # "shadow" must still get its own sync triggers.
        api = TableAPI(":memory:")
        try:
            api.create_table("shadow", [Column("name", "text")], ADMIN)
            api.insert("shadow", {"name": "पुस्तक"}, ADMIN)
            res = api.list_rows(
                "shadow", ADMIN,
                filters=[("name", "search_hi", "kitab")])
            self.assertEqual(res["total"], 1)
        finally:
            api.close()

    def test_concurrent_search_hi_no_errors(self):
        # Regression: readiness probes must run on the caller's
        # snapshot connection, not the shared writer connection
        # (concurrent probes there raced and raised TypeError).
        with tempfile.TemporaryDirectory() as tmp:
            api = make_api(os.path.join(tmp, "x.db"))
            try:
                seed(api)
                errors, totals = [], []
                lock = threading.Lock()

                def work():
                    for _ in range(4):
                        try:
                            out = api.list_rows(
                                "samaan", RAM, limit=50, filters=[
                                    ("name", "search_hi", "kitab")])
                            with lock:
                                totals.append(out["total"])
                        except Exception as exc:  # noqa: BLE001
                            with lock:
                                errors.append(repr(exc))

                threads = [threading.Thread(target=work)
                           for _ in range(25)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                self.assertEqual(errors, [])
                self.assertEqual(totals, [1] * 100)
            finally:
                api.close()

    def test_file_backed_reader_connections(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = make_api(os.path.join(tmp, "x.db"))
            try:
                seed(api)
                self.assertEqual(total(api, RAM, "name", "किला"), 1)
                self.assertEqual(total(api, RAM, "name", "kitab"), 1)
                self.assertEqual(total(api, RAM, "name", "बस"), 1)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
