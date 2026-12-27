"""Task 127: Audit3 Low H-2/H-3/H-4, R-4/R-5, S-2, V-4 (platform side).

V-1/V-2/V-3 live in app.py (rate checks / audit events) and were
already present in this tree; they are not re-tested here. H-3's
actor wiring through app.publish_row_event also needs app.py -- the
registry side (actor in event/result/audit) is tested here.
"""
import contextvars
import sqlite3
import threading
import unittest
from pathlib import Path

from gharbase.hindi_search import expand_term, is_short_latin_needle
from gharbase.hooks import HookRegistry
from gharbase.table_api import (Actor, NotFound, PermissionDenied,
                                TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
ROOT = Path(__file__).resolve().parent.parent


class TestHooksH2(unittest.TestCase):
    def test_spawned_thread_with_context_token_is_capped(self):
        reg = HookRegistry()
        seen, nested = [], []

        def hook(event):
            seen.append(event["depth"])
            # Operator spawns a thread carrying the token: the
            # re-dispatch must be counted and refused, not run.
            ctx = contextvars.copy_context()
            t = threading.Thread(target=ctx.run, args=(
                lambda: nested.append(reg.dispatch(
                    "notes", "row.created", {"id": 2})),))
            t.start()
            t.join()

        reg.register("looper", hook)
        results = reg.dispatch("notes", "row.created", {"id": 1},
                               actor="7")
        # Merge v13: dispatch is async (Audit3 H-1 queue).
        self.assertEqual([r["status"] for r in results], ["queued"])
        self.assertTrue(reg.flush())
        self.assertEqual(
            sorted(r["status"] for r in reg.recent_results()),
            ["ok", "skipped_recursion"])
        self.assertEqual(seen, [0])
        self.assertEqual(nested[0][0]["status"], "skipped_recursion")
        self.assertEqual(nested[0][0]["depth"], 1)

    def test_explicit_depth_token_and_bad_token_fail_closed(self):
        reg = HookRegistry()
        calls = []
        reg.register("x", lambda e: calls.append(e))
        for depth in (1, 3, "junk", True):
            out = reg.dispatch("t", "row.created", {"id": 1},
                               depth=depth)
            self.assertEqual(out[0]["status"], "skipped_recursion",
                             depth)
        self.assertEqual(calls, [])

    def test_global_inflight_budget_drops_simultaneous_nesting(self):
        reg = HookRegistry(max_concurrent=1)
        inner = []
        started = threading.Event()
        release = threading.Event()

        def slow(event):
            started.set()
            release.wait(30)

        reg.register("slow", slow, timeout=10)
        t = threading.Thread(
            target=lambda: reg.dispatch("a", "row.created", {"id": 1}))
        t.start()
        self.assertTrue(started.wait(30))
        # Merge v13 union: second dispatch queues on the bounded
        # async queue (H-1) instead of stalling or dropping; the
        # in-flight counter tracks queued+running (H-2 stats).
        inner = reg.dispatch("b", "row.created", {"id": 2})
        release.set()
        t.join(30)
        self.assertEqual(inner[0]["status"], "queued")
        self.assertTrue(reg.flush())
        stats = reg.stats()
        self.assertEqual(stats["max_inflight_dispatches"], 1)
        self.assertEqual(stats["inflight_dispatches"], 0)


class TestHooksH3H4(unittest.TestCase):
    def test_actor_in_event_result_and_audit(self):
        audit = []
        reg = HookRegistry(audit_fn=audit.append)
        events = []
        reg.register("x", events.append)
        out = reg.dispatch("notes", "row.updated",
                           {"id": 5, "gupt": "hidden-value"},
                           actor="42")
        self.assertTrue(reg.flush())
        self.assertEqual(events[0]["actor"], "42")
        self.assertEqual(out[0]["actor"], "42")
        self.assertEqual(audit[0]["actor"], "42")
        self.assertEqual(audit[0]["depth"], 0)
        # Row contents still never reach the audit record.
        self.assertNotIn("gupt", audit[0])
        self.assertNotIn("hidden-value", str(audit[0]))

    def test_fresh_registry_is_empty_restart_semantics(self):
        # H-4: nothing persisted; a new process/registry starts at 0
        # and stats() says so (health hooks_registered).
        reg = HookRegistry()
        self.assertEqual(reg.registered_names(), [])
        self.assertEqual(reg.stats()["registered"], 0)


class RelationsBase(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True},
            {"name": "gupt", "type": "text", "hidden": True}], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.api.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"},
            {"name": "rakam", "type": "int"}], ADMIN)
        self.api.set_permissions("udhaar", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.g = self.api.insert("grahak", {"naam": "A"}, ALICE)

    def tearDown(self):
        self.api.close()

    def tamper(self, sql, params=()):
        # Direct registry/physical tampering, as a restored or
        # hand-edited DB would present it.
        self.api._conn.commit()
        self.api._conn.execute("PRAGMA foreign_keys = OFF")
        try:
            self.api._conn.execute(sql, params)
            self.api._conn.commit()
        finally:
            self.api._conn.execute("PRAGMA foreign_keys = ON")


class TestRelationsR4(RelationsBase):
    def test_reference_options_ghost_target_generic_no_leak(self):
        self.tamper('UPDATE "gb_columns" SET "references_table"=? '
                    'WHERE "table_name"=? AND "name"=?',
                    ("ghost_table", "udhaar", "grahak_id"))
        with self.assertRaises(NotFound) as cm:
            self.api.reference_options("udhaar", "grahak_id", ALICE)
        self.assertNotIn("ghost_table", str(cm.exception))
        # Insert with a value: same generic unavailable error.
        with self.assertRaises(ValidationError) as cm:
            self.api.insert("udhaar", {"grahak_id": 1}, ALICE)
        self.assertIn("not available to you", str(cm.exception))
        self.assertNotIn("ghost_table", str(cm.exception))
        # Describe warns generically instead of leaking/silence.
        desc = self.api.describe_table("udhaar", ADMIN)
        self.assertTrue(any("not available" in w
                            for w in desc["warnings"]), desc)

    def test_parent_delete_poisoned_source_generic_not_sqlite(self):
        self.tamper('UPDATE "gb_columns" SET "table_name"=? '
                    'WHERE "table_name"=? AND "name"=?',
                    ("no_such_table", "udhaar", "grahak_id"))
        with self.assertRaises(ValidationError) as cm:
            self.api.delete("grahak", self.g["id"], ALICE)
        self.assertEqual(str(cm.exception), "corrupt table registry")
        self.assertNotIsInstance(cm.exception, sqlite3.Error)

    def test_reserved_target_and_bad_on_delete_are_corrupt(self):
        self.tamper('UPDATE "gb_columns" SET "references_table"=? '
                    'WHERE "table_name"=? AND "name"=?',
                    ("users", "udhaar", "grahak_id"))
        with self.assertRaises(ValidationError):
            self.api.describe_table("udhaar", ADMIN)
        self.tamper('UPDATE "gb_columns" SET "references_table"=?, '
                    '"on_delete"=? WHERE "table_name"=? AND "name"=?',
                    ("grahak", "cascade", "udhaar", "grahak_id"))
        with self.assertRaises(ValidationError):
            self.api.describe_table("udhaar", ADMIN)

    def test_dangling_report_counts_and_problems_admin_only(self):
        row = self.api.insert(
            "udhaar", {"grahak_id": self.g["id"], "rakam": 5}, ALICE)
        self.tamper('UPDATE "udhaar" SET "grahak_id"=? WHERE "id"=?',
                    (424242, row["id"]))
        # Dangling row lists silently before; now it is reported.
        report = self.api.reference_integrity_report(ADMIN)
        self.assertFalse(report["ok"])
        self.assertEqual(report["checked_columns"], 1)
        self.assertEqual(report["dangling"][0]["dangling_count"], 1)
        self.assertEqual(report["dangling"][0]["child_ids"],
                         [row["id"]])
        with self.assertRaises(PermissionDenied):
            self.api.reference_integrity_report(ALICE)
        # Ghost target becomes a named problem for the admin report.
        self.tamper('UPDATE "gb_columns" SET "references_table"=? '
                    'WHERE "table_name"=? AND "name"=?',
                    ("ghost_table", "udhaar", "grahak_id"))
        report = self.api.reference_integrity_report(ADMIN)
        self.assertEqual(report["problems"][0]["problem"],
                         "target_table_missing")
        self.assertEqual(report["problems"][0]["references"],
                         "ghost_table")


class TestRelationsR5(RelationsBase):
    def test_reference_default_warning_in_describe(self):
        self.api.create_table("bill", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "default": self.g["id"]}], ADMIN)
        desc = self.api.describe_table("bill", ADMIN)
        self.assertTrue(any("default" in w and "grahak_id" in w
                            for w in desc["warnings"]), desc)
        # No default -> no such warning on the plain table.
        desc = self.api.describe_table("udhaar", ADMIN)
        self.assertFalse(any("default" in w
                             for w in desc["warnings"]), desc)

    def test_hidden_reference_default_not_named_to_member(self):
        self.api.create_table("bill", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "default": self.g["id"],
             "hidden": True},
            {"name": "rakam", "type": "int"}], ADMIN)
        self.api.set_permissions("bill", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        desc = self.api.describe_table("bill", ALICE)
        self.assertNotIn("grahak_id", str(desc["warnings"]))
        self.assertNotIn("grahak_id",
                         [c["name"] for c in desc["columns"]])


class TestHindiS2(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("t", [{"name": "name", "type": "text"}],
                              ADMIN)
        for v in ("business centre", "bus stand", "the bus", "BUS",
                  "hotel", "tel number", "shopping", "shop",
                  "my-shop!", "bus123", "123bus", "kitabein"):
            self.api.insert("t", {"name": v}, ADMIN)

    def tearDown(self):
        self.api.close()

    def names(self, q):
        out = self.api.list_rows(
            "t", ADMIN, filters=[("name", "search_hi", q)], limit=100)
        return [r["name"] for r in out["rows"]]

    def test_short_latin_synonym_whole_word_only(self):
        self.assertEqual(self.names("बस"),
                         ["bus stand", "the bus", "BUS"])
        self.assertEqual(self.names("bus"),
                         ["bus stand", "the bus", "BUS"])
        self.assertEqual(self.names("tel"), ["tel number"])
        self.assertEqual(self.names("shop"), ["shop", "my-shop!"])

    def test_longer_needle_still_substring_and_helper(self):
        self.assertIn("kitabein", self.names("kitab"))
        self.assertTrue(is_short_latin_needle("bus"))
        self.assertTrue(is_short_latin_needle("shop"))
        self.assertFalse(is_short_latin_needle("kitab"))
        self.assertFalse(is_short_latin_needle("100"))
        self.assertFalse(is_short_latin_needle("बस"))
        self.assertIn("bus", expand_term("बस"))


class TestDocsV4(unittest.TestCase):
    def read(self, rel):
        return (ROOT / rel).read_text(encoding="utf-8")

    def test_stale_claims_gone(self):
        readme = self.read("README.md")
        security = self.read("SECURITY.md")
        for text in (readme, security):
            self.assertNotIn("public signup off by default", text)
            self.assertIn("no public signup", text.lower())
        for doc in ("16", "18", "19", "20", "21"):
            self.assertTrue(list((ROOT / "docs/hi").glob(f"{doc}-*.md")),
                            doc)
        self.assertIn("MFA, email OTP, CSV import, and hooks", readme)
        self.assertIn("search_hi", readme)
        self.assertNotIn("complete Devanagari set", readme)

    def test_hidden_and_hooks_semantics_documented(self):
        t02 = self.read("docs/hi/02-pehli-table.md")
        self.assertNotIn("कभी वापस नहीं दिखता", t02)
        self.assertIn("admin को describe/list में दिखता है", t02)
        hooks = self.read("docs/hi/21-hooks.md")
        self.assertNotIn("बनता ही नहीं", hooks)
        self.assertIn("hooks_registered", hooks)
        self.assertIn("Drop-box", hooks)
        khoj = self.read("docs/hi/08-khoj-page.md")
        self.assertIn("business centre", khoj)
        self.assertIn("सीताफल", khoj)


if __name__ == "__main__":
    unittest.main()
