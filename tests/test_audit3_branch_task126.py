"""Task 126: Audit3 branch Mediums — hooks stall, relations
scope/oracle/set_null, search_hi DoS."""
import threading
import time
import unittest

from gharbase.hooks import HookRegistry
from gharbase.table_api import (Actor, ConflictError, TableAPI,
                                ValidationError)

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
BOB = Actor("3", "member")


class TestHooksAsync(unittest.TestCase):
    def test_slow_hooks_do_not_stall_caller(self):
        release = threading.Event()
        finished = threading.Event()
        reg = HookRegistry(max_concurrent=4)

        def slow(event):
            release.wait(30)
            finished.set()

        for i in range(4):
            reg.register(f"slow{i}", slow, timeout=0.3)
        started = time.monotonic()
        results = reg.dispatch("notes", "row.created", {"id": 1})
        elapsed = time.monotonic() - started
        # Task 163: sequential join was 4 x 0.3 = 1.2s; half of
        # that still catches it, with 4x the old 0.15s headroom.
        # Plus the deterministic proof dispatch returned while
        # every hook is still blocked.
        self.assertFalse(finished.is_set())
        self.assertLess(elapsed, 0.6)
        self.assertEqual([r["status"] for r in results],
                         ["queued"] * 4)
        # Merge v65: Audit18 platform L8 -- flush() now also
        # waits for timed-out zombie threads and returns False
        # while one is alive. Wait for the timeouts to record,
        # pin flush False while zombies block, then release.
        deadline = time.monotonic() + 10
        while [r["status"] for r in reg.recent_results()] != \
                ["timeout"] * 4:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        self.assertFalse(reg.flush(timeout=0.2))
        release.set()
        self.assertTrue(reg.flush())
        self.assertEqual(
            [r["status"] for r in reg.recent_results()],
            ["timeout"] * 4)

    def test_many_dispatches_bounded_queue(self):
        release = threading.Event()
        reg = HookRegistry(max_concurrent=1)
        reg.register("slow", lambda e: release.wait(30), timeout=0.2)
        started = time.monotonic()
        for i in range(50):  # CSV-import shape
            reg.dispatch("notes", "row.created", {"id": i})
        # Task 163: joining each dispatch would cost 50 x 0.2s
        # timeouts = 10s; 2.5s catches that with loaded-CI room.
        self.assertLess(time.monotonic() - started, 2.5)
        release.set()
        self.assertTrue(reg.flush(timeout=15))


class TestRelationsAudit3(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("item", [
            {"name": "naam", "type": "text", "required": True}], ADMIN)
        self.api.set_permissions("item", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=False)
        self.item = self.api.insert("item", {"naam": "Cheeni"}, ALICE)

    def tearDown(self):
        self.api.close()

    def test_set_null_effects_and_updated_at(self):
        self.api.create_table("note", [
            {"name": "item_id", "type": "reference",
             "references": "item", "on_delete": "set_null"},
            {"name": "text", "type": "text"}], ADMIN)
        self.api.set_permissions("note", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        bob_note = self.api.insert(
            "note", {"item_id": self.item["id"], "text": "bob"}, BOB)
        before = bob_note["updated_at"]
        time.sleep(0.01)
        effects = []
        self.assertTrue(self.api.delete(
            "item", self.item["id"], ALICE, effects_out=effects))
        self.assertEqual(len(effects), 1)
        self.assertEqual(effects[0]["table"], "note")
        self.assertEqual(effects[0]["owner_id"], "3")
        after = self.api.get("note", bob_note["id"], BOB)
        self.assertIsNone(after["item_id"])
        self.assertGreaterEqual(after["updated_at"], before)

    def test_restrict_cross_owner_still_generic(self):
        self.api.create_table("bill", [
            {"name": "item_id", "type": "reference",
             "references": "item", "required": True}], ADMIN)
        self.api.set_permissions("bill", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.api.insert("bill", {"item_id": self.item["id"]}, BOB)
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("item", self.item["id"], ALICE)
        self.assertNotIn("bill", str(ctx.exception))
        self.assertNotIn("3", str(ctx.exception))


class TestSearchHiCaps(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("notes", [
            {"name": "title", "type": "text", "required": True}], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.api.insert("notes", {"title": "किताब दुकान"}, ALICE)

    def tearDown(self):
        self.api.close()

    def test_term_cap(self):
        with self.assertRaises(ValidationError):
            self.api.list_rows(
                "notes", ALICE,
                filters=[("title", "search_hi",
                          "a b c d e")])

    def test_normal_search_hi_still_works(self):
        out = self.api.list_rows(
            "notes", ALICE,
            filters=[("title", "search_hi", "kitab dukaan")])
        self.assertEqual(out["total"], 1)

    def test_row_cap(self):
        # Task 140: title is searchable, so the folded-index cap
        # applies; the fallback cap alone no longer refuses it.
        import gharbase.table_api as ta
        old = ta.MAX_SEARCH_HI_INDEXED_ROWS
        ta.MAX_SEARCH_HI_INDEXED_ROWS = 0
        try:
            with self.assertRaises(ValidationError):
                self.api.list_rows(
                    "notes", ALICE,
                    filters=[("title", "search_hi", "kitab")])
        finally:
            ta.MAX_SEARCH_HI_INDEXED_ROWS = old


if __name__ == "__main__":
    unittest.main()


class TestKeyScopeHttp(unittest.TestCase):
    """Audit3 R-1: read:udhaar key cannot read grahak labels."""

    def test_reference_options_target_scope(self):
        import http.client
        import json
        import tempfile
        from pathlib import Path
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        from gharbase.table_api import Actor as TActor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        token = app.issue_setup_token_if_needed()
        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection(app.host, app.port,
                                              timeout=10)
            h = {"Content-Type": "application/json"}
            h.update(headers or {})
            conn.request(method, path,
                         body=json.dumps(body).encode() if body else None,
                         headers=h)
            resp = conn.getresponse()
            payload = resp.read()
            conn.close()
            return resp.status, json.loads(payload) if payload else None
        status, _ = req("POST", "/api/v1/setup",
                        {"email": "admin@example.com",
                         "password": "Kitaab-Mohalla-7391-Chai",
                         "setup_token": token})
        self.assertEqual(status, 201)
        admin = TActor("1", "admin")
        app.tables.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], admin)
        app.tables.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True},
            {"name": "rakam", "type": "int"}], admin)
        for t in ("grahak", "udhaar"):
            app.tables.set_permissions(
                t, admin, read_rule="member", write_rule="member",
                owner_only=False)
        app.tables.insert("grahak", {"naam": "Ram"}, admin)
        from gharbase.api_keys import Actor as KeyActor
        narrow = app.api_keys.create_key(
            KeyActor("1", "admin"), "narrow", ["read:udhaar"])
        status, _ = req(
            "GET", "/api/v1/tables/udhaar/reference-options/grahak_id",
            headers={"Authorization": f"Bearer {narrow.raw_key}"})
        self.assertEqual(status, 403)
        wide = app.api_keys.create_key(
            KeyActor("1", "admin"), "wide",
            ["read:udhaar", "read:grahak"])
        status, parsed = req(
            "GET", "/api/v1/tables/udhaar/reference-options/grahak_id",
            headers={"Authorization": f"Bearer {wide.raw_key}"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["options"][0]["label"], "Ram")
