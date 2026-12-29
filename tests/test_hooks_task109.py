"""Task 109: safe hooks — admin-code-only registration, after-commit
row.created/updated/deleted, timeout, failure isolation, audit
without row contents. No eval/shell/user code anywhere."""

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.hooks import EVENTS, HookError, HookRegistry


class TestRegistration(unittest.TestCase):
    def test_code_strings_and_bad_shapes_refused(self):
        reg = HookRegistry()
        for bad in ("print(1)", "/tmp/hook.py", 42, None):
            with self.assertRaises(HookError):
                reg.register("x", bad)
        with self.assertRaises(HookError):
            reg.register("Bad Name", lambda e: None)
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None, events=["row.exploded"])
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None, events=[])
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None, tables=["a;DROP"])
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None, timeout=0)
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None, timeout=10_000)
        reg.register("x", lambda e: None)
        with self.assertRaises(HookError):
            reg.register("x", lambda e: None)  # duplicate
        self.assertEqual(reg.registered_names(), ["x"])
        self.assertTrue(reg.unregister("x"))
        self.assertFalse(reg.unregister("x"))


class TestDispatch(unittest.TestCase):
    def test_events_tables_filter_and_copy_isolation(self):
        seen = []
        reg = HookRegistry()
        reg.register("all", lambda e: seen.append(("all", e)))
        reg.register("notes_created",
                     lambda e: (e["row"].update(title="HACKED"),
                                seen.append(("nc", e))),
                     events=["row.created"], tables=["notes"])
        row = {"id": 1, "title": "किताब"}
        results = reg.dispatch("notes", "row.created", row)
        self.assertEqual([r["status"] for r in results],
                         ["queued", "queued"])  # Audit3 H-1 async
        self.assertTrue(reg.flush())
        self.assertEqual(row["title"], "किताब")  # caller untouched
        all_event = [e for n, e in seen if n == "all"][0]
        self.assertEqual(all_event["row"]["title"], "किताब")
        seen.clear()
        reg.dispatch("other", "row.deleted", {"id": 2})
        self.assertTrue(reg.flush())
        self.assertEqual([n for n, _ in seen], ["all"])
        self.assertEqual(reg.dispatch("notes", "row.nope", {}), [])

    def test_failure_isolation_and_audit_without_row_contents(self):
        audited = []
        reg = HookRegistry(audit_fn=audited.append)

        def boom(event):
            raise RuntimeError("secret row value leaked?")

        reg.register("boom", boom)
        reg.register("fine", lambda e: None)
        reg.dispatch("notes", "row.updated", {"id": 7, "title": "गुप्त"})
        self.assertTrue(reg.flush())
        results = sorted(reg.recent_results(), key=lambda r: r["hook"])
        self.assertEqual([r["status"] for r in results],
                         ["error", "ok"])
        self.assertEqual(results[0]["error_type"], "RuntimeError")
        blob = json.dumps(audited, ensure_ascii=False)
        self.assertNotIn("गुप्त", blob)
        self.assertNotIn("secret row value", blob)
        self.assertEqual(reg.stats()["counts"]["error"], 1)

    def test_per_hook_events_run_in_dispatch_order(self):
        # Merge v15: one FIFO worker per hook -- created must not
        # arrive after updated even under a burst.
        seen = []
        reg = HookRegistry(max_concurrent=4)
        reg.register("watch", lambda e: seen.append(e["row"]["id"]))
        for i in range(50):
            reg.dispatch("notes", "row.created", {"id": i})
        self.assertTrue(reg.flush())
        self.assertEqual(seen, list(range(50)))

    def test_timeout_zombie_and_busy_skip(self):
        release = threading.Event()
        finished = threading.Event()
        reg = HookRegistry(max_concurrent=1)

        def slow(event):
            release.wait(30)
            finished.set()

        # Task 163: 1s hook timeout; a caller that joined the hook
        # would block >=1s, so <0.5s still catches the regression
        # with far more headroom on a loaded CI box than the old
        # 0.2s timeout / 0.15s bound pair.
        reg.register("slow", slow, timeout=1.0)
        started = time.monotonic()
        results = reg.dispatch("notes", "row.created", {"id": 1})
        # Audit3 H-1: caller never waits for the hook timeout.
        # Deterministic half of the proof: dispatch returned while
        # the hook is still blocked and unfinished.
        self.assertFalse(finished.is_set())
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertEqual(results[0]["status"], "queued")
        # Audit18 platform L8: flush() waits for the timed-out
        # zombie too and reports False while it is still alive
        # (it used to return True with the zombie running).
        self.assertFalse(reg.flush(2))
        self.assertEqual(reg.recent_results()[-1]["status"], "timeout")
        self.assertEqual(reg.stats()["zombie_threads"], 1)
        # Slot still held by the zombie: next hook skips, not queues
        # behind it unboundedly (worker records skipped_busy).
        reg.dispatch("notes", "row.created", {"id": 2})
        self.assertFalse(reg.flush(0.5))
        self.assertEqual(reg.recent_results()[-1]["status"],
                         "skipped_busy")
        release.set()
        self.assertTrue(reg.flush(5))
        self.assertTrue(finished.is_set())

    def test_recursion_guard(self):
        reg = HookRegistry()
        inner = []
        reg.register("loopy", lambda e: inner.extend(
            reg.dispatch("notes", "row.created", {"id": 9})))
        reg.dispatch("notes", "row.created", {"id": 1})
        self.assertTrue(reg.flush())
        self.assertEqual(reg.recent_results()[-1]["status"], "ok")
        self.assertEqual(inner[0]["status"], "skipped_recursion")

    def test_oversized_row_truncated_to_receipt(self):
        seen = []
        reg = HookRegistry()
        reg.register("big", seen.append)
        reg.dispatch("notes", "row.created",
                     {"id": 3, "title": "x" * 200_000})
        self.assertTrue(reg.flush())
        self.assertEqual(seen[0]["row"], {"id": 3})
        self.assertTrue(seen[0]["row_truncated"])


class TestAppWiring(unittest.TestCase):
    """HTTP row writes fire hooks after commit; hook failure cannot
    fail the request or undo the row."""

    def setUp(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.cookie = self.csrf = None

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers = {"Content-Type": "application/json"}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "PATCH", "DELETE"):
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path,
                     body=json.dumps(body).encode() if body else None,
                     headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        set_cookie = resp.getheader("Set-Cookie")
        conn.close()
        parsed = json.loads(payload) if payload else None
        if set_cookie and parsed and "csrf_token" in parsed.get(
                "data", {}):
            self.cookie = set_cookie.split(";")[0]
            self.csrf = parsed["data"]["csrf_token"]
        return resp.status, parsed

    def test_http_crud_fires_hooks_and_failure_is_isolated(self):
        token = self.app.issue_setup_token_if_needed()
        status, _ = self.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "Kitaab-Mohalla-7391-Chai",
             "setup_token": token})
        self.assertEqual(status, 201)
        status, _ = self.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text",
                          "required": True}]})
        self.assertEqual(status, 201)

        events = []
        self.app.hooks.register("watch", events.append)
        self.app.hooks.register(
            "boom", lambda e: (_ for _ in ()).throw(ValueError("x")))

        status, parsed = self.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "पहली"})
        self.assertEqual(status, 201, parsed)  # boom did not fail it
        row_id = parsed["data"]["row"]["id"]
        status, _ = self.request(
            "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
            {"title": "बदली"})
        self.assertEqual(status, 200)
        status, _ = self.request(
            "DELETE", f"/api/v1/tables/notes/rows/{row_id}", {})
        self.assertEqual(status, 200)
        self.assertTrue(self.app.hooks.flush())
        self.assertEqual([e["event"] for e in events], list(EVENTS))
        self.assertEqual(events[0]["row"]["title"], "पहली")
        counts = self.app.hooks.stats()["counts"]
        self.assertEqual(counts["ok"], 3)
        self.assertEqual(counts["error"], 3)
        # Audit carries hook.dispatch without row contents.
        audit_rows = self.app.audit.query(
            caller_role="admin", action="hook.dispatch")["events"]
        self.assertEqual(len(audit_rows), 6)
        blob = json.dumps(audit_rows, ensure_ascii=False, default=str)
        self.assertNotIn("पहली", blob)


if __name__ == "__main__":
    unittest.main()
