"""Fuzz round 38 (Task 544): reachable-surface only -- unknown
JSON keys on security-shaped creates, pagination query shapes,
table create, login, search filters, jobs list limit.
Findings: (1) unknown keys silently ignored on setup / table
create / api-key create / user create, so a typo ("ttl" for
"ttl_seconds", "rol" for "role") saved with defaults the caller
never chose; (2) jobs list/dead-letter limit error echoed the
caller value unbounded (50k-char error)."""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.jobs import JobError, JobQueue

HUGE = "x" * 50000
PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)


class UnknownKeysLiveTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed, raw

    def test_unknown_keys_refused_legit_kept(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task544-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        # Typo/unknown key with the real token: refused, bounded.
        s, _, p, raw = self.req(
            "POST", "/api/v1/setup",
            {"email": "a@example.com",
             "password": PW, "setup_token": token,
             "bogus_key": 1}, cookie=False)
        self.assertEqual(s, 400, p)
        self.assertLess(len(raw), 2000)
        # Legit setup still works (token not burned by refusal).
        s, h, p, _ = self.req(
            "POST", "/api/v1/setup",
            {"email": "a@example.com",
             "password": PW, "setup_token": token},
            cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertIn(s, (200, 201), p)
        for method, path, body in (
                ("POST", "/api/v1/tables",
                 {"name": "pub", "columns": [
                     {"name": "t", "type": "text"}],
                  "readrule": "public"}),
                ("POST", "/api/v1/tables",
                 {"name": "huge", "columns": [
                     {"name": "t", "type": "text"}], HUGE: 1}),
                ("POST", "/api/v1/api-keys",
                 {"name": "k", "scopes": ["read"], "ttl": None}),
                ("POST", "/api/v1/api-keys",
                 {"name": "k", "scopes": ["read"], "rate": 5}),
                ("POST", "/api/v1/auth/users",
                 {"email": "b@example.com",
                  "password": PW, "rol": "admin",
                  "admin_password": PW})):
            s, _, p, raw = self.req(method, path, body)
            self.assertEqual(s, 400, (path, p))
            self.assertLess(len(raw), 2000)
        # Legit api-key create still works.
        s, _, p, _ = self.req("POST", "/api/v1/api-keys",
                              {"name": "k", "scopes": ["read"]})
        self.assertIn(s, (200, 201), p)
        # Pagination query absurd shapes: typed 400, never 5xx.
        for path in ("/api/v1/tables/notes/rows?limit=abc",
                     "/api/v1/tables/notes/rows?offset=-5",
                     "/api/v1/tables/notes/rows?filter=bad"):
            s, _, p, raw = self.req("GET", path)
            self.assertEqual(s, 400, (path, p))
            self.assertLess(len(raw), 2000)


class JobsLimitEchoTest(unittest.TestCase):
    def test_huge_limit_error_bounded(self):
        queue = JobQueue(":memory:")
        try:
            self.assertEqual(queue.list_jobs(limit=10), [])
            for fn in (lambda: queue.list_jobs(limit=HUGE),
                       lambda: queue.dead_letter(limit=HUGE)):
                with self.assertRaises(JobError) as ctx:
                    fn()
                self.assertLessEqual(len(str(ctx.exception)), 512)
        finally:
            queue.close()


if __name__ == "__main__":
    unittest.main()
