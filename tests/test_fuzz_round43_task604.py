"""Fuzz round 43 (Task 604): reachable-surface only --
query parameters on API routes that take none.
Finding: ?status=dead on jobs, ?enabled=true on webhooks,
?limt= on tables/backup/reports, ?role= on users, ?bogus=
on me/quota/mfa-status/table/row detail, ?next= on login,
?bogus= on health/setup-status and empty query segments
(?limit=10&&offset=0, trailing &) were all silently
ignored/dropped with 200 -- the caller believed a filter
or option ran that never did."""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)


class NoQueryRouteShapesLiveTest(unittest.TestCase):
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
        raw_out = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw_out.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed

    def test_refused_legit_kept(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task604-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
        s, h, p = self.req(
            "POST", "/api/v1/setup",
            {"email": "a@example.com", "password": PW,
             "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]
        s, _, p = self.req("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertIn(s, (200, 201), p)
        s, _, p = self.req("POST", "/api/v1/tables/notes/rows",
                           {"title": "x"})
        self.assertEqual(s, 201, p)
        rid = p["data"]["row"]["id"]

        refused = [
            ("GET", "/api/v1/jobs?status=dead", None),
            ("GET", "/api/v1/webhooks?enabled=true", None),
            ("GET", "/api/v1/tables?limt=1", None),
            ("GET", "/api/v1/backup?limt=1", None),
            ("GET", "/api/v1/reports?limt=1", None),
            ("GET", "/api/v1/auth/me?bogus=1", None),
            ("GET", "/api/v1/quota?bogus=1", None),
            ("GET", "/api/v1/auth/users?role=admin", None),
            ("GET", "/api/v1/auth/mfa/status?bogus=1", None),
            ("GET", "/api/v1/tables/notes?bogus=1", None),
            ("GET", f"/api/v1/tables/notes/rows/{rid}?bogus=1",
             None),
            ("GET", "/api/v1/backup/schedule?bogus=1", None),
            ("GET", "/api/v1/health?bogus=1", None),
            ("GET", "/api/v1/setup/status?bogus=1", None),
            ("POST", "/api/v1/tables/notes/rows?bogus=1",
             {"title": "y"}),
            ("POST", "/api/v1/auth/login?next=/admin",
             {"email": "a@example.com", "password": PW}),
            ("POST", "/api/v1/backup?encrypt=true", {}),
            ("GET", "/api/v1/tables/notes/rows?limit=10&&offset=0",
             None),
            ("GET", "/api/v1/tables/notes/rows?limit=10&", None),
            ("GET", "/api/v1/files?&limit=10", None),
        ]
        for method, path, body in refused:
            s, _, p = self.req(method, path, body)
            self.assertEqual(s, 400, (method, path, p))

        # legit query routes and plain routes still work; the
        # refused row insert must not have landed
        for method, path in (
                ("GET", "/api/v1/tables/notes/rows?limit=10"
                 "&filter=title:eq:x"),
                ("GET", "/api/v1/files?limit=10&offset=0"),
                ("GET", "/api/v1/audit?limit=5"),
                ("GET", "/api/v1/jobs"),
                ("GET", "/api/v1/webhooks"),
                ("GET", "/api/v1/tables"),
                ("GET", "/api/v1/auth/me"),
                ("GET", "/api/v1/health")):
            s, _, p = self.req(method, path)
            self.assertEqual(s, 200, (method, path, p))
        s, _, p = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(p["data"]["total"], 1, p)


if __name__ == "__main__":
    unittest.main()
