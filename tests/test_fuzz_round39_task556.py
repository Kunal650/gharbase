"""Fuzz round 39 (Task 556): reachable-surface only -- webhook
create/PATCH unknown keys, permissions PATCH, backup create,
CSV import body, sort shapes, user admin-action ids.
Finding: unknown JSON keys silently ignored on the remaining
security-shaped admin routes -- webhook "event" typo saved
with ALL events, "enable": false saved/stayed ENABLED,
permissions "readrule" was a no-op 200 with an audit row,
backup {"encrypt": true} created a PLAIN backup, CSV import
"mod"/"mappng" fell back to defaults."""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.table_api import Actor, TableAPI, ValidationError

HUGE = "x" * 50000
PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)


class AdminUnknownKeysLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task556-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        token = self.app.issue_setup_token_if_needed()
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
        # Legit webhook create still works.
        s, _, p, _ = self.req("POST", "/api/v1/webhooks", {
            "name": "w", "url": "https://example.com/hook",
            "events": ["row.created"], "admin_password": PW})
        self.assertEqual(s, 201, p)
        wid = p["data"]["webhook"]["id"]
        for method, path, body in (
                ("POST", "/api/v1/webhooks",
                 {"name": "w2",
                  "url": "https://example.com/hook",
                  "event": ["row.created"],
                  "admin_password": PW}),
                ("POST", "/api/v1/webhooks",
                 {"name": "w3",
                  "url": "https://example.com/hook",
                  "events": ["row.created"], "enable": False,
                  "admin_password": PW}),
                ("PATCH", f"/api/v1/webhooks/{wid}",
                 {"enable": False}),
                ("PATCH", "/api/v1/tables/notes/permissions",
                 {"readrule": "admin", "admin_password": PW}),
                ("PATCH", "/api/v1/tables/notes/permissions",
                 {HUGE: 1}),
                ("POST", "/api/v1/backup", {"encrypt": True}),
                ("POST", "/api/v1/backup/encrypted",
                 {"password": "long-" + "enough-pass",
                  "encrypt": True}),
                ("POST", "/api/v1/tables/notes/import",
                 {"file_id": "x", "mod": "skip_errors"}),
                ("POST", "/api/v1/tables/notes/import/preview",
                 {"file_id": "x", "mappng": {}})):
            s, _, p, raw = self.req(method, path, body)
            self.assertEqual(s, 400, (path, p))
            self.assertLess(len(raw), 2000)
        # Webhook stayed enabled after the typo'd disable.
        s, _, p, _ = self.req("GET", f"/api/v1/webhooks/{wid}")
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["webhook"]["enabled"])
        # Legit disable still works.
        s, _, p, _ = self.req("PATCH", f"/api/v1/webhooks/{wid}",
                              {"enabled": False})
        self.assertEqual(s, 200, p)
        self.assertFalse(p["data"]["webhook"]["enabled"])
        # Legit plain backup (empty body object) still works.
        s, _, p, _ = self.req("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        self.assertFalse(p["data"]["backup"]["encrypted"])
        # User admin-action absurd ids: typed 404, never 5xx.
        # Fuzz round 41: each route now refuses the other
        # route's password key, so send the route-correct body
        # to keep pinning the absurd-id 404.
        for path, body in (
                ("/api/v1/auth/users/abc/deactivate",
                 {"admin_password": PW}),
                ("/api/v1/auth/users/" + "9" * 5000
                 + "/deactivate", {"admin_password": PW}),
                ("/api/v1/auth/users/-2/activate",
                 {"admin_password": PW}),
                ("/api/v1/auth/users/999999/reset-mfa",
                 {"password": PW})):
            s, _, p, raw = self.req("POST", path, body)
            self.assertEqual(s, 404, (path[:60], p))
            self.assertLess(len(raw), 2000)


class SortShapesTest(unittest.TestCase):
    def test_absurd_sort_refused_bounded(self):
        api = TableAPI(":memory:")
        admin = Actor(1, "admin")
        try:
            api.create_table(
                "notes", [{"name": "title", "type": "text"}],
                admin)
            api.insert("notes", {"title": "b"}, admin)
            api.insert("notes", {"title": "a"}, admin)
            rows = api.list_rows(
                "notes", admin, sort="-title")["rows"]
            self.assertEqual([r["title"] for r in rows],
                             ["b", "a"])
            for sort in (HUGE, "--title", "-", "", 123,
                         ["title"], {"x": 1}, "-nope"):
                with self.assertRaises(ValidationError) as ctx:
                    api.list_rows("notes", admin, sort=sort)
                self.assertLessEqual(
                    len(str(ctx.exception)), 512)
        finally:
            api.close()


if __name__ == "__main__":
    unittest.main()
