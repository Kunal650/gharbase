"""Fuzz round 40 (Task 568): reachable-surface only -- jobs
enqueue payloads, API-key rotate/revoke, webhook delete/
rotate-secret/test, backup verify/restore bodies; schedule
routes and row writes held.
Finding: unknown JSON keys silently ignored -- jobs
{"encrypt": true} on backup.create made a PLAIN backup,
"retension" typo pruned at the default count, API-key rotate
{"ttl_seconds": 60} preserved the old expiry."""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

HUGE = "x" * 50000
PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)


class ActionUnknownKeysLiveTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task568-")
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
            {"email": "a@example.com", "password": PW,
             "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("POST", "/api/v1/webhooks", {
            "name": "w", "url": "https://example.com/hook",
            "events": ["row.created"], "admin_password": PW})
        self.assertEqual(s, 201, p)
        wid = p["data"]["webhook"]["id"]
        s, _, p, _ = self.req("POST", "/api/v1/api-keys", {
            "name": "k", "scopes": ["read"], "admin_password": PW})
        self.assertEqual(s, 201, p)
        kid = p["data"]["api_key"]["id"]
        for method, path, body in (
                ("POST", "/api/v1/jobs/backup.create",
                 {"encrypt": True}),
                ("POST", "/api/v1/jobs/backup.scheduled",
                 {"retension": 1}),
                ("POST", "/api/v1/jobs/report.scheduled",
                 {"deliver": True}),
                ("POST", "/api/v1/jobs/webhooks.deliver",
                 {"force": True, "admin_password": PW}),
                ("POST", "/api/v1/jobs/sessions.cleanup",
                 {HUGE: 1}),
                ("POST", f"/api/v1/api-keys/{kid}/rotate",
                 {"ttl_seconds": 60, "admin_password": PW}),
                ("DELETE", f"/api/v1/api-keys/{kid}",
                 {"force": True, "admin_password": PW}),
                ("DELETE", f"/api/v1/webhooks/{wid}",
                 {"force": True, "admin_password": PW}),
                ("POST", f"/api/v1/webhooks/{wid}/rotate-secret",
                 {"secret": "x", "admin_password": PW}),
                ("POST", f"/api/v1/webhooks/{wid}/test",
                 {"url": "https://example.com/x",
                  "admin_password": PW}),
                ("POST", "/api/v1/backup/nope.zip/verify",
                 {"passwrod": "long-" + "enough-pass"}),
                ("POST", "/api/v1/backup/nope.zip/restore",
                 {"force": True, "admin_password": PW}),
                ("POST", "/api/v1/backup/schedule",
                 {"enable": False, "admin_password": PW}),
                ("POST", "/api/v1/reports/schedule",
                 {"enable": False, "admin_password": PW}),
                ("POST", "/api/v1/tables/notes/rows",
                 {"title": "x", "bogus": 1})):
            s, _, p, raw = self.req(method, path, body)
            self.assertEqual(s, 400, (path, p))
            self.assertLess(len(raw), 2000)
        # Legit shapes still work: empty job payload, scheduled
        # payload with known keys, row insert, key rotate.
        s, _, p, _ = self.req("POST", "/api/v1/jobs/backup.create",
                              {})
        self.assertEqual(s, 202, p)
        s, _, p, _ = self.req(
            "POST", "/api/v1/jobs/backup.scheduled",
            {"retention": 7, "admin_password": PW})
        self.assertEqual(s, 202, p)
        s, _, p, _ = self.req("POST", "/api/v1/tables/notes/rows",
                              {"title": "x"})
        self.assertEqual(s, 201, p)
        s, _, p, _ = self.req(
            "POST", f"/api/v1/api-keys/{kid}/rotate", {})
        self.assertEqual(s, 201, p)


if __name__ == "__main__":
    unittest.main()
