"""Fuzz round 41 (Task 580): reachable-surface only -- schedule
run bodies, auth actions, user admin actions, row-delete query,
audit/list query parameters.
Finding: unknown JSON keys / query parameters silently ignored
on the remaining semantic routes -- logout {"all": true} killed
only the current session, backup schedule run {"retention": 1}
pruned at the stored retention, audit ?actoin=... returned the
unfiltered log, row delete ?forc=true ran a normal delete."""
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


class RemainingUnknownKeysLiveTest(unittest.TestCase):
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

    def test_unknown_refused_legit_kept(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task580-")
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
        s, _, p, _ = self.req("POST", "/api/v1/tables/notes/rows",
                              {"title": "x"})
        self.assertEqual(s, 201, p)
        rid = p["data"]["row"]["id"]
        s, _, p, _ = self.req("POST", "/api/v1/auth/users", {
            "email": "b@example.com", "password": PW + "2",
            "role": "user", "admin_password": PW})
        self.assertEqual(s, 201, p)
        uid = p["data"]["user"]["id"]
        for method, path, body in (
                ("POST", "/api/v1/backup/schedule/run",
                 {"retention": 1}),
                ("POST", "/api/v1/reports/schedule/run",
                 {"deliver_outbox": False}),
                ("POST", "/api/v1/backup/schedule/run", {HUGE: 1}),
                ("POST", "/api/v1/auth/logout", {"all": True}),
                ("POST", "/api/v1/auth/logout-all",
                 {"except_current": True}),
                ("POST", "/api/v1/auth/login",
                 {"email": "a@example.com", "password": PW,
                  "remember_me": True}),
                ("POST", "/api/v1/auth/login/mfa",
                 {"challenge_token": "x", "code": "000000",
                  "remember_me": True}),
                ("POST", "/api/v1/auth/change-password",
                 {"current_password": PW, "new_password": PW,
                  "keep_sessions": True}),
                ("POST", "/api/v1/auth/mfa/enrol",
                 {"password": PW, "force": True}),
                ("POST", "/api/v1/auth/mfa/confirm",
                 {"password": PW, "code": "000000", "force": True}),
                ("POST", "/api/v1/auth/mfa/disable",
                 {"password": PW, "code": "000000",
                  "keep_keys": True}),
                ("POST", "/api/v1/auth/mfa/recovery-codes",
                 {"password": PW, "code": "000000", "force": True}),
                ("POST", f"/api/v1/auth/users/{uid}/deactivate",
                 {"admin_password": PW, "force": True}),
                ("POST", f"/api/v1/auth/users/{uid}/activate",
                 {"admin_password": PW, "enable": True}),
                ("POST", f"/api/v1/auth/users/{uid}/reset-mfa",
                 {"password": PW, "force": True}),
                ("DELETE",
                 f"/api/v1/tables/notes/rows/{rid}?forc=true", None),
                ("DELETE",
                 f"/api/v1/tables/notes/rows/{rid}?force=yes", None),
                ("DELETE", f"/api/v1/tables/notes/rows/{rid}",
                 {"force": True}),
                ("GET", "/api/v1/audit?actoin=auth.login", None),
                ("GET", "/api/v1/audit?limt=1", None),
                ("GET", "/api/v1/audit/export?action=auth.login",
                 None),
                ("GET", "/api/v1/audit/verify?bogus=1", None),
                ("GET", "/api/v1/tables/notes/rows?limt=1", None),
                ("GET", "/api/v1/api-keys?ownr_id=2", None),
                ("GET", "/api/v1/events?tabel=notes", None)):
            s, _, p, raw = self.req(method, path, body)
            self.assertEqual(s, 400, (path, p))
            self.assertLess(len(raw), 2000)
        # Session survived the refused logout shapes.
        s, _, p, _ = self.req("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        # Legit shapes still work.
        s, _, p, _ = self.req("GET",
                              "/api/v1/tables/notes/rows?limit=1")
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "GET", "/api/v1/audit?limit=5&action=auth.login")
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req("GET", "/api/v1/api-keys?owner_id=1")
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "POST", f"/api/v1/auth/users/{uid}/deactivate",
            {"admin_password": PW})
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "POST", f"/api/v1/auth/users/{uid}/activate",
            {"admin_password": PW})
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req(
            "POST", f"/api/v1/auth/users/{uid}/reset-mfa",
            {"password": PW})
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req("POST", "/api/v1/backup/schedule/run",
                              {})
        self.assertEqual(s, 202, p)
        s, _, p, _ = self.req("POST", "/api/v1/reports/schedule/run",
                              {})
        self.assertEqual(s, 202, p)
        s, _, p, _ = self.req(
            "DELETE", f"/api/v1/tables/notes/rows/{rid}?force=false")
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req("POST", "/api/v1/auth/logout", {})
        self.assertEqual(s, 200, p)
        s, h, p, _ = self.req(
            "POST", "/api/v1/auth/login",
            {"email": "a@example.com", "password": PW},
            cookie=False)
        self.assertEqual(s, 200, p)


if __name__ == "__main__":
    unittest.main()
