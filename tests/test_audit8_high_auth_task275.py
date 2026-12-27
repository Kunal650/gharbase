"""Task 275 — Audit8 High (data) + auth Medium M1 (+ auth L1/L2).

H1 quadratic regex `_REAL_RE`: a crafted CSV cell hung
upload/export/import (50k digits = 65 s storage scan). The regex
is now single-digit-run (linear) and `cell_is_formula` refuses to
run any numeric test over a >64-char signed token.

Auth M1 step-up was still route-local for destructive/exfil admin
acts. Now required (acting admin's own password) for: backup
restore-from-upload (X-Admin-Password header, checked before the
upload body is read), backup restore-by-name (admin_password;
body "password" is the backup password), backup download
(X-Admin-Password header + backup_manage bucket — also closes
L1 Lax top-level trigger), webhook create, webhook url/scope
change or re-enable, and table-permission WIDENING. Narrowing,
rename-only, disable stay session-only. L2: step-up failure
audit appends go through the denied-audit cap.
Fake data, offline.
Run: python3 -m unittest tests.test_audit8_high_auth_task275 -v
"""
import http.client, json, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.csv_import import cell_is_formula, coerce_cell, formula_safe_cell

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
WRONG_PW = "wrong-password-123"


class TestHigh1Regex(unittest.TestCase):
    def test_huge_digit_cell_is_fast_and_formula(self):
        for n in (10_000, 100_000):
            start = time.time()
            self.assertTrue(cell_is_formula("+" + "1" * n + "z"))
            self.assertTrue(cell_is_formula("-" + "9" * n))
            self.assertLess(time.time() - start, 1.0)
        # export render of the same shape is quoted, fast
        start = time.time()
        self.assertTrue(
            formula_safe_cell("+" + "1" * 100_000 + "z").startswith("'"))
        self.assertLess(time.time() - start, 1.0)

    def test_plain_numbers_still_data(self):
        for text in ("+123", "-123.45", "+.5", "-5.", "+1e10",
                     "-2.5E-3", "+91", "+0"):
            self.assertFalse(cell_is_formula(text), text)
            self.assertEqual(formula_safe_cell(text), text)
        for text in ("+1+1", "-abc", "=1+1", "@SUM(A1)", "|calc"):
            self.assertTrue(cell_is_formula(text), text)

    def test_coerce_real_fast_refusal_and_valid(self):
        start = time.time()
        with self.assertRaises(Exception):
            coerce_cell("real", "1" * 10_000 + "z", "x")
        self.assertLess(time.time() - start, 1.0)
        self.assertEqual(coerce_cell("real", "1,00,000.50", "x"),
                         100000.5)
        self.assertEqual(coerce_cell("real", ".5", "x"), 0.5)
        self.assertEqual(coerce_cell("real", "5.", "x"), 5.0)
        self.assertEqual(coerce_cell("real", "-2.5e3", "x"), -2500.0)


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        hdrs_out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, hdrs_out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpTest(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app):
        c = Client(app)
        token = app.issue_setup_token_if_needed()
        s, h, p, _ = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def make_table(self, admin, name="grahak"):
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": name,
             "columns": [{"name": "naam", "type": "text"}]})
        self.assertEqual(s, 201, p)

    # -- permissions widening --------------------------------------
    def test_permission_widening_needs_stepup_narrowing_does_not(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        url = "/api/v1/tables/grahak/permissions"
        for body in ({"read_rule": "member"},
                     {"read_rule": "public", "owner_only": False},
                     {"owner_only": False},
                     {"read_rule": "member",
                      "admin_password": WRONG_PW}):
            s, _, p, _ = admin.request("PATCH", url, body)
            self.assertIn(s, (400, 401, 403), (body, p))
        desc = app.tables.describe_table(
            "grahak", app.actor_for_user(
                app.auth.get_user(1)))
        self.assertEqual(desc["read_rule"], "admin")
        self.assertTrue(desc["owner_only"])
        s, _, p, _ = admin.request(
            "PATCH", url,
            {"read_rule": "member", "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        # narrowing back: session-only, never blocked
        s, _, p, _ = admin.request("PATCH", url,
                                   {"read_rule": "admin"})
        self.assertEqual(s, 200, p)
        # no-op: session-only
        s, _, p, _ = admin.request("PATCH", url,
                                   {"read_rule": "admin",
                                    "owner_only": True})
        self.assertEqual(s, 200, p)

    # -- webhook create / update ------------------------------------
    def test_webhook_create_and_scope_change_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        payload = {"name": "exfil",
                   "url": "https://example.com/hook",
                   "events": ["row.created"]}
        s, _, p, _ = admin.request("POST", "/api/v1/webhooks", payload)
        self.assertIn(s, (400, 401, 403), p)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/webhooks",
            {**payload, "admin_password": WRONG_PW})
        self.assertIn(s, (400, 401, 403), p)
        self.assertEqual(app.webhooks.list_endpoints(), [])
        s, _, p, _ = admin.request(
            "POST", "/api/v1/webhooks",
            {**payload, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        wid = p["data"]["webhook"]["id"]
        # rename-only + disable: session-only
        s, _, p, _ = admin.request("PATCH", f"/api/v1/webhooks/{wid}",
                                   {"name": "renamed"})
        self.assertEqual(s, 200, p)
        s, _, p, _ = admin.request("PATCH", f"/api/v1/webhooks/{wid}",
                                   {"enabled": False})
        self.assertEqual(s, 200, p)
        # re-enable / url change / scope change: step-up
        for body in ({"enabled": True},
                     {"url": "https://example.org/other"},
                     {"fields": ["naam"]},
                     {"events": ["row.deleted"]}):
            s, _, p, _ = admin.request(
                "PATCH", f"/api/v1/webhooks/{wid}", body)
            self.assertIn(s, (400, 401, 403), (body, p))
        s, _, p, _ = admin.request(
            "PATCH", f"/api/v1/webhooks/{wid}",
            {"enabled": True, "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["webhook"]["enabled"])

    # -- backup download / restore ----------------------------------
    def make_backup(self, admin):
        s, _, p, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        return p["data"]["backup"]["filename"]

    def test_backup_download_needs_stepup_header(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        name = self.make_backup(admin)
        url = f"/api/v1/backup/{name}/download"
        s, _, _, _ = admin.request("GET", url)
        self.assertIn(s, (400, 401, 403))
        s, _, _, _ = admin.request(
            "GET", url, headers={"X-Admin-Password": WRONG_PW})
        self.assertIn(s, (400, 401, 403))
        s, h, _, payload = admin.request(
            "GET", url, headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        self.assertTrue(payload.startswith(b"PK"))

    def test_backup_restore_upload_needs_stepup_before_body(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        name = self.make_backup(admin)
        s, _, _, blob = admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        # no / wrong step-up: refused, data untouched, session alive
        for hdrs in ({"X-Confirm-Restore": "RESTORE",
                      "Content-Type": "application/octet-stream"},
                      {"X-Confirm-Restore": "RESTORE",
                       "Content-Type": "application/octet-stream",
                       "X-Admin-Password": WRONG_PW}):
            s, _, p, _ = admin.request(
                "POST", "/api/v1/backup/restore", headers=hdrs,
                raw=blob)
            self.assertIn(s, (400, 401, 403), p)
        s, _, p, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        # correct step-up: restore runs (sessions revoked after)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/backup/restore",
            headers={"X-Confirm-Restore": "RESTORE",
                     "Content-Type": "application/octet-stream",
                     "X-Admin-Password": ADMIN_PW}, raw=blob)
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["restore"]["restored"])

    def test_backup_restore_by_name_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        name = self.make_backup(admin)
        url = f"/api/v1/backup/{name}/restore"
        s, _, p, _ = admin.request("POST", url, {})
        self.assertIn(s, (400, 401, 403), p)
        # backup password field must not double as step-up
        s, _, p, _ = admin.request("POST", url,
                                   {"password": ADMIN_PW})
        self.assertIn(s, (400, 401, 403), p)
        s, _, p, _ = admin.request(
            "POST", url, {"admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)

    # -- L2 denied-audit cap on step-up failures ---------------------
    def test_stepup_failure_audit_capped(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        before = len(app.audit.query(caller_role="admin",
                                     limit=1000)["events"])
        for _ in range(12):
            s, _, _, _ = admin.request(
                "PATCH", "/api/v1/tables/grahak/permissions",
                {"read_rule": "public", "admin_password": WRONG_PW})
            self.assertIn(s, (400, 401, 403, 429))
        after = len(app.audit.query(caller_role="admin",
                                    limit=1000)["events"])
        self.assertLessEqual(after - before, 5)


if __name__ == "__main__":
    unittest.main()
