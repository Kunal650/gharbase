"""Task 251 — Audit7 auth Mediums M1/M2.

M1 step-up is no longer route-local: user creation (any role),
cross-owner / admin-scoped / never-expiring API-key mint + rotate,
cross-owner key revoke, and admin deactivate/activate all need the
acting admin's own password, not just session + CSRF.
M2 unauthenticated denied-audit paths are capped per IP + action:
login/MFA rate-denied and reports/webhooks 401 junk cannot append
one hash-chained audit row per request.
Fake data, offline.
Run: python3 -m unittest tests.test_audit7_auth_task251 -v
"""
import http.client, json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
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
        headers = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, headers, json.loads(payload) if payload else None

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpTest(unittest.TestCase):
    def make_app(self, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        kw.setdefault("auth_config", TEST_AUTH)
        kw.setdefault("heartbeat_seconds", 0.3)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, **kw)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app, email="admin@example.com"):
        c = Client(app)
        token = app.issue_setup_token_if_needed()
        s, h, p = c.request("POST", "/api/v1/setup",
                            {"email": email, "password": ADMIN_PW,
                             "setup_token": token})
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def make_user(self, admin, email, role="user"):
        s, _, p = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": email, "password": NEW_PW, "role": role,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        return p["data"]["user"]

    def audit_count(self, app):
        return len(app.audit.query(caller_role="admin",
                                   limit=1000)["events"])

    # -- M1 ------------------------------------------------------------
    def test_m1_member_mint_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        for body in ({"email": "m@example.com", "password": NEW_PW},
                     {"email": "m@example.com", "password": NEW_PW,
                      "admin_password": "wrong-password-123"},
                     # new user's own password must not double as
                     # step-up even if it equals... it does not here,
                     # and admin_password absent means refused
                     {"email": "m@example.com", "password": ADMIN_PW}):
            s, _, p = admin.request("POST", "/api/v1/auth/users", body)
            self.assertIn(s, (400, 401, 403), p)
        self.assertEqual(len(app.auth.list_users()), 1)
        user = self.make_user(admin, "m@example.com")
        self.assertEqual(user["role"], "user")

    def test_m1_cross_owner_admin_key_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        admin2 = self.make_user(admin, "a2@example.com", role="admin")
        payload = {"name": "planted", "scopes": ["admin:*"],
                   "owner_id": admin2["id"], "ttl_seconds": None,
                   "rate_limit_per_minute": 10000}
        s, _, p = admin.request("POST", "/api/v1/api-keys", payload)
        self.assertIn(s, (400, 401, 403), p)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {**payload, "admin_password": "wrong-password-123"})
        self.assertIn(s, (400, 401, 403), p)
        self.assertEqual(app.api_keys.list_keys(
            __import__("gharbase.api_keys", fromlist=["Actor"]).Actor(
                user_id="1", is_admin=True)), [])
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {**payload, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        self.assertIsNone(p["data"]["api_key"]["expires_at"])

    def test_m1_own_admin_or_never_key_needs_stepup_normal_key_ok(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "normal", "scopes": ["read:*"],
             "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        for payload in ({"name": "adm", "scopes": ["admin:*"],
                         "ttl_seconds": 86400},
                        {"name": "never", "scopes": ["read:*"],
                         "ttl_seconds": None}):
            s, _, p = admin.request("POST", "/api/v1/api-keys", payload)
            self.assertIn(s, (400, 401, 403), p)
            s, _, p = admin.request(
                "POST", "/api/v1/api-keys",
                {**payload, "admin_password": ADMIN_PW})
            self.assertEqual(s, 201, p)

    def test_m1_admin_deactivate_activate_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        admin2 = self.make_user(admin, "a2@example.com", role="admin")
        member = self.make_user(admin, "m@example.com")
        # Audit9 L6: member deactivate/activate need step-up too
        # (was session-only when this test was written).
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate", {})
        self.assertIn(s, (400, 401, 403), p)
        self.assertTrue(app.auth.get_user(member["id"])["is_active"])
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{member['id']}/activate", {})
        self.assertIn(s, (400, 401, 403), p)
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{member['id']}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        # other admin: step-up required both ways
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{admin2['id']}/deactivate", {})
        self.assertIn(s, (400, 401, 403), p)
        self.assertTrue(app.auth.get_user(admin2["id"])["is_active"])
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{admin2['id']}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{admin2['id']}/activate", {})
        self.assertIn(s, (400, 401, 403), p)
        s, _, p = admin.request(
            "POST", f"/api/v1/auth/users/{admin2['id']}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)

    def test_m1_cross_owner_rotate_revoke_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        admin2 = self.make_user(admin, "a2@example.com", role="admin")
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "theirs", "scopes": ["read:*"],
             "owner_id": admin2["id"], "ttl_seconds": 86400,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate", {})
        self.assertIn(s, (400, 401, 403), p)
        s, _, p = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}")
        self.assertIn(s, (400, 401, 403), p)
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        new_id = p["data"]["api_key"]["id"]
        s, _, p = admin.request(
            "DELETE", f"/api/v1/api-keys/{new_id}",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        # own normal key rotate/revoke stay session-only
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "mine", "scopes": ["read:*"],
             "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        own_id = p["data"]["api_key"]["id"]
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{own_id}/rotate", {})
        self.assertEqual(s, 201, p)
        s, _, p = admin.request(
            "DELETE", f"/api/v1/api-keys/{p['data']['api_key']['id']}")
        self.assertEqual(s, 200, p)

    # -- M2 ------------------------------------------------------------
    def test_m2_reports_webhooks_unauth_audit_capped(self):
        app = self.make_app()
        self.setup_admin(app)
        anon = Client(app)
        before = self.audit_count(app)
        codes = [anon.request("GET", "/api/v1/reports")[0]
                 for _ in range(30)]
        self.assertTrue(all(c in (401, 429) for c in codes), codes)
        after_reports = self.audit_count(app)
        # capped at denied_audit 5/10min for report.access, not +30
        self.assertLessEqual(after_reports - before, 5)
        codes = [anon.request("GET", "/api/v1/webhooks")[0]
                 for _ in range(30)]
        self.assertTrue(all(c in (401, 429) for c in codes), codes)
        self.assertLessEqual(self.audit_count(app) - after_reports, 5)

    def test_m2_login_rate_denied_audit_capped(self):
        app = self.make_app()
        self.setup_admin(app)
        anon = Client(app)
        before = self.audit_count(app)
        codes = []
        for _ in range(40):
            s, _, _ = anon.request(
                "POST", "/api/v1/auth/login",
                {"email": "admin@example.com",
                 "password": "wrong-password-123"})
            codes.append(s)
        self.assertIn(429, codes)
        growth = self.audit_count(app) - before
        # failures up to the login bucket (10) + capped denied (<=5),
        # never one row per junk request (+40 before the fix)
        self.assertLessEqual(growth, 15)
        self.assertLess(growth, 40)

    def test_m2_mfa_rate_denied_audit_capped(self):
        app = self.make_app()
        self.setup_admin(app)
        anon = Client(app)
        before = self.audit_count(app)
        codes = []
        for _ in range(40):
            s, _, _ = anon.request(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": "junk", "code": "000000"})
            codes.append(s)
        self.assertIn(429, codes)
        growth = self.audit_count(app) - before
        self.assertLessEqual(growth, 15)
        self.assertLess(growth, 40)


if __name__ == "__main__":
    unittest.main()
