"""Task 227 — Audit6 auth Mediums M1/M2/M3.

M1 admin creation needs acting-admin password step-up + rate bucket.
M2 junk setup POSTs rated on own bucket; post-setup junk not audited.
M3 two ApiKeyService instances rotating one key mint exactly one.
Fake data, offline. Run: python3 -m unittest tests.test_audit6_auth_task227 -v
"""
import http.client, json, sys, tempfile, threading, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gharbase.api_keys import Actor, ApiKeyService, KeyNotLive
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.rate_limit import Rule

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"

class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None
    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port, timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode(); hdrs["Content-Type"] = "application/json"
        if self.cookie: hdrs["Cookie"] = self.cookie
        if self.csrf and method == "POST": hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse(); payload = r.read()
        headers = {k.lower(): v for k, v in r.getheaders()}; conn.close()
        return r.status, headers, json.loads(payload) if payload else None
    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]

class HttpTest(unittest.TestCase):
    def make_app(self, **kw):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        kw.setdefault("auth_config", TEST_AUTH); kw.setdefault("heartbeat_seconds", 0.3)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0, **kw)
        app.start(); self.addCleanup(lambda: (app.stop(), app.close()))
        return app
    def setup_admin(self, app):
        c = Client(app); token = app.issue_setup_token_if_needed()
        s, h, p = c.request("POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW, "setup_token": token})
        self.assertEqual(s, 201, p); c.adopt(h, p); return c

    def test_m1_admin_create_needs_stepup(self):
        app = self.make_app(); admin = self.setup_admin(app)
        for body in ({"email": "a2@example.com", "password": NEW_PW, "role": "admin"},
                     {"email": "a2@example.com", "password": NEW_PW, "role": "admin",
                      "admin_password": "wrong-password-123"}):
            s, _, p = admin.request("POST", "/api/v1/auth/users", body)
            self.assertIn(s, (400, 401, 403), p)
        self.assertEqual(len(app.auth.list_users()), 1)
        s, _, p = admin.request("POST", "/api/v1/auth/users",
            {"email": "a2@example.com", "password": NEW_PW, "role": "admin",
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        # Audit7 M1: member creation also needs step-up now
        s, _, p = admin.request("POST", "/api/v1/auth/users",
            {"email": "m@example.com", "password": NEW_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)

    def test_m1_user_create_rate_limited(self):
        app = self.make_app(rate_rules={"credential_change": Rule(limit=2, window_seconds=600)})
        admin = self.setup_admin(app)
        codes = [admin.request("POST", "/api/v1/auth/users",
                 {"email": f"m{i}@example.com", "password": NEW_PW,
                  "admin_password": ADMIN_PW})[0] for i in range(3)]
        self.assertEqual(codes, [201, 201, 429])

    def test_m2_setup_junk_rated_and_not_audited_post_setup(self):
        app = self.make_app(rate_rules={"setup_junk": Rule(limit=3, window_seconds=600)})
        admin = self.setup_admin(app)
        before = app.audit.query(caller_role="admin", limit=100)["events"]
        codes = []
        for _ in range(5):
            c = Client(app)
            codes.append(c.request("POST", "/api/v1/setup",
                {"email": "junk@example.com", "password": NEW_PW,
                 "setup_token": "junk"})[0])
        self.assertIn(429, codes)
        after = app.audit.query(caller_role="admin", limit=100)["events"]
        self.assertEqual(len(after), len(before))

class RotateRaceTest(unittest.TestCase):
    def test_m3_two_instances_one_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "keys.db")
            a, b = ApiKeyService(db), ApiKeyService(db)
            self.addCleanup(a.close); self.addCleanup(b.close)
            actor = Actor("1", is_admin=True)
            key = a.create_key(actor, "k", ["read"])
            results, errors = [], []
            barrier = threading.Barrier(2)
            def rotate(svc):
                barrier.wait()
                try: results.append(svc.rotate_key(actor, key.info.id))
                except Exception as e: errors.append(e)
            ts = [threading.Thread(target=rotate, args=(s,)) for s in (a, b)]
            [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(len(results), 1, errors)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], KeyNotLive)
            live = [k for k in a.list_keys(actor) if k.revoked_at is None]
            self.assertEqual(len(live), 1)
            self.assertEqual(live[0].id, results[0].info.id)

if __name__ == "__main__":
    unittest.main()
