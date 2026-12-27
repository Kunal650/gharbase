"""Task 299 — Audit9 auth Mediums M1-M3.

M1: API-key step-up judged raw scope spelling, so "admin" /
"ADMIN:*" / padded canonicalised to admin:* without step-up, and
an uncapped finite admin TTL was effectively immortal. Now the
canonical scopes are judged and TTL past 365 days (create and
rotate) needs step-up like never-expiring.

M2: step-up password guessing had no per-account lockout; route
buckets differed per surface. Every in-session password proof now
shares one per-account failure budget (login threshold/window/
backoff, in-flight reserved).

M3: backup-schedule disable + retention prune needed no step-up,
including via backup.scheduled job enqueue. Destructive shape
now needs step-up; enabling/raising stays session-only.
Fake data, offline.
Run: python3 -m unittest tests.test_audit9_auth_task299 -v
"""
import http.client, json, sys, tempfile, threading, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           RateLimited)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
WRONG_PW = "wrong-password-123"
DAY = 86400


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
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
        hdrs_out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, hdrs_out, parsed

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
        s, h, p = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    # -- M1 ------------------------------------------------------------
    def test_admin_scope_spellings_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        for scopes in (["admin"], ["ADMIN:*"], [" admin "],
                       ["Admin:grahak"], ["read", "ADMIN"]):
            s, _, p = admin.request(
                "POST", "/api/v1/api-keys",
                {"name": "k", "scopes": scopes, "ttl_seconds": 30 * DAY})
            self.assertEqual(s, 401, (scopes, p))
            s, _, p = admin.request(
                "POST", "/api/v1/api-keys",
                {"name": "k", "scopes": scopes, "ttl_seconds": 30 * DAY,
                 "admin_password": WRONG_PW})
            self.assertEqual(s, 401, (scopes, p))
        # nothing minted by the refused attempts
        s, _, p = admin.request("GET", "/api/v1/api-keys")
        self.assertEqual(p["data"]["api_keys"], [], p)
        # with step-up the same spelling mints, canonicalised
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["admin"], "ttl_seconds": 30 * DAY,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        self.assertEqual(p["data"]["api_key"]["scopes"], ["admin:*"])
        # own finite read/write stays session-only
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "r", "scopes": ["read"], "ttl_seconds": 30 * DAY})
        self.assertEqual(s, 201, p)

    def test_long_finite_ttl_needs_stepup_create_and_rotate(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "long", "scopes": ["read"],
             "ttl_seconds": 400 * DAY})
        self.assertEqual(s, 401, p)
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "long", "scopes": ["read"],
             "ttl_seconds": 400 * DAY, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        # rotating the long-lived key needs step-up too
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate", {})
        self.assertEqual(s, 401, p)
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        # exactly at the cap stays session-only
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "cap", "scopes": ["read"],
             "ttl_seconds": 365 * DAY})
        self.assertEqual(s, 201, p)

    # -- M2 ------------------------------------------------------------
    def test_stepup_lockout_after_login_budget(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        payload = {"name": "k", "scopes": ["admin"],
                   "ttl_seconds": 30 * DAY}
        for _ in range(10):
            s, _, p = admin.request(
                "POST", "/api/v1/api-keys",
                {**payload, "admin_password": WRONG_PW})
            self.assertEqual(s, 401, p)
        # locked: even the right password is refused 429 now
        s, h, p = admin.request(
            "POST", "/api/v1/api-keys",
            {**payload, "admin_password": ADMIN_PW})
        self.assertEqual(s, 429, p)
        self.assertIn("retry-after", h)
        s, _, p = admin.request("GET", "/api/v1/api-keys")
        self.assertEqual(p["data"]["api_keys"], [], p)

    def test_stepup_success_clears_budget(self):
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True,
                         max_failed_attempts=3)
        auth = AuthService(":memory:", cfg)
        self.addCleanup(auth.close)
        user = auth.create_user("a@example.com", ADMIN_PW, "admin")
        uid = user["id"]
        for _round in range(3):
            for _ in range(2):  # below threshold each round
                with self.assertRaises(InvalidCredentials):
                    auth.verify_user_password(uid, WRONG_PW)
            auth.verify_user_password(uid, ADMIN_PW)  # clears

    def test_stepup_parallel_guesses_cannot_burst(self):
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True,
                         max_failed_attempts=3)
        auth = AuthService(":memory:", cfg)
        self.addCleanup(auth.close)
        user = auth.create_user("a@example.com", ADMIN_PW, "admin")
        uid = user["id"]
        results = []
        barrier = threading.Barrier(10)

        def guess():
            barrier.wait()
            try:
                auth.verify_user_password(uid, WRONG_PW)
                results.append("ok")
            except InvalidCredentials:
                results.append("invalid")
            except RateLimited:
                results.append("limited")

        threads = [threading.Thread(target=guess) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # at most the threshold of guesses ever reached scrypt
        self.assertLessEqual(results.count("invalid"), 3, results)
        self.assertEqual(results.count("ok"), 0, results)
        with self.assertRaises(RateLimited):
            auth.verify_user_password(uid, ADMIN_PW)

    # -- M3 ------------------------------------------------------------
    def test_schedule_disable_and_prune_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        base = {"enabled": True, "cadence": "daily",
                "daily_at": "02:30", "weekday": 0, "retention": 7}
        # enabling stays session-only
        s, _, p = admin.request("POST", "/api/v1/backup/schedule", base)
        self.assertEqual(s, 200, p)
        # raising retention stays session-only
        s, _, p = admin.request(
            "POST", "/api/v1/backup/schedule",
            {**base, "retention": 14})
        self.assertEqual(s, 200, p)
        # disable without / wrong password: refused, still enabled
        for body in ({**base, "retention": 14, "enabled": False},
                     {**base, "retention": 14, "enabled": False,
                      "admin_password": WRONG_PW}):
            s, _, p = admin.request("POST", "/api/v1/backup/schedule",
                                    body)
            self.assertEqual(s, 401, p)
        s, _, p = admin.request("GET", "/api/v1/backup/schedule")
        self.assertTrue(p["data"]["schedule"]["enabled"], p)
        # lowering retention (prune) needs step-up
        s, _, p = admin.request(
            "POST", "/api/v1/backup/schedule",
            {**base, "retention": 1})
        self.assertEqual(s, 401, p)
        s, _, p = admin.request("GET", "/api/v1/backup/schedule")
        self.assertEqual(p["data"]["schedule"]["retention"], 14, p)
        # with step-up both work
        s, _, p = admin.request(
            "POST", "/api/v1/backup/schedule",
            {**base, "retention": 1, "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        s, _, p = admin.request(
            "POST", "/api/v1/backup/schedule",
            {**base, "retention": 1, "enabled": False,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertFalse(p["data"]["schedule"]["enabled"], p)

    def test_schedule_job_enqueue_prune_bypass_needs_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily",
             "daily_at": "02:30", "weekday": 0, "retention": 7})
        self.assertEqual(s, 200, p)
        # lowered retention via job enqueue: refused without step-up
        s, _, p = admin.request(
            "POST", "/api/v1/jobs/backup.scheduled",
            {"retention": 1})
        self.assertEqual(s, 401, p)
        # with step-up it enqueues, password not in payload
        s, _, p = admin.request(
            "POST", "/api/v1/jobs/backup.scheduled",
            {"retention": 1, "admin_password": ADMIN_PW})
        self.assertEqual(s, 202, p)
        snap = app.jobs.get(p["data"]["job_id"], include_payload=True)
        self.assertNotIn("admin_password", snap["payload"])
        # same-retention enqueue stays session-only
        s, _, p = admin.request(
            "POST", "/api/v1/jobs/backup.scheduled",
            {"retention": 7})
        self.assertEqual(s, 202, p)


if __name__ == "__main__":
    unittest.main()
