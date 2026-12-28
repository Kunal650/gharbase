"""Task 381 — Audit12 auth Mediums M1-M3.

M1 API-key rate ceiling: >600/min mint/rotate needs step-up, and an
owner's keys share one aggregate window (highest live rate), so key
count cannot multiply throughput.
M2 MFA second step: junk challenges spend a separate per-IP probing
bucket; a live challenge spends the per-user budget, so a NAT-mate
cannot lock a victim out of MFA completion.
M3 Authenticated admin-gate / CSRF refusals are rated per user and
leave capped denied-audit rows (were unrated + unaudited).
Fake data, offline.
Run: python3 -m unittest tests.test_audit12_auth_task381 -v
"""
import http.client
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor, ApiKeyService, RateLimited  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in (
                "POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, out, json.loads(payload) if payload else None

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
        s, h, p = c.request(
            "POST", "/api/v1/setup",
            {"email": email, "password": ADMIN_PW,
             "setup_token": app.issue_setup_token_if_needed()},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def make_member(self, app, admin, email="m@example.com"):
        s, _, p = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": email, "password": NEW_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        member = Client(app)
        s, h, p = member.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": NEW_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        member.adopt(h, p)
        return member

    # -- M1 ------------------------------------------------------------
    def test_m1_high_rate_mint_and_rotate_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        payload = {"name": "fast", "scopes": ["write:*"],
                   "ttl_seconds": 365 * 86400,
                   "rate_limit_per_minute": 10000}
        # Stolen-session shape: no password, then wrong password.
        for body in (payload,
                     {**payload, "admin_password": "wrong-password-123"}):
            s, _, p = admin.request("POST", "/api/v1/api-keys", body)
            self.assertEqual(s, 401, p)
        self.assertEqual(app.api_keys.list_keys(
            Actor(user_id="1", is_admin=True)), [])
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {**payload, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        self.assertEqual(p["data"]["api_key"]["rate_limit_per_minute"],
                         10000)
        key_id = p["data"]["api_key"]["id"]
        # Rotate preserves the high rate: same step-up.
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate", {})
        self.assertEqual(s, 401, p)
        s, _, p = admin.request(
            "POST", f"/api/v1/api-keys/{key_id}/rotate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        self.assertEqual(p["data"]["api_key"]["rate_limit_per_minute"],
                         10000)
        # Ordinary own key at the member ceiling stays session-only.
        s, _, p = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "normal", "scopes": ["read:*"],
             "ttl_seconds": 86400, "rate_limit_per_minute": 600})
        self.assertEqual(s, 201, p)

    def test_m1_owner_aggregate_window_caps_key_multiplication(self):
        clock = [1_700_000_000.0]
        svc = ApiKeyService(":memory:", now_fn=lambda: clock[0])
        self.addCleanup(svc.close)
        member = Actor("2")
        keys = [svc.create_key(member, f"k{i}", ("read",),
                               rate_limit_per_minute=2)
                for i in range(3)]
        # Aggregate ceiling = highest live rate (2/min), not 3 x 2.
        svc.verify(keys[0].raw_key)
        svc.verify(keys[1].raw_key)
        with self.assertRaises(RateLimited):
            svc.verify(keys[2].raw_key)
        # A different owner is unaffected; window expiry frees it.
        other = svc.create_key(Actor("3"), "other", ("read",),
                               rate_limit_per_minute=2)
        svc.verify(other.raw_key)
        clock[0] += 61
        svc.verify(keys[2].raw_key)

    # -- M2 ------------------------------------------------------------
    def test_m2_junk_challenges_cannot_burn_victim_mfa(self):
        from gharbase.totp import decode_secret_b32, totp_at
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request("POST", "/api/v1/auth/mfa/enrol",
                                {"password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        secret = p["data"]["secret"]
        code = totp_at(decode_secret_b32(secret), time.time())
        s, _, p = admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": code, "password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        recovery = p["data"]["recovery_codes"][0]

        anon = Client(app)
        # NAT-mate junk: 15 unauthenticated bogus challenges (past the
        # old shared 10/10min IP bucket) -- all plain 401s.
        for _ in range(15):
            s, _, p = anon.request(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": "junk-challenge-token",
                 "code": "000000"},
                use_cookie=False, use_csrf=False)
            self.assertEqual(s, 401, p)
        # Victim: correct password -> live challenge -> recovery code
        # completes from the same IP (no 429).
        s, _, p = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": ADMIN_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["mfa_required"])
        challenge = p["data"]["challenge_token"]
        s, h, p = anon.request(
            "POST", "/api/v1/auth/login/mfa",
            {"challenge_token": challenge, "code": recovery},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        anon.adopt(h, p)
        s, _, _ = anon.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)

    # -- M3 ------------------------------------------------------------
    def test_m3_admin_gate_probing_rated_and_audited(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member = self.make_member(app, admin)
        statuses = [member.request("GET", "/api/v1/auth/users")[0]
                    for _ in range(31)]
        self.assertEqual(statuses[:30], [403] * 30)
        self.assertEqual(statuses[30], 429)
        events = [e for e in app.audit.query(
            caller_role="admin", limit=1000)["events"]
            if e["action"] == "auth.forbidden"]
        self.assertGreaterEqual(len(events), 1)
        self.assertLessEqual(len(events), 5)  # denied-audit cap
        self.assertTrue(all(e["result"] == "denied" for e in events))
        # Session itself is not revoked by probing.
        s, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)

    def test_m3_csrf_probing_rated_and_audited(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        statuses = []
        for _ in range(31):
            s, _, _ = admin.request(
                "POST", "/api/v1/auth/logout", {},
                headers={"X-CSRF-Token": "wrong-token"})
            statuses.append(s)
        self.assertEqual(statuses[:30], [403] * 30)
        self.assertEqual(statuses[30], 429)
        events = [e for e in app.audit.query(
            caller_role="admin", limit=1000)["events"]
            if e["action"] == "auth.csrf"]
        self.assertGreaterEqual(len(events), 1)
        self.assertLessEqual(len(events), 5)
        # Wrong-CSRF spam never logged the admin out.
        s, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)

    def test_m3_origin_refusal_audited(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p = admin.request(
            "POST", "/api/v1/auth/logout", {},
            headers={"Origin": "https://evil.example.com"})
        self.assertEqual(s, 403, p)
        events = [e for e in app.audit.query(
            caller_role="admin", limit=1000)["events"]
            if e["action"] == "auth.csrf"]
        self.assertEqual(len(events), 1)
        s, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)


if __name__ == "__main__":
    unittest.main()
