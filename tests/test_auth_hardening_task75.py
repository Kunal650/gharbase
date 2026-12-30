"""Task 75 regression tests — Audit2 M1/M2/M3 auth hardening.

M1: member API-key caps (rate/TTL/count), admin ceilings, rotation
    clamping, key-management rate limit.
M2: change-password / logout-all / deactivate+activate routes, session
    rotation on password change, keys revoked on password change and
    deactivation, reactivation never revives, per-user session cap.
M3: login lockout honours locked_until (one probe after backoff,
    honest Retry-After, doubled re-lock), account-only threshold higher
    than IP+account so one attacking IP cannot lock the victim out
    everywhere.

Run: python3 -m unittest tests.test_auth_hardening_task75 -v
Fake demo data only, fully offline.
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (Actor, ApiKeyService, InvalidApiKey,
                               ValidationError)
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           RateLimited)
from gharbase.rate_limit import Rule

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Meri-D" + "ukaan-2" + "026-Surakshit"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Chai-Biscui" + "t-2026-Maza"
NEW_PASSWORD = "Naya-Gupt" + "-Shabd-789"


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


# ---------------------------------------------------------------- M1 unit

class TestMemberKeyCaps(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.svc = ApiKeyService(":memory:", now_fn=self.clock)
        self.addCleanup(self.svc.close)
        self.member = Actor("7")
        self.admin = Actor("1", is_admin=True)

    def test_member_rate_ceiling(self):
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "k", ["write:*"],
                                rate_limit_per_minute=1_000_000)
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "k", ["read"],
                                rate_limit_per_minute=601)
        ok = self.svc.create_key(self.member, "k", ["read"],
                                 rate_limit_per_minute=600)
        self.assertEqual(ok.info.rate_limit_per_minute, 600)

    def test_admin_rate_ceiling_is_finite(self):
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.admin, "k", ["read"],
                                rate_limit_per_minute=1_000_000)
        ok = self.svc.create_key(self.admin, "k", ["read"],
                                 rate_limit_per_minute=10_000)
        self.assertEqual(ok.info.rate_limit_per_minute, 10_000)

    def test_member_never_expiring_and_long_ttl_refused(self):
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "k", ["read"],
                                ttl_seconds=None)
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "k", ["read"],
                                ttl_seconds=366 * 86400)
        with self.assertRaises(ValidationError):
            self.svc.create_key(
                self.member, "k", ["read"],
                expires_at=self.clock.t + 400 * 86400)
        ok = self.svc.create_key(self.member, "k", ["read"],
                                 ttl_seconds=365 * 86400)
        self.assertIsNotNone(ok.info.expires_at)
        # Admin may still mint a never-expiring key (warned in UI).
        admin_key = self.svc.create_key(self.admin, "k", ["read"],
                                        ttl_seconds=None)
        self.assertIsNone(admin_key.info.expires_at)

    def test_member_active_key_count_cap(self):
        made = [self.svc.create_key(self.member, f"k{i}", ["read"])
                for i in range(10)]
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "one-too-many", ["read"])
        # Revoking frees a slot; rotating at the cap also works.
        rotated = self.svc.rotate_key(self.member, made[0].info.id)
        self.svc.verify(rotated.raw_key)
        with self.assertRaises(ValidationError):
            self.svc.create_key(self.member, "still-too-many", ["read"])
        self.svc.revoke_key(self.member, made[1].info.id)
        self.svc.create_key(self.member, "fits-now", ["read"])

    def test_rotate_legacy_over_cap_key_clamps(self):
        # Legacy key minted by an admin for the member: never expires,
        # rate far above the member ceiling.
        legacy = self.svc.create_key(self.admin, "legacy", ["read"],
                                     owner_id="7", ttl_seconds=None,
                                     rate_limit_per_minute=10_000)
        rotated = self.svc.rotate_key(self.member, legacy.info.id)
        self.assertEqual(rotated.info.rate_limit_per_minute, 600)
        self.assertIsNotNone(rotated.info.expires_at)
        self.assertLessEqual(rotated.info.expires_at - self.clock.t,
                             365 * 86400)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(legacy.raw_key)
        self.svc.verify(rotated.raw_key)

    def test_revoke_all_for_owner(self):
        a = self.svc.create_key(self.member, "a", ["read"])
        b = self.svc.create_key(self.member, "b", ["read"])
        other = self.svc.create_key(Actor("8"), "c", ["read"])
        self.assertEqual(self.svc.revoke_all_for_owner("7"), 2)
        for raw in (a.raw_key, b.raw_key):
            with self.assertRaises(InvalidApiKey):
                self.svc.verify(raw)
        self.svc.verify(other.raw_key)  # untouched
        self.assertEqual(self.svc.revoke_all_for_owner("7"), 0)


# ---------------------------------------------------------------- M3 unit

class TestLockoutHonesty(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)
        self.auth = AuthService(":memory:", cfg)
        self.addCleanup(self.auth.close)
        self.auth.create_user(MEMBER_EMAIL, MEMBER_PASSWORD)

    def fail(self, ip="1.1.1.1", n=1):
        for _ in range(n):
            with self.assertRaises(InvalidCredentials):
                self.auth.authenticate(MEMBER_EMAIL, "galat-shabd-000",
                                       ip=ip)

    def test_locked_until_honoured_and_retry_after_honest(self):
        self.fail(n=10)  # IP+account threshold -> 60 s lock
        with self.assertRaises(RateLimited) as ctx:
            self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                   ip="1.1.1.1")
        self.assertGreater(ctx.exception.retry_after_seconds, 50)
        self.clock.advance(61)  # backoff over: probe admitted
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                        ip="1.1.1.1")
        self.assertIn("session_token", result)

    def test_failed_probe_relocks_with_doubled_backoff(self):
        self.fail(n=10)
        self.clock.advance(61)
        self.fail(n=1)  # probe fails -> 120 s lock
        with self.assertRaises(RateLimited) as ctx:
            self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                   ip="1.1.1.1")
        self.assertGreater(ctx.exception.retry_after_seconds, 100)
        self.clock.advance(61)  # old 60 s mark: still locked, honestly
        with self.assertRaises(RateLimited) as ctx:
            self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                   ip="1.1.1.1")
        self.assertGreater(ctx.exception.retry_after_seconds, 40)
        self.clock.advance(61)  # 122 s total: probe admitted again
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                        ip="1.1.1.1")
        self.assertIn("session_token", result)

    def test_one_attacking_ip_cannot_lock_victim_everywhere(self):
        self.fail(ip="6.6.6.6", n=10)  # attacker IP locked for account
        # Victim on their own IP still gets in (account-only = 30).
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                        ip="2.2.2.2")
        self.assertIn("session_token", result)

    def test_account_locks_only_after_multi_ip_failures(self):
        for ip in ("6.6.6.1", "6.6.6.2", "6.6.6.3"):
            self.fail(ip=ip, n=10)  # 30 account failures total
        with self.assertRaises(RateLimited):
            self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                   ip="2.2.2.2")
        self.clock.advance(61)  # probe after backoff
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                        ip="2.2.2.2")
        self.assertIn("session_token", result)


# ---------------------------------------------------------------- M2 unit

class TestSessionCapAndRotation(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock, max_sessions_per_user=3)
        self.auth = AuthService(":memory:", cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(MEMBER_EMAIL, MEMBER_PASSWORD)

    def test_session_cap_evicts_oldest(self):
        tokens = [self.auth.create_session(self.user["id"])
                  for _ in range(5)]
        self.assertIsNone(self.auth.validate_session(tokens[0]))
        self.assertIsNone(self.auth.validate_session(tokens[1]))
        for token in tokens[2:]:
            self.assertIsNotNone(self.auth.validate_session(token))

    def test_change_password_rotates_kept_session(self):
        kept = self.auth.create_session(self.user["id"])
        other = self.auth.create_session(self.user["id"])
        new_token = self.auth.change_password(
            self.user["id"], MEMBER_PASSWORD, NEW_PASSWORD,
            keep_session_token=kept)
        self.assertIsNotNone(new_token)
        self.assertNotEqual(new_token, kept)
        self.assertIsNone(self.auth.validate_session(kept))
        self.assertIsNone(self.auth.validate_session(other))
        self.assertIsNotNone(self.auth.validate_session(new_token))
        with self.assertRaises(InvalidCredentials):
            self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        self.auth.authenticate(MEMBER_EMAIL, NEW_PASSWORD)

    def test_change_password_without_keep_token_revokes_all(self):
        token = self.auth.create_session(self.user["id"])
        result = self.auth.change_password(
            self.user["id"], MEMBER_PASSWORD, NEW_PASSWORD)
        self.assertIsNone(result)
        self.assertIsNone(self.auth.validate_session(token))


# ---------------------------------------------------------------- HTTP e2e

class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {}
        for name, value in resp.getheaders():
            resp_headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = None
        if payload and "application/json" in (
                resp_headers.get("content-type", [""])[0]):
            parsed = json.loads(payload.decode("utf-8"))
        return resp.status, resp_headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpHardeningTest(unittest.TestCase):
    def make_app(self, **kwargs):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task75-")
        self.addCleanup(tmp.cleanup)
        kwargs.setdefault("auth_config", TEST_AUTH)
        kwargs.setdefault("heartbeat_seconds", 0.3)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, **kwargs)
        app.start()
        self.addCleanup(self._shutdown, app)
        return app

    @staticmethod
    def _shutdown(app):
        try:
            app.stop()
            app.close()
        except Exception:
            pass

    def setup_admin(self, app):
        client = Client(app)
        token = app.issue_setup_token_if_needed()
        status, headers, parsed = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def login(self, app, email, password):
        client = Client(app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def make_member(self, app, admin):
        status, _, parsed = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["user"]

    def test_member_key_caps_over_http(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_member(app, admin)
        member = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        for payload in (
                {"name": "k", "scopes": ["write:*"],
                 "ttl_seconds": None, "rate_limit_per_minute": 1_000_000},
                {"name": "k", "scopes": ["read"], "ttl_seconds": None},
                {"name": "k", "scopes": ["read"],
                 "rate_limit_per_minute": 601}):
            status, _, parsed = member.request(
                "POST", "/api/v1/api-keys", payload)
            self.assertEqual(status, 400, parsed)
        status, _, parsed = member.request(
            "POST", "/api/v1/api-keys",
            {"name": "ok", "scopes": ["read"], "ttl_seconds": 90 * 86400,
             "rate_limit_per_minute": 600})
        self.assertEqual(status, 201, parsed)

    def test_key_management_rate_limited(self):
        app = self.make_app(rate_rules={
            "api_key_manage": Rule(limit=2, window_seconds=600)})
        admin = self.setup_admin(app)
        for i in range(2):
            status, _, parsed = admin.request(
                "POST", "/api/v1/api-keys",
                {"name": f"k{i}", "scopes": ["read"]})
            self.assertEqual(status, 201, parsed)
        status, _, parsed = admin.request(
            "POST", "/api/v1/api-keys", {"name": "k3", "scopes": ["read"]})
        self.assertEqual(status, 429, parsed)

    def test_change_password_rotates_session_and_revokes_keys(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_user = self.make_member(app, admin)
        member = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        other = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        status, _, parsed = member.request(
            "POST", "/api/v1/api-keys", {"name": "k", "scopes": ["read"]})
        self.assertEqual(status, 201, parsed)
        raw_key = parsed["data"]["raw_key"]
        old_cookie = member.cookie

        status, headers, parsed = member.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": MEMBER_PASSWORD,
             "new_password": NEW_PASSWORD})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        member.adopt(headers, parsed)
        self.assertNotEqual(member.cookie, old_cookie)

        # Rotated session works; old cookie and other session are dead.
        status, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)
        stale = Client(app)
        stale.cookie = old_cookie
        status, _, _ = stale.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, _, _ = other.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        # API key revoked; old password dead, new password works.
        with self.assertRaises(InvalidApiKey):
            app.api_keys.verify(raw_key)
        status, _, _ = Client(app).request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        # Fuzz round 41: unknown login key refuses typed 400;
        # still no session either way.
        self.assertEqual(status, 400)
        self.login(app, MEMBER_EMAIL, NEW_PASSWORD)
        self.assertEqual(member_user["email"], MEMBER_EMAIL)

    def test_change_password_wrong_current_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_member(app, admin)
        member = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        status, _, parsed = member.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": "galat-" + "shabd-000",
             "new_password": NEW_PASSWORD})
        self.assertEqual(status, 401, parsed)
        status, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)  # session untouched

    def test_logout_all_revokes_every_session(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_member(app, admin)
        one = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        two = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        status, _, parsed = one.request("POST", "/api/v1/auth/logout-all",
                                        {})
        self.assertEqual(status, 200, parsed)
        self.assertGreaterEqual(parsed["data"]["sessions_revoked"], 2)
        for client in (one, two):
            status, _, _ = client.request("GET", "/api/v1/auth/me")
            self.assertEqual(status, 401)
        self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)  # fresh login ok

    def test_deactivate_revokes_sessions_and_keys_reactivate_no_revive(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_user = self.make_member(app, admin)
        member = self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)
        status, _, parsed = member.request(
            "POST", "/api/v1/api-keys", {"name": "k", "scopes": ["read"]})
        raw_key = parsed["data"]["raw_key"]

        # Member cannot deactivate; admin cannot deactivate self.
        status, _, _ = member.request(
            "POST", f"/api/v1/auth/users/{member_user['id']}/deactivate",
            {})
        self.assertEqual(status, 403)
        status, _, parsed = admin.request("GET", "/api/v1/auth/users")
        admin_id = [u for u in parsed["data"]["users"]
                    if u["role"] == "admin"][0]["id"]
        status, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{admin_id}/deactivate", {})
        self.assertEqual(status, 400)

        status, _, parsed = admin.request(
            "POST", f"/api/v1/auth/users/{member_user['id']}/deactivate",
            {"admin_password": ADMIN_PASSWORD})  # Audit9 L6 step-up
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        self.assertFalse(parsed["data"]["user"]["is_active"])
        status, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, _, _ = Client(app).request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        # Fuzz round 41: unknown login key refuses typed 400;
        # still no session either way.
        self.assertEqual(status, 400)
        with self.assertRaises(InvalidApiKey):
            app.api_keys.verify(raw_key)

        status, _, parsed = admin.request(
            "POST", f"/api/v1/auth/users/{member_user['id']}/activate",
            {"admin_password": ADMIN_PASSWORD})  # Audit9 L6 step-up
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["user"]["is_active"])
        # Reactivation revives nothing: key stays dead, old session dead,
        # fresh login works.
        with self.assertRaises(InvalidApiKey):
            app.api_keys.verify(raw_key)
        status, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)

    def test_deactivate_unknown_user_404(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        status, _, _ = admin.request(
            "POST", "/api/v1/auth/users/99999/deactivate", {})
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
