"""Task 463: Audit17 auth Lows (L1-L4) regression pins.

L1 MFA enrol confirm (and recovery-code regeneration) revoke API keys.
L2 public create_key(_replacing_key_id=live) cannot bypass the cap.
L3 verified-password logins on a deactivated account burn no throttle.
L4 slow first OTP send cannot supersede the newer committed code.

Fake data only, offline. Secret-shaped literals are built at runtime.
Run: python3 -m unittest tests.test_audit17_auth_lows_task463 -v
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (Actor as KeyActor, ApiKeyService,
                               InvalidApiKey, ValidationError)
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           RateLimited)
from gharbase.email_otp import EmailError, EmailOtpService
from gharbase.totp import decode_secret_b32, totp_at

ADMIN_EMAIL = "admin463@example.com"
MEMBER_EMAIL = "member463@example.com"
ADMIN_PW = "-".join(["audit17", "subah", "chai", "463x"])
MEMBER_PW = "-".join(["audit17", "raat", "kahani", "463x"])
WRONG_PW = "-".join(["audit17", "galat", "kahani", "463x"])
OTP_SECRET = "-".join(["audit17", "otp", "test", "secret"] * 2)


class FakeClock:
    def __init__(self, start=1_700_000_100.0):  # mid TOTP period
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_for(secret_b32, clock, offset=0):
    return totp_at(decode_secret_b32(secret_b32), clock.t + offset)


# --------------------------------------------------------------------- L1

class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {}
        for name, value in resp.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = json.loads(payload.decode("utf-8")) if payload else None
        return resp.status, headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class TestL1MfaConfirmRevokesKeys(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task463-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=cfg,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.admin = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PW,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def mint_own_key(self, name="pre-mfa"):
        return self.app.api_keys.create_key(
            KeyActor(user_id="1", is_admin=True), name, ["write"])

    def begin_enrol(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        return parsed["data"]["secret"]

    def test_confirm_revokes_pre_mfa_key_and_reports_count(self):
        created = self.mint_own_key()
        self.assertEqual(
            self.app.api_keys.verify(created.raw_key).id, created.info.id)
        secret = self.begin_enrol()
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": code_for(secret, self.clock), "password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        self.assertIn("API keys", parsed["data"]["warning_hinglish"])
        self.assertEqual(len(parsed["data"]["recovery_codes"]), 10)
        with self.assertRaises(InvalidApiKey):
            self.app.api_keys.verify(created.raw_key)
        # Legit flow: a fresh key minted after confirm works.
        fresh = self.mint_own_key("post-mfa")
        self.assertEqual(
            self.app.api_keys.verify(fresh.raw_key).id, fresh.info.id)

    def test_failed_confirm_revokes_nothing(self):
        created = self.mint_own_key()
        secret = self.begin_enrol()
        good = code_for(secret, self.clock)
        wrong = "000000" if good != "000000" else "111111"
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": wrong, "password": ADMIN_PW})
        self.assertNotEqual(status, 200, parsed)
        self.assertEqual(
            self.app.api_keys.verify(created.raw_key).id, created.info.id)
        # The pending enrolment still confirms and then revokes.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": good, "password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        with self.assertRaises(InvalidApiKey):
            self.app.api_keys.verify(created.raw_key)

    def test_recovery_regen_revokes_keys(self):
        secret = self.begin_enrol()
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": code_for(secret, self.clock), "password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        # Audit18 auth L2: confirm rotates the acting session.
        self.admin.adopt(headers, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 0)
        created = self.mint_own_key("before-regen")
        self.clock.advance(30)  # fresh TOTP counter (no replay)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/recovery-codes",
            {"password": ADMIN_PW,
             "code": code_for(secret, self.clock)})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        self.assertEqual(len(parsed["data"]["recovery_codes"]), 10)
        with self.assertRaises(InvalidApiKey):
            self.app.api_keys.verify(created.raw_key)


# --------------------------------------------------------------------- L2

class TestL2ReplacingIdCapBypass(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.svc = ApiKeyService(":memory:", now_fn=self.clock)
        self.addCleanup(self.svc.close)
        self.member = KeyActor("2", False)

    def mint(self, actor=None, **kw):
        return self.svc.create_key(actor or self.member, "k", ["read"],
                                   **kw)

    def active_count(self, actor=None):
        return len([k for k in self.svc.list_keys(actor or self.member)
                    if k.revoked_at is None])

    def test_live_replacing_id_at_cap_refused_no_bypass(self):
        keys = [self.mint() for _ in range(10)]
        with self.assertRaises(ValidationError):
            self.mint()  # plain 11th: cap
        with self.assertRaises(ValidationError):
            self.mint(_replacing_key_id=keys[0].info.id)
        self.assertEqual(self.active_count(), 10)
        # The named key was not revoked behind the caller's back.
        self.assertEqual(self.svc.verify(keys[0].raw_key).id,
                         keys[0].info.id)

    def test_live_foreign_unknown_expired_absurd_ids_refused(self):
        own = self.mint()
        foreign = self.svc.create_key(KeyActor("3", False), "f",
                                      ["read"])
        expiring = self.mint(ttl_seconds=60)
        self.clock.advance(61)  # expired-only, never revoked
        before = self.active_count()
        for bad in (own.info.id, foreign.info.id, expiring.info.id,
                    "0" * 32, "", 123, b"bytes", ["x"]):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                self.mint(_replacing_key_id=bad)
        self.assertEqual(self.active_count(), before)

    def test_own_revoked_replacing_id_and_rotate_at_cap_work(self):
        keys = [self.mint() for _ in range(10)]
        # Rotate at cap: legit flow unchanged.
        rotated = self.svc.rotate_key(self.member, keys[0].info.id)
        self.assertEqual(self.active_count(), 10)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(keys[0].raw_key)
        self.assertEqual(self.svc.verify(rotated.raw_key).id,
                         rotated.info.id)
        # Naming an own already-revoked key mints normally (no cap
        # exclusion needed: revoked keys never counted).
        self.svc.revoke_key(self.member, keys[1].info.id)
        created = self.mint(_replacing_key_id=keys[1].info.id)
        self.assertEqual(self.active_count(), 10)
        self.assertEqual(self.svc.verify(created.raw_key).id,
                         created.info.id)


# --------------------------------------------------------------------- L3

class TestL3DeactivatedLoginThrottle(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)
        self.auth = AuthService(":memory:", cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(MEMBER_EMAIL, MEMBER_PW)
        self.ip = "10.0.0.63"

    def login(self, pw):
        return self.auth.authenticate(MEMBER_EMAIL, pw, ip=self.ip)

    def test_correct_password_while_deactivated_burns_no_throttle(self):
        self.auth.set_user_active(self.user["id"], False)
        for _ in range(12):  # past the IP+account threshold of 10
            with self.assertRaises(InvalidCredentials):
                self.login(MEMBER_PW)
        self.auth.set_user_active(self.user["id"], True)
        result = self.login(MEMBER_PW)  # same IP: not locked
        self.assertIn("session_token", result)

    def test_correct_attempt_does_not_tip_near_lockout_over(self):
        self.auth.set_user_active(self.user["id"], False)
        for _ in range(9):  # wrong guesses still count
            with self.assertRaises(InvalidCredentials):
                self.login(WRONG_PW)
        with self.assertRaises(InvalidCredentials):
            self.login(MEMBER_PW)  # verified but inactive: no record
        self.auth.set_user_active(self.user["id"], True)
        self.assertIn("session_token", self.login(MEMBER_PW))

    def test_wrong_passwords_while_deactivated_still_lock(self):
        self.auth.set_user_active(self.user["id"], False)
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                self.login(WRONG_PW)
        self.auth.set_user_active(self.user["id"], True)
        with self.assertRaises(RateLimited):
            self.login(MEMBER_PW)


# --------------------------------------------------------------------- L4

class GatedTransport:
    """First send blocks until released; later sends pass through."""

    name = "gated-test"

    def __init__(self):
        self.codes = []
        self.entered = threading.Event()
        self.release = threading.Event()
        self._lock = threading.Lock()
        self._count = 0

    def send(self, msg):
        match = re.search(r"(\d{6})", msg.get_content())
        with self._lock:
            self._count += 1
            first = self._count == 1
            self.codes.append(match.group(1) if match else None)
        if first:
            self.entered.set()
            if not self.release.wait(timeout=10):
                raise RuntimeError("test gate never released")
        return f"msg-{self._count}"


class TestL4OtpCommitOrder(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task463-otp-")
        self.addCleanup(tmp.cleanup)
        self.transport = GatedTransport()
        self.svc = EmailOtpService(
            Path(tmp.name) / "email.db", self.transport,
            secret=OTP_SECRET, clock=self.clock)
        self.addCleanup(self.svc.close)
        self.email = "otp463@example.com"

    def issue_slow_first(self):
        """Issue #1 blocks in send; issue #2 commits; release #1.

        Returns (outcome_of_first, code1, code2) where outcome is the
        exception instance or the returned message id."""
        outcome = {}

        def first():
            try:
                outcome["value"] = self.svc.issue_otp(
                    "login", self.email, ip="10.0.0.64")
            except BaseException as exc:  # noqa: BLE001 - test capture
                outcome["value"] = exc

        thread = threading.Thread(target=first)
        thread.start()
        self.assertTrue(self.transport.entered.wait(timeout=10))
        self.svc.issue_otp("login", self.email, ip="10.0.0.64")
        self.transport.release.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        code1, code2 = self.transport.codes
        self.assertIsNotNone(code1)
        self.assertIsNotNone(code2)
        return outcome["value"], code1, code2

    def test_slow_first_send_cannot_supersede_newer_code(self):
        outcome, code1, code2 = self.issue_slow_first()
        self.assertIsInstance(outcome, EmailError)
        if code1 != code2:
            self.assertFalse(self.svc.verify_otp("login", self.email,
                                                 code1))
        self.assertTrue(self.svc.verify_otp("login", self.email, code2))

    def test_stale_code_stays_dead_after_newer_code_used(self):
        # Newer code is consumed before the slow first send commits:
        # the stale code must not resurrect as a live credential.
        outcome_box = {}

        def first():
            try:
                outcome_box["value"] = self.svc.issue_otp(
                    "login", self.email, ip="10.0.0.64")
            except BaseException as exc:  # noqa: BLE001
                outcome_box["value"] = exc

        thread = threading.Thread(target=first)
        thread.start()
        self.assertTrue(self.transport.entered.wait(timeout=10))
        self.svc.issue_otp("login", self.email, ip="10.0.0.64")
        code1, code2 = self.transport.codes
        self.assertTrue(self.svc.verify_otp("login", self.email, code2))
        self.transport.release.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(outcome_box["value"], EmailError)
        if code1 != code2:
            self.assertFalse(self.svc.verify_otp("login", self.email,
                                                 code1))

    def test_sequential_issue_still_supersedes_and_verifies(self):
        self.transport.release.set()  # gate open: no blocking
        self.svc.issue_otp("login", self.email, ip="10.0.0.64")
        self.svc.issue_otp("login", self.email, ip="10.0.0.64")
        code1, code2 = self.transport.codes
        if code1 != code2:
            self.assertFalse(self.svc.verify_otp("login", self.email,
                                                 code1))
        self.assertTrue(self.svc.verify_otp("login", self.email, code2))
        self.assertFalse(self.svc.verify_otp("login", self.email, code2))


if __name__ == "__main__":
    unittest.main()
