"""Task 389: Audit12 AUTH Lows L1-L11 regressions.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit12_auth_lows_task389 -v
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import secrets
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, InvalidApiKey, PermissionDenied)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidCredentials, InvalidMfaCode,
    RateLimited, check_password_policy, check_strong_password,
    hash_password, verify_password)
from gharbase.email_otp import (  # noqa: E402
    EmailConfigError, EmailOtpService, OutboxTransport, SmtpConfig)
from gharbase.rate_limit import RateLimiter, Rule  # noqa: E402
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "subah-ki-chai-389-line-x9"
MEMBER_PW = "meri-kitab-389-dost-y7"
NEW_PW = "nayi-subah-chai-389-z3"


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_for(secret_b32, clock):
    return totp_at(decode_secret_b32(secret_b32), clock.t)


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {}
        for k, v in resp.getheaders():
            out.setdefault(k.lower(), []).append(v)
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def make_app(self, setup=True):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-389-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        client = Client(app)
        if setup:
            status, headers, parsed, _ = client.request(
                "POST", "/api/v1/setup",
                {"setup_token": app.issue_setup_token_if_needed(),
                 "email": "admin@example.com", "password": ADMIN_PW},
                use_cookie=False)
            self.assertEqual(status, 201, parsed)
            client.adopt(headers, parsed)
        return app, client

    def make_member(self, app, admin):
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": MEMBER_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        member_id = parsed["data"]["user"]["id"]
        client = Client(app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com", "password": MEMBER_PW},
            use_cookie=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return member_id, client


class TestL1SetupBucket(AppCase):
    def test_weak_password_and_bad_email_do_not_burn_signup(self):
        app, c = self.make_app(setup=False)
        token = app.issue_setup_token_if_needed()
        # More weak/malformed attempts than the 5/hour signup cap.
        for _ in range(6):
            status, _h, parsed, _ = c.request(
                "POST", "/api/v1/setup",
                {"setup_token": token, "email": "admin@example.com",
                 "password": "weak"}, use_cookie=False)
            self.assertEqual(status, 400, parsed)
        for _ in range(3):
            status, _h, parsed, _ = c.request(
                "POST", "/api/v1/setup",
                {"setup_token": token, "email": "not-an-email",
                 "password": ADMIN_PW}, use_cookie=False)
            self.assertEqual(status, 400, parsed)
        # Correct setup still succeeds (no 429).
        status, _h, parsed, _ = c.request(
            "POST", "/api/v1/setup",
            {"setup_token": token, "email": "admin@example.com",
             "password": ADMIN_PW}, use_cookie=False)
        self.assertEqual(status, 201, parsed)


class TestL2ExportBucket(AppCase):
    def test_denied_key_exports_do_not_burn_owner_bucket(self):
        app, admin = self.make_app()
        member_id, member = self.make_member(app, admin)
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [{"name": "naam", "type": "text",
                          "required": True}]})
        self.assertEqual(status, 201, parsed)
        # Private by default: member key has read scope but the
        # table permission denies every export.
        created = app.api_keys.create_key(
            KeyActor(user_id=str(member_id)), "reader",
            ["read:grahak"])
        key_headers = {"Authorization": f"Bearer {created.raw_key}"}
        anon = Client(app)
        for i in range(35):  # past the 30/hour csv_export cap
            path = ("/api/v1/tables/grahak/export" if i % 2 == 0
                    else "/api/v1/tables/grahak/export.csv")
            status, _h, parsed, _ = anon.request(
                "GET", path, headers=key_headers, use_cookie=False)
            self.assertEqual(status, 403, (i, parsed))
        # Open the table to members; the owner's session export
        # must work immediately (bucket untouched by denials).
        status, _h, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/grahak/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": False, "admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        status, _h, parsed, _ = member.request(
            "GET", "/api/v1/tables/grahak/export.csv")
        self.assertEqual(status, 200, parsed)


class AuthLibraryCase(unittest.TestCase):
    def make_auth(self):
        clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True, now_fn=clock)
        auth = AuthService(config=cfg)
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", MEMBER_PW)
        return auth, clock, user

    def enrol(self, auth, clock, user):
        enrolment = auth.begin_mfa_enrolment(user["id"], MEMBER_PW)
        secret = enrolment["secret"]
        clock.advance(30)
        confirmed = auth.confirm_mfa_enrolment(
            user["id"], code_for(secret, clock), password=MEMBER_PW)
        return secret, confirmed["recovery_codes"]


class TestL3RegenerateEvicts(AuthLibraryCase):
    def test_other_sessions_and_challenges_die_caller_kept(self):
        auth, clock, user = self.make_auth()
        secret, codes = self.enrol(auth, clock, user)
        clock.advance(30)
        keep = auth.create_session(user["id"])
        other = auth.create_session(user["id"])
        # Pending challenge minted before regeneration.
        result = auth.authenticate("member@example.com", MEMBER_PW,
                                   ip="10.0.0.1")
        self.assertTrue(result["mfa_required"])
        challenge = result["challenge_token"]
        clock.advance(30)
        new_codes = auth.regenerate_recovery_codes(
            user["id"], MEMBER_PW, codes[0],
            keep_session_token=keep)
        self.assertEqual(len(new_codes), 10)
        # Audit18 auth L2: kept session is rotated, not kept --
        # the old token (stolen copy included) is dead and the
        # fresh replacement validates.
        self.assertIsNone(auth.validate_session(keep))
        self.assertIsNotNone(
            auth.validate_session(new_codes.session_token))
        self.assertIsNone(auth.validate_session(other))
        with self.assertRaises(InvalidMfaCode):
            auth.complete_mfa_login(challenge, new_codes[0],
                                    ip="10.0.0.1")

    def test_no_keep_token_revokes_all_sessions(self):
        auth, clock, user = self.make_auth()
        secret, codes = self.enrol(auth, clock, user)
        clock.advance(30)
        session = auth.create_session(user["id"])
        auth.regenerate_recovery_codes(user["id"], MEMBER_PW, codes[0])
        self.assertIsNone(auth.validate_session(session))


class TestL4PendingEnrolment(AuthLibraryCase):
    def test_pending_dies_on_password_change(self):
        auth, clock, user = self.make_auth()
        enrolment = auth.begin_mfa_enrolment(user["id"], MEMBER_PW)
        self.assertTrue(auth.mfa_status(user["id"])["pending"])
        auth.change_password(user["id"], MEMBER_PW, NEW_PW)
        self.assertFalse(auth.mfa_status(user["id"])["pending"])
        clock.advance(30)
        with self.assertRaises(Exception):
            auth.confirm_mfa_enrolment(
                user["id"], code_for(enrolment["secret"], clock),
                password=NEW_PW)

    def test_pending_dies_on_deactivate_active_survives(self):
        auth, clock, user = self.make_auth()
        auth.begin_mfa_enrolment(user["id"], MEMBER_PW)
        auth.set_user_active(user["id"], False)
        auth.set_user_active(user["id"], True)
        self.assertFalse(auth.mfa_status(user["id"])["pending"])
        # Active enrolment is NOT removed by deactivation.
        secret, _codes = self.enrol(auth, clock, user)
        auth.set_user_active(user["id"], False)
        auth.set_user_active(user["id"], True)
        self.assertTrue(auth.mfa_status(user["id"])["enabled"])
        # ... nor by a password change.
        auth.change_password(user["id"], MEMBER_PW, NEW_PW)
        self.assertTrue(auth.mfa_status(user["id"])["enabled"])


class TestL5PasswordPolicy(unittest.TestCase):
    def test_leet_and_digit_tail_common_passwords_refused(self):
        for pw in ("india12345", "P@ssw0rd12345", "sunsh1ne2026",
                   "cricket2026!", "gh4rb4se-mera-2026"):
            self.assertTrue(check_password_policy(pw), pw)
        self.assertTrue(check_strong_password("P@ss" + "w0rd!2026x"))
        # Leet "admin" is refused by the strong (admin) policy.
        self.assertTrue(
            check_strong_password("4dm1n-" + "meri-line-2026!x"))

    def test_control_and_format_chars_refused(self):
        for pw in ("lambi\x00line hai dost", "lambi\x01line hai dost",
                   "lambi\x7fline hai dost",
                   "lambi\u200b\u200bline hai",
                   "lambi\ufeffline hai dost",
                   "lambi\u202eline hai dost"):
            self.assertTrue(check_password_policy(pw), repr(pw))
            self.assertTrue(check_strong_password(pw + "X9!"),
                            repr(pw))

    def test_real_passphrases_and_zwj_still_pass(self):
        self.assertEqual(
            check_password_policy("lambi sahi line hai dost"), [])
        self.assertEqual(
            check_password_policy("meri kitab ghoda 42 dost"), [])
        # ZWJ is a meaningful Indic joiner, not padding.
        self.assertEqual(
            check_password_policy("क्\u200dषत्रिय मेरी किताब 42"), [])


class TestL6NfcPasswords(AuthLibraryCase):
    def test_nfc_enrol_nfd_login_and_stepup(self):
        nfc = "café-meri-kitab-42"
        nfd = unicodedata.normalize("NFD", nfc)
        self.assertNotEqual(nfc, nfd)
        stored = hash_password(nfc, n=2 ** 12)
        self.assertTrue(verify_password(nfd, stored,
                                        allow_weak_params=True))
        auth, clock, user = self.make_auth()
        auth.change_password(user["id"], MEMBER_PW, nfc)
        result = auth.authenticate("member@example.com", nfd,
                                   ip="10.0.0.2")
        self.assertIn("session_token", result)
        # Step-up path verifies the same way.
        auth.verify_user_password(user["id"], nfd)

    def test_legacy_non_nfc_hash_migrates_on_login(self):
        nfc = "café-meri-kitab-42"
        nfd = unicodedata.normalize("NFD", nfc)
        auth, clock, user = self.make_auth()
        # Craft a pre-fix hash of the raw NFD bytes directly in DB.
        salt = secrets.token_bytes(16)
        derived = hashlib.scrypt(
            nfd.encode("utf-8"), salt=salt, n=2 ** 12, r=8, p=1,
            dklen=32, maxmem=128 * 1024 * 1024)
        legacy = (f"scrypt$n=4096,r=8,p=1$"
                  f"{base64.b64encode(salt).decode()}$"
                  f"{base64.b64encode(derived).decode()}")
        with auth._lock:
            auth._conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (legacy, user["id"]))
            auth._conn.commit()
        # Exact old spelling still logs in (no lockout) ...
        result = auth.authenticate("member@example.com", nfd,
                                   ip="10.0.0.3")
        self.assertIn("session_token", result)
        # ... and the hash migrated: NFC spelling works now too.
        result = auth.authenticate("member@example.com", nfc,
                                   ip="10.0.0.3")
        self.assertIn("session_token", result)


class TestL7MemberRotateAdminScoped(AppCase):
    def test_library_preserve_no_widening(self):
        svc = ApiKeyService()
        self.addCleanup(svc.close)
        admin, member = KeyActor("1", True), KeyActor("2", False)
        created = svc.create_key(admin, "m", ["admin:items"],
                                 owner_id="2")
        rotated = svc.rotate_key(member, created.info.id)
        self.assertEqual(rotated.info.scopes, ("admin:items",))
        self.assertEqual(
            svc.verify(rotated.raw_key, action="admin",
                       table="items").id, rotated.info.id)
        with self.assertRaises(InvalidApiKey):
            svc.verify(created.raw_key, action="admin", table="items")
        # Public create still cannot mint admin scopes (no widening).
        with self.assertRaises(PermissionDenied):
            svc.create_key(member, "x", ["admin:items"])
        with self.assertRaises(PermissionDenied):
            svc.create_key(member, "x", ["admin:items"],
                           _replacing_key_id=rotated.info.id)

    def test_http_rotate_with_own_password(self):
        app, admin = self.make_app()
        member_id, member = self.make_member(app, admin)
        created = app.api_keys.create_key(
            KeyActor(user_id="1", is_admin=True), "m",
            ["admin:grahak"], owner_id=str(member_id))
        # No password: step-up judgement refuses first.
        status, _h, parsed, _ = member.request(
            "POST", f"/api/v1/api-keys/{created.info.id}/rotate", {})
        self.assertEqual(status, 401, parsed)
        # Own password: rotation succeeds, scopes preserved.
        status, _h, parsed, _ = member.request(
            "POST", f"/api/v1/api-keys/{created.info.id}/rotate",
            {"admin_password": MEMBER_PW})
        self.assertEqual(status, 201, parsed)
        self.assertEqual(parsed["data"]["api_key"]["scopes"],
                         ["admin:grahak"])


class TestL8AuditHookFailure(unittest.TestCase):
    def raising_service(self):
        def boom(_event):
            raise RuntimeError("audit down")
        svc = ApiKeyService(audit_fn=boom)
        self.addCleanup(svc.close)
        return svc

    def test_create_returns_key_despite_hook_failure(self):
        svc = self.raising_service()
        created = svc.create_key(KeyActor("2"), "k", ["read:items"])
        self.assertEqual(
            svc.verify(created.raw_key, action="read",
                       table="items").id, created.info.id)

    def test_rotate_leaves_exactly_one_live_key(self):
        svc = self.raising_service()
        actor = KeyActor("2")
        created = svc.create_key(actor, "k", ["read:items"])
        rotated = svc.rotate_key(actor, created.info.id)
        live = [k for k in svc.list_keys(actor)
                if k.revoked_at is None]
        self.assertEqual([k.id for k in live], [rotated.info.id])
        with self.assertRaises(InvalidApiKey):
            svc.verify(created.raw_key, action="read", table="items")

    def test_revoke_despite_hook_failure(self):
        svc = self.raising_service()
        actor = KeyActor("2")
        created = svc.create_key(actor, "k", ["read:items"])
        info = svc.revoke_key(actor, created.info.id)
        self.assertIsNotNone(info.revoked_at)


class TestL9MalformedEmailThrottle(AuthLibraryCase):
    def test_malformed_locks_like_wrong_password(self):
        auth, _clock, _user = self.make_auth()
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate("not-an-email", "galat-line-123",
                                  ip="10.0.0.9")
        with self.assertRaises(RateLimited):
            auth.authenticate("not-an-email", "galat-line-123",
                              ip="10.0.0.9")

    def test_surrogate_and_nonstring_identifiers_typed(self):
        auth, _clock, _user = self.make_auth()
        for email in ("\ud800@example.com", 123, None, ""):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(email, "galat-line-123",
                                  ip="10.0.0.10")


class TestL10TypedValidation(unittest.TestCase):
    def test_smtp_config_types_and_host(self):
        for kwargs in ({"host": "smtp example.com"},
                       {"host": "ok.example.com", "port": True},
                       {"host": "ok.example.com", "port": 587.9},
                       {"host": "ok.example.com",
                        "timeout_seconds": -5},
                       {"host": "ok.example.com",
                        "timeout_seconds": float("inf")},
                       {"host": "999.1.1.1"},
                       {"host": "-bad.example.com"},
                       {"host": "ok.example.com", "username": "u",
                        "password": 123}):
            with self.assertRaises(EmailConfigError, msg=str(kwargs)):
                SmtpConfig(**kwargs).validate()
        for host, expected in (("mail.example.com", "mail.example.com"),
                               ("localhost", "localhost"),
                               ("127.0.0.1", "127.0.0.1"),
                               ("[::1]", "::1"),
                               ("Mail.Example.COM.", "mail.example.com")):
            cfg = SmtpConfig(host=host)
            cfg.validate()
            self.assertEqual(cfg.host, expected)

    def test_email_otp_surrogate_secret_typed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EmailConfigError):
                EmailOtpService(
                    Path(tmp) / "email.db",
                    OutboxTransport(Path(tmp) / "outbox"),
                    secret="\ud800" * 40)

    def test_api_key_verify_surrogate_typed(self):
        svc = ApiKeyService()
        self.addCleanup(svc.close)
        with self.assertRaises(InvalidApiKey):
            svc.verify("gb_live_" + "0" * 16 + "." + "\ud800" * 40)

    def test_rate_limiter_clock_bucket_prune(self):
        for bad_clock in (lambda: float("nan"),
                          lambda: float("inf"),
                          lambda: "now", lambda: True):
            limiter = RateLimiter(clock=bad_clock)
            with self.assertRaises(ValueError):
                limiter.hit("bucket", Rule(5, 60))
            limiter.close()
        limiter = RateLimiter(clock=lambda: 1000.0)
        self.addCleanup(limiter.close)
        self.assertTrue(
            limiter.hit("\ud800bucket", Rule(5, 60)).allowed)
        self.assertEqual(limiter.event_count(), 1)
        for bad_window in (-100000, 0, float("nan"), float("inf"),
                           "60", True):
            with self.assertRaises(ValueError, msg=repr(bad_window)):
                limiter.prune(bad_window)
        self.assertEqual(limiter.event_count(), 1)  # nothing reset
        with self.assertRaises(ValueError):
            limiter.hit("bucket", "not-a-rule")


class TestL11JobsStepUp(AppCase):
    def test_deliver_prune_kinds_need_step_up(self):
        app, admin = self.make_app()
        for kind in ("webhooks.deliver", "webhooks.prune",
                     "email_otp.prune", "rate_limit.prune",
                     "sessions.cleanup"):
            status, _h, parsed, _ = admin.request(
                "POST", f"/api/v1/jobs/{kind}", {})
            self.assertEqual(status, 401, (kind, parsed))
            status, _h, parsed, _ = admin.request(
                "POST", f"/api/v1/jobs/{kind}",
                {"admin_password": ADMIN_PW})
            self.assertEqual(status, 202, (kind, parsed))
            snap = app.jobs.get(parsed["data"]["job_id"],
                                include_payload=True)
            self.assertNotIn("admin_password",
                             json.dumps(snap.get("payload") or {}))


if __name__ == "__main__":
    unittest.main()
