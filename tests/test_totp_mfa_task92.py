"""Task 92 tests — TOTP MFA (RFC 4226/6238, stdlib only).

Pure vectors, enrol/confirm/disable, login second step, replay,
recovery codes (hashed, single-use), attempt caps, rate limit,
audit, backup scrub. Fake demo data only, fully offline.

Run: python3 -m unittest tests.test_totp_mfa_task92 -v
"""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           InvalidMfaCode, MfaAlreadyEnabled, MfaNotEnabled)
from gharbase.rate_limit import Rule
from gharbase.totp import (decode_secret_b32, generate_recovery_codes,
                           generate_secret_b32, hash_recovery_code, hotp,
                           match_totp_counter, normalize_recovery_code,
                           otpauth_uri, totp_at)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Mausam-Badla-92!Xy"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "subah-ki-c" + "hai-92-wali"


class FakeClock:
    def __init__(self, start=1_700_000_100.0):  # mid-period, deterministic
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_for(secret_b32, clock, offset=0):
    return totp_at(decode_secret_b32(secret_b32), clock.t + offset)


# ------------------------------------------------------------------ vectors

class TestRfcVectors(unittest.TestCase):
    def test_rfc4226_hotp_appendix_d(self):
        secret = b"12345678901234567890"
        expected = ["755224", "287082", "359152", "969429", "338314",
                    "254676", "287922", "162583", "399871", "520489"]
        self.assertEqual([hotp(secret, i) for i in range(10)], expected)

    def test_rfc6238_totp_appendix_b_sha1(self):
        secret = b"12345678901234567890"
        vectors = [(59, "94287082"), (1111111109, "07081804"),
                   (1111111111, "14050471"), (1234567890, "89005924"),
                   (2000000000, "69279037"), (20000000000, "65353130")]
        for at, expected in vectors:
            self.assertEqual(totp_at(secret, at, digits=8), expected, at)

    def test_rfc6238_sha256_sha512_shapes(self):
        # Appendix B also pins SHA-256/SHA-512 seeds; the shipped
        # enrolment is SHA-1 (authenticator default), but the core
        # must not be SHA-1-hardcoded wrong.
        self.assertEqual(
            totp_at(b"12345678901234567890123456789012", 59,
                    digits=8, digest="sha256"), "46119246")
        self.assertEqual(
            totp_at(b"1234567890123456789012345678901234567890"
                    b"123456789012345678901234", 59,
                    digits=8, digest="sha512"), "90693936")

    def test_secret_roundtrip_and_tolerant_decode(self):
        secret = generate_secret_b32()
        self.assertEqual(len(decode_secret_b32(secret)), 20)
        messy = secret.lower()[:8] + " " + secret.lower()[8:]
        self.assertEqual(decode_secret_b32(messy),
                         decode_secret_b32(secret))
        for bad in ("", "!!!", "AB", None, 42):
            with self.assertRaises(ValueError):
                decode_secret_b32(bad)

    def test_window_plus_minus_one_only(self):
        secret = decode_secret_b32(generate_secret_b32())
        now = 1_700_000_100.0
        for offset, ok in ((-30, True), (0, True), (30, True),
                           (-60, False), (60, False)):
            code = totp_at(secret, now + offset)
            matched = match_totp_counter(secret, code, now)
            self.assertEqual(matched is not None, ok, offset)
        for bad in ("12345", "1234567", "abcdef", "", None, 123456):
            self.assertIsNone(match_totp_counter(secret, bad, now))

    def test_otpauth_uri_shape_no_qr_claim(self):
        shown = generate_secret_b32()
        uri = otpauth_uri(shown, "a+b@example.com")
        self.assertTrue(uri.startswith("otpauth://totp/GharBase%3A"))
        self.assertIn(shown, uri)
        self.assertIn("&issuer=GharBase", uri)
        self.assertIn("algorithm=SHA1&digits=6&period=30", uri)

    def test_recovery_code_shapes(self):
        codes = generate_recovery_codes(10)
        self.assertEqual(len(set(codes)), 10)
        for code in codes:
            self.assertIsNotNone(normalize_recovery_code(code))
            self.assertIsNotNone(
                normalize_recovery_code(code.lower().replace("-", " ")))
            self.assertEqual(len(hash_recovery_code(code)), 64)
        for bad in ("AAAA", "0000-0000-0000", "", None):
            self.assertIsNone(normalize_recovery_code(bad))


# ------------------------------------------------------------------ service

class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)
        self.auth = AuthService(":memory:", cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(MEMBER_EMAIL, MEMBER_PASSWORD)

    def enrol(self):
        start = self.auth.begin_mfa_enrolment(self.user["id"],
                                              MEMBER_PASSWORD)
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], code_for(start["secret"], self.clock),
            password=MEMBER_PASSWORD)  # Audit6 L4: step-up mandatory
        return start["secret"], confirmed["recovery_codes"]

    def login_challenge(self):
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD,
                                        ip="10.0.0.1")
        self.assertTrue(result["mfa_required"])
        self.assertNotIn("session_token", result)
        return result["challenge_token"]

    def test_enrol_confirm_status_and_secret_once(self):
        self.assertEqual(self.auth.mfa_status(self.user["id"])["enabled"],
                         False)
        with self.assertRaises(InvalidCredentials):
            self.auth.begin_mfa_enrolment(self.user["id"], "galat-pass-000")
        secret, codes = self.enrol()
        status = self.auth.mfa_status(self.user["id"])
        self.assertTrue(status["enabled"])
        self.assertEqual(status["recovery_codes_remaining"], 10)
        self.assertNotIn(secret, json.dumps(status))
        self.assertEqual(len(codes), 10)
        with self.assertRaises(MfaAlreadyEnabled):
            self.auth.begin_mfa_enrolment(self.user["id"], MEMBER_PASSWORD)

    def test_pending_does_not_block_login_and_burns_on_bad_codes(self):
        start = self.auth.begin_mfa_enrolment(self.user["id"],
                                              MEMBER_PASSWORD)
        # Pending != active: password login still mints a session.
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        self.assertIn("session_token", result)
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                self.auth.confirm_mfa_enrolment(
                    self.user["id"], "000000", password=MEMBER_PASSWORD)
        # Pending burned: even the right code now fails.
        with self.assertRaises(MfaNotEnabled):
            self.auth.confirm_mfa_enrolment(
                self.user["id"], code_for(start["secret"], self.clock),
                password=MEMBER_PASSWORD)

    def test_login_second_step_and_replay_refused(self):
        secret, _codes = self.enrol()
        self.clock.advance(30)  # enrol-confirm code must not replay
        challenge = self.login_challenge()
        # Challenge token is not a session.
        self.assertIsNone(self.auth.validate_session(challenge))
        code = code_for(secret, self.clock)
        result = self.auth.complete_mfa_login(challenge, code,
                                              ip="10.0.0.1")
        self.assertEqual(result["mfa_method"], "totp")
        self.assertIsNotNone(
            self.auth.validate_session(result["session_token"]))
        # Same code again on a fresh challenge: replay refused.
        challenge2 = self.login_challenge()
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(challenge2, code, ip="10.0.0.1")
        # Previous-window code (counter already passed): also refused.
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                challenge2, code_for(secret, self.clock, -30),
                ip="10.0.0.1")
        # Next window works.
        self.clock.advance(30)
        result = self.auth.complete_mfa_login(
            challenge2, code_for(secret, self.clock), ip="10.0.0.1")
        self.assertIn("session_token", result)

    def test_wrong_password_reveals_no_mfa(self):
        self.enrol()
        with self.assertRaises(InvalidCredentials) as ctx:
            self.auth.authenticate(MEMBER_EMAIL, "galat-pass-000")
        self.assertNotIsInstance(ctx.exception, InvalidMfaCode)

    def test_challenge_attempt_cap_and_expiry(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        challenge = self.login_challenge()
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                self.auth.complete_mfa_login(challenge, "000000")
        # Burned: right code on the same challenge fails too.
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                challenge, code_for(secret, self.clock))
        challenge = self.login_challenge()
        self.clock.advance(301)  # past 300 s challenge TTL
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                challenge, code_for(secret, self.clock))

    def test_recovery_code_single_use_and_hashed_at_rest(self):
        _secret, codes = self.enrol()
        rows = self.auth._conn.execute(
            "SELECT code_hash FROM mfa_recovery_codes").fetchall()
        stored = {r["code_hash"] for r in rows}
        for code in codes:
            self.assertNotIn(code, stored)
            self.assertIn(hash_recovery_code(code), stored)
        challenge = self.login_challenge()
        result = self.auth.complete_mfa_login(
            challenge, codes[0].lower(), ip="10.0.0.1")
        self.assertEqual(result["mfa_method"], "recovery")
        self.assertEqual(
            self.auth.mfa_status(self.user["id"])
            ["recovery_codes_remaining"], 9)
        challenge = self.login_challenge()
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(challenge, codes[0])

    def test_disable_and_regenerate_need_password_and_code(self):
        secret, codes = self.enrol()
        self.clock.advance(30)
        with self.assertRaises(InvalidCredentials):
            self.auth.disable_mfa(self.user["id"], "galat-pass-000",
                                  code_for(secret, self.clock))
        with self.assertRaises(InvalidMfaCode):
            self.auth.disable_mfa(self.user["id"], MEMBER_PASSWORD,
                                  "000000")
        new_codes = self.auth.regenerate_recovery_codes(
            self.user["id"], MEMBER_PASSWORD,
            code_for(secret, self.clock))
        self.assertEqual(len(new_codes), 10)
        # Old recovery code dead after regeneration.
        challenge = self.login_challenge()
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(challenge, codes[0])
        self.clock.advance(30)
        self.auth.disable_mfa(self.user["id"], MEMBER_PASSWORD,
                              code_for(secret, self.clock))
        self.assertFalse(self.auth.mfa_status(self.user["id"])["enabled"])
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        self.assertIn("session_token", result)
        with self.assertRaises(MfaNotEnabled):
            self.auth.disable_mfa(self.user["id"], MEMBER_PASSWORD,
                                  "000000")

    def test_admin_reset_and_deactivate(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        challenge = self.login_challenge()
        # Audit3 M2: self-reset needs password + valid code.
        self.assertTrue(self.auth.admin_reset_mfa(
            self.user["id"], admin_id=self.user["id"],
            admin_password=MEMBER_PASSWORD,
            code=code_for(secret, self.clock)))
        self.assertFalse(self.auth.admin_reset_mfa(
            self.user["id"], admin_id=self.user["id"],
            admin_password=MEMBER_PASSWORD))
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                challenge, code_for(secret, self.clock))
        # Password untouched by reset.
        result = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        self.assertIn("session_token", result)

    def test_confirm_revokes_other_sessions(self):
        other = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        mine = self.auth.authenticate(MEMBER_EMAIL, MEMBER_PASSWORD)
        start = self.auth.begin_mfa_enrolment(self.user["id"],
                                              MEMBER_PASSWORD)
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], code_for(start["secret"], self.clock),
            password=MEMBER_PASSWORD,
            keep_session_token=mine["session_token"])
        self.assertIsNone(
            self.auth.validate_session(other["session_token"]))
        # Audit18 auth L2: kept session rotated -- old token dead,
        # fresh replacement validates.
        self.assertIsNone(
            self.auth.validate_session(mine["session_token"]))
        self.assertIsNotNone(
            self.auth.validate_session(confirmed["session_token"]))

    def test_password_change_keeps_mfa_kills_challenge(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        challenge = self.login_challenge()
        self.auth.change_password(self.user["id"], MEMBER_PASSWORD,
                                  "nayi-subah-92-line")
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                challenge, code_for(secret, self.clock))
        self.assertTrue(self.auth.mfa_status(self.user["id"])["enabled"])


# ------------------------------------------------------------------ HTTP e2e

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


class HttpMfaTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)

        def make(**kwargs):
            tmp = tempfile.TemporaryDirectory(prefix="gharbase-task92-")
            self.addCleanup(tmp.cleanup)
            kwargs.setdefault("auth_config", cfg)
            kwargs.setdefault("heartbeat_seconds", 0.3)
            app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                              port=0, **kwargs)
            app.start()
            self.addCleanup(self._shutdown, app)
            return app

        self.make_app = make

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

    def enrol_http(self, client, password):
        status, _, parsed = client.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": password})
        self.assertEqual(status, 200, parsed)
        secret = parsed["data"]["secret"]
        self.assertIn("otpauth://totp/", parsed["data"]["otpauth_uri"])
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"code": code_for(secret, self.clock), "password": password})
        self.assertEqual(status, 200, parsed)
        # Audit18 auth L2: confirm rotates the acting session.
        client.adopt(headers, parsed)
        return secret, parsed["data"]["recovery_codes"]

    def test_full_http_flow(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        secret, codes = self.enrol_http(admin, ADMIN_PASSWORD)
        status, _, parsed = admin.request("GET", "/api/v1/auth/mfa/status")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["enabled"])
        self.assertNotIn(secret, json.dumps(parsed))

        # Password-only login: challenge, no session cookie (only an
        # expiring clear-cookie for any stale session, Audit3 L2).
        self.clock.advance(30)
        anon = Client(app)
        status, headers, parsed = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["mfa_required"])
        self.assertIn("Max-Age=0", headers.get("set-cookie", [""])[0])
        challenge = parsed["data"]["challenge_token"]

        # Wrong code: trilingual mfa_invalid.
        status, _, parsed = anon.request(
            "POST", "/api/v1/auth/login/mfa",
            {"challenge_token": challenge, "code": "000000"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401, parsed)
        self.assertEqual(parsed["error"]["code"], "mfa_invalid")
        self.assertIn("code", parsed["error"]["message_hi"].lower()
                      .replace("code", "code"))

        # Right code: session cookie + CSRF, /me works.
        status, headers, parsed = anon.request(
            "POST", "/api/v1/auth/login/mfa",
            {"challenge_token": challenge,
             "code": code_for(secret, self.clock)},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        anon.adopt(headers, parsed)
        status, _, _ = anon.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)

        # Audit: challenge + success recorded, secret/code nowhere.
        events = app.audit.query(limit=100, caller_role="admin")["events"]
        actions = {(e["action"], e["result"]) for e in events}
        self.assertIn(("auth.login", "challenge"), actions)
        self.assertIn(("auth.mfa_enrol", "success"), actions)
        blob = json.dumps(events)
        self.assertNotIn(secret, blob)
        for code in codes:
            self.assertNotIn(code, blob)

    def test_mfa_routes_need_session_csrf_and_password(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        anon = Client(app)
        status, _, _ = anon.request(
            "POST", "/api/v1/auth/mfa/enrol",
            {"password": ADMIN_PASSWORD}, use_cookie=False,
            use_csrf=False)
        self.assertEqual(status, 401)
        status, _, _ = admin.request(
            "POST", "/api/v1/auth/mfa/enrol",
            {"password": ADMIN_PASSWORD}, use_csrf=False)
        self.assertEqual(status, 403)
        status, _, parsed = admin.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": "galat-000-x"})
        self.assertEqual(status, 401, parsed)

    def test_mfa_rate_limit_preset(self):
        app = self.make_app(rate_rules={
            "mfa": Rule(limit=2, window_seconds=600)})
        admin = self.setup_admin(app)
        self.enrol_http(admin, ADMIN_PASSWORD)
        self.clock.advance(30)
        anon = Client(app)
        status, _, parsed = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        challenge = parsed["data"]["challenge_token"]
        for _ in range(2):
            status, _, _ = anon.request(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": challenge, "code": "000000"},
                use_cookie=False, use_csrf=False)
            self.assertEqual(status, 401)
        status, _, parsed = anon.request(
            "POST", "/api/v1/auth/login/mfa",
            {"challenge_token": challenge, "code": "000000"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 429, parsed)

    def test_admin_reset_route_and_member_forbidden(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        status, _, parsed = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        member_id = parsed["data"]["user"]["id"]
        member = Client(app)
        status, headers, parsed = member.request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        member.adopt(headers, parsed)
        self.enrol_http(member, MEMBER_PASSWORD)
        # Member cannot reset anyone (not even self) via admin route.
        status, _, _ = member.request(
            "POST", f"/api/v1/auth/users/{member_id}/reset-mfa", {})
        self.assertEqual(status, 403)
        status, _, parsed = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/reset-mfa",
            {"password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["had_mfa"])
        # Member session revoked; password login works without MFA.
        status, _, _ = member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, headers, parsed = Client(app).request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        self.assertIn("set-cookie", headers)

    def test_backup_scrubs_challenges_keeps_enrolment(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        secret, _codes = self.enrol_http(admin, ADMIN_PASSWORD)
        self.clock.advance(30)
        anon = Client(app)
        status, _, parsed = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        self.assertTrue(parsed["data"]["mfa_required"])
        info = app.create_backup_file(actor=ADMIN_EMAIL)
        backup_path = app.backups_dir / info["filename"]
        with zipfile.ZipFile(backup_path) as zf:
            names = [n for n in zf.namelist() if n.endswith("gharbase.db")]
            self.assertTrue(names, zf.namelist())
            data = zf.read(names[0])
        with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
            tmp.write(data)
            tmp.flush()
            conn = sqlite3.connect(tmp.name)
            try:
                challenges = conn.execute(
                    "SELECT COUNT(*) FROM mfa_challenges").fetchone()[0]
                enrolment = conn.execute(
                    "SELECT status FROM mfa_totp").fetchone()[0]
            finally:
                conn.close()
        self.assertEqual(challenges, 0)   # live challenge never travels
        self.assertEqual(enrolment, "active")  # enrolment state does


if __name__ == "__main__":
    unittest.main()
