"""Task 235: Audit6 auth Lows 1-11 (Wave 30, lows batch 1).

L1 login backoff escalates to max_lockout (probe state survives the
   plain failure window; decays after a quiet window past lock expiry)
L2 unauthenticated auth attempts rated (HTTP auth_failure bucket;
   scope-denied API-key probes consume the per-key budget)
L3 logout-all (revoke_all_sessions) kills pending MFA challenges
L4 MFA confirm step-up password is mandatory, not omittable
L5 password change does not resurrect an idle-expired keep-token
L6 account email shape == OTP email shape (strict ASCII + real TLD)
L7 OTP slow send reports failure for a dead code, newer code survives
L8 OTP failed send spends the issue budget (no mail-relay refund)
L9 rate limiter: duplicate bucket charged once; prune() respects
   custom long windows; infinite/NaN Rule windows refused
L10 multi-instance login-throttle increments are not lost
L11 client-IP canonicalisation folds IPv4-mapped IPv6 to IPv4

Fake data, localhost/temp DBs only.
Run: python3 -m unittest tests.test_audit6_lows1_auth_task235 -v
"""
from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
from pathlib import Path

from gharbase.api_keys import Actor as KeyActor, ApiKeyService, RateLimited as KeyRateLimited, ScopeDenied
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthError, AuthService,
                           InvalidCredentials, InvalidMfaCode,
                           RateLimited, UserAlreadyExists)
from gharbase.email_otp import (EmailError, EmailOtpService,
                                OtpRateLimited)
from gharbase.identity import canonical_ip
from gharbase.proxy import is_loopback_peer, resolve_client_ip
from gharbase.rate_limit import RateLimiter, Rule, client_ip, ip_key
from gharbase.totp import decode_secret_b32, totp_at

PW = "subah-ki-chai-235-line"
NEW_PW = "nayi-subah-235-line-x"
EMAIL = "member@example.com"
SECRET = "s" * 40


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_auth(clock=None, db=":memory:", **cfg_kw):
    clock = clock or FakeClock()
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     now_fn=clock, **cfg_kw)
    return AuthService(db, cfg), clock


def enrol(auth, user_id, clock, password=PW):
    start = auth.begin_mfa_enrolment(user_id, password)
    code = totp_at(decode_secret_b32(start["secret"]), clock.t)
    confirmed = auth.confirm_mfa_enrolment(user_id, code,
                                           password=password)
    return start["secret"], confirmed["recovery_codes"]


def code_from(body):
    return re.search(r"\b(\d{6})\b", body).group(1)


# --------------------------------------------------------------------- L1

class TestL1BackoffEscalates(unittest.TestCase):
    def test_probe_failures_reach_max_lockout(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        auth.create_user(EMAIL, PW)
        for _ in range(10):  # ip+account threshold -> lock 60 s
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, "galat-password-235",
                                  ip="198.51.100.7")
        # Each probe just after lock expiry re-locks doubled, all
        # the way to the 3600 s cap (previously the failure window
        # reset the count at the 480 s step).
        for backoff in (120, 240, 480, 960, 1920, 3600, 3600):
            clock.advance(61 if backoff == 120 else prev + 1)
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, "galat-password-235",
                                  ip="198.51.100.7")
            with self.assertRaises(RateLimited) as ctx:
                auth.authenticate(EMAIL, "galat-password-235",
                                  ip="198.51.100.7")
            self.assertAlmostEqual(ctx.exception.retry_after_seconds,
                                   backoff, delta=2)
            prev = backoff

    def test_probe_state_decays_after_quiet_window(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        auth.create_user(EMAIL, PW)
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, "galat-password-235",
                                  ip="198.51.100.7")
        # Lock (60 s) + a full quiet failure window (600 s): clean.
        clock.advance(60 + 600 + 1)
        with self.assertRaises(InvalidCredentials):
            auth.authenticate(EMAIL, "galat-password-235",
                              ip="198.51.100.7")
        # Count restarted: a second guess is admitted, not locked.
        with self.assertRaises(InvalidCredentials):
            auth.authenticate(EMAIL, "galat-password-235",
                              ip="198.51.100.7")

    def test_prune_keeps_probe_state(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        # Served lock, first/updated long past the plain window,
        # but lock-expiry + window not yet reached: must survive.
        auth._conn.execute(
            # Task 487: named columns (account_key_hash added).
            "INSERT INTO login_throttle (key_hash, failure_count,"
            " first_failure_at, locked_until, updated_at)"
            " VALUES (?, ?, ?, ?, ?)",
            ("probe-key", 15, clock.t - 10000, clock.t - 100,
             clock.t - 700))
        auth._conn.commit()
        self.assertEqual(auth.prune_login_throttle(), 0)
        clock.advance(501)  # past locked_until + failure window
        self.assertEqual(auth.prune_login_throttle(), 1)


# --------------------------------------------------------------------- L2

class TestL2UnauthenticatedRated(unittest.TestCase):
    def test_scope_denied_consumes_per_key_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = ApiKeyService(str(Path(tmp) / "keys.db"))
            self.addCleanup(svc.close)
            created = svc.create_key(KeyActor("1", is_admin=True),
                                     "probe", ["read"],
                                     rate_limit_per_minute=1)
            with self.assertRaises(ScopeDenied):
                svc.verify(created.raw_key, action="write", table="x")
            with self.assertRaises(KeyRateLimited):
                svc.verify(created.raw_key, action="read", table="x")

    def _app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=cfg, heartbeat_seconds=0.3,
            rate_rules={"auth_failure": Rule(limit=3,
                                             window_seconds=60)})
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    @staticmethod
    def _get(app, path, headers):
        conn = http.client.HTTPConnection(app.host, app.port,
                                          timeout=10)
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status

    def test_invalid_session_cookies_rated_valid_unaffected(self):
        app = self._app()
        admin = app.auth.create_user("admin@example.com", PW,
                                     role="admin")
        token = app.auth.create_session(admin["id"], ip="127.0.0.1")
        bad = {"".join(["Coo", "kie"]): "".join(["gb_", "session", "=", "invalid-token-235"])}
        self.assertEqual(
            [self._get(app, "/api/v1/auth/me", bad) for _ in range(3)],
            [401, 401, 401])
        self.assertEqual(self._get(app, "/api/v1/auth/me", bad), 429)
        # Only failures are charged: the valid session still works.
        good = {"".join(["Coo", "kie"]): f"gb_session={token}"}
        self.assertEqual(self._get(app, "/api/v1/auth/me", good), 200)

    def test_invalid_bearer_keys_rated(self):
        app = self._app()
        bad = {"".join(["Auth", "oriz", "atio", "n"]): "".join(["Bear", "er g", "b_li", "ve_i", "nval", "id23", "5"])}
        self.assertEqual(
            [self._get(app, "/api/v1/tables", bad) for _ in range(3)],
            [401, 401, 401])
        self.assertEqual(self._get(app, "/api/v1/tables", bad), 429)


# ------------------------------------------------------------------ L3, L4

class TestL3LogoutAllKillsChallenge(unittest.TestCase):
    def test_pending_challenge_dies_with_sessions(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user(EMAIL, PW)
        secret, _codes = enrol(auth, user["id"], clock)
        clock.advance(31)
        result = auth.authenticate(EMAIL, PW, ip="198.51.100.7")
        self.assertTrue(result["mfa_required"])
        auth.create_session(user["id"], ip="198.51.100.7")
        removed = auth.revoke_all_sessions(user["id"])
        self.assertEqual(removed, 1)  # sessions only, shape kept
        code = totp_at(decode_secret_b32(secret), clock.t)
        with self.assertRaises(InvalidMfaCode):
            auth.complete_mfa_login(result["challenge_token"], code,
                                    ip="198.51.100.7")


class TestL4ConfirmStepUpMandatory(unittest.TestCase):
    def test_omitted_or_wrong_password_refused_pending_kept(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user(EMAIL, PW)
        start = auth.begin_mfa_enrolment(user["id"], PW)
        code = totp_at(decode_secret_b32(start["secret"]), clock.t)
        for bad_password in (None, "", "galat-password-235", 12345):
            with self.assertRaises(InvalidCredentials,
                                   msg=repr(bad_password)):
                auth.confirm_mfa_enrolment(user["id"], code,
                                           password=bad_password)
            self.assertTrue(auth.mfa_status(user["id"])["pending"])
            self.assertFalse(auth.mfa_status(user["id"])["enabled"])
        confirmed = auth.confirm_mfa_enrolment(user["id"], code,
                                               password=PW)
        self.assertTrue(confirmed["enabled"])
        self.assertTrue(confirmed["recovery_codes"])


# --------------------------------------------------------------------- L5

class TestL5IdleExpiredKeepToken(unittest.TestCase):
    def test_idle_expired_session_not_rotated_live_one_is(self):
        auth, clock = make_auth(session_idle_seconds=3600,
                                session_ttl_seconds=86400)
        self.addCleanup(auth.close)
        user = auth.create_user(EMAIL, PW)
        live = auth.authenticate(EMAIL, PW)["session_token"]
        rotated = auth.change_password(user["id"], PW, NEW_PW,
                                       keep_session_token=live)
        self.assertIsNotNone(rotated)
        self.assertIsNone(auth.validate_session(live))
        self.assertIsNotNone(auth.validate_session(rotated))
        # Idle past the limit, never validated since: dead, and a
        # password change must not resurrect it into a fresh token.
        clock.advance(3601)
        result = auth.change_password(user["id"], NEW_PW, PW,
                                      keep_session_token=rotated)
        self.assertIsNone(result)
        self.assertIsNone(auth.validate_session(rotated))


# --------------------------------------------------------------------- L6

class TestL6EmailShape(unittest.TestCase):
    def test_create_user_rejects_lax_shapes(self):
        auth, _clock = make_auth()
        self.addCleanup(auth.close)
        for bad in ("a\x01b@example.com", "a..b@example.com",
                    "x@y.z", ".a@example.com", "a.@example.com",
                    "a@-example.com", "a@example.c",
                    "उपयोगकर्ता@example.com", "a b@example.com",
                    "a@example", "a@@example.com"):
            with self.assertRaises(AuthError, msg=repr(bad)):
                auth.create_user(bad, PW)
        good = "a.b" + "+tag@" + "sub.example.com"
        ok = auth.create_user(good, PW)
        self.assertEqual(ok["email"], good)

    def test_kelvin_confusable_still_collides(self):
        auth, _clock = make_auth()
        self.addCleanup(auth.close)
        auth.create_user("k@example.com", PW)
        with self.assertRaises(UserAlreadyExists):
            auth.create_user("K@example.com", PW)  # Kelvin sign

    def test_legacy_account_can_still_log_in(self):
        auth, _clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user(EMAIL, PW)
        auth._conn.execute("UPDATE users SET email='x@y.z'"
                           " WHERE id=?", (user["id"],))
        auth._conn.commit()
        result = auth.authenticate("x@y.z", PW, ip="198.51.100.7")
        self.assertIn("session_token", result)


# ------------------------------------------------------------------ L7, L8

class FastTransport:
    name = "outbox"

    def __init__(self):
        self.bodies = []

    def send(self, msg):
        self.bodies.append(msg.get_content())
        return "fast-id"


class TestL7SlowOtpSend(unittest.TestCase):
    def test_slow_send_fails_honestly_newer_code_survives(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            fast = FastTransport()
            svc = EmailOtpService(Path(tmp) / "email.db", fast,
                                  secret=SECRET, clock=clock)
            self.addCleanup(svc.close)
            outer_bodies = []

            class SlowTransport:
                name = "smtp"

                def send(self, msg):
                    outer_bodies.append(msg.get_content())
                    clock.advance(121)  # past the 120 s pending purge
                    svc.transport = fast
                    svc.issue_otp("login", EMAIL, ip="198.51.100.7")
                    return "slow-id"

            svc.transport = SlowTransport()
            with self.assertRaises(EmailError):
                svc.issue_otp("login", EMAIL, ip="198.51.100.7")
            slow_code = code_from(outer_bodies[-1])
            new_code = code_from(fast.bodies[-1])
            # The newer live code was not superseded/deleted by the
            # slow issue's late commit (incl. rowid-reuse aliasing).
            self.assertTrue(svc.verify_otp("login", EMAIL, new_code))
            if slow_code != new_code:
                self.assertFalse(
                    svc.verify_otp("login", EMAIL, slow_code))


class TestL8FailedSendSpendsBudget(unittest.TestCase):
    def test_always_failing_transport_is_rate_limited(self):
        calls = []

        class FailingTransport:
            name = "smtp"

            def send(self, msg):
                calls.append(1)
                raise EmailError("fake send failure")

        with tempfile.TemporaryDirectory() as tmp:
            svc = EmailOtpService(Path(tmp) / "email.db",
                                  FailingTransport(), secret=SECRET,
                                  issue_limit=3)
            self.addCleanup(svc.close)
            for _ in range(3):
                with self.assertRaises(EmailError):
                    svc.issue_otp("login", EMAIL, ip="198.51.100.7")
            with self.assertRaises(OtpRateLimited):
                svc.issue_otp("login", EMAIL, ip="198.51.100.7")
            self.assertEqual(len(calls), 3)  # no 4th mail attempt


# --------------------------------------------------------------------- L9

class TestL9RateLimiterEdges(unittest.TestCase):
    def test_duplicate_bucket_charged_once(self):
        clock = FakeClock()
        limiter = RateLimiter(":memory:", clock=clock)
        self.addCleanup(limiter.close)
        rule = Rule(limit=1, window_seconds=60)
        decision = limiter.check_many([("k", rule), ("k", rule)])
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 0)
        self.assertEqual(limiter.event_count(), 1)
        self.assertFalse(
            limiter.check_many([("k", rule), ("k", rule)]).allowed)
        self.assertEqual(limiter.event_count(), 1)

    def test_same_bucket_two_rules_one_event_both_enforced(self):
        clock = FakeClock()
        limiter = RateLimiter(":memory:", clock=clock)
        self.addCleanup(limiter.close)
        decision = limiter.check_many(
            [("k", Rule(limit=1, window_seconds=60)),
             ("k", Rule(limit=10, window_seconds=3600))])
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 0)  # tightest rule
        self.assertEqual(limiter.event_count(), 1)

    def test_prune_respects_custom_long_window(self):
        clock = FakeClock()
        limiter = RateLimiter(":memory:", clock=clock)
        self.addCleanup(limiter.close)
        rule = Rule(limit=1, window_seconds=86400)  # 1/day custom
        self.assertTrue(limiter.hit("daily", rule).allowed)
        clock.advance(3700)  # past the longest preset window (1 h)
        self.assertEqual(limiter.prune(), 0)
        self.assertFalse(limiter.hit("daily", rule).allowed)
        clock.advance(86400)
        self.assertEqual(limiter.prune(), 1)
        self.assertTrue(limiter.hit("daily", rule).allowed)

    def test_infinite_or_nan_window_refused(self):
        for bad in (float("inf"), float("nan"), 0, -5, "60", True):
            with self.assertRaises(ValueError, msg=repr(bad)):
                Rule(limit=1, window_seconds=bad)


# -------------------------------------------------------------------- L10

class TestL10MultiInstanceThrottle(unittest.TestCase):
    def test_concurrent_failures_none_lost(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "auth.db")
            clock = FakeClock()
            a, _ = make_auth(clock, db=db)
            b, _ = make_auth(clock, db=db)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            a.create_user(EMAIL, PW)
            barrier = threading.Barrier(10)
            for svc in (a, b):
                original = svc._verify

                def synced(password, stored, _orig=original, **kwargs):
                    barrier.wait(timeout=15)
                    return _orig(password, stored, **kwargs)

                svc._verify = synced
            outcomes = []

            def attempt(svc):
                try:
                    svc.authenticate(EMAIL, "galat-password-235",
                                     ip="198.51.100.7")
                    outcomes.append("ok")
                except InvalidCredentials:
                    outcomes.append("invalid")
                except RateLimited:
                    outcomes.append("limited")

            threads = [threading.Thread(
                target=attempt, args=(a if i % 2 == 0 else b,))
                for i in range(10)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(outcomes.count("invalid"), 10, outcomes)
            counts = [row[0] for row in a._conn.execute(
                "SELECT failure_count FROM login_throttle")]
            self.assertEqual(max(counts), 10)  # ip+account key
            with self.assertRaises(RateLimited):
                a.authenticate(EMAIL, "galat-password-235",
                               ip="198.51.100.7")


# -------------------------------------------------------------------- L11

class TestL11IpCanonicalisation(unittest.TestCase):
    MAPPED = "::ffff:198.51.100.7"
    PLAIN = "198.51.100.7"

    def test_canonical_ip_folds_mapped(self):
        self.assertEqual(canonical_ip(self.MAPPED), self.PLAIN)
        self.assertEqual(canonical_ip("::ffff:c633:6407"), self.PLAIN)
        self.assertEqual(canonical_ip("2001:0db8:0000::1"),
                         "2001:db8::1")
        self.assertEqual(canonical_ip("unknown"), "unknown")

    def test_proxy_and_rate_limit_resolution(self):
        headers = {"X-Forwarded-For": self.MAPPED}
        self.assertEqual(
            resolve_client_ip("127.0.0.1", headers,
                              trusted_proxy=True), self.PLAIN)
        self.assertTrue(is_loopback_peer("::ffff:127.0.0.1"))
        self.assertEqual(
            client_ip("127.0.0.1", self.MAPPED, trusted_proxy=True),
            self.PLAIN)
        self.assertEqual(ip_key("login", self.MAPPED),
                         ip_key("login", self.PLAIN))

    def test_rate_bucket_shared_across_spellings(self):
        clock = FakeClock()
        limiter = RateLimiter(":memory:", clock=clock)
        self.addCleanup(limiter.close)
        rule = Rule(limit=1, window_seconds=60)
        self.assertTrue(limiter.check_request(
            "login", ip=self.MAPPED, rule=rule).allowed)
        self.assertFalse(limiter.check_request(
            "login", ip=self.PLAIN, rule=rule).allowed)

    def test_login_throttle_shared_across_spellings(self):
        auth, _clock = make_auth()
        self.addCleanup(auth.close)
        auth.create_user(EMAIL, PW)
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, "galat-password-235",
                                  ip=self.MAPPED)
        with self.assertRaises(RateLimited):
            auth.authenticate(EMAIL, "galat-password-235",
                              ip=self.PLAIN)

    def test_otp_ip_bucket_shared_across_spellings(self):
        with tempfile.TemporaryDirectory() as tmp:
            svc = EmailOtpService(Path(tmp) / "email.db",
                                  FastTransport(), secret=SECRET,
                                  issue_limit=1)
            self.addCleanup(svc.close)
            svc.issue_otp("login", EMAIL, ip=self.MAPPED)
            with self.assertRaises(OtpRateLimited):
                svc.issue_otp("login", "other@example.com",
                              ip=self.PLAIN)

    def test_mfa_challenge_completes_across_spellings(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user(EMAIL, PW)
        secret, _codes = enrol(auth, user["id"], clock)
        clock.advance(31)
        result = auth.authenticate(EMAIL, PW, ip=self.MAPPED)
        code = totp_at(decode_secret_b32(secret), clock.t)
        done = auth.complete_mfa_login(result["challenge_token"],
                                       code, ip=self.PLAIN)
        self.assertIn("session_token", done)


if __name__ == "__main__":
    unittest.main()
