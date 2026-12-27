"""Task 203 tests — Audit5 auth Mediums M1/M2/M3 (+ L1/L8 cap bypasses).

M1: NaN/Infinity API-key ttl/expires_at must not mint a never-expiring
    member key; non-JSON constants refused at parse time.
M2: wrong MFA guesses count per account across challenges/IPs and lock
    MFA guessing; password login still reaches step 2; correct code
    works after lockout expiry; success resets the counter.
M3: two service instances on one DB — one MFA challenge+code mints
    exactly one session; one email OTP verifies exactly once.
Fake demo data only, fully offline.

Run: python3 -m unittest tests.test_audit5_auth_task203 -v
"""

from __future__ import annotations

import json
import math
import re
import sys
import tempfile
import threading
import unittest
from email import policy
from email.parser import BytesParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor, ApiKeyService, ValidationError
from gharbase.app import _reject_json_constant
from gharbase.auth import AuthConfig, AuthService, InvalidMfaCode
from gharbase.email_otp import EmailOtpService, OutboxTransport
from gharbase.totp import decode_secret_b32, totp_at

EMAIL = "member@example.com"
_PW = "Kitaab!" + "Ghoda-" + "42x"
_OTP_S = "demo-otp-" + "secret-" + "0123456789abcdef"


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_for(secret_b32, clock, offset=0):
    return totp_at(decode_secret_b32(secret_b32), clock.t + offset)


def wrong_code(secret_b32, clock):
    correct = code_for(secret_b32, clock)
    return "000000" if correct != "000000" else "111111"


class MfaBase(unittest.TestCase):
    db_path = ":memory:"

    def setUp(self):
        self.clock = FakeClock()
        self.cfg = AuthConfig(scrypt_n=2 ** 12,
                              allow_test_scrypt_params=True,
                              now_fn=self.clock)
        self.auth = AuthService(self.db_path, self.cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(EMAIL, _PW)

    def enrol(self, auth=None, user=None):
        auth = auth or self.auth
        user = user or self.user
        start = auth.begin_mfa_enrolment(user["id"], _PW)
        confirmed = auth.confirm_mfa_enrolment(
            user["id"], code_for(start["secret"], self.clock),
            password=_PW)  # Audit6 L4
        self.clock.advance(30)  # enrol code must not replay
        return start["secret"], confirmed["recovery_codes"]

    def challenge(self, auth=None, ip="10.0.0.1"):
        auth = auth or self.auth
        result = auth.authenticate(EMAIL, _PW, ip=ip)
        self.assertTrue(result["mfa_required"])
        self.assertNotIn("session_token", result)
        return result["challenge_token"]


# --------------------------------------------------------------------- M1

class TestM1NonFiniteKeyExpiry(unittest.TestCase):
    def setUp(self):
        self.keys = ApiKeyService(":memory:")
        self.addCleanup(self.keys.close)
        self.member = Actor("2", is_admin=False)
        self.admin = Actor("1", is_admin=True)

    def row_count(self):
        return self.keys._conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0]

    def test_member_nan_inf_ttl_and_expires_at_refused_no_row(self):
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValidationError):
                self.keys.create_key(self.member, "k", ["read"],
                                     ttl_seconds=bad)
            with self.assertRaises(ValidationError):
                self.keys.create_key(self.member, "k", ["read"],
                                     expires_at=bad)
        self.assertEqual(self.row_count(), 0)

    def test_admin_nonfinite_refused_but_explicit_none_still_works(self):
        for bad in (math.nan, math.inf):
            with self.assertRaises(ValidationError):
                self.keys.create_key(self.admin, "k", ["read"],
                                     ttl_seconds=bad)
            with self.assertRaises(ValidationError):
                self.keys.create_key(self.admin, "k", ["read"],
                                     expires_at=bad)
        created = self.keys.create_key(self.admin, "k", ["read"],
                                       ttl_seconds=None)
        self.assertIsNone(created.info.expires_at)

    def test_member_finite_ttl_still_works_and_bool_refused(self):
        created = self.keys.create_key(self.member, "k", ["read"],
                                       ttl_seconds=3600)
        self.assertIsNotNone(created.info.expires_at)
        with self.assertRaises(ValidationError):
            self.keys.create_key(self.member, "k", ["read"],
                                 ttl_seconds=True)
        with self.assertRaises(ValidationError):
            self.keys.create_key(self.member, "k", ["read"],
                                 expires_at="tomorrow")

    def test_json_constants_refused_at_parse(self):
        for body in ('{"ttl_seconds": NaN}', '{"ttl_seconds": Infinity}',
                     '{"ttl_seconds": -Infinity}'):
            with self.assertRaises(ValueError):
                json.loads(body, parse_constant=_reject_json_constant)
        self.assertEqual(
            json.loads('{"ttl_seconds": 3600}',
                       parse_constant=_reject_json_constant),
            {"ttl_seconds": 3600})


# --------------------------------------------------------------------- M2

class TestM2PerAccountMfaCap(MfaBase):
    def test_wrong_guesses_across_challenges_and_ips_lock_account(self):
        secret, _ = self.enrol()
        bad = wrong_code(secret, self.clock)
        # 3 wrong on one challenge/IP, then a fresh password login
        # (fresh challenge, different IP) and 2 more = 5 total.
        ch = self.challenge(ip="10.0.0.1")
        for _ in range(3):
            with self.assertRaises(InvalidMfaCode):
                self.auth.complete_mfa_login(ch, bad, ip="10.0.0.1")
        ch = self.challenge(ip="10.0.0.2")
        for _ in range(2):
            with self.assertRaises(InvalidMfaCode):
                self.auth.complete_mfa_login(ch, bad, ip="10.0.0.2")
        # Account MFA guessing is now locked: even the correct code
        # on a fresh challenge/IP is refused...
        ch = self.challenge(ip="10.0.0.3")  # password still reaches step 2
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                ch, code_for(secret, self.clock), ip="10.0.0.3")
        # ...until the lockout passes; then a correct code works.
        self.clock.advance(self.cfg.mfa_code_lockout_seconds + 31)
        ch = self.challenge(ip="10.0.0.3")
        result = self.auth.complete_mfa_login(
            ch, code_for(secret, self.clock), ip="10.0.0.3")
        self.assertIn("session_token", result)

    def test_success_resets_account_counter(self):
        secret, _ = self.enrol()
        bad = wrong_code(secret, self.clock)
        for _round in range(2):
            ch = self.challenge()
            for _ in range(4):  # under the cap of 5
                with self.assertRaises(InvalidMfaCode):
                    self.auth.complete_mfa_login(ch, bad, ip="10.0.0.1")
            result = self.auth.complete_mfa_login(
                ch, code_for(secret, self.clock), ip="10.0.0.1")
            self.assertIn("session_token", result)
            self.clock.advance(30)  # next TOTP window

    def test_unicode_digit_code_refused_and_counted(self):
        # Audit5 L1: Arabic-Indic digits used to raise TypeError
        # (HTTP 500) without counting the attempt.
        secret, _ = self.enrol()
        ch = self.challenge()
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(ch, "١٢٣٤٥٦", ip="10.0.0.1")
        row = self.auth._conn.execute(
            "SELECT attempts FROM mfa_totp WHERE user_id = ?",
            (self.user["id"],)).fetchone()
        self.assertEqual(row["attempts"], 1)

    def test_admin_self_reset_guesses_capped(self):
        # Audit5 L8: self-reset goes through the same gate.
        admin = self.auth.create_user("admin@example.com", _PW,
                                      role="admin")
        secret, _ = self.enrol(user=admin)
        bad = wrong_code(secret, self.clock)
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                self.auth.admin_reset_mfa(
                    admin["id"], admin_id=admin["id"],
                    admin_password=_PW, code=bad)
        with self.assertRaises(InvalidMfaCode):
            self.auth.admin_reset_mfa(
                admin["id"], admin_id=admin["id"],
                admin_password=_PW,
                code=code_for(secret, self.clock))
        self.clock.advance(self.cfg.mfa_code_lockout_seconds + 31)
        self.assertTrue(self.auth.admin_reset_mfa(
            admin["id"], admin_id=admin["id"], admin_password=_PW,
            code=code_for(secret, self.clock)))


# --------------------------------------------------------------------- M3

class TestM3MultiInstanceRace(unittest.TestCase):
    def test_one_challenge_one_code_exactly_one_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "auth.db")
            clock = FakeClock()
            cfg = AuthConfig(scrypt_n=2 ** 12,
                             allow_test_scrypt_params=True, now_fn=clock)
            a = AuthService(db, cfg)
            b = AuthService(db, cfg)
            try:
                user = a.create_user(EMAIL, _PW)
                start = a.begin_mfa_enrolment(user["id"], _PW)
                a.confirm_mfa_enrolment(
                    user["id"], code_for(start["secret"], clock),
                    password=_PW)  # Audit6 L4
                clock.advance(30)
                result = a.authenticate(EMAIL, _PW, ip="10.0.0.1")
                challenge = result["challenge_token"]
                code = code_for(start["secret"], clock)
                barrier = threading.Barrier(2)
                outcomes = []

                def attempt(svc):
                    barrier.wait(timeout=10)
                    try:
                        outcomes.append(("ok", svc.complete_mfa_login(
                            challenge, code, ip="10.0.0.1")))
                    except InvalidMfaCode:
                        outcomes.append(("refused", None))

                threads = [threading.Thread(target=attempt, args=(svc,))
                           for svc in (a, b)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30)
                self.assertEqual(
                    sorted(kind for kind, _ in outcomes),
                    ["ok", "refused"])
                sessions = a._conn.execute(
                    "SELECT COUNT(*) FROM sessions").fetchone()[0]
                self.assertEqual(sessions, 1)
            finally:
                a.close()
                b.close()

    def test_one_otp_verifies_exactly_once_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clock = FakeClock()
            svcs = [EmailOtpService(root / "email.db",
                                    OutboxTransport(root / f"outbox{i}"),
                                    secret=_OTP_S, clock=clock)
                    for i in range(2)]
            try:
                svcs[0].issue_otp("email_verify", EMAIL, ip="10.0.0.1")
                eml = sorted((root / "outbox0").glob("*.eml"))[-1]
                msg = BytesParser(policy=policy.default).parsebytes(
                    eml.read_bytes())
                code = re.search(r"(\d{6})", msg.get_content()).group(1)
                barrier = threading.Barrier(2)
                outcomes = []

                def attempt(svc):
                    barrier.wait(timeout=10)
                    outcomes.append(
                        svc.verify_otp("email_verify", EMAIL, code))

                threads = [threading.Thread(target=attempt, args=(svc,))
                           for svc in svcs]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30)
                self.assertEqual(sorted(outcomes), [False, True])
            finally:
                for svc in svcs:
                    svc.close()


if __name__ == "__main__":
    unittest.main()
