"""Task 211: Audit5 Lows batch 1 (auth L1-L8 + data L1-L3).

Run: python3 -m unittest tests.test_audit5_lows1_task211 -v
"""
from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from gharbase.api_keys import Actor as KeyActor, ApiKeyService, ValidationError as KeyValidationError
from gharbase.auth import (AuthConfig, AuthService, InvalidMfaCode)
from gharbase.email_otp import EmailConfigError, EmailOtpService, OutboxTransport
from gharbase.proxy import host_allowed, normalise_allowed_hosts
from gharbase.rate_limit import RateLimiter
from gharbase.storage import StorageError, UnsafeArchiveError, UploadJail
from gharbase.table_api import Actor, TableAPI, ValidationError
from gharbase.totp import decode_secret_b32, match_totp_counter, totp_at

PW = "subah-ki-chai-211-line"
ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_auth(clock=None):
    clock = clock or FakeClock()
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     now_fn=clock)
    return AuthService(":memory:", cfg), clock


class TestAuthL1Unicode(unittest.TestCase):
    def test_unicode_digit_totp_is_none_not_typeerror(self):
        secret = b"12345678901234567890"
        # Arabic-Indic digits: isdigit() True, compare_digest crashes.
        self.assertIsNone(match_totp_counter(secret, "١٢٣٤٥٦", 1000.0))

    def test_unicode_digit_mfa_attempt_counted(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", PW)
        start = auth.begin_mfa_enrolment(user["id"], PW)
        code = totp_at(decode_secret_b32(start["secret"]), clock.t)
        auth.confirm_mfa_enrolment(user["id"], code, password=PW)
        clock.advance(31)
        login = auth.authenticate("member@example.com", PW, ip="1.2.3.4")
        self.assertTrue(login["mfa_required"])
        with self.assertRaises(InvalidMfaCode):
            auth.complete_mfa_login(login["challenge_token"], "١٢٣٤٥٦",
                                    ip="1.2.3.4")
        row = auth._conn.execute(
            "SELECT attempts FROM mfa_challenges").fetchone()
        self.assertEqual(row[0], 1)


class TestAuthL2NatBucket(unittest.TestCase):
    def test_co_tenant_cannot_lock_victim_credential_change(self):
        clock = FakeClock()
        limiter = RateLimiter(":memory:", clock=clock)
        self.addCleanup(limiter.close)
        for _ in range(10):
            self.assertTrue(limiter.check_request(
                "credential_change", ip="9.9.9.9", user_id=111).allowed)
        self.assertFalse(limiter.check_request(
            "credential_change", ip="9.9.9.9", user_id=111).allowed)
        # Victim behind same NAT: first try still allowed.
        self.assertTrue(limiter.check_request(
            "credential_change", ip="9.9.9.9", user_id=222).allowed)
        # Anonymous aggregate IP bucket still caps login.
        for _ in range(10):
            limiter.check_request("login", ip="9.9.9.9")
        self.assertFalse(
            limiter.check_request("login", ip="9.9.9.9").allowed)


class TestAuthL4Ipv6Host(unittest.TestCase):
    def test_ipv6_allowed_host_without_port_matches(self):
        allowed = normalise_allowed_hosts(["[2001:db8::1]"])
        self.assertEqual(allowed, ("[2001:db8::1]",))
        self.assertTrue(host_allowed("[2001:db8::1]", allowed))
        self.assertTrue(host_allowed("[2001:db8::1]:443", allowed))
        allowed2 = normalise_allowed_hosts(["[2001:db8::1]:443"])
        self.assertTrue(host_allowed("[2001:db8::1]:443", allowed2))
        self.assertFalse(host_allowed("[2001:db8::2]", allowed))


class TestAuthL5ThrottlePrune(unittest.TestCase):
    def test_prune_old_rows_keeps_active_lock(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        for i in range(20):
            auth._record_login_failure(f"fake{i}@example.com",
                                       "1.2.3.4", clock.t)
        count = auth._conn.execute(
            "SELECT COUNT(*) FROM login_throttle").fetchone()[0]
        self.assertGreater(count, 20)
        # Nothing pruned inside the window.
        self.assertEqual(auth.prune_login_throttle(), 0)
        # Active lock survives prune even after window passes.
        auth._conn.execute(
            "UPDATE login_throttle SET locked_until = ?"
            " WHERE rowid = (SELECT MIN(rowid) FROM login_throttle)",
            (clock.t + 100000,))
        auth._conn.commit()
        clock.advance(10000)
        removed = auth.prune_login_throttle()
        self.assertGreater(removed, 0)
        remaining = auth._conn.execute(
            "SELECT COUNT(*) FROM login_throttle").fetchone()[0]
        self.assertEqual(remaining, 1)


class TestAuthL6FutureOwnerKey(unittest.TestCase):
    def test_admin_cannot_mint_for_future_owner_when_users_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "gharbase.db")
            auth, _clock = make_auth()
            # Point auth at the same file the key service will use.
            auth.close()
            cfg = AuthConfig(scrypt_n=2 ** 12,
                             allow_test_scrypt_params=True)
            auth = AuthService(db, cfg)
            self.addCleanup(auth.close)
            admin = auth.create_user("admin@example.com", PW, role="admin")
            svc = ApiKeyService(db)
            self.addCleanup(svc.close)
            actor = KeyActor(str(admin["id"]), is_admin=True)
            with self.assertRaises(KeyValidationError):
                svc.create_key(actor, "future", ["read"],
                               owner_id="999999")
            ok = svc.create_key(actor, "mine", ["read"])
            self.assertTrue(ok.raw_key.startswith("gb_live_"))


class TestAuthL7Config(unittest.TestCase):
    def test_bad_auth_config_refused(self):
        for kw in ({"base_lockout_seconds": -5},
                   {"failure_window_seconds": -1},
                   {"setup_token_ttl_seconds": -1},
                   {"scrypt_n": 2 ** 30},
                   {"max_lockout_seconds": 10,
                    "base_lockout_seconds": 60},
                   {"session_ttl_seconds": float("nan")}):
            merged = {"scrypt_n": 2 ** 12,
                      "allow_test_scrypt_params": True, **kw}
            cfg = AuthConfig(**merged)
            with self.assertRaises(ValueError, msg=str(kw)):
                cfg.validate()

    def test_bad_otp_config_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = OutboxTransport(Path(tmp) / "outbox")
            for kw in ({"secret": "x"},
                       {"secret": "s" * 32, "otp_ttl_seconds": -5},
                       {"secret": "s" * 32, "otp_max_attempts": 10 ** 9},
                       {"secret": "s" * 32, "issue_limit": 10 ** 9}):
                with self.assertRaises(EmailConfigError, msg=str(kw)):
                    EmailOtpService(Path(tmp) / "email.db", transport,
                                    **kw)


class TestAuthL8SelfResetGate(unittest.TestCase):
    def test_wrong_self_reset_codes_lock(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("admin@example.com", PW, role="admin")
        start = auth.begin_mfa_enrolment(user["id"], PW)
        code = totp_at(decode_secret_b32(start["secret"]), clock.t)
        auth.confirm_mfa_enrolment(user["id"], code, password=PW)
        clock.advance(31)
        good = totp_at(decode_secret_b32(start["secret"]), clock.t)
        wrong = "000000" if good != "000000" else "111111"
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                auth.admin_reset_mfa(user["id"], admin_id=user["id"],
                                     admin_password=PW, code=wrong)
        # Even the correct code is refused during lockout.
        with self.assertRaises(InvalidMfaCode):
            auth.admin_reset_mfa(user["id"], admin_id=user["id"],
                                 admin_password=PW, code=good)


class TestDataLows(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("grahak", [
            {"name": "naam", "type": "text"},
            {"name": "gupt_code", "type": "text", "unique": True,
             "hidden": True},
            {"name": "sku", "type": "text", "unique": True},
        ], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)

    def test_hidden_unique_not_named_to_member(self):
        desc = self.api.describe_table("grahak", ALICE)
        self.assertNotIn("gupt_code", str(desc["warnings"]))
        self.assertIn("sku", str(desc["warnings"]))
        desc_admin = self.api.describe_table("grahak", ADMIN)
        self.assertIn("gupt_code", str(desc_admin["warnings"]))

    def test_contains_needle_capped(self):
        with self.assertRaises(ValidationError):
            self.api.list_rows("grahak", ALICE,
                               filters=[("naam", "contains", "x" * 5000)])
        rows = self.api.list_rows(
            "grahak", ALICE, filters=[("naam", "contains", "ram")])
        self.assertEqual(rows["rows"], [])


class TestExtractCollisions(unittest.TestCase):
    def _jail_with_zip(self, tmp, entries):
        jail = UploadJail(Path(tmp) / "jail")
        self.addCleanup(jail.close)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in entries:
                zf.writestr(name, data)
        record = jail.store("owner1", "pack.zip", buf.getvalue())
        return jail, record

    def test_file_dir_collision_typed_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Refused at upload validation (typed), never raw OSError
            # mid-extract.
            with self.assertRaises(UnsafeArchiveError):
                self._jail_with_zip(tmp, [("a", b"x"), ("a/b.txt", b"y")])

    def test_long_component_typed_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(UnsafeArchiveError):
                self._jail_with_zip(tmp, [("x" * 300 + ".txt", b"y")])


if __name__ == "__main__":
    unittest.main()
