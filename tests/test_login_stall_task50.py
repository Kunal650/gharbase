"""Task 50 login-stall tests — scrypt verify outside the auth lock.

Proves, with relative timing only (the test box is shared/noisy):
- a wrong-password burst no longer stalls validate_session for an
  existing session (before the fix, one validate waited the whole
  burst wall time);
- rate limiting stays exact under concurrency: 20 concurrent wrong
  passwords on one account split exactly 10x401 + 10x429 (in-flight
  reservation), same for an unknown account (no enumeration leak);
- steady-state validate_session writes nothing (sqlite total_changes
  delta 0), touches at most once per throttle window;
- idle and absolute session expiry still enforced;
- a password changed / account deactivated mid-verify cannot mint a
  session on stale proof; change_password CAS likewise.

Run: python3 -m unittest discover -s tests -v   (from repo root)
Fake demo data only, fully offline.
"""

from __future__ import annotations

import statistics
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import auth as auth_mod
from gharbase.auth import (
    AuthConfig,
    AuthService,
    InvalidCredentials,
    RateLimited,
    hash_password,
    verify_password,
)

EMAIL = "admin@example.in"
DEMO_PASSWORD = "Demo-" + "Kunji-12345!"
WRONG = "galat-kunji-999"


def make_auth(**overrides) -> AuthService:
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     **overrides)
    auth = AuthService(":memory:", cfg)
    token = auth.issue_first_admin_setup_token()
    auth.create_first_admin(EMAIL, DEMO_PASSWORD, token)
    return auth


def burst(auth: AuthService, email: str, count: int, ip: str) -> list[str]:
    """Fire `count` concurrent wrong-password logins; return outcomes."""
    outcomes: list[str] = []
    barrier = threading.Barrier(count + 1)

    def attempt() -> None:
        barrier.wait(timeout=60)
        try:
            auth.authenticate(email, WRONG, ip=ip)
            outcomes.append("ok?!")
        except InvalidCredentials:
            outcomes.append("401")
        except RateLimited:
            outcomes.append("429")

    threads = [threading.Thread(target=attempt) for _ in range(count)]
    for t in threads:
        t.start()
    barrier.wait(timeout=60)
    for t in threads:
        t.join(timeout=60)
    return outcomes


class LoginStallTest(unittest.TestCase):
    def test_burst_does_not_stall_session_validation(self) -> None:
        # Heavier scrypt so one verify is a clear unit of stall.
        cfg = AuthConfig(scrypt_n=2 ** 14, allow_test_scrypt_params=True)
        auth = AuthService(":memory:", cfg)
        token = auth.issue_first_admin_setup_token()
        auth.create_first_admin(EMAIL, DEMO_PASSWORD, token)
        session = auth.authenticate(EMAIL, DEMO_PASSWORD,
                                    ip="10.0.0.1")["session_token"]

        stored = hash_password(DEMO_PASSWORD, n=2 ** 14)
        # Task 163: median of 3 -- one unusually fast/slow verify
        # must not move the ratio bound below.
        singles = []
        for _ in range(3):
            t0 = time.perf_counter()
            self.assertFalse(verify_password(WRONG, stored))
            singles.append(time.perf_counter() - t0)
        single = statistics.median(singles)

        outcomes: list[str] = []
        barrier = threading.Barrier(11)

        def attempt() -> None:
            barrier.wait(timeout=60)
            try:
                auth.authenticate(EMAIL, WRONG, ip="10.0.0.2")
                outcomes.append("ok?!")
            except InvalidCredentials:
                outcomes.append("401")
            except RateLimited:
                outcomes.append("429")

        threads = [threading.Thread(target=attempt) for _ in range(10)]
        for t in threads:
            t.start()
        t0 = time.perf_counter()
        barrier.wait(timeout=60)
        during = []
        while any(t.is_alive() for t in threads):
            s0 = time.perf_counter()
            self.assertIsNotNone(auth.validate_session(session))
            during.append(time.perf_counter() - s0)
        for t in threads:
            t.join(timeout=60)
        burst_wall = time.perf_counter() - t0

        self.assertEqual(sorted(outcomes), ["401"] * 10)
        self.assertTrue(during, "no validate ran during the burst")
        # Shape assertions (relative, load-tolerant): before the fix the
        # worst validate waited ~the whole burst wall (lock held across
        # every scrypt). After: validates only share CPU, so even the
        # worst is a small fraction of the burst, and the median stays
        # far below one verify.
        self.assertLess(max(during), burst_wall / 3,
                        f"max validate {max(during):.3f}s vs burst "
                        f"{burst_wall:.3f}s (single verify {single:.3f}s)")
        self.assertLess(statistics.median(during), single / 4)

    def test_concurrent_burst_rate_limit_exact_known_account(self) -> None:
        auth = make_auth()
        outcomes = burst(auth, EMAIL, 20, ip="10.0.1.1")
        self.assertEqual(outcomes.count("401"), 10, outcomes)
        self.assertEqual(outcomes.count("429"), 10, outcomes)
        # Locked now: even the correct password is refused.
        with self.assertRaises(RateLimited):
            auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.1.1")

    def test_concurrent_burst_rate_limit_exact_unknown_account(self) -> None:
        auth = make_auth()
        outcomes = burst(auth, "koi-nahi@example.in", 20, ip="10.0.1.2")
        # Identical split to a known account: no enumeration signal.
        self.assertEqual(outcomes.count("401"), 10, outcomes)
        self.assertEqual(outcomes.count("429"), 10, outcomes)

    def test_sequential_rate_limit_exact_and_success_clears(self) -> None:
        auth = make_auth()
        for _ in range(9):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, WRONG, ip="10.0.2.1")
        # Success before the threshold clears account-scoped failures.
        auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.2.1")
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, WRONG, ip="10.0.2.1")
        with self.assertRaises(RateLimited):
            auth.authenticate(EMAIL, WRONG, ip="10.0.2.1")
        with self.assertRaises(RateLimited):
            auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.2.1")

    def test_unknown_and_known_failure_identical(self) -> None:
        auth = make_auth()
        with self.assertRaises(InvalidCredentials) as known:
            auth.authenticate(EMAIL, WRONG, ip="10.0.3.1")
        with self.assertRaises(InvalidCredentials) as unknown:
            auth.authenticate("koi-nahi@example.in", WRONG, ip="10.0.3.1")
        self.assertEqual(str(known.exception), str(unknown.exception))

    def test_inflight_reservation_released_after_success(self) -> None:
        # 15 concurrent CORRECT logins: 10 admitted at once, the rest
        # get the cheap short 429, and no reservation leaks afterwards.
        auth = make_auth()
        outcomes: list[str] = []
        barrier = threading.Barrier(16)

        def attempt() -> None:
            barrier.wait(timeout=60)
            try:
                auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.4.1")
                outcomes.append("ok")
            except RateLimited:
                outcomes.append("429")

        threads = [threading.Thread(target=attempt) for _ in range(15)]
        for t in threads:
            t.start()
        barrier.wait(timeout=60)
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(outcomes.count("ok"), 10, outcomes)
        self.assertEqual(outcomes.count("429"), 5, outcomes)
        self.assertEqual(auth._login_inflight, {})
        # Immediately usable again (no stuck reservation, no lockout).
        auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.4.1")


class SessionReadPathTest(unittest.TestCase):
    def test_steady_state_validate_writes_nothing(self) -> None:
        clock = [1_000_000.0]
        auth = make_auth(now_fn=lambda: clock[0])
        session = auth.authenticate(EMAIL, DEMO_PASSWORD,
                                    ip="10.0.5.1")["session_token"]
        before = auth._conn.total_changes
        for _ in range(50):
            self.assertIsNotNone(auth.validate_session(session))
        self.assertEqual(auth._conn.total_changes - before, 0,
                         "steady-state validate_session must not write")
        # Past the 60s touch throttle: exactly one touch write...
        clock[0] += 61
        self.assertIsNotNone(auth.validate_session(session))
        self.assertEqual(auth._conn.total_changes - before, 1)
        # ...then read-only again.
        for _ in range(50):
            self.assertIsNotNone(auth.validate_session(session))
        self.assertEqual(auth._conn.total_changes - before, 1)

    def test_idle_expiry_enforced(self) -> None:
        clock = [1_000_000.0]
        auth = make_auth(now_fn=lambda: clock[0],
                         admin_session_idle_seconds=100,
                         admin_session_ttl_seconds=1000,
                         session_touch_throttle_seconds=10)
        session = auth.authenticate(EMAIL, DEMO_PASSWORD,
                                    ip="10.0.5.2")["session_token"]
        clock[0] += 90
        self.assertIsNotNone(auth.validate_session(session))  # touches
        clock[0] += 90  # 90s since touch: still alive
        self.assertIsNotNone(auth.validate_session(session))
        clock[0] += 101  # idle past 100s: dead, row deleted
        self.assertIsNone(auth.validate_session(session))
        clock[0] -= 50  # cannot be revived by winding back
        self.assertIsNone(auth.validate_session(session))

    def test_absolute_expiry_enforced_despite_activity(self) -> None:
        clock = [1_000_000.0]
        auth = make_auth(now_fn=lambda: clock[0],
                         admin_session_idle_seconds=100,
                         admin_session_ttl_seconds=300,
                         session_touch_throttle_seconds=10)
        session = auth.authenticate(EMAIL, DEMO_PASSWORD,
                                    ip="10.0.5.3")["session_token"]
        for _ in range(5):  # active every 50s, idle never trips
            clock[0] += 50
            self.assertIsNotNone(auth.validate_session(session))
        clock[0] += 51  # 301s since creation: absolute cap wins
        self.assertIsNone(auth.validate_session(session))


class MidVerifyRaceTest(unittest.TestCase):
    """State changed while scrypt ran unlocked must not be bypassed."""

    def _patch_verify(self, side_effect):
        real = auth_mod.verify_password

        def wrapper(password, stored, **kwargs):
            side_effect()
            return real(password, stored, **kwargs)

        return mock.patch.object(auth_mod, "verify_password", wrapper)

    def test_password_changed_mid_verify_mints_no_session(self) -> None:
        auth = make_auth()
        user = auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.6.1")["user"]

        def change() -> None:
            with auth._lock:
                auth._conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (hash_password("Nayi-Kunji-" + "67890!", n=2 ** 12),
                     user["id"]))
                auth._conn.commit()

        with self._patch_verify(change):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.6.2")
        # New password works; reservation did not leak.
        auth.authenticate(EMAIL, "Nayi-Kunji-" + "67890!", ip="10.0.6.2")
        self.assertEqual(auth._login_inflight, {})

    def test_deactivated_mid_verify_mints_no_session(self) -> None:
        auth = make_auth()
        user = auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.6.3")["user"]

        def deactivate() -> None:
            with auth._lock:
                auth._conn.execute(
                    "UPDATE users SET is_active = 0 WHERE id = ?",
                    (user["id"],))
                auth._conn.commit()

        with self._patch_verify(deactivate):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.6.4")

    def test_change_password_works_and_revokes_others(self) -> None:
        auth = make_auth()
        first = auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.7.1")
        second = auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.7.1")
        # Audit2 M2: the kept session is ROTATED, not kept alive --
        # the old token dies and a fresh replacement is returned.
        rotated = auth.change_password(
            first["user"]["id"], DEMO_PASSWORD, "Nayi-Kunji-" + "67890!",
            keep_session_token=first["session_token"])
        self.assertIsNotNone(rotated)
        self.assertNotEqual(rotated, first["session_token"])
        self.assertIsNone(auth.validate_session(first["session_token"]))
        self.assertIsNotNone(auth.validate_session(rotated))
        self.assertIsNone(auth.validate_session(second["session_token"]))
        with self.assertRaises(InvalidCredentials):
            auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.7.2")
        auth.authenticate(EMAIL, "Nayi-Kunji-" + "67890!", ip="10.0.7.2")
        with self.assertRaises(InvalidCredentials):
            auth.change_password(first["user"]["id"], WRONG,
                                 "Teesri-Kunji-111!")

    def test_change_password_cas_loses_to_concurrent_change(self) -> None:
        auth = make_auth()
        user = auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.7.3")["user"]

        def change() -> None:
            with auth._lock:
                auth._conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (hash_password("Pehle-" + "Badli-222!", n=2 ** 12),
                     user["id"]))
                auth._conn.commit()

        with self._patch_verify(change):
            with self.assertRaises(InvalidCredentials):
                auth.change_password(user["id"], DEMO_PASSWORD,
                                     "Nayi-Kunji-" + "67890!")
        # The concurrent change stands; ours did not overwrite it.
        auth.authenticate(EMAIL, "Pehle-Badli-222!", ip="10.0.7.4")


class HashUpgradeTest(unittest.TestCase):
    def test_hash_upgraded_on_login_after_param_raise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "auth.db")
            weak = AuthService(db, AuthConfig(
                scrypt_n=2 ** 12, allow_test_scrypt_params=True))
            token = weak.issue_first_admin_setup_token()
            weak.create_first_admin(EMAIL, DEMO_PASSWORD, token)
            weak.close()
            strong = AuthService(db, AuthConfig(
                scrypt_n=2 ** 14, allow_test_scrypt_params=True))
            try:
                strong.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.8.1")
                with strong._lock:
                    stored = strong._conn.execute(
                        "SELECT password_hash FROM users WHERE email = ?",
                        (EMAIL,)).fetchone()[0]
                self.assertIn("n=16384", stored)
                # Still logs in with the upgraded hash.
                strong.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.8.1")
            finally:
                strong.close()


if __name__ == "__main__":
    unittest.main()
