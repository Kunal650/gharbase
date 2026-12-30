"""Task 59 scrypt-semaphore tests — bounded password-operation memory.

Proves:
- concurrent scrypt peak never exceeds the configured bound, so the
  memory shape is capped (peak x ~128*n*r*p bytes) instead of scaling
  with burst size (Task 56: ~32 MiB per production verify, 10 parallel
  could OOM a 512 MB old laptop);
- rate limiting stays exact through the queue: 20 concurrent wrong
  passwords split exactly 10x401 + 10x429, known and unknown alike;
- queue timeout is an honest ServerBusy (503 at HTTP, Hindi), identical
  for known/unknown/malformed identifiers, records NO login failure,
  and leaks no in-flight reservation;
- validate_session is unaffected while every scrypt slot is occupied;
- hash paths (create_user) are bounded by the same semaphore.

Run: python3 -m unittest discover -s tests -v   (from repo root)
Fake demo data only, fully offline.
"""

from __future__ import annotations

import http.client
import json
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
    ServerBusy,
)

EMAIL = "admin@example.in"
DEMO_PASSWORD = "purana-lapto" + "p-mazboot-42"
WRONG = "galat-kunji-999"


def make_auth(**overrides) -> AuthService:
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     **overrides)
    auth = AuthService(":memory:", cfg)
    token = auth.issue_first_admin_setup_token()
    auth.create_first_admin(EMAIL, DEMO_PASSWORD, token)
    return auth


def burst(auth, email, count, ip):
    outcomes = []
    barrier = threading.Barrier(count + 1)

    def attempt():
        barrier.wait()
        try:
            auth.authenticate(email, WRONG, ip=ip)
            outcomes.append("ok?!")
        except InvalidCredentials:
            outcomes.append("401")
        except RateLimited:
            outcomes.append("429")
        except ServerBusy:
            outcomes.append("503")

    threads = [threading.Thread(target=attempt) for _ in range(count)]
    for t in threads:
        t.start()
    barrier.wait()
    for t in threads:
        t.join(timeout=60)
    return outcomes


class SemaphoreBoundTest(unittest.TestCase):
    def test_peak_bounded_and_split_exact_known(self):
        auth = make_auth(scrypt_max_concurrent=2)
        outcomes = burst(auth, EMAIL, 20, "10.0.0.1")
        self.assertEqual(outcomes.count("401"), 10, outcomes)
        self.assertEqual(outcomes.count("429"), 10, outcomes)
        stats = auth.scrypt_stats()
        self.assertLessEqual(stats["peak"], 2, stats)
        self.assertEqual(stats["active"], 0, stats)
        self.assertEqual(stats["busy_rejections"], 0, stats)
        # Memory shape: capped at bound x per-op, not burst x per-op.
        self.assertEqual(stats["approx_peak_bytes"],
                         2 * stats["approx_bytes_per_op"])

    def test_peak_bounded_and_split_exact_unknown(self):
        auth = make_auth(scrypt_max_concurrent=2)
        outcomes = burst(auth, "koi-nahi@example.in", 20, "10.0.0.2")
        self.assertEqual(outcomes.count("401"), 10, outcomes)
        self.assertEqual(outcomes.count("429"), 10, outcomes)
        self.assertLessEqual(auth.scrypt_stats()["peak"], 2)

    def test_production_memory_cap_arithmetic(self):
        # Default config: 2 x 128*32768*8*1 = 64 MiB scrypt ceiling.
        stats = AuthService(":memory:", AuthConfig()).scrypt_stats()
        self.assertEqual(stats["max_concurrent"], 2)
        self.assertEqual(stats["approx_bytes_per_op"], 32 * 1024 * 1024)
        self.assertEqual(stats["approx_peak_bytes"], 64 * 1024 * 1024)

    def test_config_validation(self):
        for bad in ({"scrypt_max_concurrent": 0},
                    {"scrypt_max_concurrent": 99},
                    {"scrypt_queue_timeout_seconds": 0},
                    {"scrypt_queue_timeout_seconds": -1}):
            cfg = AuthConfig(scrypt_n=2 ** 12,
                             allow_test_scrypt_params=True, **bad)
            with self.assertRaises(ValueError, msg=str(bad)):
                AuthService(":memory:", cfg)


class QueueTimeoutTest(unittest.TestCase):
    """One slot, held by a blocked verify; everyone else must get an
    identical honest ServerBusy, with no failure recorded."""

    def setUp(self):
        self.auth = make_auth(scrypt_max_concurrent=1,
                              scrypt_queue_timeout_seconds=0.2)
        self.entered = threading.Event()
        self.release = threading.Event()
        real_verify = auth_mod.verify_password

        def blocking_verify(password, stored, **kwargs):
            self.entered.set()
            self.release.wait(timeout=30)
            return real_verify(password, stored, **kwargs)

        patcher = mock.patch.object(auth_mod, "verify_password",
                                    blocking_verify)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.release.set)

    def _hold_slot(self):
        result = {}

        def login():
            try:
                result["ok"] = self.auth.authenticate(
                    EMAIL, DEMO_PASSWORD, ip="10.0.0.9")
            except BaseException as exc:  # noqa: BLE001 - test capture
                result["err"] = exc

        thread = threading.Thread(target=login)
        thread.start()
        self.assertTrue(self.entered.wait(timeout=10))
        return thread, result

    def test_busy_identical_no_failure_no_leak(self):
        thread, result = self._hold_slot()
        messages = []
        for identifier in (EMAIL, "koi-nahi@example.in", "not-an-email"):
            with self.assertRaises(ServerBusy) as ctx:
                self.auth.authenticate(identifier, WRONG, ip="10.0.0.10")
            messages.append(str(ctx.exception))
            self.assertGreaterEqual(ctx.exception.retry_after_seconds, 1)
        # Identical refusal: no enumeration signal.
        self.assertEqual(len(set(messages)), 1, messages)
        self.assertIn("vyast", messages[0])
        self.release.set()
        thread.join(timeout=30)
        self.assertIn("ok", result, result)
        # No reservation leaked, no failure recorded for busy refusals:
        # a correct login works immediately and is not locked out.
        self.assertEqual(self.auth._login_inflight, {})
        again = self.auth.authenticate(EMAIL, DEMO_PASSWORD, ip="10.0.0.10")
        self.assertIn("session_token", again)
        self.assertEqual(self.auth.scrypt_stats()["busy_rejections"], 3)

    def test_validate_session_unaffected_while_slots_full(self):
        session = self.auth.create_session(1)
        thread, result = self._hold_slot()
        # Task 163: deterministic proof instead of elapsed < 1.0s.
        # Validate runs in its own thread and must finish while
        # the scrypt slot is still provably held (release unset);
        # if it queued behind the slot it could only finish after
        # release, and the join below would time out first.
        done = threading.Event()
        outcome = {}

        def validate():
            outcome["user"] = self.auth.validate_session(session)
            done.set()

        validator = threading.Thread(target=validate, daemon=True)
        validator.start()
        self.assertTrue(done.wait(timeout=30),
                        "validate_session blocked behind scrypt slot")
        self.assertIsNotNone(outcome["user"])
        self.release.set()
        thread.join(timeout=30)
        self.assertIn("ok", result, result)


class HashPathBoundTest(unittest.TestCase):
    def test_create_user_hashes_bounded(self):
        auth = make_auth(scrypt_max_concurrent=2)
        entered = threading.Event()
        release = threading.Event()
        real_hash = auth_mod.hash_password
        calls = []
        calls_lock = threading.Lock()

        def slow_hash(password, **kwargs):
            with calls_lock:
                calls.append(1)
                if len(calls) >= 2:
                    entered.set()
            release.wait(timeout=30)
            return real_hash(password, **kwargs)

        errors = []

        def create(i):
            try:
                auth.create_user(f"user{i}@example.in",
                                 "lambi-kunji-phrase-123")
            except BaseException as exc:  # noqa: BLE001 - test capture
                errors.append(exc)

        with mock.patch.object(auth_mod, "hash_password", slow_hash):
            threads = [threading.Thread(target=create, args=(i,))
                       for i in range(6)]
            for t in threads:
                t.start()
            self.assertTrue(entered.wait(timeout=30))
            # Task 163: negative assertion -- give unbounded
            # hashing a generous window to show itself (fail fast
            # the moment a 3rd hash starts). The old fixed 0.3s
            # sleep could pass vacuously on a loaded CI box where
            # the other 4 threads had not even been scheduled.
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with calls_lock:
                    if len(calls) > 2:
                        break
                time.sleep(0.01)
            with calls_lock:
                self.assertEqual(len(calls), 2)
            release.set()
            for t in threads:
                t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertLessEqual(auth.scrypt_stats()["peak"], 2)


class HttpBusyTest(unittest.TestCase):
    def test_login_busy_is_503_hindi_with_retry_after(self):
        from gharbase.app import GharBaseApp

        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task59-")
        self.addCleanup(tmp.cleanup)
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         scrypt_max_concurrent=1,
                         scrypt_queue_timeout_seconds=0.2)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=cfg, heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))

        def post(path, body):
            conn = http.client.HTTPConnection(app.host, app.port, timeout=15)
            conn.request("POST", path, body=json.dumps(body).encode(),
                         headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            payload = json.loads(resp.read().decode())
            headers = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, headers, payload

        token = app.issue_setup_token_if_needed()
        status, _, _ = post("/api/v1/setup",
                            {"email": EMAIL, "password": DEMO_PASSWORD,
                             "setup_token": token})
        self.assertEqual(status, 201)

        entered, release = threading.Event(), threading.Event()
        real_verify = auth_mod.verify_password

        def blocking_verify(password, stored, **kwargs):
            entered.set()
            release.wait(timeout=30)
            return real_verify(password, stored, **kwargs)

        with mock.patch.object(auth_mod, "verify_password",
                               blocking_verify):
            holder = threading.Thread(
                target=lambda: post("/api/v1/auth/login",
                                    {"email": EMAIL,
                                     "password": DEMO_PASSWORD}))
            holder.start()
            self.assertTrue(entered.wait(timeout=10))
            status, headers, payload = post(
                "/api/v1/auth/login",
                {"email": "koi-nahi@example.in", "password": WRONG})
            release.set()
            holder.join(timeout=30)

        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"], "server_busy")
        self.assertIn("व्यस्त", payload["error"]["message_hi"])
        self.assertIn("retry-after", headers)


if __name__ == "__main__":
    unittest.main()
