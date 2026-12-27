"""Tests for Task 27 rate limiting + session idle policy. Fake clock only."""

import os
import sqlite3
import tempfile
import threading
import unittest

from gharbase.rate_limit import (
    ADMIN_SESSION_POLICY,
    APP_USER_SESSION_POLICY,
    PRESETS,
    RateLimiter,
    Rule,
    SessionPolicy,
    apply_session_policy,
    client_ip,
    ip_key,
    route_key,
    user_key,
)


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class RateLimitTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.limiter = RateLimiter(":memory:", clock=self.clock)

    def tearDown(self):
        self.limiter.close()

    def test_limit_triggers_and_reports_retry_after(self):
        rule = Rule(3, 60)
        for remaining in (2, 1, 0):
            d = self.limiter.hit("k", rule)
            self.assertTrue(d.allowed)
            self.assertEqual(d.remaining, remaining)
            self.assertEqual(d.retry_after_seconds, 0)
            self.clock.advance(10)
        d = self.limiter.hit("k", rule)  # t=+30, oldest at +0 frees at +60
        self.assertFalse(d.allowed)
        self.assertEqual(d.http_status, 429)
        self.assertEqual(d.retry_after_seconds, 30)
        self.assertEqual(d.headers()["Retry-After"], "30")
        self.assertEqual(d.headers()["X-RateLimit-Limit"], "3")
        self.assertEqual(d.headers()["X-RateLimit-Remaining"], "0")

    def test_denied_requests_are_not_recorded(self):
        rule = Rule(1, 60)
        self.assertTrue(self.limiter.hit("k", rule).allowed)
        for _ in range(5):  # hammering must not extend the window
            self.clock.advance(10)
            self.assertFalse(self.limiter.hit("k", rule).allowed)
        self.clock.advance(11)  # t=+61: original event has left
        self.assertTrue(self.limiter.hit("k", rule).allowed)

    def test_window_slides_partially_not_fixed_reset(self):
        rule = Rule(2, 100)
        self.limiter.hit("k", rule)          # t=0
        self.clock.advance(90)
        self.limiter.hit("k", rule)          # t=90
        self.clock.advance(11)               # t=101: only t=0 expired
        self.assertTrue(self.limiter.hit("k", rule).allowed)
        d = self.limiter.hit("k", rule)      # t=90 and t=101 still count
        self.assertFalse(d.allowed)
        self.assertEqual(d.retry_after_seconds, 89)  # 90+100-101

    def test_buckets_are_isolated_per_ip_user_route(self):
        rule = Rule(1, 60)
        self.assertTrue(self.limiter.hit(ip_key("login", "1.2.3.4"), rule).allowed)
        self.assertFalse(self.limiter.hit(ip_key("login", "1.2.3.4"), rule).allowed)
        self.assertTrue(self.limiter.hit(ip_key("login", "5.6.7.8"), rule).allowed)
        self.assertTrue(self.limiter.hit(user_key("login", 42), rule).allowed)
        self.assertTrue(self.limiter.hit(route_key("api", "/api/tables/{n}?x=1"), rule).allowed)
        # Query string is not part of the route bucket.
        self.assertFalse(self.limiter.hit(route_key("api", "/api/tables/{n}"), rule).allowed)

    def test_check_many_is_all_or_nothing(self):
        rule = Rule(1, 600)
        ip_b, user_b = ip_key("login", "1.1.1.1"), user_key("login", 7)
        self.assertTrue(self.limiter.check_many([(ip_b, rule), (user_b, rule)]).allowed)
        # Second attempt denied by both; crucially a *fresh* third bucket
        # in the same call must not be charged for a denied request.
        fresh = route_key("login", "/auth/login")
        d = self.limiter.check_many([(ip_b, rule), (fresh, rule)])
        self.assertFalse(d.allowed)
        self.assertEqual(d.bucket, ip_b)
        self.assertTrue(self.limiter.hit(fresh, rule).allowed)

    def test_check_request_composes_dimensions(self):
        d = self.limiter.check_request("login", ip="9.9.9.9", user_id=3)
        self.assertTrue(d.allowed)
        for _ in range(9):
            self.assertTrue(
                self.limiter.check_request("login", ip="9.9.9.9", user_id=3).allowed)
        d = self.limiter.check_request("login", ip="9.9.9.9", user_id=3)
        self.assertFalse(d.allowed)  # 11th in 10 min: login preset is 10
        # Same account from a clean IP is still capped (per-account bucket),
        # and that denied attempt charges neither bucket.
        self.assertFalse(
            self.limiter.check_request("login", ip="8.8.8.8", user_id=3).allowed)
        self.assertTrue(
            self.limiter.check_request("login", ip="8.8.8.8", user_id=4).allowed)

    def test_presets_match_task05_and_differ(self):
        self.assertEqual(PRESETS["login"], Rule(10, 600))
        self.assertEqual(PRESETS["signup"], Rule(5, 3600))
        self.assertEqual(PRESETS["otp"], Rule(3, 3600))
        self.assertEqual(PRESETS["password_reset"], Rule(3, 3600))
        self.assertEqual(PRESETS["upload"], Rule(20, 3600))
        self.assertEqual(PRESETS["api_anon"], Rule(60, 60))
        self.assertEqual(PRESETS["api_user"], Rule(300, 60))
        self.assertEqual(PRESETS["api_key"], Rule(600, 60))
        # Behaviourally: 11 uploads in an hour pass, the 11th login does not.
        for _ in range(11):
            self.assertTrue(self.limiter.check_request("upload", user_id=1).allowed)
        for _ in range(10):
            self.limiter.check_request("login", ip="2.2.2.2")
        self.assertFalse(self.limiter.check_request("login", ip="2.2.2.2").allowed)

    def test_peek_does_not_consume(self):
        rule = Rule(1, 60)
        self.assertTrue(self.limiter.peek("k", rule).allowed)
        self.assertTrue(self.limiter.peek("k", rule).allowed)
        self.assertTrue(self.limiter.hit("k", rule).allowed)
        self.assertFalse(self.limiter.peek("k", rule).allowed)

    def test_limits_survive_restart_and_keys_are_hashed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "rate.db")
            first = RateLimiter(path, clock=self.clock)
            rule = Rule(2, 600)
            first.hit(ip_key("login", "203.0.113.9"), rule)
            first.hit(ip_key("login", "203.0.113.9"), rule)
            first.close()
            # Simulated restart: new instance, same file, budget intact.
            second = RateLimiter(path, clock=self.clock)
            self.assertFalse(
                second.hit(ip_key("login", "203.0.113.9"), rule).allowed)
            second.close()
            with open(path, "rb") as fh:
                self.assertNotIn(b"203.0.113.9", fh.read())

    def test_concurrent_hits_never_exceed_limit(self):
        rule = Rule(50, 60)
        results = []
        threads = [threading.Thread(
            target=lambda: results.append(self.limiter.hit("k", rule).allowed))
            for _ in range(200)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count(True), 50)
        self.assertEqual(results.count(False), 150)

    def test_prune_removes_only_expired(self):
        rule = Rule(5, 60)
        self.limiter.hit("old", rule)
        self.clock.advance(3601)
        self.limiter.hit("new", rule)
        self.assertEqual(self.limiter.prune(), 1)
        self.assertEqual(self.limiter.event_count(), 1)

    def test_validation(self):
        with self.assertRaises(ValueError):
            Rule(0, 60)
        with self.assertRaises(ValueError):
            Rule(1, 0)
        with self.assertRaises(ValueError):
            self.limiter.hit("", Rule(1, 60))
        with self.assertRaises(ValueError):
            self.limiter.check_many([])
        with self.assertRaises(ValueError):
            self.limiter.check_request("login")
        with self.assertRaises(KeyError):
            self.limiter.check_request("nope", ip="1.1.1.1")

    def test_client_ip_ignores_spoofed_xff_by_default(self):
        self.assertEqual(client_ip("10.0.0.1", "1.2.3.4"), "10.0.0.1")
        # Audit2 Low 5: non-loopback peer XFF never trusted; loopback
        # peer takes the LAST entry (proxy-appended), not the first.
        self.assertEqual(
            client_ip("10.0.0.1", "1.2.3.4, 10.0.0.1", trusted_proxy=True),
            "10.0.0.1")
        self.assertEqual(
            client_ip("127.0.0.1", "1.2.3.4, 5.6.7.8", trusted_proxy=True),
            "5.6.7.8")
        self.assertEqual(
            client_ip("127.0.0.1", "not-an-ip", trusted_proxy=True),
            "127.0.0.1")
        self.assertEqual(client_ip("10.0.0.1", None, trusted_proxy=True),
                         "10.0.0.1")


class SessionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.policy = SessionPolicy(idle_seconds=3600, absolute_seconds=86400,
                                    touch_throttle_seconds=60)
        self.conn = sqlite3.connect(":memory:")
        # Task 11/17 auth schema (subset) + a write counter via trigger.
        self.conn.execute(
            "CREATE TABLE sessions (token_hash TEXT PRIMARY KEY,"
            " user_id INTEGER NOT NULL, created_at REAL NOT NULL,"
            " expires_at REAL NOT NULL, last_seen_at REAL NOT NULL)")
        self.conn.execute("CREATE TABLE writes (n INTEGER NOT NULL)")
        self.conn.execute("INSERT INTO writes VALUES (0)")
        self.conn.execute(
            "CREATE TRIGGER count_touch AFTER UPDATE OF last_seen_at"
            " ON sessions BEGIN UPDATE writes SET n = n + 1; END")

    def tearDown(self):
        self.conn.close()

    def _add_session(self, token="h1", created=None, last_seen=None,
                     expires=None):
        created = self.clock.now if created is None else created
        self.conn.execute(
            "INSERT INTO sessions VALUES (?, 1, ?, ?, ?)",
            (token, created,
             created + self.policy.absolute_seconds if expires is None else expires,
             created if last_seen is None else last_seen))
        self.conn.commit()

    def _writes(self):
        return self.conn.execute("SELECT n FROM writes").fetchone()[0]

    def test_idle_session_expires_and_row_is_deleted(self):
        self._add_session()
        self.clock.advance(3600)  # exactly at idle deadline
        d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertFalse(d.valid)
        self.assertEqual(d.reason, "idle_expired")
        self.assertIsNone(apply_session_policy(
            self.conn, "h1", self.policy, self.clock))  # row gone

    def test_active_session_survives_past_one_idle_window(self):
        self._add_session()
        for _ in range(5):  # activity every 30 min for 2.5 h > 1 h idle
            self.clock.advance(1800)
            d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
            self.assertTrue(d.valid, d)
        self.clock.advance(3601)  # now actually idle
        d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertEqual(d.reason, "idle_expired")

    def test_absolute_expiry_caps_despite_activity(self):
        self._add_session()
        # Stay active every 30 min right up to the 24 h absolute deadline.
        for _ in range(47):
            self.clock.advance(1800)
            self.assertTrue(apply_session_policy(
                self.conn, "h1", self.policy, self.clock).valid)
        self.clock.advance(1800)  # t = created + 86400 exactly
        d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertFalse(d.valid)
        self.assertEqual(d.reason, "absolute_expired")

    def test_stored_expires_at_is_respected_if_earlier(self):
        # Session issued under a shorter absolute TTL than current policy.
        self._add_session(expires=self.clock.now + 7200)
        self.clock.advance(1800)
        self.assertTrue(apply_session_policy(
            self.conn, "h1", self.policy, self.clock).valid)
        self.clock.advance(1800)
        self.assertTrue(apply_session_policy(
            self.conn, "h1", self.policy, self.clock).valid)
        self.clock.advance(1800)
        self.assertTrue(apply_session_policy(
            self.conn, "h1", self.policy, self.clock).valid)
        self.clock.advance(1800)  # t=+7200 = stored expiry, idle only 1800s
        d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertEqual(d.reason, "absolute_expired")

    def test_touch_throttling_avoids_write_per_request(self):
        self._add_session()
        for _ in range(100):  # 100 requests inside one throttle interval
            self.clock.advance(0.5)
            d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
            self.assertTrue(d.valid)
            self.assertFalse(d.should_touch)
        self.assertEqual(self._writes(), 0)
        self.clock.advance(11)  # t=+61: throttle elapsed, one write
        d = apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertTrue(d.should_touch)
        self.assertEqual(self._writes(), 1)
        for _ in range(100):  # and again quiet inside the next interval
            self.clock.advance(0.5)
            apply_session_policy(self.conn, "h1", self.policy, self.clock)
        self.assertEqual(self._writes(), 1)

    def test_unknown_session_returns_none(self):
        self.assertIsNone(apply_session_policy(
            self.conn, "missing", self.policy, self.clock))

    def test_preset_policies_match_task05(self):
        self.assertEqual(ADMIN_SESSION_POLICY.idle_seconds, 12 * 3600)
        self.assertEqual(ADMIN_SESSION_POLICY.absolute_seconds, 7 * 24 * 3600)
        self.assertEqual(APP_USER_SESSION_POLICY.idle_seconds, 7 * 24 * 3600)
        # Admin idle is far stricter than app-user idle.
        now = self.clock.now
        args = dict(created_at=now, last_seen_at=now, now=now + 13 * 3600)
        self.assertFalse(ADMIN_SESSION_POLICY.evaluate(**args).valid)
        self.assertTrue(APP_USER_SESSION_POLICY.evaluate(**args).valid)

    def test_policy_validation(self):
        with self.assertRaises(ValueError):
            SessionPolicy(idle_seconds=0, absolute_seconds=10)
        with self.assertRaises(ValueError):
            SessionPolicy(idle_seconds=60, absolute_seconds=600,
                          touch_throttle_seconds=60)


if __name__ == "__main__":
    unittest.main()
