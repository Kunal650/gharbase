"""Fuzz round 20 (Task 440): scheduler/hooks/rate/jobs/table/ip."""
import unittest
from datetime import datetime, timezone

from gharbase.hooks import HookError, HookRegistry
from gharbase.identity import canonical_ip
from gharbase.jobs import JobError, PersistentJobQueue
from gharbase.rate_limit import Decision, client_ip
from gharbase.scheduler import PersistentScheduler, SchedulerError, _parse_stored
from gharbase.table_api import ValidationError, _coerce, _decode, _finite_float

SURR = chr(0xD800)


class SchedulerTest(unittest.TestCase):
    def test_parse_stored_bounds(self):
        now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        self.assertIsNotNone(_parse_stored("2026-12-29T07:00:00+00:00", now))
        for value in (None, 123, "9999-12-31T23:59:59+00:00",
                      "1969-01-01T00:00:00+00:00"):
            self.assertIsNone(_parse_stored(value, now))
        self.assertIsNone(_parse_stored("2026-12-29T07:00:00+00:00", None))

    def test_absurd_names_typed_bounded(self):
        queue = PersistentJobQueue(":memory:")
        try:
            queue.register("job", lambda payload: None)
            sched = PersistentScheduler(queue)
            for name in (None, ["x"], "a" * 100000, SURR):
                with self.assertRaises(SchedulerError) as ctx:
                    sched.remove_schedule(name)
                self.assertLessEqual(len(str(ctx.exception)), 500)
                str(ctx.exception).encode("utf-8")
        finally:
            queue.close()


class HooksTest(unittest.TestCase):
    def test_materialise_cap(self):
        self.assertEqual(HookRegistry._materialise([1], 5, "x"), [1])
        for cap in (None, True, -1, 10 ** 30):
            with self.assertRaises(HookError):
                HookRegistry._materialise([1], cap, "x")

    def test_copy_row_id_and_payload(self):
        self.assertEqual(HookRegistry._copy_row_id({"id": 7}), 7)
        for raw in (10 ** 5000, SURR, float("nan")):
            self.assertIsNone(HookRegistry._copy_row_id({"id": raw}))
        payload = HookRegistry._event_payload(
            "notes", "insert", {"id": 10 ** 5000, "x": "y" * 100000},
            SURR * 10, 10 ** 30)
        self.assertEqual(payload["row"], {"id": None})
        payload["actor"].encode("utf-8")
        self.assertLessEqual(payload["depth"], 1000)


class RateTest(unittest.TestCase):
    def test_decision_headers_bounded(self):
        good = Decision(False, 3, 0, 30, 1893456000.0).headers()
        self.assertEqual(good["Retry-After"], "30")
        bad = Decision(False, 10 ** 5000, -1, -5, float("inf")).headers()
        self.assertGreaterEqual(int(bad["Retry-After"]), 0)
        for value in bad.values():
            self.assertLessEqual(len(value), 32)

    def test_client_ip_xff_bound(self):
        self.assertEqual(
            client_ip("127.0.0.1", "203.0.113.9", trusted_proxy=True),
            "203.0.113.9")
        huge = ",".join(["203.0.113.9"] * 10000)
        self.assertEqual(
            client_ip("127.0.0.1", huge, trusted_proxy=True), "127.0.0.1")


class JobsTest(unittest.TestCase):
    def test_backoff_and_enqueue_names(self):
        queue = PersistentJobQueue(":memory:")
        try:
            queue.register("job", lambda payload: None)
            self.assertGreater(queue._backoff(1), 0)
            for attempts in (None, "x", float("nan"), -5):
                self.assertGreater(queue._backoff(attempts), 0)
            with self.assertRaises(JobError) as ctx:
                queue.enqueue("j" * 100000, {})
            self.assertLessEqual(len(str(ctx.exception)), 500)
        finally:
            queue.close()


class TableTest(unittest.TestCase):
    def test_finite_float_and_decode_datetime(self):
        self.assertEqual(_finite_float("1.5"), 1.5)
        for value in (None, "1e999", b"1.5"):
            with self.assertRaises(ValueError):
                _finite_float(value)
        # Merge v56 pin: date-only and space-separator inputs are
        # documented legit forms and must still coerce.
        self.assertTrue(
            _coerce("datetime", "2026-12-28", "at").endswith("+00:00"))
        self.assertTrue(
            _coerce("datetime", "2026-12-27 05:30:00", "at")
            .endswith("+00:00"))
        stored = _coerce("datetime", "2026-01-01T07:00:00Z", "at")
        self.assertEqual(_decode("datetime", stored), stored)
        for value in ("9999-99-99", "2026-01-01", 123):
            with self.assertRaises(ValidationError):
                _decode("datetime", value)

    def test_coerce_error_bounded(self):
        with self.assertRaises(ValidationError) as ctx:
            _coerce("int", "x", "c" * 100000)
        self.assertLessEqual(len(str(ctx.exception)), 500)


class IdentityIpTest(unittest.TestCase):
    def test_canonical_ip(self):
        self.assertEqual(canonical_ip("127.0.0.1"), "127.0.0.1")
        self.assertEqual(canonical_ip("::ffff:198.51.100.7"),
                         "198.51.100.7")
        self.assertEqual(canonical_ip("unknown"), "unknown")
        self.assertEqual(canonical_ip("fe80::1%eth0"),
                         canonical_ip("fe80::1%eth1"))
        for value in ("010.0.0.1", "999.1.1.1", "fe80::1%"):
            self.assertEqual(canonical_ip(value), "")


if __name__ == "__main__":
    unittest.main()
