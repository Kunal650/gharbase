"""Fuzz round 10 (Task 377): preview/jobs/scheduler/identity/
report/table-coerce absurd-input regressions."""
import io
import json
import tempfile
import unittest
from datetime import datetime, time, timezone
from pathlib import Path
from types import SimpleNamespace

from gharbase.identity import canonical_ip
from gharbase.jobs import JobError, PersistentJobQueue
from gharbase.preview import preview_metadata
from gharbase.reports import build_report, outbox_message, render_report_hi
from gharbase.scheduler import (PersistentScheduler, SchedulerError,
                                _parse_stored)
from gharbase.table_api import ValidationError, _coerce, _decode


def _record(ext=".txt", size=5, name="kitab.txt"):
    return SimpleNamespace(id=1, original_name=name, extension=ext,
                           content_type="text/plain", size=size,
                           created_at="2026-12-28")


class PreviewMetaTest(unittest.TestCase):
    def test_absurd_size_and_name_sanitised(self):
        for size in (None, "x", -1, 10 ** 400, float("nan"), True):
            out = preview_metadata(
                _record(size=size, name="x\ud800\r\n"),
                io.BytesIO(b"kitab"))
            json.dumps(out, allow_nan=False).encode("utf-8")
            self.assertIsInstance(out["size"], int)
            self.assertGreaterEqual(out["size"], 0)
            self.assertNotIn("\ud800", out["original_name"])

    def test_absurd_extension(self):
        out = preview_metadata(_record(ext=123), io.BytesIO(b"kitab"))
        self.assertEqual(out["extension"], "")
        self.assertFalse(out["preview_available"])


class JobsEnqueueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.queue = PersistentJobQueue(
            str(Path(self.tmp.name) / "jobs.db"))
        self.queue.register("noop", lambda payload: None)

    def tearDown(self):
        self.queue.close()
        self.tmp.cleanup()

    def test_surrogate_payload_is_job_error(self):
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", {"x": "\ud800"})
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", {"\ud800": 1})

    def test_huge_numbers_typed(self):
        with self.assertRaises(JobError):
            self.queue.enqueue("noop", None, delay_seconds=10 ** 400)
        self.assertIsNone(self.queue.get(10 ** 400))
        with self.assertRaises(JobError):
            self.queue.prune_done(10 ** 400)
        with self.assertRaises(JobError):
            self.queue.process_due(10 ** 400)

    def test_legit_enqueue_still_works(self):
        self.assertIsInstance(self.queue.enqueue("noop", {"x": 1}), int)


class SchedulerDailyTest(unittest.TestCase):
    def test_parse_stored_poisoned(self):
        frame = datetime.now(timezone.utc)
        for value in (None, 123, "x\ud800", "9999-99-99",
                      "2026-01-01T00:00:00+99:99"):
            self.assertIsNone(_parse_stored(value, frame))
        self.assertIsNotNone(
            _parse_stored("2026-01-01T00:00:00", frame))

    def test_next_daily_absurd(self):
        with self.assertRaises(SchedulerError):
            PersistentScheduler._next_daily(None, time(0, 0))
        with self.assertRaises(SchedulerError):
            PersistentScheduler._next_daily(
                datetime(9999, 12, 31, 23, 59, tzinfo=timezone.utc),
                time(0, 0))

    def test_add_daily_error_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = PersistentJobQueue(str(Path(tmp) / "jobs.db"))
            queue.register("noop", lambda payload: None)
            try:
                scheduler = PersistentScheduler(queue)
                with self.assertRaises(SchedulerError) as ctx:
                    scheduler.add_daily("d1", "noop", "x\ud800" * 5000)
                str(ctx.exception).encode("utf-8")
                self.assertLessEqual(len(str(ctx.exception)), 300)
                scheduler.add_daily("d2", "noop", "02:30")
            finally:
                queue.close()


class IdentityIpTest(unittest.TestCase):
    def test_absurd_labels_fold_empty(self):
        for value in (None, 123, True, 1.5, 10 ** 5000, "x\ud800",
                      "a" * 5000, "1.2.3.4\r\nX: y"):
            self.assertEqual(canonical_ip(value), "")

    def test_legit_unchanged(self):
        self.assertEqual(canonical_ip("127.0.0.1"), "127.0.0.1")
        self.assertEqual(canonical_ip("::ffff:198.51.100.7"),
                         "198.51.100.7")
        self.assertEqual(canonical_ip("unknown"), "unknown")


class ReportOutboxTest(unittest.TestCase):
    def _report(self, tmp):
        return build_report(data_dir=Path(tmp),
                            db_path=Path(tmp) / "no.db",
                            cadence="daily", backup_status={})

    def test_render_poisoned(self):
        with self.assertRaises(ValueError):
            render_report_hi(None)
        text = render_report_hi(
            {"cadence": "daily",
             "totals": {"rows": 10 ** 400},
             "tables": [{"name": "x\ud800", "total_rows": "a"}]})
        text.encode("utf-8")
        self.assertLess(len(text), 20000)

    def test_build_absurd_now(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_report(data_dir=Path(tmp),
                             db_path=Path(tmp) / "no.db",
                             cadence="daily", backup_status={},
                             now=datetime(1, 1, 1, tzinfo=timezone.utc))
            with self.assertRaises(ValueError):
                build_report(data_dir=Path(tmp),
                             db_path=Path(tmp) / "no.db",
                             cadence="daily", backup_status={},
                             now="x")

    def test_outbox_absurd(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = self._report(tmp)
            msg = outbox_message(sender="a@b.c", to="d@e.f",
                                 report=report)
            self.assertIn("GharBase", msg.as_string())
            for sender in (None, "x\ud800@y.z", "a\r\nBcc: e@x.y", 123):
                with self.assertRaises(ValueError):
                    outbox_message(sender=sender, to="d@e.f",
                                   report=report)
            poisoned = dict(report, text_hi="hi\ud800")
            raw = outbox_message(sender="a@b.c", to="d@e.f",
                                 report=poisoned).as_string()
            self.assertNotIn("\ud800", raw)
            with self.assertRaises(ValueError):
                outbox_message(sender="a@b.c", to="d@e.f", report={})


class TableCoerceTest(unittest.TestCase):
    def test_decode_poisoned(self):
        for col_type, value in (("bool", "x"), ("bool", 2),
                                ("json", 1.5), ("json", []),
                                ("text", "\ud800"), ("int", "x"),
                                ("real", float("inf")),
                                ("reference", 0.5), ("nope", 1),
                                (None, float("nan"))):
            with self.assertRaises(ValidationError):
                _decode(col_type, value)

    def test_decode_legit(self):
        self.assertIs(_decode("bool", 1), True)
        self.assertIs(_decode("bool", 0), False)
        self.assertEqual(_decode("json", '{"a": 1}'), {"a": 1})
        self.assertEqual(_decode("text", "kitab"), "kitab")
        self.assertEqual(_decode("int", 7), 7)
        self.assertEqual(_decode("real", 2), 2.0)
        self.assertIsNone(_decode("text", None))

    def test_coerce_still_typed(self):
        with self.assertRaises(ValidationError):
            _coerce("int", "x", "c")
        self.assertEqual(_coerce("int", 7, "c"), 7)


if __name__ == "__main__":
    unittest.main()
