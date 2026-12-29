"""Fuzz round 34 (Task 496): scheduler/reports stamp evil,
webhook retry/secret evil, CSV export evil iterable, TOTP/preview
evil text, Hindi search evil text, email/auth evil text."""
import unittest
from datetime import datetime, timezone

from gharbase.auth import check_password_policy, check_strong_password
from gharbase.csv_export import export_columns, render_csv
from gharbase.email_otp import EmailError, render_template
from gharbase.hindi_search import (contains_word_boundary, expand_term,
                                   fold_text, is_short_latin_needle)
from gharbase.preview import _safe_text
from gharbase.reports import (_clean_str, _report_future_dated,
                              _report_stamp, validate_report)
from gharbase.scheduler import _parse_stored
from gharbase.totp import decode_secret_b32, generate_secret_b32
from gharbase.webhooks import (_clean_str as wh_clean_str,
                               _hidden_field_set, _parse_retry_after,
                               _secret_bytes_from_display, _secret_display)

SURR = chr(0xD800)


class EvilStr(str):
    def __len__(self):
        raise RuntimeError("evil len")

    def __iter__(self):
        raise RuntimeError("evil iter")

    def __repr__(self):
        raise RuntimeError("evil repr")


class EvilList(list):
    def __len__(self):
        raise RuntimeError("evil len")

    def __iter__(self):
        raise RuntimeError("evil iter")


class EvilDict(dict):
    def get(self, *args):
        raise RuntimeError("evil get")

    def __iter__(self):
        raise RuntimeError("evil iter")


class EvilInt(int):
    def __gt__(self, other):
        raise RuntimeError("evil gt")

    def __lt__(self, other):
        raise RuntimeError("evil lt")


class SchedulerReportsTest(unittest.TestCase):
    def test_legit(self):
        frame = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertIsNotNone(
            _parse_stored("2026-01-01T00:00:00+00:00", frame))
        base = "gharbase-report-daily-20260101T000000.000000Z"
        self.assertEqual(_report_stamp(base),
                         "20260101T000000.000000Z")
        self.assertEqual(_clean_str("2026-01-01"), "2026-01-01")

    def test_evil(self):
        frame = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for bad in (EvilStr("2026-01-01"), "x" * 100000, SURR,
                    None, 123, [], {}):
            self.assertIsNone(_parse_stored(bad, frame))
            self.assertEqual(_report_stamp(bad), "")
            self.assertIsNone(_clean_str(bad))
        self.assertIsNone(validate_report(EvilDict()))
        self.assertIsNone(validate_report(EvilList()))
        base = "gharbase-report-daily-20260101T000000.000000Z"
        self.assertTrue(_report_future_dated(base, EvilInt(0)))


class WebhookTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_parse_retry_after("30", 0), 30.0)
        self.assertEqual(_hidden_field_set(["secret_col"]),
                         {"secret_col"})
        display = _secret_display(b"x" * 32)
        self.assertEqual(_secret_bytes_from_display(display),
                         b"x" * 32)
        self.assertEqual(wh_clean_str("kitab"), "kitab")

    def test_evil(self):
        display = _secret_display(b"x" * 32)
        for bad in (EvilStr("30"), EvilStr(display), "x" * 100000,
                    SURR, None, [], {}):
            self.assertIsNone(_parse_retry_after(bad, 0))
            self.assertIsNone(_secret_bytes_from_display(bad))
        self.assertIsNone(_parse_retry_after(EvilInt(5), 0))
        self.assertEqual(_hidden_field_set(EvilList(["a"])), {"*"})
        self.assertEqual(_hidden_field_set([EvilStr("a")]), {"*"})
        self.assertEqual(wh_clean_str(EvilStr("kitab")), "")


class CsvExportTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(
            export_columns([{"name": "title"}], is_admin=False),
            ["id", "title", "created_at", "updated_at"])
        self.assertEqual(
            export_columns([{"name": "secret", "hidden": True}],
                           is_admin=False),
            ["id", "created_at", "updated_at"])
        self.assertIn(b"kitab",
                      render_csv(["title"],
                                 [{"title": "kitab"}])["body"])

    def test_evil(self):
        # Evil hidden flag fails closed: column dropped, no crash.
        self.assertEqual(
            export_columns(
                [{"name": "a", "hidden": EvilList([1])}],
                is_admin=False),
            ["id", "created_at", "updated_at"])
        for bad in (EvilList([{"name": "a"}]),
                    [{"name": EvilStr("a")}], EvilDict(), None):
            with self.assertRaises(ValueError):
                export_columns(bad, is_admin=False)
        for columns, rows in ((EvilList(["a"]), []),
                              (["a"], EvilList([{"a": 1}])),
                              ([EvilStr("a")], []),
                              (["a"], [EvilDict(a=1)])):
            with self.assertRaises(ValueError):
                render_csv(columns, rows)
        body = render_csv(["a"], [{"a": EvilStr("=cmd")}])["body"]
        self.assertIn(b"'=cmd", body)  # quote-prefixed, never raw


class TotpPreviewTest(unittest.TestCase):
    def test_legit(self):
        self.assertGreaterEqual(
            len(decode_secret_b32(generate_secret_b32())), 10)
        self.assertEqual(_safe_text("kitab"), "kitab")

    def test_evil(self):
        for bad in (EvilStr(generate_secret_b32()), "x" * 100000,
                    SURR, None, 123, [], {}):
            with self.assertRaises(ValueError):
                decode_secret_b32(bad)
        self.assertEqual(_safe_text(EvilStr("kitab")), "")
        self.assertLessEqual(len(_safe_text("x" * 100000)), 512)


class HindiSearchTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(fold_text("Kitab"), "kitab")
        self.assertEqual(fold_text(123), "123")
        self.assertIn("kitab", expand_term("kitab"))
        self.assertEqual(
            contains_word_boundary("kitab hai", "kitab"), 1)
        self.assertTrue(is_short_latin_needle("bus"))

    def test_evil(self):
        self.assertIsNone(fold_text(EvilStr("kitab")))
        with self.assertRaises(ValueError):
            expand_term(EvilStr("kitab"))
        self.assertEqual(
            contains_word_boundary("kitab hai", EvilStr("kitab")), 0)
        self.assertEqual(
            contains_word_boundary(EvilStr("kitab hai"), "kitab"), 0)
        self.assertFalse(is_short_latin_needle(EvilStr("bus")))


class EmailAuthTest(unittest.TestCase):
    def test_legit(self):
        _subject, body = render_template("otp", code="123456")
        self.assertIn("123456", body)
        self.assertEqual(
            check_password_policy("Kitab-Chai-2026!Strong",
                                  "kunal@example.com"), [])

    def test_evil(self):
        for bad in (EvilStr("123456"), "x" * 100000, SURR, None, 123):
            with self.assertRaises(EmailError):
                render_template("otp", code=bad)
        with self.assertRaises(EmailError):
            render_template("otp", app=EvilStr("GharBase"),
                            code="123456")
        self.assertEqual(
            check_password_policy("Kitab-Chai-2026!Strong",
                                  EvilStr("kunal@example.com")), [])
        self.assertTrue(
            check_password_policy(EvilStr("Kitab-Chai-2026!x")))
        self.assertTrue(
            check_strong_password(EvilStr("Kitab-Chai-2026!x")))


if __name__ == "__main__":
    unittest.main()
