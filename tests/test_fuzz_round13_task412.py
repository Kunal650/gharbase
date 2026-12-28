"""Fuzz round 13 (Task 412): password-policy / cookie-build /
backup-relpath / ledger-entry-id / csv-header-helpers /
report-helpers absurd-input regressions."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from gharbase.app import clear_cookie_header, session_cookie_header
from gharbase.auth import check_password_policy, check_strong_password
from gharbase.backup import (UnsafePathError, _check_safe_relpath,
                             fold_restore_path)
from gharbase.csv_import import (CsvImportError, _detect_delimiter,
                                 _normalise_header, formula_safe_cell)
from gharbase.reports import (_human_bytes, _safe_count,
                              _validate_retention)
from ledger import LedgerError, canonical, entry_id_for


class PasswordPolicyTest(unittest.TestCase):
    def test_absurd_passwords_typed_problems(self):
        self.assertEqual(check_password_policy("MeriKitab#2026x"), [])
        for pw in (None, 123, b"x", "\ud800" * 20, "x" * 100000, ""):
            for problems in (check_password_policy(pw, 123),
                             check_strong_password(pw)):
                self.assertIsInstance(problems, list)
                for problem in problems:
                    problem.encode("utf-8")


class CookieBuildTest(unittest.TestCase):
    def test_secure_and_max_age_typed(self):
        self.assertIn("gb_session=tok123", session_cookie_header(
            "tok123", secure=True, max_age=3600))
        self.assertIn("gb_session=;", clear_cookie_header(secure=False))
        for secure in ("yes", 1, None):
            with self.assertRaises(ValueError):
                session_cookie_header("tok", secure=secure, max_age=10)
            with self.assertRaises(ValueError):
                clear_cookie_header(secure=secure)
        for age in ("10", float("nan"), float("inf"), 10 ** 30,
                    True, None, 1.5):
            with self.assertRaises(ValueError):
                session_cookie_header("tok", secure=True, max_age=age)
        # Merge v49: negative remaining-ttl clamps to Max-Age=0
        # (round 8 pin; shipped login caller must not 500).
        self.assertIn("Max-Age=0", session_cookie_header(
            "tok", secure=True, max_age=-1))


class BackupRelpathTest(unittest.TestCase):
    def test_surrogate_refused(self):
        self.assertEqual(_check_safe_relpath("a/b.txt"), "a/b.txt")
        self.assertEqual(fold_restore_path("A/B.txt"), "a/b.txt")
        self.assertEqual(fold_restore_path("\ud800.txt"), "")
        self.assertEqual(fold_restore_path(None), "")
        for path in ("\ud800.txt", None, 123, "../x", "/etc/passwd"):
            with self.assertRaises(UnsafePathError):
                _check_safe_relpath(path)


class LedgerEntryIdTest(unittest.TestCase):
    def test_absurd_seq_and_canonical(self):
        self.assertEqual(entry_id_for(1), "L-000001")
        self.assertEqual(canonical({"a": 1}), '{"a":1}')
        for seq in (0, -1, None, "1", 1.5, True, 10 ** 30):
            with self.assertRaises(LedgerError):
                entry_id_for(seq)
        for entry in (None, [1], {1: "x"}, {"a": float("nan")},
                      {"a": "\ud800"}):
            with self.assertRaises(LedgerError):
                canonical(entry)


class CsvHeaderHelpersTest(unittest.TestCase):
    def test_absurd_headers_typed(self):
        self.assertEqual(_detect_delimiter("a,b"), ",")
        self.assertEqual(_normalise_header(" Title "), "title")
        for header in (None, 123):
            with self.assertRaises(CsvImportError):
                _detect_delimiter(header)
            with self.assertRaises(CsvImportError):
                _normalise_header(header)
        with self.assertRaises(CsvImportError):
            _normalise_header("\ud800")
        self.assertEqual(formula_safe_cell("\ud800"), "\ufffd")
        self.assertEqual(formula_safe_cell("=cmd"), "'=cmd")


class ReportHelpersTest(unittest.TestCase):
    def test_absurd_sizes_and_retention(self):
        self.assertEqual(_human_bytes(1024), "1.0 KB")
        self.assertEqual(_human_bytes(5 * 1024 ** 4), "5.0 TB")
        for size in (-1, None, "x", float("nan"), float("inf"),
                     10 ** 30, True):
            self.assertEqual(_human_bytes(size), "?")
        self.assertEqual(_safe_count(10 ** 30), 0)
        self.assertEqual(_validate_retention(7), 7)
        for retention in (0, -1, None, "7", float("nan"), 10 ** 30,
                          True):
            with self.assertRaises(ValueError):
                _validate_retention(retention)


if __name__ == "__main__":
    unittest.main()
