"""Fuzz round 28 (Task 472): csv-export/ledger-books/build-public/
jobs/backup-fold/chain-md."""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import build_public  # noqa: E402
import chain  # noqa: E402
import ledger  # noqa: E402
import open_books  # noqa: E402
from gharbase.backup import (fold_restore_path,  # noqa: E402
                             is_runtime_restore_path,
                             is_secret_restore_path)
from gharbase.csv_export import export_columns, render_csv  # noqa: E402
from gharbase.jobs import _db_file_identity  # noqa: E402

SURR = chr(0xD800)


class CsvExportHiddenTest(unittest.TestCase):
    def test_legit(self):
        cols = [{"name": "naam"}, {"name": "rakam", "hidden": False}]
        self.assertEqual(
            export_columns(cols, is_admin=False),
            ["id", "naam", "rakam", "created_at", "updated_at"])

    def test_hidden_truthy_never_non_admin(self):
        for flag in (True, "yes", 1, [1]):
            cols = [{"name": "naam"},
                    {"name": "secret", "hidden": flag}]
            self.assertNotIn(
                "secret", export_columns(cols, is_admin=False))
            self.assertIn(
                "secret", export_columns(cols, is_admin=True))

    def test_duplicate_and_system_refused(self):
        for bad in ([{"name": "a"}, {"name": "a"}],
                    [{"name": "id"}], [{"name": "owner_id"}],
                    [{"name": "created_at"}],
                    [{"name": "updated_at"}]):
            with self.assertRaises(ValueError):
                export_columns(bad, is_admin=True)
        with self.assertRaises(ValueError):
            render_csv(["a", "a"], [{"a": 1}])


class LedgerBooksCountsTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(ledger.counts({})["passed"], 0)
        totals = open_books.totals([
            {"type": "revenue", "amount_paise": 299900,
             "counterparty": "User #1"},
            {"type": "user", "amount_paise": 0,
             "counterparty": "User #1"}])
        self.assertEqual(totals["revenue_paise"], 299900)
        self.assertEqual(totals["users"], 1)

    def test_absurd_counts_typed(self):
        for bad in (None, 123, "x", {1: object()}):
            with self.assertRaises(ledger.LedgerError):
                ledger.counts(bad)
        bogus = ledger.TaskState.__new__(ledger.TaskState)
        bogus.state = "BOGUS"
        bogus.category = None
        bogus.first_verdict = None
        bogus.first_verdict_attempt = None
        with self.assertRaises(ledger.LedgerError):
            ledger.counts({1: bogus})

    def test_absurd_totals_typed(self):
        for bad in ([{"amount_paise": 1}], [{"type": "bogus"}],
                    [{"type": "revenue", "amount_paise": 10 ** 30,
                      "counterparty": "User #1"}],
                    [{"type": "revenue", "amount_paise": -5,
                      "counterparty": "User #1"}],
                    [{"type": "user", "amount_paise": 5,
                      "counterparty": "User #1"}]):
            with self.assertRaises(open_books.BooksError):
                open_books.totals(bad)


class BuildPublicLineTest(unittest.TestCase):
    def test_legit(self):
        line = build_public._board_line(
            {"passed": 335, "total": 10000},
            {"users": 0, "revenue_paise": 0, "cost_paise": 0})
        self.assertIn("335 / 10,000", line)
        self.assertTrue(build_public.default_books_path(
            "public/ledger.jsonl").endswith(
                "public/open-books.jsonl"))

    def test_absurd_typed(self):
        for counts, totals in ((None, None), ({}, {}),
                               ({"passed": "x", "total": 1},
                                {"users": 0, "revenue_paise": 0,
                                 "cost_paise": 0}),
                               ({"passed": 1, "total": 10},
                                {"users": -1, "revenue_paise": 0,
                                 "cost_paise": 0})):
            with self.assertRaises(chain.ChainError):
                build_public._board_line(counts, totals)
        for bad in (None, 123, "", SURR, "x" * 100000, True):
            with self.assertRaises(chain.ChainError):
                build_public.default_books_path(bad)


class JobsIdentityTest(unittest.TestCase):
    def test_legit(self):
        self.assertIsNone(_db_file_identity(":memory:"))
        self.assertIsNone(
            _db_file_identity("/nonexistent-gharbase/x.db"))
        identity = _db_file_identity(__file__)
        self.assertIsInstance(identity, tuple)
        self.assertEqual(len(identity), 2)

    def test_absurd_none(self):
        class EvilPath(os.PathLike):
            def __fspath__(self):
                raise RuntimeError("boom")

        for bad in (None, 123, True, "", SURR, "x" * 100000,
                    b"/tmp/x.db", EvilPath(), object()):
            self.assertIsNone(_db_file_identity(bad))


class BackupFoldTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(fold_restore_path("Storage/Kitab.TXT"),
                         "storage/kitab.txt")
        self.assertTrue(is_runtime_restore_path("email.db"))
        self.assertTrue(is_secret_restore_path("config.json"))
        self.assertFalse(is_runtime_restore_path("kitab.txt"))

    def test_windows_spellings_protected(self):
        for path in ("outbox\\x.eml", ".\\email.db",
                     "storage\\tmp\\x", "backups\\x.zip"):
            self.assertTrue(
                is_runtime_restore_path(path)
                or is_secret_restore_path(path), path)
        self.assertEqual(fold_restore_path("a\\b\\c.txt"),
                         "a/b/c.txt")

    def test_absurd_fail_closed(self):
        for bad in (SURR, "x" * 100000):
            self.assertTrue(
                is_runtime_restore_path(bad)
                or is_secret_restore_path(bad))
            self.assertLessEqual(len(fold_restore_path(bad)), 8192)


class ChainMdEscapeTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(chain.md_escape("a|b"), "a\\|b")
        self.assertEqual(chain.md_code_escape("a`b"), "ab")

    def test_absurd_bounded(self):
        for bad in ("x" * 100000, "|" * 100000, "`" * 100000):
            for fn in (chain.md_escape, chain.md_code_escape):
                out = fn(bad)
                self.assertLessEqual(len(out), 20000)
                out.encode("utf-8")


if __name__ == "__main__":
    unittest.main()
