"""Fuzz round 26 (Task 464): table/auth/csv/weekly/board/books."""
import sys
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import board as board_mod  # noqa: E402
import chain  # noqa: E402
import open_books  # noqa: E402
import weekly_report  # noqa: E402
from gharbase.auth import _b64decode, _b64encode  # noqa: E402
from gharbase.csv_import import formula_safe_cell  # noqa: E402
from gharbase.table_api import _json_has_forbidden_control  # noqa: E402

SURR = chr(0xD800)


class TableJsonControlTest(unittest.TestCase):
    def test_legit_and_control(self):
        self.assertFalse(_json_has_forbidden_control(
            {"a": ["kitab", 1, None]}))
        self.assertFalse(_json_has_forbidden_control(
            {"a": "tab\tcr\rlf\nff\x0c"}))
        self.assertTrue(_json_has_forbidden_control({"a": "x\x00y"}))
        self.assertTrue(_json_has_forbidden_control({"bad\x1fkey": 1}))

    def test_dag_and_cycle_bounded(self):
        dag = [1]
        for _ in range(18):
            dag = [dag, dag]
        # Budget-bounded: returns instead of expanding 2**18.
        self.assertIsInstance(_json_has_forbidden_control(dag), bool)
        cycle = []
        cycle.append(cycle)
        self.assertTrue(_json_has_forbidden_control(cycle))


class AuthB64Test(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(_b64decode(_b64encode(b"kitab-salt")),
                         b"kitab-salt")

    def test_absurd_encode_typed(self):
        for bad in (None, 123, True, "text", ["x"], b"x" * 100000):
            with self.assertRaises(ValueError):
                _b64encode(bad)

    def test_absurd_decode_typed(self):
        for bad in (SURR, "café", "!!!", "a b", "===="):
            with self.assertRaises(ValueError) as ctx:
                _b64decode(bad)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 200)


class CsvFormulaCellTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(formula_safe_cell("=SUM(A1:A2)"),
                         "'=SUM(A1:A2)")
        self.assertEqual(formula_safe_cell(-50), "-50")
        self.assertEqual(formula_safe_cell(None), "")
        self.assertEqual(formula_safe_cell({"v": float("nan")}),
                         '{"v": null}')

    def test_absurd_bounded(self):
        cycle = {}
        cycle["x"] = cycle
        dag = [1]
        for _ in range(18):
            dag = [dag, dag]
        for bad in (object(), b"bytes", {"x": object()}, [object()],
                    10 ** 5000, cycle, dag):
            cell = formula_safe_cell(bad)
            self.assertIsInstance(cell, str)
            self.assertLessEqual(len(cell), 70000)
            cell.encode("utf-8")


class WeeklyHelpersTest(unittest.TestCase):
    def test_legit(self):
        entry = {"date_ist": "2026-12-29", "reason": "timing flake"}
        self.assertEqual(weekly_report._ledger_date(entry),
                         "2026-12-29")
        self.assertEqual(weekly_report._reason(entry), "timing flake")
        self.assertTrue(weekly_report._in_week(
            "2026-12-29", date(2026, 12, 28), date(2027, 1, 3)))

    def test_absurd(self):
        for bad in (None, 123, True, "entry", ["x"]):
            self.assertEqual(weekly_report._ledger_date(bad), "")
            self.assertIn("no reason recorded",
                          weekly_report._reason(bad))
        for bad_entry in ({"date": 123}, {"date": SURR},
                          {"date": "x" * 100000}, {"reason": 123},
                          {"reason": ["x"]}, {"reason": SURR}):
            weekly_report._ledger_date(bad_entry).encode("utf-8")
            self.assertLessEqual(
                len(weekly_report._ledger_date(bad_entry)), 64)
            weekly_report._reason(bad_entry).encode("utf-8")
        for args in ((None, date(2026, 1, 1), date(2026, 1, 2)),
                     ("2026-12-29", None, None),
                     ("junk", date(2026, 1, 1), date(2026, 1, 2))):
            self.assertFalse(weekly_report._in_week(*args))


class BoardPctTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(board_mod._pct(331, 10000), "3.31%")
        self.assertEqual(board_mod._pct(0, 0), "0%")
        self.assertEqual(board_mod._pct(10000, 10000), "100%")

    def test_absurd_typed(self):
        for passed, total in ((None, 10), (1, None), (-1, 10),
                              (10, 1), (True, 10), (10 ** 30, 10),
                              (1.5, 10), ("1", 10)):
            with self.assertRaises(chain.ChainError):
                board_mod._pct(passed, total)


class BooksHelpersTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(open_books._redact("4111" + "1" * 12),
                         "4111***(16 chars)")
        self.assertEqual(
            open_books.canonical_counterparty("User #001"), "User #1")
        # Round 7 shape stays encodable, never int()-crashes.
        open_books.canonical_counterparty(
            "User #" + "9" * 5000).encode("utf-8")

    def test_absurd(self):
        for bad in (None, 123, True, b"x", ["x"], {"x": 1}):
            redacted = open_books._redact(bad)
            self.assertIsInstance(redacted, str)
            self.assertLessEqual(len(redacted), 64)
            redacted.encode("utf-8")
        for bad in ("", "   ", "x" * 100000,
                    "User #1\nCustomer #2"):
            with self.assertRaises(open_books.BooksError):
                open_books.canonical_counterparty(bad)


if __name__ == "__main__":
    unittest.main()
