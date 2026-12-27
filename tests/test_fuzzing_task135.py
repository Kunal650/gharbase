"""Task 135 fuzzing harness tests.

Small bounded run in-suite; the big seeded runs are the CLI:
    python3 tools/fuzz_harness.py --iterations 600 --seed 42
Crash = unexpected exception / invariant break / HTTP 5xx / slow case.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

import fuzz_harness  # noqa: E402


class FuzzHarnessTest(unittest.TestCase):
    def test_cases_deterministic_and_bounded(self):
        a = list(fuzz_harness.cases_for("csv_parser", 7, 80))
        b = list(fuzz_harness.cases_for("csv_parser", 7, 80))
        self.assertEqual(a, b)
        self.assertTrue(all(len(d) <= 65536 for _, d in a))
        # Seeds come first, unmutated.
        self.assertEqual(a[0][1], fuzz_harness.SEEDS["csv_parser"][0])

    def test_small_run_no_crashes_all_targets(self):
        report = fuzz_harness.run(seed=135, iterations=40,
                                  deadline_seconds=60)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        # Round 2 (Task 223) added targets; derive, do not hardcode.
        self.assertEqual(report["total_runs"],
                         40 * len(fuzz_harness.SEEDS))
        self.assertFalse(report["deadline_hit"])
        for name in fuzz_harness.SEEDS:
            self.assertEqual(report["targets"][name]["runs"], 40)

    def test_deadline_stops_run(self):
        report = fuzz_harness.run(seed=1, iterations=100000,
                                  deadline_seconds=0.05,
                                  target_names=["ledger_scanner"])
        self.assertTrue(report["deadline_hit"])
        self.assertLess(report["total_runs"], 100000)

    def test_unknown_target_refused(self):
        with self.assertRaises(ValueError):
            fuzz_harness.run(target_names=["nope"])

    def test_nested_json_is_refusal_not_crash(self):
        """Regression: deeply nested JSON was HTTP 500 / RecursionError
        (fuzz finding F1); now a clean ValueError/400 everywhere."""
        nested = "[" * 20000 + "]" * 20000
        import chain as chain_mod
        import ledger as ledger_mod
        from gharbase.board import _strict_loads
        from gharbase.csv_import import coerce_cell
        for loads in (ledger_mod.strict_loads, chain_mod.strict_loads,
                      _strict_loads):
            with self.assertRaises(ValueError):
                loads(nested)
        with self.assertRaises(Exception) as ctx:
            coerce_cell(nested, "json", "data")
        self.assertEqual(type(ctx.exception).__name__, "_CellError")


if __name__ == "__main__":
    unittest.main()
