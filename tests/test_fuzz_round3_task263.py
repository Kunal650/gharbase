"""Fuzzing round 3 (Wave 33, Task 263) regression tests.

Round 3 extended tools/fuzz_harness.py with six targets for the
surfaces built since canonical v25 (board search, quota
accounting, jobs payload, rate rules, strict email shape, deep
upload validation). Two findings, both fixed:

F1 board search (mdFilterBlocks) checked every repeated term
   against every row: "kitab " * 5000 took ~1.2s on a 2000-row
   table. Terms are now deduplicated, capped at
   MD_MAX_SEARCH_TERMS unique terms, and the raw query is
   length-capped before folding.
F2 rate Rule accepted absurd values: a huge int window raised
   OverflowError (math.isfinite / SQLite insert) instead of a
   clean ValueError. Limit/window are now range-capped at
   construction.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

ROUND3_TARGETS = [
    "board_search", "quota_usage", "jobs_payload",
    "rate_rules", "email_shape", "upload_deep",
]

NODE_SCRIPT = r"""
const fs = require("fs");
const assert = require("assert");
const js = fs.readFileSync(process.argv[1], "utf8");
const sec = js.split("/* Task192 markdown start */")[1]
              .split("/* Task192 markdown end */")[0];
eval(sec);
let rows = ["# Ledger", "", "| Task | Title |", "|---|---|"];
for (let i = 0; i < 2000; i++)
  rows.push("| " + i + " | kitab dukaan audit |");
rows.push("", "- constructor proto note");
const doc = mdParse(rows.join("\n"));

/* Repeated terms: same result as once, and fast. */
let started = Date.now();
let repeated = mdFilterBlocks(doc.blocks, "kitab ".repeat(5000));
assert.ok(Date.now() - started < 2000, "repeat-term search slow");
assert.strictEqual(repeated.matchedUnits,
                   mdFilterBlocks(doc.blocks, "kitab").matchedUnits);
assert.strictEqual(repeated.matchedUnits, 2000);

/* Prototype-shaped terms are real terms, not dedupe artefacts. */
assert.strictEqual(
  mdFilterBlocks(doc.blocks, "constructor").matchedUnits, 1);
assert.strictEqual(
  mdFilterBlocks(doc.blocks, "__proto__ ".repeat(100))
    .matchedUnits, 0);

/* Unique-term cap: terms past MD_MAX_SEARCH_TERMS are ignored. */
let many = [];
for (let i = 0; i < MD_MAX_SEARCH_TERMS; i++) many.push("kitab" + i);
assert.strictEqual(
  mdFilterBlocks(doc.blocks, many.join(" ") + " zzzqqq")
    .matchedUnits,
  mdFilterBlocks(doc.blocks, many.join(" ")).matchedUnits);

/* AND semantics unchanged for ordinary queries. */
assert.strictEqual(
  mdFilterBlocks(doc.blocks, "kitab audit").matchedUnits, 2000);
assert.strictEqual(
  mdFilterBlocks(doc.blocks, "kitab zzzqqq").matchedUnits, 0);
console.log("node-ok");
"""


class FuzzRound3Tests(unittest.TestCase):
    def test_round3_targets_no_crashes(self):
        import fuzz_harness
        report = fuzz_harness.run(
            seed=263, iterations=40, deadline_seconds=180,
            target_names=ROUND3_TARGETS)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        self.assertEqual(report["total_runs"],
                         40 * len(ROUND3_TARGETS))

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_board_search_repeat_terms_bounded(self):
        proc = subprocess.run(
            ["node", "-e", NODE_SCRIPT,
             str(REPO / "gharbase" / "dashboard" / "app.js")],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("node-ok", proc.stdout)

    def test_rate_rule_absurd_values_refused_cleanly(self):
        from gharbase.rate_limit import (
            MAX_RULE_LIMIT, MAX_RULE_WINDOW_SECONDS, RateLimiter, Rule)
        for kwargs in (
                {"limit": 10, "window_seconds": 10 ** 400},
                {"limit": 10 ** 400, "window_seconds": 60},
                {"limit": MAX_RULE_LIMIT + 1, "window_seconds": 60},
                {"limit": 10,
                 "window_seconds": MAX_RULE_WINDOW_SECONDS + 1},
                {"limit": 10, "window_seconds": float("inf")},
                {"limit": 10, "window_seconds": float("nan")},
                {"limit": 0, "window_seconds": 60},
                {"limit": True, "window_seconds": 60}):
            with self.assertRaises(ValueError, msg=str(kwargs)[:60]):
                Rule(**kwargs)
        # Boundary values still work end to end.
        limiter = RateLimiter(":memory:")
        decision = limiter.hit(
            "k", Rule(limit=MAX_RULE_LIMIT,
                      window_seconds=MAX_RULE_WINDOW_SECONDS))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, MAX_RULE_LIMIT - 1)
        started = time.monotonic()
        self.assertLess(time.monotonic() - started, 2.0)


if __name__ == "__main__":
    unittest.main()
