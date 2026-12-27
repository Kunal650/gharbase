"""Task 49 tests: canonical generate_public over the shipped public set.

The shipped BOARD/LEDGER/OPEN-BOOKS/weekly report must match the two
hash-chained JSONL sources exactly (hand-edit detector), the board must
read the boss count through Wave 7, and tampering must generate nothing.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import generate_public  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PUBLIC = ROOT / "public"
WEEK = date(2026, 12, 21)


def shipped_passed() -> int:
    """Standing PASS count folded from the shipped ledger (derived,
    never hardcoded — merges must not need a test edit)."""
    standing = {}
    for line in (PUBLIC / "ledger.jsonl").read_text(
            encoding="utf-8").splitlines():
        e = json.loads(line)
        if e["event"] == "CORRECTION":
            if e.get("revised_verdict"):
                standing[e["task_id"]] = e["revised_verdict"]
        elif e["event"] == "ASSIGNED":
            standing.setdefault(e["task_id"], "RUNNING")
        else:
            standing[e["task_id"]] = e["event"]
    return sum(1 for v in standing.values() if v == "PASS")


class TestShippedPublicSet(unittest.TestCase):
    def test_shipped_files_match_generated_exactly(self):
        outputs = generate_public.generate_outputs(str(PUBLIC), WEEK)
        self.assertEqual(
            set(outputs),
            {"BOARD.md", "LEDGER.md", "OPEN-BOOKS.md", "DECISIONS.md",
             "HEAD-ANCHORS.json",
             os.path.join("reports", "2026-W52.md")})
        for name, content in outputs.items():
            shipped = (PUBLIC / name).read_text(encoding="utf-8")
            self.assertEqual(shipped, content, name)

    def test_board_reads_derived_boss_count(self):
        board = (PUBLIC / "BOARD.md").read_text(encoding="utf-8")
        passed = shipped_passed()
        pct = ("%.4f" % (passed / 100)).rstrip("0").rstrip(".") + "%"
        self.assertIn(f"{passed} / 10,000 tasks passed ({pct})", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("0 users", board)
        self.assertIn("Revenue ₹0", board)
        self.assertIn("Cost ₹0", board)
        report = (PUBLIC / "reports" / "2026-W52.md").read_text(
            encoding="utf-8")
        self.assertIn(f"{passed} / 10,000", report)

    def test_verify_and_check_cli_ok_on_shipped(self):
        self.assertEqual(generate_public.main(
            ["--public-dir", str(PUBLIC), "--verify"]), 0)
        self.assertEqual(generate_public.main(
            ["--public-dir", str(PUBLIC), "--check"]), 0)

    def test_tampered_ledger_generates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copytree(PUBLIC, tmp, dirs_exist_ok=True)
            path = Path(tmp) / "ledger.jsonl"
            path.write_text(path.read_text(encoding="utf-8").replace(
                "Merge engineer", "Faker engineer", 1), encoding="utf-8")
            with self.assertRaises(Exception):
                generate_public.generate_outputs(tmp, WEEK)
            self.assertEqual(generate_public.main(
                ["--public-dir", tmp, "--check"]), 1)


if __name__ == "__main__":
    unittest.main()
