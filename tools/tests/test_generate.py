"""Generator tests: board/ledger rendering, determinism, hand-edit check,
refusal on tampered/secret ledgers."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import build_public  # noqa: E402
import ledger  # noqa: E402
import open_books  # noqa: E402
from test_ledger import fields  # noqa: E402


class GenerateTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = os.path.join(self.tmp.name, "ledger.jsonl")
        self.out_dir = os.path.join(self.tmp.name, "public")
        # Audit M10: board numbers come from open books, never typed.
        open_books.init_books(
            os.path.join(self.tmp.name, "open-books.jsonl"))

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, **kw):
        return ledger.append_entry(self.ledger_path, fields(**kw))


class TestGeneration(GenerateTestCase):
    def test_board_numbers_derived_with_zeros_shown(self):
        self.append(task_id=1); self.append(task_id=1, event="PASS")
        self.append(task_id=2); self.append(task_id=2, event="REWORK")
        outputs = build_public.generate(self.ledger_path)
        board = outputs["BOARD.md"]
        self.assertIn("1 / 10,000 tasks passed (0.01%)", board)
        self.assertIn("0 users", board)
        self.assertIn("Revenue ₹0", board)
        self.assertIn("Cost ₹0", board)
        self.assertIn("Rework: 1", board)
        self.assertIn("First-attempt pass rate: 50.0%", board)
        self.assertIn("| Tests, fuzzing, security audits | 1 | 1,000 |", board)

    def test_ledger_table_and_correction_history(self):
        self.append(task_id=1)
        passed = self.append(task_id=1, event="PASS")
        self.append(task_id=1, event="CORRECTION", corrects=passed["entry_id"],
                    revised_verdict="REWORK",
                    reason="PASS granted in error, count moves down")
        outputs = build_public.generate(self.ledger_path)
        text = outputs["LEDGER.md"]
        self.assertIn("0 / 10,000 tasks passed", text)  # de-counted
        self.assertIn("| 1 | Tester | Do a checkable thing |", text)
        self.assertIn("REWORK †", text)
        self.assertIn("Entry history", text)
        self.assertIn("verdict revised to REWORK", text)

    def test_deterministic_output(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        first = build_public.generate(self.ledger_path)
        second = build_public.generate(self.ledger_path)
        self.assertEqual(first, second)

    def test_check_detects_hand_edited_board(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        rc = build_public.main(["--ledger", self.ledger_path,
                                "--out-dir", self.out_dir])
        self.assertEqual(rc, 0)
        rc = build_public.main(["--ledger", self.ledger_path,
                                "--out-dir", self.out_dir, "--check"])
        self.assertEqual(rc, 0)
        board_path = os.path.join(self.out_dir, "BOARD.md")
        with open(board_path, encoding="utf-8") as fh:
            content = fh.read()
        with open(board_path, "w", encoding="utf-8") as fh:
            fh.write(content.replace("1 / 10,000", "9,999 / 10,000"))
        rc = build_public.main(["--ledger", self.ledger_path,
                                "--out-dir", self.out_dir, "--check"])
        self.assertEqual(rc, 1)  # hand-faked number caught

    def test_generator_refuses_tampered_ledger(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        with open(self.ledger_path, encoding="utf-8") as fh:
            raw = fh.read()
        with open(self.ledger_path, "w", encoding="utf-8") as fh:
            fh.write(raw.replace("wave2/example.md", "wave2/faked.md"))
        with self.assertRaises(ledger.LedgerError):
            build_public.generate(self.ledger_path)
        rc = build_public.main(["--ledger", self.ledger_path, "--verify"])
        self.assertEqual(rc, 1)

    def test_verify_ok_on_clean_ledger(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        rc = build_public.main(["--ledger", self.ledger_path, "--verify"])
        self.assertEqual(rc, 0)

    def test_empty_ledger_board_is_all_zeros(self):
        outputs = build_public.generate(self.ledger_path)  # file absent = empty
        self.assertIn("0 / 10,000 tasks passed (0%)", outputs["BOARD.md"])
        self.assertIn("no verdicts yet", outputs["BOARD.md"])


if __name__ == "__main__":
    unittest.main()
