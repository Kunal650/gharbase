"""Decisions generator tests (Task 55): render, --check hand-edit
detection, sequential-id/date/schema validation, scanner block."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import decisions  # noqa: E402


def entry(i=1, **kw):
    base = {
        "decision_id": f"D-{i:04d}",
        "date_ist": "2026-12-27",
        "title": f"Decision {i}",
        "decision": "Do the honest thing.",
        "reason": "Because readers will ask why.",
        "alternatives_considered": ["The other thing — rejected."],
        "reverses": None,
        "task_refs": [55],
        "boss": "Muse",
    }
    base.update(kw)
    return base


class DecisionsTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jsonl = os.path.join(self.tmp.name, "decisions.jsonl")
        self.out = os.path.join(self.tmp.name, "DECISIONS.md")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rows):
        # Entries are hash-chained (audit2 M8); seal like append does.
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            for r in decisions.seal_entries(rows):
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")


class TestRenderAndCheck(DecisionsTestCase):
    def test_render_contains_all_fields(self):
        self.write([entry(1), entry(2, reverses="D-0001 in part",
                                     task_refs=[])])
        text = decisions.generate(self.jsonl)
        self.assertIn("## D-0001 — 2026-12-27 — Decision 1", text)
        self.assertIn("**Reverses:** D-0001 in part · **Task refs:** —", text)
        self.assertIn("do not hand-edit", text)

    def test_cli_write_verify_check_and_hand_edit_detected(self):
        self.write([entry(1)])
        self.assertEqual(decisions.main(
            ["--decisions", self.jsonl, "--out", self.out]), 0)
        self.assertEqual(decisions.main(
            ["--decisions", self.jsonl, "--verify"]), 0)
        self.assertEqual(decisions.main(
            ["--decisions", self.jsonl, "--out", self.out, "--check"]), 0)
        with open(self.out, "a", encoding="utf-8") as fh:
            fh.write("\nhand-edited line\n")
        self.assertEqual(decisions.main(
            ["--decisions", self.jsonl, "--out", self.out, "--check"]), 1)

    def test_shipped_pair_in_sync(self):
        root = os.path.join(os.path.dirname(__file__), "..", "..", "public")
        self.assertEqual(decisions.main(
            ["--decisions", os.path.join(root, "decisions.jsonl"),
             "--out", os.path.join(root, "DECISIONS.md"), "--check"]), 0)


class TestValidation(DecisionsTestCase):
    def assert_invalid(self, rows):
        self.write(rows)
        with self.assertRaises(decisions.DecisionError):
            decisions.generate(self.jsonl)

    def test_gap_in_ids_rejected(self):
        self.assert_invalid([entry(1), entry(3)])

    def test_duplicate_id_rejected(self):
        self.assert_invalid([entry(1), entry(1)])

    def test_date_backwards_rejected(self):
        self.assert_invalid([entry(1, date_ist="2026-12-28"),
                             entry(2, date_ist="2026-12-27")])

    def test_unknown_and_missing_fields_rejected(self):
        self.assert_invalid([entry(1, extra="x")])
        row = entry(1)
        del row["reason"]
        self.assert_invalid([row])

    def test_worker_cannot_log_decision(self):
        self.assert_invalid([entry(1, boss="Task 55 agent")])

    def test_empty_alternatives_rejected(self):
        self.assert_invalid([entry(1, alternatives_considered=[])])

    def test_bad_task_ref_rejected(self):
        self.assert_invalid([entry(1, task_refs=[10001])])

    def test_secret_shape_in_text_blocked(self):
        # Assembled at runtime so this test file itself stays scanner-clean.
        fake = "AKIA" + "IOSFODNN7EXAMPLE"
        self.assert_invalid([entry(1, reason=f"key was {fake} oops")])


if __name__ == "__main__":
    unittest.main()
