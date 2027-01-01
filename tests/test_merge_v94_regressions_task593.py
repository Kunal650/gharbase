"""Merge v94 (Task 593) regression pins.

Wave 97 branches 591 (Audit27 Lows, based on v92) and 592
(fuzz42, based on v92) merged 3-way into canonical v93.
Conflicts: CHANGELOG ordering, dashboard epoch comment,
jobs trigger table (Audit27 patterns inserted in v93 vs
Task 591 YAML trigger), storage marker-walk bulk proof
(v93 content bulk vs Task 591 dense-formula verdict).
"""
import pathlib
import unittest

from gharbase import jobs, storage

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV94Test(unittest.TestCase):
    def test_jobs_trigger_table_aligned(self):
        self.assertEqual(len(jobs._RESULT_PATTERN_TRIGGERS),
                         len(jobs._RESULT_STRING_PATTERNS))

    def test_jobs_yaml_block_scalar_still_scrubs(self):
        out = jobs._scrub_result_string(
            "password: |\n  hunter2hunter2\n")
        self.assertNotIn("hunter2hunter2", out)

    def test_storage_marker_dense_formula_benign(self):
        body = "<c><f>SUM(A1:A9)</f></c>" * 4000
        self.assertIs(
            storage._ooxml_marker_text_has_active(body), False)

    def test_storage_marker_dense_formula_active(self):
        body = ('<c><f>DDE("cmd","/c calc")</f></c>' * 4000)
        self.assertIs(
            storage._ooxml_marker_text_has_active(body), True)

    def test_changelog_wave97_above_wave96(self):
        text = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(text.index("Wave 97 — Fuzzing round 42"),
                        text.index("Wave 97 — Audit27 platform"))
        self.assertLess(text.index("Wave 97 — Audit27 platform"),
                        text.index("Wave 96 — Webhooks overview"))
        self.assertNotIn("<<<<<<<", text)

    def test_board_404(self):
        board = (ROOT / "public" / "BOARD.md").read_text()
        self.assertIn("440 / 10,000", board)


if __name__ == "__main__":
    unittest.main()
