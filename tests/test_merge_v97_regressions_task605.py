"""Merge v97 pins (Task 605): Wave 100 union."""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV97(unittest.TestCase):
    def test_board_404(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("440 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_python_sdk_both_idna_blocks(self):
        # Audit28 Mediums (599, in v96) and Lows (603) both
        # edited the same host-validation region; the merge
        # keeps both checks, no conflict markers.
        src = (ROOT / "sdk/python/gharbase_sdk/client.py").read_text()
        self.assertNotIn("<<<<<<<", src)
        self.assertNotIn(">>>>>>>", src)
        self.assertIn("Audit28 platform M2", src)
        self.assertIn("Audit28 platform L2", src)

    def test_changelog_wave100_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 100 — Fuzzing round 43"),
                        log.index("Wave 100 — Audit28 Lows"))
        self.assertLess(log.index("Wave 100 — Audit28 Lows"),
                        log.index("Wave 99 — Search overview"))


if __name__ == "__main__":
    unittest.main()
