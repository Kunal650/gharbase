"""Merge v109 pins (Task 653): Wave 112 union.

Audit32 Lows fix (651) and fuzz round 47 (652) were both
based on canonical v107; the merge lands both on v108.
CHANGELOG ordering 652, then 651, above Wave 111.
Dashboard keeps clearBhOv (648, via v108) inside
clearPerUserState alongside clearJhOv/clearSchOv/clearStOv
while carrying the 651 session-death loader fixes.
Audit32 fully fixed canonical here.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV109(unittest.TestCase):
    def test_board_430(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("430 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave112_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 112 — Fuzz round 47"),
            log.index("Wave 112 — Audit32 Lows fixed"))
        self.assertLess(
            log.index("Wave 112 — Audit32 Lows fixed"),
            log.index("Wave 111 — Backup-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit32_fully_fixed_canonical(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Mediums fixed Task 647, Lows fixed Task 651",
                      readme)

    def test_clear_union_and_fuzz47_gate(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        start = dash.index("function clearPerUserState()")
        body = dash[start:start + 20000]
        for marker in ("clearSchOv();", "clearStOv();",
                       "clearJhOv();", "clearBhOv();"):
            self.assertIn(marker, body)
        self.assertNotIn("<<<<<<<", dash)
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn("content-digest", app.lower())
        harness = (ROOT / "tools/fuzz_harness.py").read_text()
        self.assertIn("alt_authorization_header", harness)


if __name__ == "__main__":
    unittest.main()
