"""Merge v108 pins (Task 649): Wave 111 union.

Audit32 Mediums fix (647) and backup-health overview (648)
were both based on canonical v106; the merge lands both on
v107. CHANGELOG ordering 648, then 647, above Wave 110.
Dashboard clearPerUserState carries clearBhOv (648)
alongside clearJhOv/clearSchOv/clearStOv, and both health
overviews coexist (35/35 sections). Audit32 Mediums fixed
canonical here; Lows open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV108(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("424 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave111_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 111 — Backup-health overview"),
            log.index("Wave 111 — Audit32 data Mediums fix"))
        self.assertLess(
            log.index("Wave 111 — Audit32 Mediums fix, platform slice"),
            log.index("Wave 110 — Jobs-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit32_mediums_fixed_canonical(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Mediums fixed canonical Wave 111 Task 647",
                      readme)
        self.assertIn("Lows open", readme)

    def test_clear_union_in_clear_per_user_state(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        start = dash.index("function clearPerUserState()")
        body = dash[start:start + 20000]
        for marker in ("clearSchOv();", "clearStOv();",
                       "clearJhOv();", "clearBhOv();"):
            self.assertIn(marker, body)
        self.assertIn('"jobs-health-overview"', dash)
        self.assertIn('"backup-health-overview"', dash)
        self.assertNotIn("<<<<<<<", dash)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"), 35)
        self.assertEqual(html.count("<section"),
                         html.count("</section>"))
        self.assertIn('id="view-jobs-health-overview"', html)
        self.assertIn('id="view-backup-health-overview"', html)


if __name__ == "__main__":
    unittest.main()
