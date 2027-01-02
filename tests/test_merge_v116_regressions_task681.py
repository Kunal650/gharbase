"""Merge v116 pins (Task 681): Wave 119 union.

Audit35 (679, report-only, findings open) and the Hindi
machine-health overview (680) were both based on canonical
v114; the merge lands both on v115. CHANGELOG ordering
680, then 679, above Wave 118. Audit34 fully fixed
canonical; Audit35 recorded open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV116(unittest.TestCase):
    def test_board_440(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("462 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave119_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 119 — Machine-health overview"),
            log.index("Wave 119 — Audit35 recorded"))
        self.assertLess(
            log.index("Wave 119 — Audit35 recorded"),
            log.index("Wave 118 — Fuzz round 49"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit35_recorded_open(self):
        self.assertTrue((ROOT / "docs/audits/AUDIT35.md").exists())
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 119 Task 679 Audit35: 0 Critical / 0 High / 2 Medium",
                      readme)
        self.assertIn("Medium fixed Task 671, Lows fixed Task 675",
                      readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 119 Task 679 Audit35", security)
        self.assertIn("canonical v115, Task 675", security)

    def test_machine_health_overview_present(self):
        self.assertTrue(
            (ROOT / "tests/test_mhov_task680.py").exists())
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("machine-health-overview", app)
        self.assertIn("clearMhOv();", app)
        # earlier overview clearers survive the union
        self.assertIn("clearAhOv();", app)
        self.assertIn("clearShOv();", app)
        self.assertNotIn("<<<<<<<", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertIn("machine-health-overview", html)
        self.assertNotIn("<<<<<<<", html)


if __name__ == "__main__":
    unittest.main()
