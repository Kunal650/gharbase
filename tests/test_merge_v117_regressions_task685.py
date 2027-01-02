"""Merge v117 pins (Task 685): Wave 120 union.

Audit35 Mediums fix (683) and the Hindi settings-health
overview (684) were both based on canonical v115; the merge
lands both on v116. CHANGELOG ordering 684, then 683, above
Wave 119. Audit35 Mediums fixed canonical in v117, Lows fixed
canonical in v118 (Task 687).
Dashboard rebuilt sequentially (shared anchors): the
settings-health section/nav/i18n/clearers sit alongside the
machine-health ones, 41/41 sections.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV117(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave120_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 120 — Settings-health overview"),
            log.index("Wave 120 — Audit35 Mediums fix"))
        self.assertLess(
            log.index("Wave 120 — Audit35 Mediums fix"),
            log.index("Wave 119 — Machine-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit35_mediums_and_lows_fixed(self):
        self.assertTrue(
            (ROOT / "tests/test_audit35_data_task683.py").exists())
        self.assertTrue(
            (ROOT / "tests/test_audit35_platform_task683.py").exists())
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Mediums fixed Task 683, Lows fixed Task 687", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Mediums fixed in canonical v117, Task 683",
                      security)

    def test_settings_health_overview_present(self):
        self.assertTrue(
            (ROOT / "tests/test_shhov_task684.py").exists())
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("settings-health-overview", app)
        self.assertIn("clearShhOv();", app)
        # earlier overview clearers survive the union
        self.assertIn("clearMhOv();", app)
        self.assertIn("clearAhOv();", app)
        self.assertIn("clearShOv();", app)
        self.assertNotIn("<<<<<<<", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertIn("settings-health-overview", html)
        self.assertIn("machine-health-overview", html)
        self.assertEqual(html.count("<section"), 49)
        self.assertEqual(html.count("</section>"), 49)
        self.assertNotIn("<<<<<<<", html)


if __name__ == "__main__":
    unittest.main()
