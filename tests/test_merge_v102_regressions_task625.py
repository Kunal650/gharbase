"""Merge v102 pins (Task 625): Wave 105 union.

Audit30 Mediums fix (623) and people overview (624) were
both based on canonical v100; the merge lands both on v101.
The dashboard conflict unioned the settings-overview (620)
and users-overview (624) sections/nav/i18n (45 usov keys x3
locales added to the 47 setov keys, identical key sets).
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV102(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("456 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave105_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 105 — People overview"),
                        log.index("Wave 105 — Audit30 Data"))
        self.assertLess(log.index("Wave 105 — Audit30 Platform"),
                        log.index("Wave 104 — Security-settings"))

    def test_dashboard_both_overviews(self):
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        for marker in ("settings-overview", "users-overview",
                       "loadSetOv", "loadUsOv",
                       "nav_setov", "nav_usov"):
            self.assertIn(marker, app + html, marker)
        # One VIEWS table, no conflict markers left.
        self.assertNotIn("<<<<<<<", app + html)
        self.assertEqual(app.count('"users-overview": "usov-title"'), 1)
        self.assertEqual(
            app.count('"settings-overview": "setov-title"'), 1)
        self.assertEqual(html.count("<section"), 45)
        self.assertEqual(html.count("</section>"), 45)
        self.assertEqual(app.count("function clearSetOv"), 1)
        self.assertEqual(app.count("function clearUsOv"), 1)


if __name__ == "__main__":
    unittest.main()
