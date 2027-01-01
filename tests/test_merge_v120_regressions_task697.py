"""Merge v120 pins (Task 697): Wave 123 union.

Audit36 Medium fix (695) and schema-health overview (696)
were both based on canonical v118; the merge lands both on
v119. Dashboard rebuilt sequentially (schema-health after
people-health: i18n segments, state/nav/route/clearers).
CHANGELOG ordering 696, then 695, above Wave 122. Audit36
Medium fixed canonical, Lows 8 open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV120(unittest.TestCase):
    def test_board_448(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("448 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave123_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 123 — Schema-health overview"),
            log.index("Wave 123 — Audit36 platform Medium M1 fix"))
        self.assertLess(
            log.index("Wave 123 — Audit36 platform Medium M1 fix"),
            log.index("Wave 122 — People-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_schema_health_dashboard_union(self):
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertNotIn("<<<<<<<", html)
        self.assertNotIn("<<<<<<<", app)
        self.assertEqual(html.count("<section"), 43)
        self.assertEqual(html.count("</section>"), 43)
        self.assertIn("schema-health-overview", html)
        self.assertIn("people-health-overview", html)
        # clearSchhOv wired into clearPerUserState alongside the
        # earlier overview clearers.
        start = app.index("function clearPerUserState")
        end = app.index("\n}", start)
        body = app[start:end]
        for name in ("clearSchhOv", "clearPhOv", "clearShhOv",
                     "clearMhOv", "clearAhOv", "clearShOv"):
            self.assertIn(name, body)
        # i18n segments present in all three locales.
        self.assertEqual(app.count('"nav_schhov"'), 3)
        self.assertEqual(app.count('"nav_phov"'), 3)

    def test_audit36_medium_fixed_docs(self):
        self.assertTrue(
            (ROOT / "tests/test_audit36_platform_task695.py").exists())
        self.assertTrue(
            (ROOT / "tests/test_schhov_task696.py").exists())
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", readme)
        self.assertIn("Medium fixed Task 695, Lows open", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", security)
        self.assertIn("Medium fixed Task 695, Lows open", security)


if __name__ == "__main__":
    unittest.main()
