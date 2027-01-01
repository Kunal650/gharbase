"""Merge v119 pins (Task 693): Wave 122 union.

Audit36 (691, report-only, branch diff-identical to v117)
and people-health overview (692) were both based on
canonical v117; the merge lands both on v118. CHANGELOG
ordering 692, then 691, above Wave 121. Audit36 findings
recorded open; Audit35 fully fixed canonical.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV119(unittest.TestCase):
    def test_board_448(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("448 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave122_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 122 — People-health overview"),
            log.index("Wave 122 — Audit36 recorded"))
        self.assertLess(
            log.index("Wave 122 — Audit36 recorded"),
            log.index("Wave 121 — Fuzz round 50"))
        self.assertNotIn("<<<<<<<", log)

    def test_people_health_dashboard_union(self):
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertNotIn("<<<<<<<", html)
        self.assertNotIn("<<<<<<<", app)
        self.assertEqual(html.count("<section"), 43)
        self.assertEqual(html.count("</section>"), 43)
        self.assertIn("people-health-overview", html)
        # clearPhOv wired into clearPerUserState alongside the
        # earlier overview clearers.
        start = app.index("function clearPerUserState")
        end = app.index("\n}", start)
        body = app[start:end]
        for name in ("clearPhOv", "clearShhOv", "clearMhOv",
                     "clearAhOv", "clearShOv"):
            self.assertIn(name, body)

    def test_audit36_recorded_open_docs(self):
        self.assertTrue(
            (ROOT / "docs/audits/AUDIT36.md").exists())
        self.assertTrue(
            (ROOT / "tests/test_phov_task692.py").exists())
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", readme)
        self.assertIn("Medium fixed Task 695, Lows open", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", security)


if __name__ == "__main__":
    unittest.main()
