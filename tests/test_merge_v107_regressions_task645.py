"""Merge v107 pins (Task 645): Wave 110 union.

Audit32 (643, report-only, branch diff-identical to v105)
and jobs-health overview (644) were both based on canonical
v105; the merge lands both on v106. CHANGELOG ordering 644,
then 643, above Wave 109. Dashboard clearPerUserState carries
clearJhOv (644) alongside clearSchOv/clearStOv. Audit32
recorded open here; Audit31 fully fixed canonical.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV107(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("456 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave110_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 110 — Jobs-health overview"),
            log.index("Wave 110 — Audit32 recorded"))
        self.assertLess(log.index("Wave 110 — Audit32 recorded"),
                        log.index("Wave 109 — Fuzz round 46"))
        self.assertIn("Audit32 recorded open", log)
        self.assertNotIn("<<<<<<<", log)

    def test_audit32_recorded(self):
        audit = (ROOT / "docs/audits/AUDIT32.md").read_text()
        self.assertIn("Audit 32", audit)
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 110 Task 643 Audit32", readme)
        self.assertIn("Mediums fixed Task 647, Lows fixed Task 651", readme)

    def test_clear_union_in_clear_per_user_state(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        start = dash.index("function clearPerUserState()")
        body = dash[start:start + 20000]
        for marker in ("clearSchOv();", "clearStOv();",
                       "clearJhOv();"):
            self.assertIn(marker, body)
        self.assertIn('"jobs-health-overview"', dash)
        self.assertNotIn("<<<<<<<", dash)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"),
                         html.count("</section>"))
        self.assertIn('id="view-jobs-health-overview"', html)


if __name__ == "__main__":
    unittest.main()
