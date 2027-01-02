"""Merge v122 pins (Task 705): Wave 125 union.

Audit37 (703, recorded open) and storage-health overview
(704) were both based on canonical v120; the merge lands
both on v121. CHANGELOG ordering 704, then 703, above
Wave 124. Audit37 findings open; Audit36 Auth+Data Lows
(3) still open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV122(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave125_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 125 — Storage-health overview"),
            log.index("Wave 125 — Audit37 recorded"))
        self.assertLess(
            log.index("Wave 125 — Audit37 recorded"),
            log.index("Wave 124 — Fuzz round 51"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave125_union_present(self):
        self.assertTrue(
            (ROOT / "tests/test_sthov_task704.py").exists())
        self.assertTrue(
            (ROOT / "docs/audits/AUDIT37.md").exists())
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("storage-health-overview", app)
        self.assertIn("clearSthOv", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"), 49)
        self.assertEqual(html.count("</section>"), 49)
        for rel in ("gharbase/dashboard/app.js",
                    "gharbase/dashboard/index.html"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text())

    def test_audit37_status_docs(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 125 Task 703 Audit37", readme)
        self.assertIn("Medium fixed Task 707, Lows fixed Task 711", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 125 Task 703 Audit37", security)
        self.assertIn("Medium fixed Task 707, Lows fixed Task 711", security)


if __name__ == "__main__":
    unittest.main()
