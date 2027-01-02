"""Merge v123 pins (Task 709): Wave 126 union.

Audit37 Medium fix (707) and jobs-queue overview (708)
were both based on canonical v121; the merge lands both
on v122. CHANGELOG ordering 708, then 707, above
Wave 125. Audit37 Medium fixed; Lows fixed Task 711
(v124), Audit36 Auth+Data Lows fixed Task 711.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV123(unittest.TestCase):
    def test_board_460(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("460 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave126_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 126 — Jobs-queue overview"),
            log.index("Wave 126 — Audit37 platform Medium"))
        self.assertLess(
            log.index("Wave 126 — Audit37 platform Medium"),
            log.index("Wave 125 — Storage-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave126_union_present(self):
        self.assertTrue(
            (ROOT / "tests/test_audit37_platform_task707.py").exists())
        self.assertTrue(
            (ROOT / "tests/test_jqov_task708.py").exists())
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("jobs-queue-overview", app)
        self.assertIn("clearJqOv", app)
        self.assertIn("storage-health-overview", app)
        self.assertIn("clearSthOv", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"), 47)
        self.assertEqual(html.count("</section>"), 47)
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
