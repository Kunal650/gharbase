"""Merge v129 pins (Task 733): Wave 132 union.

Audit39 Medium fix (731) and search-reach overview (732)
were both based on canonical v127; the merge lands both on
v128. CHANGELOG ordering 732, then 731, above Wave 131.
Audit39 Medium fixed, Lows open; Audit38 fully fixed.
Dashboard union rebuilt sequentially (v128 + 732 additions
at anchors, i18n merged by key).
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV129(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave132_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 132 — Search-reach overview"),
            log.index("Wave 132 — Audit39 Medium fixed"))
        self.assertLess(
            log.index("Wave 132 — Audit39 Medium fixed"),
            log.index("Wave 131 — Report-rhythm overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave132_union_present(self):
        for rel in ("tests/test_srov_task732.py",
                    "tests/test_audit39_platform_task731.py",
                    "tests/test_rrov_task728.py",
                    "docs/audits/AUDIT39.md",
                    "docs/audits/AUDIT38.md"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("clearSrOv", app)
        self.assertIn("clearRrOv", app)
        self.assertIn("search-reach-overview", app)
        self.assertIn("report-rhythm-overview", app)
        index = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(index.count("<section"), 49)
        self.assertEqual(index.count("</section>"), 49)
        for rel in ("gharbase/dashboard/app.js",
                    "gharbase/dashboard/index.html",
                    "CHANGELOG.md"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text(), rel)

    def test_audit_status_docs(self):
        for rel in ("README.md", "SECURITY.md"):
            text = (ROOT / rel).read_text()
            self.assertIn("Audit39", text)
            self.assertIn("Medium fixed Task 731", text)
            self.assertIn(
                "Medium fixed Task 719, Lows fixed Task 723", text)


if __name__ == "__main__":
    unittest.main()
