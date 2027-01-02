"""Merge v128 pins (Task 729): Wave 131 union.

Audit39 (727, report-only) and report-rhythm overview (728)
were both based on canonical v126; the merge lands both on
v127. CHANGELOG ordering 728, then Audit39 recorded, above
Wave 130. Audit39 findings open; Audit38 fully fixed.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV128(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave131_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 131 — Report-rhythm overview"),
            log.index("Wave 131 — Audit39 recorded"))
        self.assertLess(
            log.index("Wave 131 — Audit39 recorded"),
            log.index("Wave 130 — Fuzz round 53"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave131_union_present(self):
        for rel in ("tests/test_rrov_task728.py",
                    "tests/test_audit38_auth_task723.py",
                    "tests/test_fuzz_round53_task724.py",
                    "docs/audits/AUDIT39.md",
                    "docs/audits/AUDIT38.md"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("clearRrOv", app)
        self.assertIn("report-rhythm-overview", app)
        index = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(index.count("<section"), 49)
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
