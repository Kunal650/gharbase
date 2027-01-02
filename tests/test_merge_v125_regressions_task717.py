"""Merge v125 pins (Task 717): Wave 128 union.

Audit38 recorded open (715, report-only) and backup
restore-readiness overview (716) were both based on
canonical v123; the merge lands both on v124. CHANGELOG
ordering 716, then Audit38 recorded, above Wave 127.
Audit38 findings open; Audit36/37 fully fixed canonical.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV125(unittest.TestCase):
    def test_board_464(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("464 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave128_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 128 — Backup restore-readiness"),
            log.index("Wave 128 — Audit38 recorded"))
        self.assertLess(
            log.index("Wave 128 — Audit38 recorded"),
            log.index("Wave 127 — Fuzz round 52"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave128_union_present(self):
        for rel in ("docs/audits/AUDIT38.md",
                    "tests/test_brov_task716.py",
                    "tests/test_fuzz_round52_task712.py",
                    "tests/test_audit37_platform_task711.py"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("backup-readiness-overview", app)
        self.assertIn("clearBrOv", app)
        for rel in ("gharbase/dashboard/app.js",
                    "gharbase/dashboard/index.html"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text(), rel)

    def test_audit_status_docs(self):
        for rel in ("README.md", "SECURITY.md"):
            text = (ROOT / rel).read_text()
            self.assertIn("Audit38", text)
            self.assertIn("Medium fixed Task 719, Lows fixed Task 723", text)
            self.assertIn(
                "Medium fixed Task 707, Lows fixed Task 711", text)


if __name__ == "__main__":
    unittest.main()
