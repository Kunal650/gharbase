"""Merge v127 pins (Task 725): Wave 130 union.

Audit38 Lows fix (723) and fuzz53 (724) were both based on
canonical v125; the merge lands both on v126. CHANGELOG
ordering 724, then 723, above Wave 129. Audit38 fully fixed.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV127(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave130_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 130 — Fuzz round 53"),
            log.index("Wave 130 — Audit38 Lows fixed"))
        self.assertLess(
            log.index("Wave 130 — Audit38 Lows fixed"),
            log.index("Wave 129 — Webhook delivery-reach"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave130_union_present(self):
        for rel in ("tests/test_audit38_auth_task723.py",
                    "tests/test_audit38_data_task723.py",
                    "tests/test_audit38_platform_task723.py",
                    "tests/test_fuzz_round53_task724.py",
                    "tests/test_audit38_platform_task719.py",
                    "tests/test_whdov_task720.py",
                    "docs/audits/AUDIT38.md"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn("Sec-Fetch-Site", app)
        harness = (ROOT / "tools/fuzz_harness.py").read_text()
        self.assertIn("translation_header", harness)
        for rel in ("gharbase/app.py", "gharbase/storage.py",
                    "gharbase/backup.py", "gharbase/reports.py",
                    "gharbase/webhooks.py", "tools/scanner.py",
                    "tools/fuzz_harness.py"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text(), rel)

    def test_audit_status_docs(self):
        for rel in ("README.md", "SECURITY.md"):
            text = (ROOT / rel).read_text()
            self.assertIn("Audit38", text)
            self.assertIn(
                "Medium fixed Task 719, Lows fixed Task 723", text)


if __name__ == "__main__":
    unittest.main()
