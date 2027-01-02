"""Merge v126 pins (Task 721): Wave 129 union.

Audit38 Medium fix (719) and webhook delivery-reach
overview (720) were both based on canonical v124; the
merge lands both on v125. CHANGELOG ordering 720, then
719, above Wave 128. Audit38 Medium fixed Task 719, Lows fixed Task 723 (superseded pin).
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV126(unittest.TestCase):
    def test_board_462(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("462 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave129_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 129 — Webhook delivery-reach"),
            log.index("Wave 129 — Audit38 platform Medium"))
        self.assertLess(
            log.index("Wave 129 — Audit38 platform Medium"),
            log.index("Wave 128 — Backup restore-readiness"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave129_union_present(self):
        for rel in ("tests/test_audit38_platform_task719.py",
                    "tests/test_whdov_task720.py",
                    "tests/test_brov_task716.py",
                    "docs/audits/AUDIT38.md"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("webhook-delivery-overview", app)
        self.assertIn("clearWhdOv", app)
        self.assertIn("backup-readiness-overview", app)
        self.assertIn("clearBrOv", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"), 47)
        self.assertEqual(html.count("</section>"), 47)
        for rel in ("gharbase/dashboard/app.js",
                    "gharbase/dashboard/index.html",
                    "gharbase/audit_log.py", "gharbase/board.py",
                    "gharbase/jobs.py", "tools/scanner.py"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text(), rel)

    def test_audit_status_docs(self):
        for rel in ("README.md", "SECURITY.md"):
            text = (ROOT / rel).read_text()
            self.assertIn("Audit38", text)
            self.assertIn("Medium fixed Task 719, Lows fixed Task 723", text)


if __name__ == "__main__":
    unittest.main()
