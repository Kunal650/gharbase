"""Merge v121 pins (Task 701): Wave 124 union.

Audit36 Platform Lows (699, partial 5/8; Auth L1 and
Data L1-L2 remain open) and fuzz51 (700) were both based
on canonical v119; the merge lands both on v120.
CHANGELOG ordering 700, then 699, above Wave 123.
Audit36 Medium + Platform Lows fixed canonical, 3 Lows open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV121(unittest.TestCase):
    def test_board_460(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("460 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave124_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 124 — Fuzz round 51"),
            log.index("Wave 124 — Audit36 platform Lows"))
        self.assertLess(
            log.index("Wave 124 — Audit36 platform Lows"),
            log.index("Wave 123 — Schema-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave124_union_present(self):
        for name in (
                "tests/test_audit36_platform_a_lows_task699.py",
                "tests/test_audit36_platform_b_lows_task699.py",
                "tests/test_fuzz_round51_task700.py"):
            self.assertTrue((ROOT / name).exists(), name)
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn('"X-Search"', app)
        self.assertIn('"X-Owner"', app)
        harness = (ROOT / "tools/fuzz_harness.py").read_text()
        self.assertIn("search_page_header", harness)
        self.assertIn("cache_semantic_header", harness)
        for rel in ("gharbase/jobs.py", "tools/scanner.py",
                    "gharbase/backup.py", "gharbase/webhooks.py"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text())

    def test_audit36_status_docs(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", readme)
        self.assertIn("Platform Lows fixed Task 699", readme)
        self.assertIn("Auth+Data Lows fixed Task 711", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 122 Task 691 Audit36", security)
        self.assertIn("Platform Lows fixed Task 699", security)
        self.assertIn("Auth+Data Lows fixed Task 711", security)


if __name__ == "__main__":
    unittest.main()
