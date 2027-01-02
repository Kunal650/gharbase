"""Merge v124 pins (Task 713): Wave 127 union.

Audit37 Lows fix (711, incl. Audit36 Auth/Data Lows)
and fuzz52 (712) were both based on canonical v122;
the merge lands both on v123. CHANGELOG ordering 712,
then 711 slices, above Wave 126. Audit36 and Audit37
fully fixed canonical.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV124(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave127_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 127 — Fuzz round 52"),
            log.index("Wave 127 — Audit37 platform Lows"))
        self.assertLess(
            log.index("Wave 127 — Audit37 auth Low"),
            log.index("Wave 126 — Jobs-queue overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_wave127_union_present(self):
        for rel in ("tests/test_audit37_auth_task711.py",
                    "tests/test_audit37_data_task711.py",
                    "tests/test_audit37_platform_task711.py",
                    "tests/test_fuzz_round52_task712.py",
                    "tests/test_audit37_platform_task707.py",
                    "tests/test_jqov_task708.py"):
            self.assertTrue((ROOT / rel).exists(), rel)
        app = (ROOT / "gharbase/app.py").read_text()
        # Both header-refusal sets survive the union.
        self.assertIn("X-Authentik-Username", app)
        self.assertIn("X-Visibility", app)
        self.assertIn("jobs-queue-overview",
                      (ROOT / "gharbase/dashboard/app.js").read_text())
        for rel in ("gharbase/app.py", "gharbase/jobs.py",
                    "tools/scanner.py", "tools/fuzz_harness.py"):
            self.assertNotIn("<<<<<<<", (ROOT / rel).read_text(), rel)

    def test_audit_status_docs(self):
        for rel in ("README.md", "SECURITY.md"):
            text = (ROOT / rel).read_text()
            self.assertIn(
                "Medium fixed Task 707, Lows fixed Task 711", text)
            self.assertIn("Auth+Data Lows fixed Task 711", text)


if __name__ == "__main__":
    unittest.main()
