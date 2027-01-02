"""Merge v114 pins (Task 673): Wave 117 union.

Audit34 Medium fix (671) and activity-health overview (672)
were both based on canonical v112; the merge lands both on
v113. CHANGELOG ordering 672, then 671, above Wave 116.
Audit34 Medium fixed canonical, Lows 9 open. Dashboard
rebuilt sequentially on v113 (39/39 sections, clearAhOv in
clearPerUserState alongside clearShOv).
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV114(unittest.TestCase):
    def test_board_436(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("462 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave117_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 117 — Activity-health overview"),
            log.index("Wave 117 — Audit34 Medium fix"))
        self.assertLess(
            log.index("Wave 117 — Audit34 Medium fix"),
            log.index("Wave 116 — Search-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit34_medium_fixed_lows_open(self):
        self.assertTrue(
            (ROOT / "tests/test_audit34_platform_task671.py").exists())
        readme = (ROOT / "README.md").read_text()
        self.assertIn(
            "Wave 116 Task 667 Audit34: 0 Critical / 0 High / "
            "1 Medium", readme)
        self.assertIn("Medium fixed Task 671, Lows fixed Task 675", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Wave 116 Task 667 Audit34", security)
        self.assertIn("fixed in canonical v114, Task 671", security)

    def test_activity_health_present(self):
        self.assertTrue(
            (ROOT / "tests/test_ahov_task672.py").exists())
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn('"activity-health-overview"', app)
        self.assertIn('"search-health-overview"', app)
        self.assertIn("clearAhOv();", app)
        self.assertIn("clearShOv();", app)
        self.assertNotIn("<<<<<<<", app)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertEqual(html.count("<section"), 47)
        self.assertEqual(html.count("</section>"), 47)
        self.assertIn('id="view-activity-health-overview"', html)
        self.assertIn('id="view-search-health-overview"', html)

    def test_audit34_clean_tree_guards(self):
        # Merge v114 guards in all four mirrors; bare shapes
        # still match (no detection weakening).
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        for f in ("gharbase/audit_log.py", "gharbase/board.py",
                  "gharbase/jobs.py", "tools/scanner.py"):
            self.assertIn("Merge v114", (ROOT / f).read_text())
        clean = [
            "| 1 | Architect | x | PASS | 2026-12-27 |",
            "generate_recovery_codes, generate_secret_b32,",
            "next provider tokens, base32hex, QP soft-break",
            "secret-test-/secret-live-/tgp_v1_",
            "Appendix B also pins SHA-256/SHA-512 seeds",
        ]
        for s in clean:
            self.assertEqual(list(scanner._audit28_matches(s)), [], s)
        dirty = "PASS | abc123" + "token456"
        self.assertTrue(list(scanner._audit28_matches(dirty)))


if __name__ == "__main__":
    unittest.main()
