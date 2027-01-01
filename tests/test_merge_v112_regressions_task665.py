"""Merge v112 pins (Task 665): Wave 115 union.

Audit33 Lows fix (663) and fuzz round 48 (664) were both
based on canonical v110; the merge lands both on v111.
CHANGELOG ordering 664, then 663 (three entries), above
Wave 114. Audit33 fully fixed canonical here. The one
conflict was a comment in the pilot fixture (v111 relative
start kept).
"""
import pathlib
import sys
import unittest

ROOT0 = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT0 / "tools"))
import scanner as scanner_mod  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV112(unittest.TestCase):
    def test_board_432(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("452 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave115_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 115 — Fuzz round 48"),
            log.index("Wave 115 — Audit33 data Lows"))
        self.assertLess(
            log.index("Wave 115 — Audit33 platform Lows L3/L4/L5"),
            log.index("Wave 114 — Report-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit33_fully_fixed(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn(
            "Medium fixed Task 659, Lows fixed Task 663", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("canonical v112, Task 663", security)

    def test_both_branches_present(self):
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn("api_version_header", app + (
            ROOT / "tools/fuzz_harness.py").read_text())
        for name in ("test_audit33_data_lows_task663.py",
                     "test_audit33_platform_a_lows_task663.py",
                     "test_audit33_platform_b_lows_task663.py",
                     "test_fuzz_round48_task664.py"):
            self.assertTrue((ROOT / "tests" / name).exists(), name)
        pilot = (ROOT / "pilot/tests"
                 / "test_pilot_start_task503.py").read_text()
        self.assertNotIn("<<<<<<<", pilot)
        self.assertIn("timedelta(days=13)", pilot)

    def test_cli_marker_start_of_text(self):
        # Merge fix: 663 gate30 CLI marker required
        # whitespace before -p; a bare "-p <value>" line
        # leaked gated on long text.
        text = ("-p " + "sentinel" + "Value1234567890abcdef "
                + "filler text here " * 7)
        findings = scanner_mod.scan_text(
            text, allow_exemptions=False)
        self.assertIn("credential-assignment",
                      [f.pattern for f in findings])


if __name__ == "__main__":
    unittest.main()
