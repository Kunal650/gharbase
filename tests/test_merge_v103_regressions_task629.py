"""Merge v103 pins (Task 629): Wave 106 union.

Audit30 Lows fix (627) and fuzz45 (628) were both based on
canonical v101; the merge lands both on v102. The Audit30
L5 scanner CPU gates (627) missed shapes the Audit24-27
differential/surface suites pin (dotted/hyphen decimals,
backtick/quoted values, colon variants incl. normalized
dot-runs, bracketed separators, provider dot tokens, CLI
flag values, word passphrases); merge widened the gate
arms, correctness over CPU, no bound raised. Audit30 L4
disabled-schedule semantics supersede the Audit6 pin.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import scanner as scanner_mod  # noqa: E402

PAD = "x " * 100
S = "Sentinel" + "9xQ7zK2mP"


class MergeV103(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("440 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave106_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 106 — Fuzz round 45"),
                        log.index("Wave 106 — Audit30 auth"))
        self.assertLess(log.index("Wave 106 — Audit30 platform"),
                        log.index("Wave 105 — People overview"))

    def test_gate_widenings_padded(self):
        shapes = [
            "latitude=" + "28.613" + "939",
            "ssn=" + "078-05" + "-1120",
            "`password`: `" + S + "`",
            '"puk_code": "' + "123" + '456"',
            "password꞉" + S, "password˸" + S,
            "password∶∶" + S, "password⁚" + S,
            "password‥" + S, "password(=)" + S,
            "backup wo" + "rds is alpha bravo charlie delta",
            "-p " + "sentinel" + "Value1234567890abcdef",
            "S" + "G" + chr(46) + "A1b2" + "C3d4" + "E5f6" + "G7h" + chr(46) + "A1b2" + "C3d4" + "E5f6" + "G7h",
        ]
        for text in shapes:
            self.assertTrue(
                scanner_mod.scan_text(
                    PAD + text, allow_exemptions=False),
                text[:40])

    def test_fuzz45_and_lows_present(self):
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn("bad_content_type", app)
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        self.assertIn("loadHealthOv", dash)
        self.assertNotIn("<<<<<<<", app + dash)


if __name__ == "__main__":
    unittest.main()
