"""Merge v111 pins (Task 661): Wave 114 union + fix-forward.

Audit33 Medium fix (659) and report-health overview (660)
were both based on canonical v109; the merge lands both on
v110. CHANGELOG ordering 660, then 659, above Wave 113.
Dashboard rebuilt sequentially: clearRhOv inside
clearPerUserState alongside clearWhhOv/clearBhOv/clearJhOv/
clearSchOv/clearStOv. Audit33 Medium fixed canonical here,
Lows 9 open. Also pins the fix-forward of the 5
deterministic failures clean-clone v109 flagged: scanner
gate54 FCM head, gate35 bracket separators.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import scanner as scanner_mod  # noqa: E402

PAD = "x " * 100


class MergeV111(unittest.TestCase):
    def test_board_430(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("462 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave114_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 114 — Report-health overview"),
            log.index("Wave 114 — Audit33 Medium fixed"))
        self.assertLess(
            log.index("Wave 114 — Audit33 Medium fixed"),
            log.index("Wave 113 — Webhook-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_audit33_medium_fixed_lows_open(self):
        readme = (ROOT / "README.md").read_text()
        self.assertIn("Medium fixed Task 659, Lows fixed Task 663", readme)

    def test_clear_union(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        start = dash.index("function clearPerUserState()")
        body = dash[start:start + 20000]
        for marker in ("clearSchOv();", "clearStOv();",
                       "clearJhOv();", "clearBhOv();",
                       "clearWhhOv();", "clearRhOv();"):
            self.assertIn(marker, body)
        self.assertNotIn("<<<<<<<", dash)
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertIn("report-health-overview", html + dash)
        self.assertNotIn("<<<<<<<", html)

    def test_fix_forward_gates(self):
        fcm = ("AAAA" + "A1b2C3d4E5f6G7h8" + ":"
               + "A1b2C3d4E5f6G7h8" + "APA91b"
               + "A1b2C3d4E5f6G7h8" * 2)
        self.assertTrue(scanner_mod.scan_text(
            PAD + "x " + fcm + " y", allow_exemptions=False))
        for sep in ("[:]", "{=}"):
            self.assertTrue(scanner_mod.scan_text(
                PAD + "password" + sep + "Zx9QwErTy123456",
                allow_exemptions=False), sep)


if __name__ == "__main__":
    unittest.main()
