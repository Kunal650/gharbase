"""Merge v106 pins (Task 641): Wave 109 union.

Audit31 Lows fix (639) and fuzz round 46 (640) were both
based on canonical v104; the merge lands both on v105.
CHANGELOG ordering 640, then 639, above Wave 108.
Dashboard clearPerUserState carries clearUsOv/clearSchOv
(639) alongside clearStOv (636, in v105). Audit31 fully
fixed canonical here.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV106(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("424 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave109_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 109 — Fuzz round 46"),
                        log.index("Wave 109 — Audit31 Lows fix"))
        self.assertLess(log.index("Wave 109 — Audit31 Lows fix"),
                        log.index("Wave 108 — Storage overview"))
        self.assertIn("Audit31 now fully fixed", log)
        self.assertNotIn("<<<<<<<", log)

    def test_clear_union_in_clear_per_user_state(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        body = dash[dash.index("function clearPerUserState()"):]
        body = body[:body.index("\n}\n")]
        for marker in ("clearUsOv();", "clearSchOv();",
                       "clearStOv();"):
            self.assertIn(marker, body)
        self.assertNotIn("<<<<<<<", dash)

    def test_gate_union_shapes(self):
        # Merge v106: Task 639 candidate gates collapsed to
        # one dict entry (identical marker patterns), and
        # provider token gates excluded ':' so prod: and
        # host:port:db:user: shapes leaked. Pin all three.
        import sys
        sys.path.insert(0, str(ROOT))
        sys.path.insert(0, str(ROOT / "tools"))
        from gharbase.jobs import _scrub_result_string
        import scanner
        secret = "Zx9Qw" + "ErTy123456"
        self.assertNotIn(
            secret, _scrub_result_string("pan_no=" + secret))
        prod = "prod:" + "A1" * 16
        self.assertNotIn(prod, _scrub_result_string(prod))
        colon_db = ("example.invalid:5432:db:admin:"
                    + secret[:13])
        pad = "filler text here " * 10
        self.assertTrue(scanner.scan_text(
            pad + colon_db, allow_exemptions=False))

    def test_fuzz46_targets_registered(self):
        harness = (ROOT / "tools/fuzz_harness.py").read_text()
        for marker in ("prefer_tx_header", "idempotency_key_header",
                       "range_header", "alt_api_key_header"):
            self.assertIn(marker, harness)


if __name__ == "__main__":
    unittest.main()
