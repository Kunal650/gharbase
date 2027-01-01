"""Merge v100 pins (Task 617): Wave 103 union.

Audit29 Lows (615) and fuzz44 (616) were both based on
canonical v98; the merge lands both on v99. The jobs.py
conflict combined 611's trailing-strip variants + joined
suffix widening (>=6) with 615's bounded-length lookups.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV100(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("440 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave103_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 103 — Fuzzing round 44"),
                        log.index("Wave 103 — Audit29 Lows fix"))
        self.assertLess(log.index("Wave 103 — Audit29 Lows fix"),
                        log.index("Wave 102 — Health overview"))

    def test_jobs_name_hit_union(self):
        from gharbase import jobs
        # 611: every trailing-strip variant judged.
        self.assertTrue(jobs._audit28_name_hit(
            "community_string_value"))
        # 611 joined widening: 6-9 char joined suffixes
        # still hit after 615's bounded-length lookup.
        self.assertTrue(jobs._audit28_name_hit("xapaarid"))
        self.assertTrue(jobs._audit28_name_hit("the_apaar_id"))
        # Benign stays visible.
        self.assertFalse(jobs._audit28_name_hit("denomination"))
        self.assertFalse(jobs._audit28_name_hit("shop_name"))

    def test_l6_gates_not_applied(self):
        # 615's value-adjacency/provider gates missed
        # these on padded lines; merge v100 does not
        # apply them (scanner + jobs).
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        from gharbase.jobs import _scrub_result_string
        pad = "x " * 80
        for text in ("apna pin " + "482913",
                     "latitude=" + "28.613939",
                     "mac_address=" + "AA:BB:CC:DD:EE:FF"):
            self.assertTrue(scanner.scan_text(
                pad + text, allow_exemptions=False), text)
        self.assertNotIn(
            "Zx9Qw" + "ErTy123456",
            _scrub_result_string(
                "pass" + "word.=.Zx9QwErTy123456"))


if __name__ == "__main__":
    unittest.main()
