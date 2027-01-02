"""Merge v118 pins (Task 689): Wave 121 union.

Audit35 Lows fix (687) and fuzz round 50 (688) were both
based on canonical v116; the merge lands both on v117.
CHANGELOG ordering 688, then 687, above Wave 120.
Audit35 fully fixed canonical.

Union hazards pinned here:
- Task 687 hoisted the fuzz48/49 header refusal above the
  static/health/public dispatch; Task 688's fuzz50 header
  set must land in that same hoisted block (refused on
  every route), not back inside the /api/v1 dispatch.
- Task 687's jobs/scanner provider CPU gate treats a
  provider trigger as arm-initial unless it is listed in
  _AUDIT28_PROVIDER_NONINITIAL_TRIGGERS; Task 683's new
  distinct provider prefixes (dp.sa./hvb./pul-/sqa_/squ_/
  ico-) are arm-initial ((?<![A-Za-z0-9_]) in the provider
  regex), so the gate stays an exact necessary condition.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV118(unittest.TestCase):
    def test_board_466(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("466 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave121_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(
            log.index("Wave 121 — Fuzz round 50"),
            log.index("Wave 121 — Audit35 Lows fix"))
        self.assertLess(
            log.index("Wave 121 — Audit35 Lows fix"),
            log.index("Wave 120 — Settings-health overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_fuzz50_headers_in_hoisted_block(self):
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertNotIn("<<<<<<<", app)
        hoisted = app.index("# Audit35 auth-L1")
        fuzz49 = app.index("# Fuzz round 49")
        fuzz50 = app.index("# Fuzz round 50")
        static = app.index(
            'if method in ("GET", "HEAD") and path in _STATIC:',
            fuzz50)
        self.assertLess(hoisted, fuzz49)
        self.assertLess(fuzz49, fuzz50)
        self.assertLess(fuzz50, static)
        for name in ('"X-Async"', '"X-TTL"', '"X-Encrypt"',
                     '"X-Callback-Url"', '"X-Expected-Version"',
                     '"X-Audit-Reason"', '"X-Skip-Validation"',
                     '"X-Sudo"'):
            self.assertIn(name, app[fuzz50:static])

    def test_provider_gate_union(self):
        for rel in ("gharbase/jobs.py", "tools/scanner.py"):
            src = (ROOT / rel).read_text()
            self.assertIn(
                '_AUDIT28_PROVIDER_NONINITIAL_TRIGGERS = '
                '("-us", ":fx", "!aq", ":aa")', src, rel)
            for trigger in ('"dp.sa."', '"hvb."', '"pul-"',
                            '"sqa_"', '"squ_"', '"ico-"'):
                self.assertIn(trigger, src, (rel, trigger))
            self.assertIn("dp\\.sa\\.|hvb\\.|pul-", src, rel)

    def test_audit35_fully_fixed_docs(self):
        for rel in ("tests/test_audit35_data_auth_lows_task687.py",
                    "tests/test_audit35_platform_a_lows_task687.py",
                    "tests/test_audit35_platform_b_lows_task687.py",
                    "tests/test_fuzz_round50_task688.py"):
            self.assertTrue((ROOT / rel).exists(), rel)
        readme = (ROOT / "README.md").read_text()
        self.assertIn(
            "Mediums fixed Task 683, Lows fixed Task 687", readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("Lows fixed in\ncanonical v118, Task 687",
                      security)


if __name__ == "__main__":
    unittest.main()
