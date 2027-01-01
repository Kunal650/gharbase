"""Merge v104 pins (Task 633): Wave 107 union.

Audit31 (631, report-only, findings open) and schema
overview (632) were both based on canonical v102; the
merge lands both on v103. Dashboard app.js/index.html
merged clean 3-way; CHANGELOG ordering only (632, then
631 Audit31 entry, above Wave 106). Audit30 is fully
fixed canonical; Audit31 Mediums fix is Wave 108 Task 635.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV104(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("452 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave107_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 107 — Schema overview"),
                        log.index("Wave 107 — Audit31 recorded"))
        self.assertLess(log.index("Wave 107 — Audit31 recorded"),
                        log.index("Wave 106 — Fuzz round 45"))
        self.assertNotIn("<<<<<<<", log)

    def test_schema_overview_and_audit31_present(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        self.assertIn("schema-overview", dash)
        self.assertIn("view-schema-overview", html)
        # Wave 106 dashboard work survived the union.
        self.assertIn("loadHealthOv", dash)
        self.assertNotIn("<<<<<<<", dash + html)
        audit = (ROOT / "docs/audits/AUDIT31.md").read_text()
        self.assertIn("0 Critical", audit)

    def test_fuzz45_harness_extra_param(self):
        # Task 628 added `if extra:` to both live _req helpers
        # but the parameter only to one; the unknown-keys
        # target then NameError'd in canonical v103. Both
        # helpers must accept extra=None.
        harness = (ROOT / "tools/fuzz_harness.py").read_text()
        self.assertEqual(harness.count("extra=None"), 2)


if __name__ == "__main__":
    unittest.main()
