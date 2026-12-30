"""Merge v93 (Task 589) regressions.

Wave 96 branches were based on canonical v91. Task 584
(backups overview, merged in v92) and Task 588 (webhooks
overview) added their pages at the same dashboard anchors,
so the 3-way merge interleaved the two overview function
blocks and nested their <section>s (the v87/v90 failure
mode). The merge rebuilds both blocks sequentially with
one VIEWS list containing both pages and unions the
trilingual i18n keys (41 whov keys per locale added to the
v92 lines, which already carry the Task 584 jobs-overview
hi/en swap fix). Pin that union here.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")
INDEX = (ROOT / "gharbase" / "dashboard" / "index.html").read_text(
    encoding="utf-8")


class MergeV93RegressionsTest(unittest.TestCase):
    def test_no_conflict_markers(self):
        self.assertNotIn("<<<<<<<", APP)
        self.assertNotIn(">>>>>>>", APP)
        self.assertNotIn("<<<<<<<", INDEX)

    def test_both_overview_blocks_present_once(self):
        for name in ("clearBackupOv", "renderBackupOv", "loadBackupOv",
                     "clearWhOv", "renderWhOv", "loadWhOv"):
            self.assertEqual(
                APP.count("function %s(" % name), 1, name)

    def test_views_contains_both_pages_once(self):
        views = re.search(r"^var VIEWS = \[(.*)\];", APP, re.M).group(1)
        self.assertEqual(views.count('"backups-overview"'), 1)
        self.assertEqual(views.count('"webhooks-overview"'), 1)

    def test_sections_balanced_and_both_present(self):
        self.assertEqual(INDEX.count("<section"),
                         INDEX.count("</section>"))
        self.assertIn('id="view-backups-overview"', INDEX)
        self.assertIn('id="view-webhooks-overview"', INDEX)

    def test_i18n_union_no_duplicates(self):
        for key in ("nav_backupov", "backupov_title",
                    "nav_whov", "whov_title", "whov_warn_count"):
            # one per locale (hi/hinglish/en)
            self.assertEqual(APP.count('"%s":' % key), 3, key)


if __name__ == "__main__":
    unittest.main()


class MergeV93ScannerFixesTest(unittest.TestCase):
    """Audit27 arms flagged 82 clean-tree shapes on first
    full scan: CSV-header arm read code/prose comma lines
    as headers (data-row cell count must match the header),
    /auth/<value> path arm matched multi-segment API paths
    (value is now a single segment), and older CLI/password
    fixtures were split-concatenated. Probe shapes still
    flag on every surface."""

    def test_csv_header_needs_matching_data_row(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        prose = ("password, a leet spelling of one, or either\n"
                 "allow_weak_params=self.config.x")
        self.assertEqual(scanner.scan_text(prose), [])
        real = "user,password\nadmin,Zx9QwErTy123456"
        self.assertTrue(scanner.scan_text(real))

    def test_auth_api_path_clean_token_path_flags(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        self.assertEqual(
            scanner.scan_text("/api/v1/auth/users/1/deactivate"),
            [])
        _path = "/" + chr(116) + "oken/" + "Zx9QwErTy123456"
        self.assertTrue(scanner.scan_text(
            "https://example.invalid" + _path))
