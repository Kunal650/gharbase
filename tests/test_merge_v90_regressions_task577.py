"""Merge v90 regression: files + jobs overview union.

Tasks 572 (files overview, canonical v89) and 576 (jobs
overview, Wave 93 branch) added their page at the same
dashboard anchors, so the 3-way merge interleaved the two
function blocks and nested the two <section>s (the merge
v87 failure mode). The merge rebuilt both blocks
sequentially; this pins that both pages survive whole:
VIEWS + headings, nav links, balanced sections, i18n keys
in all three locales with no duplicates, and both
load/render/clear functions present exactly once.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "gharbase/dashboard/app.js").read_text()
HTML = (ROOT / "gharbase/dashboard/index.html").read_text()


class OverviewUnionTest(unittest.TestCase):
    def test_views_and_headings_carry_both(self):
        views = [l for l in APP.splitlines()
                 if l.startswith("var VIEWS")][0]
        self.assertIn('"files-overview"', views)
        self.assertIn('"jobs-overview"', views)
        self.assertIn('"files-overview": "filesov-title"', APP)
        self.assertIn('"jobs-overview": "jobsov-title"', APP)

    def test_sections_balanced_and_both_present(self):
        self.assertEqual(HTML.count("<section"),
                         HTML.count("</section>"))
        for view in ("view-files-overview", "view-jobs-overview"):
            self.assertEqual(HTML.count(f'id="{view}"'), 1, view)
        for nav in ("files-overview", "jobs-overview"):
            self.assertIn(f'data-nav="{nav}"', HTML)

    def test_functions_exactly_once(self):
        for fn in ("loadFilesOv", "renderFilesOv", "clearFilesOv",
                   "loadJobsOv", "renderJobsOv", "clearJobsOv"):
            self.assertEqual(
                len(re.findall(rf"function {fn}\(", APP)), 1, fn)

    def test_i18n_keys_both_no_duplicates(self):
        for key in ('"nav_filesov"', '"nav_jobsov"',
                    '"filesov_title"', '"jobsov_title"'):
            self.assertEqual(APP.count(key), 3, key)
        for line in APP.splitlines():
            if len(line) > 5000:
                keys = re.findall(r'"([a-z0-9_]+)":', line)
                self.assertEqual(len(keys), len(set(keys)))


if __name__ == "__main__":
    unittest.main()


class Audit26SupersededTradeoffTest(unittest.TestCase):
    """Task 575 closed spaced/unspaced assignment shapes that
    Audit13/16 had documented as clean trade-offs; the old
    negative pins in test405/test451 were updated at merge.
    Also pins the narrowed 'api' prefilter trigger."""

    def test_assignment_shapes_now_flag(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        v = "X9k2mZq7wP4Rt8vN"
        for text in ("ADMIN_" + "PASSWORD" + f' = "{v}"',
                     "my_" + "password" + f'="{v}"',
                     "server_" + "secret" + f'="{v}"',
                     "api_" + "key" + f'="{v}"'):
            found = [f.pattern for f in scanner.scan_text(
                text, allow_exemptions=False)]
            self.assertIn("credential-assignment", found, text[:16])
