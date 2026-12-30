"""Merge v87 regressions (Task 565, uncounted).

Task 563's generic ``*_key`` credential arm flagged the
non-credential clean controls ``partition_key``/``primary_key``
(Task 487) on both scanner and board mirrors. The arm now
excludes partition/primary/sort/foreign key names while a
generic ``my_key``/bare ``key`` assignment still flags.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import scanner  # noqa: E402
from gharbase import board as board_mod  # noqa: E402


class GenericKeyArmTest(unittest.TestCase):
    def test_non_credential_key_names_clean(self):
        for text in ("partition" + "_key = 'dukaan-42'",
                     "primary" + "_key = 'users-42'",
                     "sort" + "_key = 'name-42'",
                     "Partition" + "Key" + " = 'dukaan-42'"):
            with self.subTest(text=text):
                self.assertEqual(scanner.scan_text(
                    text, source="<t>", allow_exemptions=False), [])
                self.assertFalse(board_mod._any_shape_matches(text))

    def test_generic_key_still_flags(self):
        for text in ("my" + "_key = 'dukaan-42'",
                     "ke" + "y = 'dukaan-42'",
                     "app" + "Key" + " = 'dukaan-42'"):
            with self.subTest(text=text):
                self.assertTrue(scanner.scan_text(
                    text, source="<t>", allow_exemptions=False))
                self.assertTrue(board_mod._any_shape_matches(text))


if __name__ == "__main__":
    unittest.main()


class DashboardSectionsBalancedTest(unittest.TestCase):
    def test_every_view_section_closed(self):
        html = (ROOT / "gharbase/dashboard/index.html").read_text(
            encoding="utf-8")
        self.assertEqual(html.count('<section id="view-'),
                         html.count("</section>"))
        for view in ("view-users", "view-tables-overview",
                     "view-webhooks", "view-account"):
            self.assertIn('id="%s"' % view, html)
