import pathlib, re, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = (ROOT / "gharbase/dashboard/app.js").read_text()
INDEX = (ROOT / "gharbase/dashboard/index.html").read_text()

class MergeV96(unittest.TestCase):
    def test_both_overviews_present(self):
        for view in ("reports-overview", "search-overview"):
            self.assertIn(f'id="view-{view}"', INDEX)
            self.assertIn(f'data-nav="{view}"', INDEX)
            self.assertIn(f'"{view}"', APP)
        self.assertNotIn("<<<<<<<", APP)
        self.assertNotIn("<<<<<<<", INDEX)
    def test_sections_balanced(self):
        self.assertEqual(INDEX.count("<section"), INDEX.count("</section>"))
    def test_i18n_keys_three_locales(self):
        for key in ("nav_searchov", "searchov_title", "nav_repov", "repov_title"):
            self.assertEqual(APP.count(f'"{key}":'), 3, key)
    def test_board_404(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("404 / 10,000", board)
if __name__ == "__main__":
    unittest.main()

class Audit28CallValues(unittest.TestCase):
    def test_function_call_values_not_flagged(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner as scanner_mod
        for text in ("key = base64.b64encode(os.urandom(16))",
                     "secret = decode_secret_b32(row)"):
            self.assertEqual(
                scanner_mod.scan_text(text, allow_exemptions=False),
                [], text)
