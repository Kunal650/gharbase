"""Merge v99 pins (Task 613): Wave 102 union.

Activity overview (608, in v98) and health overview (612)
were built on the same v97 dashboard anchors; the merge
keeps both. Audit29 Mediums (611) land alongside.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV99(unittest.TestCase):
    def test_board_418(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("418 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_dashboard_both_overviews(self):
        app = (ROOT / "gharbase/dashboard/app.js").read_text()
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        for marker in ("<<<<<<<", ">>>>>>>"):
            self.assertNotIn(marker, app)
            self.assertNotIn(marker, html)
        for name in ("activity-overview", "health-overview"):
            self.assertIn(f'"{name}"', app)
            self.assertIn(f'data-nav="{name}"', html)
            self.assertIn(f'id="view-{name}"', html)
        for fn in ("clearActOv", "loadActOv", "renderActOv",
                   "clearHealthOv", "loadHealthOv", "renderHealthOv"):
            self.assertIn(f"function {fn}(", app)
        # i18n union: both key families in all three locales.
        self.assertEqual(app.count('"nav_actov"'), 3)
        self.assertEqual(app.count('"nav_healthov"'), 3)
        self.assertEqual(app.count('"actov_warn_count":'), 3)
        self.assertEqual(app.count('"healthov_warn_count":'), 3)
        # One VIEWS list carrying both routes.
        views = [l for l in app.splitlines()
                 if l.startswith("var VIEWS =")]
        self.assertEqual(len(views), 1)
        self.assertIn('"activity-overview", "health-overview"',
                      views[0])

    def test_changelog_wave102_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 102 — Health overview"),
                        log.index("Wave 102 — Audit29 Mediums fix"))
        self.assertLess(log.index("Wave 102 — Audit29 Mediums fix"),
                        log.index("Wave 101 — Activity overview"))


    def test_pdf_tab_split_scheme_refused(self):
        # 611's nested-paren safe-literal tail safe-shaped
        # a tab-split scheme past the URI judge; merge v99
        # makes an early control a candidate again, in
        # literal and hex spellings. Ordinary URLs stay.
        from gharbase import storage as S
        for uri in (b"java\tscript:alert(1)",
                    b"javascript\t:alert(1)",
                    b"ms-powerpoint\t:x",
                    b"data:text/ht\tml,x"):
            literal = (b"%PDF-1.4\n1 0 obj<</A<</S/URI/URI("
                       + uri + b")>>>>endobj\n%%EOF")
            hexed = (b"%PDF-1.4\n1 0 obj<</A<</S/URI/URI<"
                     + uri.hex().encode()
                     + b">>>>endobj\n%%EOF")
            self.assertTrue(S._pdf_window_has_active(literal), uri)
            self.assertTrue(S._pdf_window_has_active(hexed), uri)
        for uri in (b"https://example.invalid/a b",
                    b"https://example.invalid/(note)"):
            literal = (b"%PDF-1.4\n1 0 obj<</A<</S/URI/URI("
                       + uri + b")>>>>endobj\n%%EOF")
            self.assertFalse(S._pdf_window_has_active(literal), uri)


    def test_audit29_code_shapes_clean_csv_hits(self):
        # Merge v99 clean-tree guard: code shapes the
        # Audit29 arm flagged (quoted name lists, kwarg /
        # cookie pairs, digit arguments) stay visible on
        # the scanner surface; a bare CSV token still hits.
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner as scanner_mod
        clean = (
            '"X-Admin-Password", "X-Admin-Password-B64"',
            '"confirm_change_password", "clearPasswordFields"',
            '".config/x/Default/Last Session", '
            '".config/x/Default/Sessions/Session_1"',
            "for value, cap in ((server_secret, 4096),):",
            "secret=fixture, issue_limit=2",
            'headers.Cookie, "gb_session=tok-9"',
            'match_totp_counter(SECRET, "123456", 1000.0)',
        )
        for text in clean:
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], text)
        token = "Zx9Qw" + "ErTy123456"
        for text in ("pass" + "word," + token,
                     '"pass' + 'word","' + token + '"',
                     "pass" + "word,123456"):
            self.assertTrue(
                scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), text)


if __name__ == "__main__":
    unittest.main()
