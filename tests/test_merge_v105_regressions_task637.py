"""Merge v105 pins (Task 637): Wave 108 union.

Audit31 Mediums fix (635) and storage overview (636)
were both based on canonical v103; the merge lands both
on v104. Dashboard schema-overview (632, in v104) and
storage-overview (636) were rebuilt sequentially at the
same anchors (nav, i18n, state, clear, section, VIEWS,
headings, route); CHANGELOG ordering 636, then 635,
above Wave 107. Audit31 Mediums fixed canonical here;
Lows 9 open.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class MergeV105(unittest.TestCase):
    def test_board_424(self):
        board = (ROOT / "public/BOARD.md").read_text()
        self.assertIn("444 / 10,000", board)
        self.assertIn("Blocked: 1", board)
        self.assertIn("Rejected: 24", board)

    def test_changelog_wave108_order(self):
        log = (ROOT / "CHANGELOG.md").read_text()
        self.assertLess(log.index("Wave 108 — Storage overview"),
                        log.index("Wave 108 — Audit31 Mediums fix"))
        self.assertLess(log.index("Wave 108 — Audit31 Mediums fix"),
                        log.index("Wave 107 — Schema overview"))
        self.assertNotIn("<<<<<<<", log)

    def test_both_overviews_present(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        for marker in ("schema-overview", "storage-overview",
                       "loadSchOv", "loadStOv",
                       "clearSchOv", "clearStOv"):
            self.assertIn(marker, dash)
        self.assertIn("view-schema-overview", html)
        self.assertIn("view-storage-overview", html)
        self.assertNotIn("<<<<<<<", dash + html)
        # One VIEWS list carrying both routes.
        self.assertEqual(dash.count("var VIEWS"), 1)
        views = [l for l in dash.splitlines()
                 if l.startswith("var VIEWS")][0]
        self.assertIn('"schema-overview"', views)
        self.assertIn('"storage-overview"', views)

    def test_clean_tree_guard_shapes(self):
        # Merge v105 guard: code shapes the Audit31 arm
        # flagged in the clean tree stay visible; bare
        # name=value / CSV token values still match.
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import scanner
        clean = [
            'all(c in "01234567" for c in part)',
            "any(c in basenames30 for c in cores)",
            'password header in JS, "/api/v1/backup/encrypted"',
            "'HYPERLINK \"data:text/html;base64,PHNjcmlwdD4=\"',\n"
            "r'HYPERLINK \\o \"tip\" \"javascript:alert(1)\"'",
        ]
        for text in clean:
            self.assertEqual(
                scanner.scan_text(text, allow_exemptions=False),
                [], text)
        for text in ("cin: 1234" + "5678",
                     "password, hunt" + "er2secret1"):
            self.assertTrue(
                scanner.scan_text(text, allow_exemptions=False),
                text)

    def test_clear_stov_in_clear_per_user_state(self):
        dash = (ROOT / "gharbase/dashboard/app.js").read_text()
        body = dash[dash.index("function clearPerUserState()"):]
        body = body[:body.index("\n}\n")]
        self.assertIn("clearStOv();", body)


if __name__ == "__main__":
    unittest.main()
