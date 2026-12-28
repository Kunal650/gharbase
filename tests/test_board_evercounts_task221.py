"""Task 221: ever-rejected / ever-blocked counts on board + dashboard."""
import pathlib
import unittest

from gharbase.board import build_board

ROOT = pathlib.Path(__file__).resolve().parent.parent


class EverCountsTest(unittest.TestCase):
    def test_shipped_board_ever_counts(self):
        board = build_board()
        self.assertEqual(board["status"], "ok")
        # Shipped ledger: 22 de-counted (5 Task 120 + 4 Task 224
        # + 8 Task 304 + 5 Task 401, ever rejected), Task 100 blocked.
        self.assertEqual(board["tasks_ever_rejected"], 22)
        self.assertEqual(board["tasks_ever_blocked"], 1)
        self.assertGreaterEqual(board["tasks_ever_rejected"],
                                board["tasks_rejected"])
        self.assertGreaterEqual(board["tasks_ever_blocked"],
                                board["tasks_blocked"])

    def test_dashboard_surfaces_ever_counts_hindi_first(self):
        html = (ROOT / "gharbase/dashboard/index.html").read_text("utf-8")
        js = (ROOT / "gharbase/dashboard/app.js").read_text("utf-8")
        for marker in ("tasks-ever-rejected", "tasks-ever-blocked",
                       "board_ever_rejected", "board_ever_blocked",
                       "board_ever_note", "कभी नामंज़ूर", "कभी रुके"):
            self.assertIn(marker, html)
        # i18n in all three languages + dash on unavailable.
        self.assertEqual(js.count('"board_ever_rejected"'), 3)
        self.assertEqual(js.count('"board_ever_note"'), 3)
        self.assertIn("data.tasks_ever_rejected", js)
        self.assertIn('"tasks-ever-rejected", "tasks-ever-blocked"', js)


if __name__ == "__main__":
    unittest.main()
