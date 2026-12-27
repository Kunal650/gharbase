#!/usr/bin/env python3
"""Task 167: honest-board page polish.

The board page already existed (Tasks 18/43: passed/users/revenue/
cost generated from ledger+open-books, dashes when unavailable).
Task 167 adds what the charter requires beside PASS and what was
missing: running/rework/rejected/blocked cards (failures visible,
zeros included), net, overall + per-category progress bars, and
links to the public ledger/board/open-books documents -- served by
a fixed allowlist route, never a user-supplied filename.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASH = ROOT / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")
APP = (ROOT / "gharbase" / "app.py").read_text(encoding="utf-8")

NEW_KEYS = [
    "board_net", "board_progress", "board_running", "board_rework",
    "board_rejected", "board_blocked", "board_failures_note",
    "board_ledger_link", "board_md_link", "board_books_link",
]


def lang_block(lang):
    m = re.search(r'"' + lang + r'":\s*\{(.*?)\n  \}', JS, re.S)
    return m.group(1) if m else ""


class BoardUiTask167(unittest.TestCase):
    def test_failure_and_net_cards_in_shell(self):
        for element_id in ("net", "tasks-running", "tasks-rework",
                           "tasks-rejected", "tasks-blocked",
                           "board-percent", "board-progressbar",
                           "board-progress-fill"):
            self.assertIn(f'id="{element_id}"', HTML)
        self.assertIn('role="progressbar"', HTML)

    def test_ledger_links_in_shell_hindi_first(self):
        for href in ("/public/LEDGER.md", "/public/BOARD.md",
                     "/public/OPEN-BOOKS.md"):
            self.assertIn(f'href="{href}"', HTML)
        # Hindi is the shipped default text, not a translation afterthought.
        self.assertIn("पूरा ledger देखो", HTML)
        self.assertIn("असफल और रुके काम भी यहीं दिखते हैं", HTML)

    def test_new_strings_in_all_three_languages(self):
        for lang in ("hi", "hinglish", "en"):
            block = lang_block(lang)
            self.assertTrue(block, lang)
            for key in NEW_KEYS:
                self.assertIn(f'"{key}":', block, f"{lang}:{key}")

    def test_loadboard_wires_failures_net_and_progress(self):
        for marker in ('setText("net", fmtInr(data.net_paise))',
                       'setText("tasks-running", data.tasks_running)',
                       'setText("tasks-rework", data.tasks_rework)',
                       'setText("tasks-rejected", data.tasks_rejected)',
                       'setText("tasks-blocked", data.tasks_blocked)',
                       'setText("board-percent"',
                       '"board-progress-fill"',
                       '"board-progressbar"'):
            self.assertIn(marker, JS)
        self.assertNotIn("inner" + "HTML", JS)

    def test_unavailable_board_dashes_every_new_figure(self):
        # dashBoard() must cover the new cards too: a corrupt source
        # never leaves stale failure/net numbers on screen.
        m = re.search(r"function dashBoard\(\) \{(.*?)\n\}", JS, re.S)
        self.assertTrue(m)
        for element_id in ("net", "tasks-running", "tasks-rework",
                           "tasks-rejected", "tasks-blocked",
                           "board-percent"):
            self.assertIn(f'"{element_id}"', m.group(1))
        self.assertEqual(JS.count("dashBoard();"), 1)  # Task 212: renderBoard unified call sites

    def test_category_progress_bars_accessible(self):
        self.assertIn('"board-category"', JS)
        self.assertIn('bar.setAttribute("role", "progressbar")', JS)
        self.assertIn('bar.setAttribute("aria-valuenow"', JS)

    def test_public_docs_route_is_fixed_allowlist(self):
        self.assertIn("_PUBLIC_DOCS = {", APP)
        for path in ('"/public/LEDGER.md": "LEDGER.md"',
                     '"/public/BOARD.md": "BOARD.md"',
                     '"/public/OPEN-BOOKS.md": "OPEN-BOOKS.md"'):
            self.assertIn(path, APP)
        # Served from the allowlist value, never from the request path.
        self.assertIn("app.public_doc(_PUBLIC_DOCS[path])", APP)
        # Rate-limited with the other unauthenticated surfaces.
        self.assertIn("path in _PUBLIC_DOCS", APP)

    def test_progress_css_and_forced_colors(self):
        self.assertIn(".progress > span", CSS)
        self.assertIn("forced-colors: active", CSS)


if __name__ == "__main__":
    unittest.main()
