"""Fuzzing round 7 (Wave 43, Task 344) regression tests.

Six new targets: weekly-report generation, open-books calculation,
hash-chain anchors, Hindi fold/expand, SSE frame formatting, public
board/ledger rendering. Two finding classes, both fixed:

F1 typed-error leaks on absurd in-memory shapes (non-list entries,
   non-date week, week overflow, non-int/bool/huge amounts,
   non-dict canonical entries, bad entry-id prefix/seq, absurd
   anchor chains, non-string Hindi term/needle, absurd SSE
   id/type, absurd passed/total counts, malformed render inputs).
   Error messages no longer repr() huge ints (>4300-digit limit).
F2 unencodable / non-strict output: lone surrogates passed through
   canonical JSON, md_escape, fold_text and counterparty into
   generated Markdown; SSE frames carried NaN/Infinity JSON that
   clients cannot parse. All now refuse typed or replace.
"""

from __future__ import annotations

import sys
import unittest
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))


class WeeklyBooksTest(unittest.TestCase):
    def test_weekly_absurd_refuses_typed(self):
        import chain
        import open_books as ob
        import weekly_report
        books = [chain.seal([], "B", ob.opening_fields())]
        out = weekly_report.generate_report([], books, date(2026, 12, 28))
        self.assertIn("Weekly Report", out)
        for ledger, bookset, week in (
                (None, books, date(2026, 12, 28)),
                ([], None, date(2026, 12, 28)),
                ([], books, "2026-12-28"),
                ([], books, date(9999, 12, 31)),
                ([123], books, date(2026, 12, 28))):
            with self.assertRaises(chain.ChainError):
                weekly_report.generate_report(ledger, bookset, week)

    def test_open_books_absurd(self):
        import open_books as ob
        self.assertEqual(ob.format_inr(299900), "₹2,999")
        for bad in (10 ** 5000, 1.5, "100", True, None):
            with self.assertRaises(ob.BooksError):
                ob.format_inr(bad)
        with self.assertRaises(ob.BooksError):
            ob.scan_text(123)
        with self.assertRaises(ob.BooksError):
            ob.canonical_counterparty(123)
        ob.canonical_counterparty("User #" + "9" * 5000).encode("utf-8")
        ob.canonical_counterparty("\ud800").encode("utf-8")
        self.assertEqual(ob.totals([])["entries"], 0)
        for bad in (None, {}, [{"type": "revenue"}]):
            with self.assertRaises(ob.BooksError):
                ob.totals(bad)


class ChainTest(unittest.TestCase):
    def test_canonical_absurd(self):
        import chain
        self.assertEqual(chain.canonical({"a": 1}), '{"a":1}')
        for bad in ([1], None, {"a": "\ud800"}, {"a": 10 ** 5000},
                    {"a": float("nan")}, {1: "x"}):
            with self.assertRaises(chain.ChainError):
                chain.canonical(bad)

    def test_entry_id_and_anchors(self):
        import chain
        self.assertEqual(chain.entry_id_for("L", 1), "L-000001")
        for prefix, seq in (("", 1), ("L\nX", 1), (123, 1),
                            ("L", 0), ("L", -5), ("L", 10 ** 5000),
                            ("L", True)):
            with self.assertRaises(chain.ChainError):
                chain.entry_id_for(prefix, seq)
        anchors = chain.render_anchors({"ledger": []})
        chain.check_anchors(anchors, {"ledger": []})
        for bad in ({"x": None}, None, [], {"x": [123]}):
            with self.assertRaises(chain.ChainError):
                chain.render_anchors(bad)
        with self.assertRaises(chain.ChainError):
            chain.check_anchors(123, {})

    def test_md_escape_surrogate_safe(self):
        import chain
        chain.md_escape("\ud800|").encode("utf-8")
        chain.md_code_escape("\ud800`").encode("utf-8")
        self.assertEqual(chain.md_escape("a|b"), "a\\|b")


class HindiSseRenderTest(unittest.TestCase):
    def test_hindi_fold(self):
        from gharbase.hindi_search import (expand_term, fold_text,
                                           is_short_latin_needle)
        self.assertEqual(fold_text("क़िला"), fold_text("किला"))
        fold_text("\ud800kitab").encode("utf-8")
        with self.assertRaises(ValueError):
            expand_term(123)
        self.assertIn("kitab", expand_term("kitab"))
        self.assertTrue(is_short_latin_needle("bus"))
        self.assertFalse(is_short_latin_needle(123))

    def test_sse_strict_json(self):
        from gharbase.realtime import Event, RealtimeError, format_sse
        frame = format_sse(Event(1, "notes", "row.created",
                                 {"id": 1}, 0.0))
        self.assertIn('data: {"id":1}', frame)
        for event in (Event(1, "n", "x", {"a": float("nan")}, 0.0),
                      Event(1, "n", "x", {"a": "\ud800"}, 0.0),
                      Event(10 ** 5000, "n", "x", {}, 0.0),
                      Event(1, "n", "bad\ntype", {}, 0.0),
                      {"type": "x"}):
            with self.assertRaises(RealtimeError):
                format_sse(event)

    def test_public_render_absurd(self):
        import build_public
        import chain
        self.assertEqual(build_public._pct(251, 10000), "2.51%")
        self.assertEqual(build_public._pct(0, 0), "0%")
        for pair in ((-1, 10), (10, 5), (1.5, 10), (True, 10),
                     (10 ** 5000, 10 ** 5000)):
            with self.assertRaises(chain.ChainError):
                build_public._pct(*pair)
        totals = {"users": 0, "revenue_paise": 0, "cost_paise": 0,
                  "net_paise": 0, "entries": 1, "head": "abc"}
        self.assertIn("Honest Board",
                      build_public.render_board([], {}, totals))
        for entries, tasks, tot in ((None, {}, totals),
                                    ([], None, totals),
                                    ([], {}, None), ([], {}, {})):
            with self.assertRaises(chain.ChainError):
                build_public.render_board(entries, tasks, tot)


if __name__ == "__main__":
    unittest.main()
