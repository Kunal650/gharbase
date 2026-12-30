"""Task 255: search_hi fallback byte budget (load v6 finding).

The fallback folded scan (hidden / searchable=False columns) was
bounded only by visible ROWS (10,000). Load v6 measured 2,000 rows
of ~8,100 chars taking 32-51 s of Python folding per query -- one
slow query holds a pooled reader and the 30/min rate preset does
not help. Now:

- visible UTF-8 bytes summed over every fallback search_hi filter
  in the request are capped (MAX_SEARCH_HI_FALLBACK_BYTES);
  over-budget is an honest refusal, never a partial scan;
- only rows the owner clause allows are counted;
- indexed (searchable) columns are not charged;
- the fallback folds once per row for the whole filter, not once
  per term;
- fold_text keeps identical semantics via a translate table.
"""

import unicodedata
import unittest

import gharbase.table_api as ta
from gharbase.hindi_search import fold_text
from gharbase.table_api import Actor, Column, TableAPI, ValidationError

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def make_api():
    api = TableAPI(":memory:")
    api.create_table("notes", [
        Column("title", "text", required=True),   # searchable
        Column("plain", "text", searchable=False),  # fallback
    ], ADMIN)
    api.set_permissions("notes", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def total(api, actor, filters):
    return api.list_rows("notes", actor, filters=filters,
                         limit=100)["total"]


class FallbackByteBudget(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        self.old = ta.MAX_SEARCH_HI_FALLBACK_BYTES

    def tearDown(self):
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = self.old
        self.api.close()

    def seed_big(self, actor=RAM, rows=5, chars=1000):
        for _ in range(rows):
            self.api.insert("notes", {
                "title": "kitab",
                "plain": "kitab " + "x" * chars}, actor)

    def test_over_budget_refused_under_budget_works(self):
        self.seed_big()  # ~5 x 1006 visible bytes for RAM
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 4000
        with self.assertRaises(ValidationError) as ctx:
            total(self.api, RAM, [("plain", "search_hi", "kitab")])
        self.assertIn("bahut bada", str(ctx.exception))
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 6000
        self.assertEqual(
            total(self.api, RAM, [("plain", "search_hi", "kitab")]), 5)

    def test_budget_sums_over_fallback_filters(self):
        # Audit8 data-L2: the identical filter twice is deduped
        # (folded and charged once); a distinct second term
        # genuinely folds the column again, so it must refuse.
        self.seed_big()
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 6000
        self.assertEqual(
            total(self.api, RAM, [("plain", "search_hi", "kitab")]), 5)
        self.assertEqual(
            total(self.api, RAM, [("plain", "search_hi", "kitab"),
                                  ("plain", "search_hi", "kitab")]), 5)
        with self.assertRaises(ValidationError):
            total(self.api, RAM, [("plain", "search_hi", "kitab"),
                                  ("plain", "search_hi", "x")])

    def test_other_owners_bytes_not_counted(self):
        self.api.insert("notes", {"title": "kitab",
                                  "plain": "kitab chhota"}, RAM)
        self.seed_big(actor=SITA, rows=5, chars=1000)
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 4000
        # RAM sees only his own small row: not blocked by SITA.
        self.assertEqual(
            total(self.api, RAM, [("plain", "search_hi", "kitab")]), 1)
        # Admin visibility is the whole table: refused.
        with self.assertRaises(ValidationError):
            total(self.api, ADMIN, [("plain", "search_hi", "kitab")])

    def test_indexed_column_not_charged(self):
        for _ in range(5):
            self.api.insert("notes", {
                "title": "kitab " + "x" * 1000,
                "plain": "chhota"}, RAM)
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 10
        self.assertEqual(
            total(self.api, RAM, [("title", "search_hi", "kitab")]), 5)

    def test_exact_contains_unaffected(self):
        self.seed_big()
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 10
        self.assertEqual(
            total(self.api, RAM, [("plain", "contains", "kitab")]), 5)

    def test_null_and_empty_text_cost_nothing(self):
        for _ in range(3):
            self.api.insert("notes", {"title": "kitab"}, RAM)
        ta.MAX_SEARCH_HI_FALLBACK_BYTES = 0
        self.assertEqual(
            total(self.api, RAM, [("plain", "search_hi", "kitab")]), 0)


class FoldOncePerRow(unittest.TestCase):
    def test_multi_term_folds_once_per_evaluation(self):
        api = make_api()
        for _ in range(4):
            api.insert("notes", {"title": "x",
                                 "plain": "kitab dukaan ghar"}, RAM)
        calls = []
        real = ta._fold_hi_text

        def counting(value):
            calls.append(value)
            return real(value)

        ta._fold_hi_text = counting
        try:
            got = total(api, RAM,
                        [("plain", "search_hi", "kitab dukaan ghar")])
        finally:
            ta._fold_hi_text = real
        self.assertEqual(got, 4)
        # list_rows evaluates the clause twice (total + page);
        # 3 terms must not triple the folds: <= 2 evaluations x
        # 4 visible rows. The old per-term subqueries folded 24.
        self.assertLessEqual(len(calls), 8)
        api.close()

    def test_multi_term_semantics_unchanged(self):
        api = make_api()
        api.insert("notes", {"title": "x",
                             "plain": "पुस्तक घर"}, RAM)
        api.insert("notes", {"title": "x",
                             "plain": "पुस्तक दुकान"}, RAM)
        self.assertEqual(
            total(api, RAM, [("plain", "search_hi", "kitab ghar")]), 1)
        self.assertEqual(
            total(api, RAM, [("plain", "search_hi", "kitab dukaan")]), 1)
        api.close()


def _reference_fold(value):
    """The pre-Task-255 Python-loop fold, kept as the oracle.

    Audit22 data-L5 (Task 531) extended the fold (Latin
    diacritics, ॐ -> ओम, Arabic-Indic digits); the oracle
    carries the same extensions so equivalence still pins the
    translate-table implementation against a loop."""
    if value is None:
        return None
    nukta_pre = {0x0958: "क", 0x0959: "ख", 0x095A: "ग", 0x095B: "ज",
                 0x095C: "ड", 0x095D: "ढ", 0x095E: "फ", 0x095F: "य"}
    out = []
    for ch in unicodedata.normalize("NFC", str(value)):
        code = ord(ch)
        if code in nukta_pre:
            out.append(nukta_pre[code])
        elif ch == "़" or ch in {"​", "‌", "‍", "﻿"}:
            continue
        elif ch == "ँ":
            out.append("ं")
        elif 0x0966 <= code <= 0x096F:
            out.append(str(code - 0x0966))
        elif 0x0660 <= code <= 0x0669:
            out.append(str(code - 0x0660))
        elif 0x06F0 <= code <= 0x06F9:
            out.append(str(code - 0x06F0))
        elif code == 0x0950:
            out.append("ओम")
        else:
            out.append(ch)
    lowered = "".join(out).lower()
    kept = []
    latin_base = False
    for ch in unicodedata.normalize("NFD", lowered):
        code = ord(ch)
        if latin_base and 0x0300 <= code <= 0x036F:
            continue
        kept.append(ch)
        if not unicodedata.combining(ch):
            latin_base = code < 0x0250 and ch.isalpha()
    return unicodedata.normalize("NFC", "".join(kept))


class FoldEquivalence(unittest.TestCase):
    def test_same_as_reference_loop(self):
        samples = [
            None, "", "Kitab DUKAAN", "क़िला", "क़िला", "किला",
            "गाँव", "गांव", "१०० रुपये", "लड़के", "बाज़ार",
            "a​b‌c‍d﻿e", "ख़बर ग़रीब ज़रूर", "कि की कु कू",
            "İstanbul ΣΣ", "किताब " * 500, "x" * 8100,
            "क" + "़" + "िला",  # decomposed nukta
        ]
        for sample in samples:
            self.assertEqual(fold_text(sample),
                             _reference_fold(sample), repr(sample))


if __name__ == "__main__":
    unittest.main()
