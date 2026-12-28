"""Task 423: Audit14 Data Lows L1-L4 regressions.

Audit14 was recorded on v48, before the Audit13 Lows branch
(Task 411) landed in canonical, so the headline shapes (PDF
indirect/nested/>200B OpenAction URI, marquee handlers, entity
markdown links, picker limit+1, export recount) were already
closed. This suite pins those shapes and fixes the residual
evasions confirmed against v50:

L1 PDF OpenAction URI: comments as token separators, hex-escaped
   /OpenAction and /Next names, long object-dict gaps, /Next
   arrays past 1024 bytes, and action dicts padded past the span
   cap (fail-closed only when OpenAction-reachable). Plain page
   destinations, GoTo dicts, click-only URI links and unreachable
   large dicts stay allowed.
L2 text active content: tab/CR/LF inside an href or markdown
   scheme (literal or entity-encoded) refused -- the old tag
   fast path gated on the raw tag and never judged
   href="java<TAB>script:...". Marquee onstart/onfinish/onbounce
   and entity markdown links pinned. Legit text/markdown passes.
L3 reference picker: limit=2 with a selected pin returns exactly
   2 options, selected first; another owner's selected row is
   silently absent (visibility held).
L4 export paging: skip_total pages after the first, so a
   multi-page export runs one total COUNT, rows/total/truncated
   semantics unchanged; normal list_rows still returns total.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit14_data_lows_task423 -v
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.storage import (  # noqa: E402
    StorageError, UploadJail, _pdf_window_has_active,
    _text_has_active)
from gharbase.table_api import Actor, Column, TableAPI  # noqa: E402

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
BOB = Actor("3", "member")


class JailCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(Path(self._tmp.name) / "jail")
        self.addCleanup(self.jail.close)


class ApiCase(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)

    def make_table(self, name, columns, owner_only=False):
        self.api.create_table(name, columns, ADMIN)
        self.api.set_permissions(
            name, ADMIN, read_rule="member", write_rule="member",
            owner_only=owner_only)


class L1PdfOpenAction(JailCase):
    def test_headline_shapes_refused(self):
        for window in (
                # indirect reference
                b"/OpenAction 5 0 R 5 0 obj<</S/URI/URI(http://x)>>"
                b"endobj",
                # body past 200 bytes before /S/URI
                b"/OpenAction<<" + b"/X " * 150 + b"/S/URI>>",
                # nested dict before /S/URI
                b"/OpenAction<</Next<</X 1>>/S/URI>>"):
            self.assertTrue(_pdf_window_has_active(window), window)

    def test_comment_separators_refused(self):
        for window in (
                b"/OpenAction%comment\n5 0 R"
                b" 5 0 obj<</S/URI>>endobj",
                b"/OpenAction 5% c\n0 R 5 0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R 5% c\n0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R 5 0% c\nobj<</S/URI>>endobj",
                b"/OpenAction% c\n<</S/URI>>",
                b"/OpenAction<</S% c\n/URI>>",
                b"/OpenAction<</Next% c\n6 0 R>>"
                b" 6 0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R"
                b" 5 0 obj<</Next[6% c\n0 R]>>endobj"
                b" 6 0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R 5 0 obj %pad\n<</S/URI>>endobj"):
            self.assertTrue(_pdf_window_has_active(window), window)

    def test_escaped_names_and_long_gaps_refused(self):
        for window in (
                b"/Open#41ction 5 0 R 5 0 obj<</S/URI>>endobj",
                b"/#4F#70#65#6E#41#63#74#69#6F#6E 5 0 R"
                b" 5 0 obj<</S/URI>>endobj",
                b"/OpenAction<</Ne#78t 6 0 R>>"
                b" 6 0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R 5 0 obj<</S/U#52I>>endobj",
                # dict starts after a long whitespace gap
                b"/OpenAction 5 0 R 5 0 obj" + b" " * 500
                + b"<</S/URI>>endobj",
                # over-cap separator gaps fail closed
                b"/OpenAction" + b" " * 5000
                + b"5 0 R 5 0 obj<</S/URI>>endobj",
                b"/OpenAction 5 0 R 5 0 obj" + b" " * 5000
                + b"<</S/URI>>endobj"):
            self.assertTrue(_pdf_window_has_active(window), window)

    def test_padded_dict_and_long_next_array_refused(self):
        for window in (
                # action dict padded past the span cap
                b"/OpenAction<<" + b"/X 1 " * 5000 + b"/S/URI>>",
                b"/OpenAction 5 0 R 5 0 obj<<" + b"/X 1 " * 5000
                + b"/S/URI>>endobj",
                # /Next array past the old 1024-byte cap
                b"/OpenAction<</Next[" + b"9 0 R " * 300
                + b"6 0 R]>> 6 0 obj<</S/URI>>endobj"):
            self.assertTrue(_pdf_window_has_active(window), window)

    def test_benign_openaction_and_click_uri_allowed(self):
        for window in (
                b"/OpenAction[3 0 R/XYZ]"
                b" 3 0 obj<</Type/Page>>endobj",
                b"/OpenAction% c\n[3 0 R/XYZ]",
                b"/OpenAction<</S/GoTo/D[3 0 R/XYZ]>>",
                b"/OpenAction 2 0 R"
                b" 2 0 obj<</S/GoTo/D[3 0 R/XYZ]>>endobj",
                # click-only link annotation + plain destination
                b"/Annots[5 0 R] 5 0 obj<</S/URI/URI(http://x)>>"
                b"endobj /OpenAction[3 0 R/XYZ]",
                # unreachable large dict is not an action dict
                b"5 0 obj<<" + b"/X 1 " * 5000 + b">>endobj"
                b" /OpenAction[3 0 R/XYZ]"):
            self.assertFalse(_pdf_window_has_active(window), window)

    def test_next_chain_across_chunks_refused_on_store(self):
        pad = b"%" + b"a" * 300_000 + b"\n"
        evil = (b"%PDF-1.7\n1 0 obj<</Type/Catalog"
                b"/OpenAction 2 0 R>>endobj\n"
                b"2 0 obj<</S/GoTo/Next 6 0 R>>endobj\n" + pad
                + b"6 0 obj<</S/URI/URI(http://x)>>endobj\n%%EOF")
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "evil.pdf", evil)
        ok = (b"%PDF-1.7\n1 0 obj<</Type/Catalog"
              b"/OpenAction[3 0 R/XYZ]>>endobj\n" + pad
              + b"3 0 obj<</Type/Page>>endobj\n%%EOF")
        self.assertTrue(self.jail.store("owner1", "ok.pdf", ok).id)


class L2TextActive(JailCase):
    def test_control_split_scheme_refused(self):
        for text in ('<a href="java\tscript:alert(1)">x</a>',
                     '<a href="java\nscript:alert(1)">x</a>',
                     '<a href="java\r\nscript:alert(1)">x</a>',
                     '<a href="da\tta:text/html;base64,x">x</a>',
                     "[x](java\tscript:alert(1))",
                     "[x](da\tta:text/html,x)",
                     "[x]: java\tscript:alert(1)",
                     "<java\tscript:alert(1)>"):
            self.assertTrue(_text_has_active(text.lower()), text)

    def test_marquee_handlers_and_entity_links_refused(self):
        for text in ("<marquee onstart=alert(1)>x</marquee>",
                     "<marquee onfinish=alert(1)>x</marquee>",
                     "<marquee onbounce=alert(1)>x</marquee>",
                     "[x](&#106;avascript:alert(1))",
                     "[x](java&#9;script:alert(1))",
                     "[x](java&Tab;script:alert(1))",
                     '<a href="java&#9;script:alert(1)">x</a>'):
            self.assertTrue(_text_has_active(text.lower()), text)

    def test_legit_text_and_markdown_allowed(self):
        for text in ("[x](https://example.com/?a=1&amp;b=2)",
                     '[x](https://example.com "java\tscript: title")',
                     "[x](java script:alert(1))",
                     '<img alt="onerror=x" src="a.png">',
                     '<a href="https://example.com/java\tscript">x</a>',
                     "the word onerror and javascript: in prose",
                     "<details><summary>more</summary>text</details>"):
            self.assertFalse(_text_has_active(text.lower()), text)
        rec = self.jail.store(
            "owner1", "notes.md",
            b"# Title\n\n[x](https://example.com) plain text\n")
        self.assertTrue(rec.id)
        with self.assertRaises(StorageError):
            self.jail.store(
                "owner1", "evil.md",
                b'<a href="java\tscript:alert(1)">x</a>\n')


class L3ReferencePickerLimit(ApiCase):
    def setUp(self):
        super().setUp()
        self.make_table("grahak", [Column("naam", "text",
                                          required=True)],
                        owner_only=True)
        self.make_table("udhaar", [
            Column("grahak_id", "reference",
                   references="grahak", required=True)],
            owner_only=True)
        self.alice_ids = [
            self.api.insert("grahak", {"naam": f"a{i}"},
                            ALICE)["id"] for i in range(5)]
        self.bob_id = self.api.insert(
            "grahak", {"naam": "bob-row"}, BOB)["id"]

    def test_limit_two_with_selected_pin_returns_two(self):
        out = self.api.reference_options(
            "udhaar", "grahak_id", ALICE, limit=2,
            selected=self.alice_ids[-1])
        self.assertEqual(len(out["options"]), 2)
        self.assertEqual(out["options"][0]["id"],
                         self.alice_ids[-1])
        self.assertTrue(out["truncated"])

    def test_selected_already_on_page_not_duplicated(self):
        out = self.api.reference_options(
            "udhaar", "grahak_id", ALICE, limit=2,
            selected=self.alice_ids[0])
        self.assertEqual([o["id"] for o in out["options"]],
                         self.alice_ids[:2])

    def test_selected_other_owner_silently_absent(self):
        out = self.api.reference_options(
            "udhaar", "grahak_id", ALICE, limit=2,
            selected=self.bob_id)
        self.assertEqual([o["id"] for o in out["options"]],
                         self.alice_ids[:2])
        self.assertNotIn("bob-row", str(out))


class L4ExportRecount(ApiCase):
    def test_export_paging_counts_total_once(self):
        self.make_table("rows_t", [Column("naam", "text",
                                          required=True)])
        self.api.insert_many(
            "rows_t", [{"naam": f"r{i}"} for i in range(250)],
            ALICE)
        statements = []
        self.api._conn.set_trace_callback(statements.append)
        try:
            # The app export loop's paging shape: count on the
            # first page, skip_total afterwards.
            rows, total, cursor = [], None, None
            while True:
                page = self.api.list_rows(
                    "rows_t", ALICE, limit=100, cursor=cursor,
                    skip_total=cursor is not None)
                if page["total"] is not None:
                    total = page["total"]
                rows.extend(page["rows"])
                cursor = page["next_cursor"]
                if cursor is None or not page["rows"]:
                    break
        finally:
            self.api._conn.set_trace_callback(None)
        counts = [s for s in statements
                  if "SELECT COUNT(*) FROM" in s
                  and "rows_t" in s]
        self.assertEqual(len(counts), 1, counts)
        self.assertEqual(total, 250)
        self.assertEqual([r["id"] for r in rows],
                         list(range(1, 251)))

    def test_normal_list_rows_still_returns_total(self):
        self.make_table("rows_t", [Column("naam", "text",
                                          required=True)])
        self.api.insert_many(
            "rows_t", [{"naam": f"r{i}"} for i in range(150)],
            ALICE)
        first = self.api.list_rows("rows_t", ALICE, limit=100)
        second = self.api.list_rows(
            "rows_t", ALICE, limit=100,
            cursor=first["next_cursor"])
        self.assertEqual(first["total"], 150)
        self.assertEqual(second["total"], 150)
        self.assertEqual(len(second["rows"]), 50)


if __name__ == "__main__":
    unittest.main()
