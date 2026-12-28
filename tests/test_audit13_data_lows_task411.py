"""Task 411: Audit13 Data Lows L1-L13 regressions.

L1 PDF /OpenAction URI via indirect reference, nested dict and
   /Next chains (incl. across scan chunks) refused; plain page
   destinations, GoTo dicts and click-only /URI links allowed.
L2 text/md active scan: entity-without-semicolon, generic on*
   handlers, entity-encoded markdown links refused.
L3 inner-zip dangerous extensions: desktop/jnlp/epub/xps/vsdx/
   wasm/so/dylib/scpt/workflow/action/pub/one/msg refused.
L4 NUL in table text refused (FTS false-negative shape).
L5 JSON canonical key order (unique/eq key-order independent).
L6 NFC normalisation of stored text and search needles
   (canonically-equivalent duplicates refused by unique).
L7 insert_many self-reference by predicted id works at any
   batch size; forward/self reference still refuses.
L8 list_rows skip_total + export paging counts once.
L9 formula scan: huge-cell first, possessive junk run, memchr
   gates (long junk runs stay fast, formulas still caught).
L10 scan-budget refusal stops aggregating once over budget.
L11 CSV preview sample cells truncated, import data untouched.
L12 image header dimension/pixel caps on upload + inner zip.
L13 reference picker selected pin inside the requested limit.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit13_data_lows_task411 -v
"""
from __future__ import annotations

import io
import json
import struct
import sys
import tempfile
import time
import unicodedata
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gharbase.table_api as ta  # noqa: E402
from gharbase.csv_import import preview_csv  # noqa: E402
from gharbase.storage import (  # noqa: E402
    StorageError, UnsafeArchiveError, UploadJail,
    _pdf_window_has_active, _text_has_active)
from gharbase.table_api import (  # noqa: E402
    Actor, Column, ConflictError, TableAPI,
    ValidationError as TableError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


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
    def test_indirect_and_nested_uri_refused(self):
        for window in (
                b"/OpenAction 2 0 R\n2 0 obj<</S/URI/URI(http://x)>>"
                b"endobj",
                b"2 0 obj<</S/URI>>endobj\n/OpenAction 2 0 R",
                b"/OpenAction<</Next<</X 1>>/S/URI>>",
                b"/OpenAction<</S/GoTo/Next 4 0 R>>"
                b"4 0 obj<</S/URI>>endobj",
                b"/OpenAction 2 0 R 2 0 obj<</S/GoTo/Next[4 0 R]>>"
                b"endobj 4 0 obj<</S/URI>>endobj",
                b"/OpenAction<</Next 4 0 R/S/GoTo>>"
                b"4 0 obj<</S/URI>>endobj"):
            self.assertTrue(_pdf_window_has_active(window), window)

    def test_plain_openaction_and_click_uri_allowed(self):
        for window in (
                b"/OpenAction[3 0 R/XYZ] 3 0 obj<</Type/Page>>endobj",
                b"/OpenAction<</S/GoTo/D[3 0 R/XYZ]>>",
                b"/OpenAction 2 0 R 2 0 obj<</S/GoTo/D[3 0 R/XYZ]>>"
                b"endobj",
                # click-only link annotation + plain destination
                b"/Annots[5 0 R] 5 0 obj<</S/URI/URI(http://x)>>"
                b"endobj /OpenAction[3 0 R/XYZ]"):
            self.assertFalse(_pdf_window_has_active(window), window)

    def test_indirect_uri_across_chunks_refused_on_store(self):
        # Catalog reference and URI object >1 chunk apart: the
        # cross-window action graph must still join them.
        pad = b"%" + b"a" * 300_000 + b"\n"
        pdf = (b"%PDF-1.7\n1 0 obj<</Type/Catalog/OpenAction 2 0 R>>"
               b"endobj\n" + pad
               + b"2 0 obj<</S/URI/URI(http://x)>>endobj\n%%EOF")
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "evil.pdf", pdf)
        ok = (b"%PDF-1.7\n1 0 obj<</Type/Catalog"
              b"/OpenAction[3 0 R/XYZ]>>endobj\n" + pad
              + b"3 0 obj<</Type/Page>>endobj\n%%EOF")
        self.assertTrue(self.jail.store("owner1", "ok.pdf", ok).id)


class L2TextActiveScan(JailCase):
    def test_entity_without_semicolon_refused(self):
        for text in ('<a href="&#106avascript:alert(1)">x</a>',
                     "<div on&#99lick=alert(1)>x</div>",
                     '<a href="javascript&#58alert(1)">x</a>',
                     '<a href="&#x6a;avascript:alert(1)">x</a>'):
            self.assertTrue(_text_has_active(text.lower()), text)

    def test_generic_handlers_refused(self):
        for text in ("<div onanimationcancel=alert(1)>x</div>",
                     "<div onscrollend=alert(1)>x</div>",
                     "<input onbeforeinput=alert(1)>",
                     "<div onsomefutureevent=alert(1)>x</div>"):
            self.assertTrue(_text_has_active(text.lower()), text)

    def test_entity_encoded_md_links_refused(self):
        for text in ("[x](&#106;avascript:alert(1))",
                     "[x](javascript&#58;alert(1))",
                     "[x](&#106avascript:alert(1))",
                     "[x]: &#106;avascript:alert(1)"):
            self.assertTrue(_text_has_active(text.lower()), text)

    def test_plain_text_and_md_allowed(self):
        for text in ("[x](https://example.com/?a=1&amp;b=2)",
                     '<img alt="onerror=x" src="a.png">',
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
                b"[x](&#106;avascript:alert(1))\n")


class L3InnerZipExtensions(JailCase):
    def test_new_dangerous_extensions_refused(self):
        for ext in ("desktop", "jnlp", "epub", "xps", "vsdx",
                    "wasm", "so", "dylib", "scpt", "workflow",
                    "action", "pub", "one", "msg"):
            with self.assertRaises(
                    (UnsafeArchiveError, StorageError), msg=ext):
                self.jail.store(
                    "owner1", "bundle.zip",
                    zip_bytes({f"evil.{ext}": b"payload",
                               "readme.txt": b"hello"}))

    def test_plain_zip_still_allowed(self):
        rec = self.jail.store(
            "owner1", "bundle.zip",
            zip_bytes({"readme.txt": b"hello",
                       "data.bin": b"\x00\x01\x02"}))
        self.assertTrue(rec.id)


class L4NulText(ApiCase):
    def test_nul_refused_insert_update_filter(self):
        self.make_table("notes", [Column("body", "text",
                                         required=True)])
        with self.assertRaises(TableError):
            self.api.insert("notes", {"body": "before\x00hello"}, RAM)
        row = self.api.insert("notes", {"body": "hello world"}, RAM)
        with self.assertRaises(TableError):
            self.api.update("notes", row["id"],
                            {"body": "a\x00b"}, RAM)
        with self.assertRaises(TableError):
            self.api.list_rows(
                "notes", RAM,
                filters=[("body", "contains", "a\x00b")])


class L5JsonCanonical(ApiCase):
    def test_unique_and_eq_key_order_independent(self):
        self.make_table("docs", [Column("data", "json",
                                        unique=True)])
        self.api.insert("docs", {"data": {"a": 1, "b": {"x": 1,
                                                   "y": 2}}}, RAM)
        with self.assertRaises(ConflictError):
            self.api.insert(
                "docs", {"data": {"b": {"y": 2, "x": 1}, "a": 1}},
                RAM)
        out = self.api.list_rows(
            "docs", RAM,
            filters=[("data", "eq", {"b": {"y": 2, "x": 1},
                                     "a": 1})])
        self.assertEqual(out["total"], 1)


class L6NfcText(ApiCase):
    def test_unique_canonically_equivalent_refused(self):
        self.make_table("items", [Column("sku", "text",
                                         required=True,
                                         unique=True)])
        self.api.insert("items", {"sku": "café"}, RAM)  # NFC
        with self.assertRaises(ConflictError):
            self.api.insert(
                "items",
                {"sku": unicodedata.normalize("NFD", "café")}, RAM)
        # Precomposed nukta U+0958 vs ka + U+093C.
        self.api.insert("items", {"sku": "क़िला"}, RAM)
        with self.assertRaises(ConflictError):
            self.api.insert("items", {"sku": "क़िला"}, RAM)

    def test_search_needle_normalised(self):
        self.make_table("items", [Column("naam", "text",
                                         required=True)])
        self.api.insert(
            "items",
            {"naam": unicodedata.normalize("NFD", "café dukaan")},
            RAM)
        for needle in ("café", unicodedata.normalize("NFD", "café")):
            out = self.api.list_rows(
                "items", RAM,
                filters=[("naam", "contains", needle)])
            self.assertEqual(out["total"], 1, needle)
        row = self.api.list_rows("items", RAM)["rows"][0]
        self.assertEqual(
            row["naam"],
            unicodedata.normalize("NFC", "café dukaan"))


class L7InsertManySelfReference(ApiCase):
    def setUp(self):
        super().setUp()
        self.make_table("tree", [
            Column("naam", "text", required=True),
            Column("parent_id", "reference", references="tree")])

    def test_small_batch_parent_child(self):
        rows = self.api.insert_many("tree", [
            {"naam": "root"},
            {"naam": "child", "parent_id": 1}], RAM)
        self.assertEqual([r["id"] for r in rows], [1, 2])
        self.assertEqual(rows[1]["parent_id"], 1)

    def test_chain_and_large_batch_same_semantics(self):
        batch = [{"naam": "n1"}] + [
            {"naam": f"n{i}", "parent_id": i - 1}
            for i in range(2, 120)]
        rows = self.api.insert_many("tree", batch, RAM)
        self.assertEqual(len(rows), 119)
        self.assertEqual(rows[-1]["parent_id"], 118)

    def test_forward_and_self_reference_still_refuse(self):
        with self.assertRaises(TableError):
            self.api.insert_many("tree", [
                {"naam": "child", "parent_id": 2},
                {"naam": "root"}], RAM)
        with self.assertRaises(TableError):
            self.api.insert_many("tree", [
                {"naam": "self", "parent_id": 1}], RAM)
        # Atomic: nothing landed.
        self.assertEqual(
            self.api.list_rows("tree", RAM)["total"], 0)


class L8SkipTotal(ApiCase):
    def test_skip_total_returns_none_and_pages(self):
        self.make_table("rows_t", [Column("naam", "text",
                                          required=True)])
        self.api.insert_many(
            "rows_t", [{"naam": f"r{i}"} for i in range(250)], RAM)
        first = self.api.list_rows("rows_t", RAM, limit=100)
        self.assertEqual(first["total"], 250)
        second = self.api.list_rows(
            "rows_t", RAM, limit=100,
            cursor=first["next_cursor"], skip_total=True)
        self.assertIsNone(second["total"])
        self.assertEqual(len(second["rows"]), 100)
        self.assertEqual(second["rows"][0]["id"], 101)


class L9FormulaScan(unittest.TestCase):
    def test_long_junk_runs_fast_and_formulas_caught(self):
        cases = [
            (UploadJail._csv_line_check,
             "a," + " " * 1_000_000 + "x\n", "too_large"),
            (UploadJail._csv_line_check,
             "a" + "\t" * 200_000 + "x\n", None),
            (UploadJail._txt_line_check,
             "a," + " " * 1_000_000 + "x\n", False),
            (UploadJail._txt_line_check,
             "a" + "\t" * 200_000 + "x\n", False),
        ]
        for fn, line, expected in cases:
            start = time.monotonic()
            verdict, _ = fn(line, False)
            self.assertEqual(verdict, expected)
            self.assertLess(time.monotonic() - start, 1.0)
        # Formula after a junk run is still caught, both kinds.
        self.assertEqual(
            UploadJail._csv_line_check(
                "a," + " " * 5000 + "=cmd\n", False)[0], "formula")
        self.assertTrue(UploadJail._txt_line_check(
            "a," + " " * 5000 + "=cmd\n", False)[0])
        self.assertTrue(UploadJail._txt_line_check(
            "a\t\t-cmd\n", False)[0])
        # Signed numbers stay data.
        self.assertIsNone(
            UploadJail._csv_line_check("a,-5,b,+3\n", False)[0])


class L10ScanBudgetEarlyExit(ApiCase):
    def test_refusal_aggregates_only_until_crossing(self):
        cols = [Column(f"c{i}", "text", searchable=False)
                for i in range(6)]
        self.make_table("wide", cols)
        self.api.insert_many(
            "wide",
            [{f"c{i}": "x" * 9000 for i in range(6)}
             for _ in range(50)], RAM)
        old = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", old)
        # One column charge: 50*9000*4 + row term >> this budget,
        # so refusal must happen after the first aggregate.
        ta.MAX_AGGREGATE_SCAN_BYTES = 100_000
        statements = []
        self.api._conn.set_trace_callback(statements.append)
        try:
            with self.assertRaises(TableError):
                self.api.list_rows(
                    "wide", RAM,
                    filters=[(f"c{i}", "contains", "zzz")
                             for i in range(6)])
        finally:
            self.api._conn.set_trace_callback(None)
        aggregates = [s for s in statements
                      if "SUM(LENGTH" in s]
        self.assertEqual(len(aggregates), 1, aggregates)


class L11CsvPreviewSample(unittest.TestCase):
    def test_sample_truncated_valid_rows_untouched(self):
        columns = [{"name": "body", "type": "text",
                    "required": True, "unique": False,
                    "writable": True, "hidden": False,
                    "has_default": False}]
        long_cell = "x" * 10_000
        plan = preview_csv(
            f"body\n{long_cell}\n".encode(), columns)
        self.assertEqual(plan["valid_count"], 1)
        sample = plan["sample"][0]["body"]
        self.assertLessEqual(len(sample), 201)
        self.assertTrue(sample.endswith("…"))
        # The import payload itself keeps the full value.
        self.assertEqual(plan["valid_rows"][0][1]["body"], long_cell)
        self.assertLess(len(json.dumps(plan["sample"])), 1000)


def png_bytes(width, height):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr))
            + b"IHDR" + ihdr + b"\x00\x00\x00\x00")


class L12ImageDimensions(JailCase):
    def test_absurd_png_refused_normal_allowed(self):
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "bomb.png",
                            png_bytes(100000, 100000))
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "bomb.png",
                            png_bytes(1000000, 1000000))
        # Pixel cap even within the per-side cap.
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "bomb.png",
                            png_bytes(20000, 20000))
        rec = self.jail.store("owner1", "photo.png",
                              png_bytes(4000, 3000))
        self.assertTrue(rec.id)

    def test_absurd_gif_and_inner_zip_refused(self):
        gif = b"GIF89a" + struct.pack("<HH", 60000, 60000) \
            + b"\x00" * 32
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "bomb.gif", gif)
        with self.assertRaises((UnsafeArchiveError, StorageError)):
            self.jail.store(
                "owner1", "bundle.zip",
                zip_bytes({"bomb.png": png_bytes(100000, 100000)}))


class L13ReferencePinLimit(ApiCase):
    def test_pin_inside_limit(self):
        self.make_table("grahak", [Column("naam", "text",
                                          required=True)])
        self.make_table("udhaar", [
            Column("grahak_id", "reference",
                   references="grahak", required=True)])
        ids = [self.api.insert("grahak", {"naam": f"g{i}"},
                               RAM)["id"] for i in range(10)]
        out = self.api.reference_options(
            "udhaar", "grahak_id", RAM, limit=3, selected=ids[-1])
        self.assertEqual(len(out["options"]), 3)
        self.assertEqual(out["options"][0]["id"], ids[-1])
        self.assertTrue(out["truncated"])
        # Pin already on the page: no duplication, still <= limit.
        out = self.api.reference_options(
            "udhaar", "grahak_id", RAM, limit=3, selected=ids[0])
        self.assertEqual([o["id"] for o in out["options"]], ids[:3])


if __name__ == "__main__":
    unittest.main()
