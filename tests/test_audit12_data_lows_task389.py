"""Task 389: Audit12 Data Lows L1-L6 regressions.

L1 unique-but-not-indexed columns: scan-budget exempt only for
   eq/in/is_null; range ops and sorts charge unless also indexed.
L2 .txt/.md formula scan shares the lead-junk class with the CSV
   scan and cell_is_formula (NBSP/word-joiner/ideographic space).
L3 bidi/zero-width spoofing characters stripped from display
   filenames (incl. serving headers), refused in zip entry names
   and CSV headers; ZWNJ/ZWJ kept for Indic text.
L4 CSV preview rejects lone-surrogate JSON cells (keys/values),
   matching import; valid surrogate pairs stay allowed.
L5 CSV delimiter detection: quote only at cell start, over the
   first logical (possibly multiline) header record.
L6 PDF active-content scan: escape-tolerant matching, no
   per-#XX normalisation; refusals preserved (equivalence fuzz
   against the old normalisation reference + timing shape).

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit12_data_lows_task389 -v
"""
from __future__ import annotations

import io
import random
import re
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gharbase.table_api as ta  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    CsvImportError, _CellError, coerce_cell, parse_csv_bytes,
    preview_csv)
from gharbase.storage import (  # noqa: E402
    UnsafeArchiveError, UploadJail, ValidationError as StorageError,
    _PDF_ACTIVE_RE, _pdf_window_has_active, _sanitise_display_name)
from gharbase.table_api import (  # noqa: E402
    Actor, Column, TableAPI, ValidationError as TableError)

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


class L1UniqueScanExemption(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("notes", [
            Column("code", "text", unique=True, indexed=False,
                   searchable=False),
            Column("ref", "text", unique=True, indexed=True,
                   searchable=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        for i in range(5):
            self.api.insert("notes", {
                "code": "c" * 100 + str(i),
                "ref": "r" * 100 + str(i)}, RAM)
        self.old_budget = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", self.old_budget)
        # Any charged scan of these columns exceeds this budget;
        # exempt seeks must still pass.
        ta.MAX_AGGREGATE_SCAN_BYTES = 10

    def total(self, **kw):
        return self.api.list_rows("notes", RAM, limit=100, **kw)["total"]

    def test_unique_point_lookups_stay_exempt(self):
        self.assertEqual(
            self.total(filters=[("code", "eq", "c" * 100 + "1")]), 1)
        self.assertEqual(
            self.total(filters=[("code", "in",
                                 ["c" * 100 + "1", "c" * 100 + "2"])]), 2)
        self.assertEqual(
            self.total(filters=[("code", "is_null", True)]), 0)

    def test_unique_range_and_sort_now_charged(self):
        for op in ("gt", "gte", "lt", "lte", "ne"):
            with self.assertRaises(TableError, msg=op):
                self.total(filters=[("code", op, "c" * 100)])
        with self.assertRaises(TableError):
            self.total(sort="code")
        with self.assertRaises(TableError):
            self.total(sort="-code")

    def test_unique_and_indexed_range_and_sort_exempt(self):
        self.assertEqual(
            self.total(filters=[("ref", "gt", "r" * 100)]), 5)
        self.assertEqual(self.total(sort="ref"), 5)
        # Audit14 data-M1 supersedes the old -ref exemption:
        # no (ref DESC, id ASC) index exists, so the DESC sort
        # temp-B-trees and charges the scan budget.
        with self.assertRaises(TableError):
            self.total(sort="-ref")


class L2TxtFormulaLeadJunk(JailCase):
    def test_txt_md_refuse_shared_lead_junk_formulas(self):
        for lead in ("\u00a0", "\u2060", "\u3000", "\u202f",
                     "\u1680", "\u2007", "\ufeff\u00a0"):
            for name in ("note.txt", "note.md"):
                with self.assertRaises(StorageError,
                                       msg=f"{name} {lead!r}"):
                    self.jail.store(
                        "owner1", name,
                        f"a,{lead}=2+2\n".encode("utf-8"))
        # chr() spellings: literal escape+@ in source trips the
        # secret scanner's UPI-id pattern (false positive).
        for text in ("a;" + chr(0x00A0) + "@cmd\n",
                     "a|" + chr(0x2060) + "|cmd\n",
                     "a," + chr(0x3000) + "@SUM(A1)\n"):
            with self.assertRaises(StorageError, msg=repr(text)):
                self.jail.store("owner1", "note.txt",
                                text.encode("utf-8"))

    def test_inner_zip_txt_same_rule(self):
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner1", "pack.zip", zip_bytes(
                {"note.txt": "a,\u00a0=2+2\n".encode("utf-8")}))

    def test_benign_txt_still_stored(self):
        rec = self.jail.store(
            "owner1", "note.txt",
            "hello, world\n- bullet point\nmeet @ home\n".encode())
        self.assertTrue(rec.id)


class L3SpoofingNames(JailCase):
    def test_display_name_strips_spoofing_keeps_zwj_zwnj(self):
        name, _ = _sanitise_display_name("report\u202egnp.txt")
        self.assertEqual(name, "reportgnp.txt")
        for ch in ("\u200b", "\u200e", "\u200f", "\u202a", "\u2066",
                    "\u2060", "\ufeff", "\u00ad"):
            name, _ = _sanitise_display_name(f"a{ch}b.txt")
            self.assertEqual(name, "ab.txt", repr(ch))
        name, _ = _sanitise_display_name("क्\u200dष.txt")
        self.assertIn("\u200d", name)
        name, _ = _sanitise_display_name("a\u200cb.txt")
        self.assertIn("\u200c", name)

    def test_stored_and_served_name_has_no_spoofing(self):
        rec = self.jail.store("owner1", "report\u202egnp.txt",
                              b"hello\n")
        self.assertNotIn("\u202e", rec.original_name)
        header = self.jail.serving_info(
            "owner1", rec.id).headers["Content-Disposition"]
        self.assertNotIn("\u202e", header)
        self.assertNotIn("%E2%80%AE", header)

    def test_zip_entry_spoofing_refused_zwj_allowed(self):
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner1", "pack.zip", zip_bytes(
                {"report\u202egnp.txt": b"hello\n"}))
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner1", "pack.zip", zip_bytes(
                {"dir\u200b/note.txt": b"hello\n"}))
        rec = self.jail.store("owner1", "pack.zip", zip_bytes(
            {"क्\u200dष.txt": b"hello\n"}))
        self.assertTrue(rec.id)

    def test_csv_header_spoofing_refused_zwj_allowed(self):
        with self.assertRaises(CsvImportError):
            parse_csv_bytes("name\u202e,age\nx,1\n".encode("utf-8"))
        with self.assertRaises(CsvImportError):
            parse_csv_bytes("na\u200bme,age\nx,1\n".encode("utf-8"))
        parsed = parse_csv_bytes(
            "क्\u200dष,age\nx,1\n".encode("utf-8"))
        self.assertEqual(parsed["headers"][1], "age")
        self.assertIn("\u200d", parsed["headers"][0])


class L4JsonSurrogatePreview(unittest.TestCase):
    def test_coerce_rejects_lone_surrogates(self):
        for cell in (r'{"x":"\ud800"}', r'{"\ud800":1}',
                     r'["\udc00"]', r'"\ud800"',
                     r'{"a":[{"b":"\udfff"}]}'):
            with self.assertRaises(_CellError, msg=cell):
                coerce_cell("json", cell, "data")

    def test_valid_pair_and_plain_json_allowed(self):
        self.assertEqual(
            coerce_cell("json", r'{"x":"\ud83d\ude00"}', "data"),
            {"x": "\U0001f600"})
        self.assertEqual(coerce_cell("json", '{"x":"ok"}', "data"),
                         {"x": "ok"})

    def test_preview_blesses_only_what_import_accepts(self):
        columns = [{"name": "data", "type": "json", "required": True,
                    "unique": False, "writable": True, "hidden": False,
                    "has_default": False}]
        plan = preview_csv(
            b'data\n"{""x"":""\\ud800""}"\n', columns)
        self.assertEqual(plan["valid_count"], 0)
        self.assertEqual(plan["error_count"], 1)
        plan = preview_csv(b'data\n"{""x"":1}"\n', columns)
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["error_count"], 0)


class L5DelimiterDetection(unittest.TestCase):
    def test_quote_inside_cell_is_literal(self):
        parsed = parse_csv_bytes(b'a"b;c\n1;2\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ['a"b', "c"])
        self.assertEqual(parsed["rows"], [(2, ["1", "2"])])
        parsed = parse_csv_bytes(b'a"b,c\n1,2\n')
        self.assertEqual(parsed["delimiter"], ",")
        self.assertEqual(parsed["headers"], ['a"b', "c"])

    def test_multiline_quoted_header(self):
        parsed = parse_csv_bytes(b'"a\nb";c\nx;y\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ["a\nb", "c"])
        self.assertEqual(parsed["rows"], [(3, ["x", "y"])])
        parsed = parse_csv_bytes(b'"a\nb",c\nx,y\n')
        self.assertEqual(parsed["delimiter"], ",")
        self.assertEqual(parsed["headers"], ["a\nb", "c"])
        # Doubled quote inside the multiline header cell.
        parsed = parse_csv_bytes(b'"a""\nb";c\nx;y\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ['a"\nb', "c"])
        # Leading blank lines before a multiline header.
        parsed = parse_csv_bytes(b'\n\n"a\nb";c\nx;y\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ["a\nb", "c"])

    def test_quoted_delimiters_still_not_counted(self):
        parsed = parse_csv_bytes(b'"a,b,c";d\nx;y\n')
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ["a,b,c", "d"])
        parsed = parse_csv_bytes(b"a,b\n1,2\n")
        self.assertEqual(parsed["delimiter"], ",")
        parsed = parse_csv_bytes(b"naam\nkitab\n")
        self.assertEqual(parsed["delimiter"], ",")


class L6PdfHexEscapeScan(JailCase):
    def test_escaped_markers_still_refused(self):
        for marker in (b"/JavaScript", b"/Java#53cript", b"/J#53 ",
                       b"#2FJavaScript", b"#2f#4a#53 ",
                       b"/#4A#53 ", b"/EmbeddedFile#73 ",
                       b"/S#20/Trans", b"/S/#54rans",
                       b"#2FS#09#2FThread ", b"/AA ", b"/A#41 ",
                       b"/GoTo#33DView ",
                       b"/OpenAction #3C#3C x #2FS#20#2FURI>>",
                       b"/OpenAction<<" + b"#41" * 200
                       + b"/S/URI>>",
                       b"/OpenAction<<" + b"a" * 201 + b"/S/URI>>",
                       b"/OpenAction<<" + b"#41" * 201
                       + b"/S/URI>>"):
            self.assertTrue(_pdf_window_has_active(marker), marker)
        pdf = (b"%PDF-1.7\n1 0 obj<</Type/Catalog/Java#53cript>>\n"
               b"%%EOF")
        with self.assertRaises(StorageError):
            self.jail.store("owner1", "evil.pdf", pdf)

    def test_plain_and_non_marker_escapes_allowed(self):
        for window in (b"/Type/Catalog/Pages 2 0 R",
                       b"/Note (100#25 sure)",
                       b"/OpenAction[3 0 R/XYZ]",
                       b"/Trans", b"/Thread",
                       # Audit13 data-L1: padding past the old
                       # 200-byte body bound no longer evades --
                       # the dict span is judged whole (see
                       # test_audit13_data_lows_task411).
                       b"#41" * 1000):
            self.assertFalse(_pdf_window_has_active(window),
                             window[:40])
        rec = self.jail.store(
            "owner1", "ok.pdf",
            b"%PDF-1.7\n1 0 obj<</Type/Catalog"
            b"/Note (100#25 sure)>>endobj\n%%EOF")
        self.assertTrue(rec.id)

    def test_equivalence_with_old_normalisation(self):
        # Reference: the pre-fix algorithm (raw search, else
        # decode every #XX and search again). The tolerant regex
        # must refuse exactly the same windows.
        hex_re = re.compile(rb"#([0-9A-Fa-f]{2})")

        def old(window):
            if _PDF_ACTIVE_RE.search(window):
                return True
            if b"#" not in window:
                return False
            normalised = hex_re.sub(
                lambda m: bytes.fromhex(m.group(1).decode("ascii")),
                window)
            return _PDF_ACTIVE_RE.search(normalised) is not None

        tokens = [b"/", b"#2F", b"#2f", b"JS", b"JavaScript",
                  b"Java", b"#53", b"#4A", b"#41", b" ", b"#20",
                  b"\t", b"#09", b"S", b"Trans", b"Thread",
                  b"OpenAction", b"<<", b"#3C", b">", b"#3E",
                  b"URI", b"AA", b"#", b"2", b"F", b"x",
                  b"EmbeddedFile", b"s", b"#73", b"Launch",
                  b"GoToR", b"\n", b"a" * 50, b"#25", b"/Type"]
        rng = random.Random(389)
        for _ in range(4000):
            window = b"".join(
                rng.choice(tokens)
                for _ in range(rng.randint(1, 14)))
            self.assertEqual(old(window),
                             _pdf_window_has_active(window), window)

    def test_hash_filled_window_is_not_per_escape_python(self):
        # Audit12 shape: megabytes of "#41" with no marker. Old
        # normalisation ran a Python lambda per escape (seconds
        # per MB); the tolerant scan must stay far under this
        # generous bound on any machine that runs the suite.
        window = b"#41" * 1_800_000  # 5.4 MB, no slash at all
        start = time.monotonic()
        self.assertFalse(_pdf_window_has_active(window))
        self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
