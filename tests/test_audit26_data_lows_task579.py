"""Task 579: Audit26 data Low L1 regression pins.

L1: a .txt/.md first cell starting +/- was STORED even when
formula-shaped (+2+2+cmd|' /C calc'!A0), while the tab-cell
twin (x\\t+2+2) and the .csv twin refused, and the refusal
message claimed (=, +, -, @, |).

Fix: the first cell is judged formula-SHAPED (arithmetic,
function call, DDE/external/cell reference, percent,
over-64-digit number) after the same quote/lead-junk strip
the csv scan uses. It is deliberately NOT the full
cell_is_formula predicate: that flags ordinary prose the
txt rule keeps ("- item" bullets, "+91 98765 43210" phone,
"-5 degrees"), pinned stored by earlier tests. So txt/md
first-cell judgement is narrower than .csv (which refuses
that prose outright) and narrower than tab cells in the
same file (full predicate, unchanged); the executable
shapes now refuse on every route: direct .txt/.md, bulk
streaming, and inner-zip text-shaped entries.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit26_data_lows_task579 -v
"""

from __future__ import annotations

import io
import os
import random
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.storage import UploadJail, ValidationError


def zip_of(entries, pad_bytes=120000):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr(
                "pad.bin",
                random.Random(1).randbytes(pad_bytes))
    return bio.getvalue()


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000)

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))
        return record

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))


FORMULA_FIRST_CELLS = [
    "+2+2",
    "-2+3",
    "+2+2+cmd|' /C calc'!A0",      # Audit26 L1 evidence
    "+cmd|' /C calc'!A0",          # bare DDE
    "-cmd|' /C calc'!A0",
    "+SUM(A1:A2)",
    "-SUM(A1)",
    "+A1",
    "-$A$1",
    "+Sheet1!A1",
    "+'Sheet 1'!A1",
    "+[Book.xlsx]Sheet1!A1",
    "-(2+3)",
    "+5%",
    "+5%+1",
    "+2>1",
    "+2=2",
    "+.5+1",
    "-5.5+1",
    "+2e3+1",
    "--2+3",
    "+-2+3",
    "+ 2+2",                       # space after sign
    "  +2+2",                      # indent / lead junk
    "\u00a0-2+3",                  # NBSP lead junk
    "'+2+2",                       # quote lead, csv parity
    '"+2+2"',                      # quoted cell, csv parity
    "+2+2,foo",                    # first cell before comma
    "-2+3;foo",
    "+" + "9" * 70,                # over-64-digit number
    "plain line\n+2+2\n",          # not only line 1
    "plain line\n-2+3",            # final partial line
]

PROSE_FIRST_CELLS = [
    "- item",
    "- item one\n- item two\n",
    "+ note",
    "-5 degrees",
    "-5 degrees today is cold",
    "+91 98765 43210",             # phone, earlier pin
    "+2",                          # plain signed numbers
    "-5",
    "-5.5",
    "-5e3",
    "-2,3",                        # decimal comma first cell
    "-foo",                        # bare name: csv refuses,
    "--help",                      # txt keeps (documented)
    "-- hello",
    "---",
    "-",
    "+",
    "-well-known thing",
    "-B2 vitamin",
    "-$5",
    "+(note)",
    "-5% discount",
    "- item, more",
    "+2+2 (note)",                 # space + prose tail
    '"a,-2+3"',                    # quoted span is data
    # Audit28 data-L1 supersedes the two pins that stood
    # here ('"a",+2+2' and "a,+2+2" stored as comma-cell
    # scope): ,;| cells now judge the same grammar as the
    # first cell and refuse. See
    # tests/test_audit28_data_lows_task603.py.
]


class TestFirstCellFormulaRefused(JailCase):
    def test_txt_md_first_cell_formula_refused(self):
        for text in FORMULA_FIRST_CELLS:
            for name in ("a.txt", "a.md"):
                with self.subTest(name=name, text=text[:30]):
                    self.assertRefused(
                        name, (text + "\n").encode("utf-8"))

    def test_csv_parity_for_formula_shapes(self):
        # Every shape refused above is also refused as .csv
        # (first-cell parity for executable shapes).
        for text in FORMULA_FIRST_CELLS:
            with self.subTest(text=text[:30]):
                self.assertRefused(
                    "a.csv", (text + "\n").encode("utf-8"))

    def test_tab_cell_twin_still_refused(self):
        self.assertRefused("a.txt", b"x\t+2+2\n")
        self.assertRefused("a.txt", b"-foo\tbar\n")
        self.assertRefused("a.txt", b"- item\tx\n")

    def test_inner_zip_txt_md_refused(self):
        for entry in ("note.txt", "note.md", "note.markdown",
                      "note.log", "README"):
            with self.subTest(entry=entry):
                self.assertRefused("pack.zip", zip_of(
                    [(entry,
                      b"+2+2+cmd|' /C calc'!A0\n")]))

    def test_formula_after_dense_prose_lines_refused(self):
        # Bulk path: candidate line after dense bullet prose.
        self.assertRefused(
            "a.txt", b"- item one\n" * 50000 + b"+2+2\n")
        self.assertRefused(
            "a.zip", zip_of([("x.txt",
                              b"- item one\n" * 20000
                              + b"-2+3\n")]))


class TestProseStillStored(JailCase):
    def test_txt_md_prose_stored(self):
        for text in PROSE_FIRST_CELLS:
            for name in ("a.txt", "a.md"):
                with self.subTest(name=name, text=text[:30]):
                    self.assertStored(
                        name, (text + "\n").encode("utf-8"))

    def test_inner_zip_prose_stored(self):
        self.assertStored("pack.zip", zip_of(
            [("note.md",
              b"# Title\n\n- item one\n- item two\n"
              b"+91 98765 43210\n-5 degrees\n")]))

    def test_multiline_quoted_cell_still_stored(self):
        # Formula-shaped line inside a multi-line quoted
        # cell is data; the same line after the close is not.
        self.assertStored("a.txt", b'"a\n+2+2\n"b\nplain\n')
        self.assertRefused("a.txt", b'"a\n+2+2\n"b\n+2+2\n')

    def test_dense_bullets_store_fast(self):
        # Bulk gate: dense bullet prose must not pay the
        # candidate pass per line (Audit25 data-M2 shape).
        start = time.monotonic()
        self.assertStored("a.md", b"- item one\n" * 200000)
        self.assertLess(time.monotonic() - start, 5.0)


class TestBulkDifferential(unittest.TestCase):
    """Bulk verdict identical to per-line checks, and the
    first-cell gate is a necessary condition for a bulk
    candidate under plain (space/CR) lead junk."""

    def per_line(self, seg, kind, in_quote):
        state = in_quote
        for line in seg.split("\n")[:-1]:
            line += "\n"
            if kind == "csv":
                verdict, state = UploadJail._csv_line_check(
                    line, state)
                if verdict:
                    return verdict, state
            else:
                hit, state = UploadJail._txt_line_check(
                    line, state)
                if hit:
                    return "formula", state
        return None, state

    def test_bulk_matches_per_line(self):
        rng = random.Random(579)
        alphabet = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]") \
            + ["\r", "\u00a0"]
        for _trial in range(2500):
            lines = [
                "".join(rng.choice(alphabet)
                        for _ in range(rng.randrange(0, 16)))
                for _ in range(rng.randrange(0, 7))]
            seg = "".join(line + "\n" for line in lines)
            for kind in ("txt", "csv"):
                for in_quote in (False, True):
                    bulk = UploadJail._bulk_lines_verdict(
                        seg, kind, in_quote)
                    want = self.per_line(seg, kind, in_quote)
                    self.assertEqual(
                        bulk[0], want[0], (kind, in_quote, seg))
                    if bulk[0] is None:
                        self.assertEqual(
                            bulk[1], want[1],
                            (kind, in_quote, seg))

    def test_gate_is_necessary_condition(self):
        rng = random.Random(5791)
        alphabet = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]")
        for _trial in range(20000):
            line = "".join(
                rng.choice(alphabet)
                for _ in range(rng.randrange(0, 18)))
            seg = line + "\n"
            if UploadJail._TXT_FIRST_CANDIDATE_RE.search(seg):
                self.assertTrue(
                    UploadJail._TXT_FIRST_GATE_RE.search(seg),
                    repr(line))


if __name__ == "__main__":
    unittest.main()
