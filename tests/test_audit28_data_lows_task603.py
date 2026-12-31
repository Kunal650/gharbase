"""Task 603: Audit28 data Lows L1+L2 regression pins.

L1: .txt/.md comma/semicolon/pipe-cell +/- formula was
STORED (a,+2+2, a;-2-2, a|+2+2) while first-cell, tab-cell,
comma-cell = and .csv twins refused. Fix: judge
formula-shaped +/- after ,;| with the same grammar as the
first cell (same prose discriminator and terminator), so
comma prose keeps storing ("a, -5 degrees",
"a, +91 98765 43210", "a, - item" bullets).

L2: dense arithmetic near-miss lines ("-1+1+1...+1
degrees", stored prose) paid the first-cell grammar per
line (~2.9x bullet control at 2 MiB). Fix: a bulk
near-miss strip -- a signed arithmetic/name run ending in
an operand character, then junk + a letter and a
delimiter-free tail, cannot be a formula cell (the grammar
cannot cross the junk+letter juxtaposition), so it is
replaced with x in one C scan before the grammar pass.
Verdicts identical: differential tests below pin bulk vs
per-line, strip vs unstripped candidate, and the gate as a
necessary condition.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit28_data_lows_task603 -v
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


# Formula-shaped +/- after ,;| : same shapes the first
# cell refuses, in second/third cell position.
FORMULA_DELIM_CELLS = [
    "a,+2+2",                      # Audit28 L1 evidence
    "a;-2-2",
    "a|+2+2",
    "a, +2+2",                     # space after delimiter
    "a;  -2+3",
    "a | +2+2 | b",                # markdown-table cell
    "| a | +2+2 |",
    "a,b,+2+2",                    # third cell
    "a,+2+2,b",                    # cell before a delimiter
    "a,+2+2;foo",
    "a,+SUM(A1:A2)",
    "a;-SUM(A1)",
    "a,+A1",
    "a,-$A$1",
    "a,+Sheet1!A1",
    "a,+'Sheet 1'!A1",
    "a,+[Book.xlsx]Sheet1!A1",
    "a,-(2+3)",
    "a,+5%",
    "a,+2>1",
    "a,+.5+1",
    "a,--2+3",
    "a,+ 2+2",                     # space after sign
    "a,\u00a0-2+3",                # NBSP lead junk
    "a,'+2+2",                     # quote lead, csv parity
    'a,"+2+2"',                    # quoted cell, csv parity
    '"a",+2+2',                    # after a quoted first cell
    "a,+" + "9" * 70,              # over-64-digit number
    "a,+cmd|' /C calc'!A0",        # DDE in second cell
    "a;-cmd|' /C calc'!A0",
    "a,-2+ degrees",               # operator + name operand
    "a,-2+  degrees",              # two spaces: still formula
    "plain line\na,+2+2\n",        # not only line 1
    "plain line\na;-2-2",          # final partial line
]

# Prose after ,;| keeps storing, exactly as first-cell
# prose does: bullets, signed numbers with a prose tail,
# phone numbers, bare names, hyphenated words.
PROSE_DELIM_CELLS = [
    "a, - item",
    "a, - item one\nb, - item two\n",
    "a, + note",
    "a, -5 degrees",
    "temp, -5 degrees today is cold",
    "call me, +91 98765 43210",    # phone after comma
    "a,+91 98765 43210",
    "a,-5",
    "a,+2",
    "a,-5.5",
    "a,-foo",                      # bare name: csv refuses,
    "a,--help",                    # txt keeps (documented)
    "a,-well-known thing",
    "a,-B2 vitamin",
    "a,-$5",
    "a,+(note)",
    "a,-5% discount",
    "a, +2+2 (note)",              # space + prose tail
    "a,-1+1 degrees",              # arithmetic near-miss
    "a;-1+1+1 degrees",
    "x | -5 degrees | y",
    "x | - item | y",
    '"a,+2+2"',                    # quoted span is data
    '"a;-2-2"',
    "hello, world; this | is prose",
    "- item one\n- item two\n",    # first-cell bullets
    "-5 degrees",
    "+91 98765 43210",
]


class TestDelimCellFormulaRefused(JailCase):
    def test_txt_md_delim_cell_formula_refused(self):
        for text in FORMULA_DELIM_CELLS:
            for name in ("a.txt", "a.md"):
                with self.subTest(name=name, text=text[:30]):
                    self.assertRefused(
                        name, (text + "\n").encode("utf-8"))

    def test_inner_zip_txt_md_refused(self):
        for entry in ("note.txt", "note.md", "note.markdown",
                      "note.log", "README"):
            with self.subTest(entry=entry):
                self.assertRefused("pack.zip", zip_of(
                    [(entry, b"a,+2+2\n")]))

    def test_formula_after_dense_prose_refused(self):
        # Bulk path: candidate after dense bullet prose and
        # after dense arithmetic near-miss prose (L2 strip
        # must not hide a real candidate behind it).
        self.assertRefused(
            "a.txt", b"- item one\n" * 50000 + b"a,+2+2\n")
        self.assertRefused(
            "a.txt",
            ("-" + "+1" * 40 + " degrees\n").encode() * 20000
            + b"a;-2-2\n")
        self.assertRefused(
            "a.zip", zip_of([("x.txt",
                              b"a,-5 degrees\n" * 20000
                              + b"a|+2+2\n")]))


class TestProseStillStored(JailCase):
    def test_txt_md_prose_stored(self):
        for text in PROSE_DELIM_CELLS:
            for name in ("a.txt", "a.md"):
                with self.subTest(name=name, text=text[:30]):
                    self.assertStored(
                        name, (text + "\n").encode("utf-8"))

    def test_inner_zip_prose_stored(self):
        self.assertStored("pack.zip", zip_of(
            [("note.md",
              b"# Title\n\n- item one\n- item two\n"
              b"call, +91 98765 43210\ntemp, -5 degrees\n")]))

    def test_multiline_quoted_cell_still_stored(self):
        # Delim-cell formula inside a multi-line quoted
        # cell is data; the same line after the close is not.
        self.assertStored("a.txt", b'"a\na,+2+2\n"b\nplain\n')
        self.assertRefused("a.txt", b'"a\na,+2+2\n"b\na,+2+2\n')


class TestNearMissFastPath(JailCase):
    """L2: dense arithmetic near-miss lines (first-cell and
    comma-cell) store at bullet-control speed, not grammar
    speed. Generous absolute bound (shared-VM timings);
    the ratio evidence is in the slice report."""

    def test_dense_near_miss_stores_fast(self):
        near = ("-" + "+1" * 40 + " degrees\n").encode()
        near_comma = ("a,-" + "+1" * 40 + " degrees\n").encode()
        for label, data in (("first", near * 30000),
                            ("comma", near_comma * 30000)):
            with self.subTest(label=label):
                start = time.monotonic()
                self.assertStored("a.txt", data)
                self.assertLess(time.monotonic() - start, 5.0)

    def test_long_near_miss_line_stores_fast(self):
        # One long final-partial line: per-line strip twin.
        data = ("-" + "+1" * 500000 + " degrees").encode()
        start = time.monotonic()
        self.assertStored("a.txt", data)
        self.assertLess(time.monotonic() - start, 5.0)
        data = ("a,-" + "+1" * 500000 + " degrees\n").encode()
        start = time.monotonic()
        self.assertStored("a.txt", data)
        self.assertLess(time.monotonic() - start, 5.0)


class TestDifferential(unittest.TestCase):
    """Bulk verdict identical to per-line checks; the
    near-miss strip preserves the candidate verdict; the
    cell gate is a necessary condition for a candidate
    under plain (space/CR) lead junk."""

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
        rng = random.Random(603)
        alphabet = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]")
        # Near-miss fragments so the strip actually fires
        # inside the differential, next to real candidates.
        fragments = ["-1+1 degrees", "a,-2+3", "- item",
                     "+91 98765", "a, -5 degrees", "+2+2",
                     "-well-known thing", "a,+SUM(A1)"]
        for _trial in range(2500):
            lines = []
            for _ in range(rng.randrange(0, 7)):
                if rng.random() < 0.4:
                    lines.append(rng.choice(fragments))
                else:
                    lines.append("".join(
                        rng.choice(alphabet)
                        for _ in range(rng.randrange(0, 16))))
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

    def test_strip_preserves_candidate_verdict(self):
        rng = random.Random(6031)
        alphabet = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]")
        fragments = ["-1+1 degrees", "a,-1+1 degrees,+2+2",
                     "-2+ degrees", "-2+  degrees",
                     "a,-5% discount", "+SUM(A1) degrees",
                     "-foo bar", "a,+91 98765"]
        for _trial in range(20000):
            if rng.random() < 0.4:
                seg = rng.choice(fragments) + "".join(
                    rng.choice(alphabet)
                    for _ in range(rng.randrange(0, 8))) + "\n"
            else:
                seg = "".join(
                    rng.choice(alphabet)
                    for _ in range(rng.randrange(0, 24))) + "\n"
            want = UploadJail._TXT_CELL_CANDIDATE_RE.search(
                seg) is not None
            stripped = UploadJail._strip_txt_near_miss(seg)
            got = UploadJail._TXT_CELL_CANDIDATE_RE.search(
                stripped) is not None
            self.assertEqual(got, want, repr(seg))
            # Length-preserving strip: same verdict, and
            # offsets (hence candidate lines) unchanged.
            preserved = UploadJail._strip_txt_near_miss(
                seg, preserve_length=True)
            self.assertEqual(len(preserved), len(seg))
            got = UploadJail._TXT_CELL_CANDIDATE_RE.search(
                preserved) is not None
            self.assertEqual(got, want, repr(seg))

    def test_gate_is_necessary_condition(self):
        rng = random.Random(6032)
        alphabet = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]")
        for _trial in range(20000):
            line = "".join(
                rng.choice(alphabet)
                for _ in range(rng.randrange(0, 18)))
            seg = line + "\n"
            if UploadJail._TXT_CELL_CANDIDATE_RE.search(seg):
                self.assertTrue(
                    UploadJail._TXT_CELL_GATE_RE.search(seg),
                    repr(line))


if __name__ == "__main__":
    unittest.main()
