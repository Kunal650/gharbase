"""Task 615: Audit29 data Low L1 regression pins.

L1: a .txt/.md many-column long line with one formula
cell at the end refused ~7-10x the benign control
(semicolon/tab/pipe shapes similar, tab +/- far worse):
the Audit28 candidate-position judging covered only the
CSV path, so txt/md re-scanned every delimiter through
the candidate regexes and again in the per-line check.
Fix: lead-anchored candidate judging for txt/md (bulk
positions/existence and long lines), C gates for
lead-dense runs, the exact old delimiter-anchored passes
kept as the dense-gate-hit fallback, and a local
safe-span check for few-quote long lines instead of
transforming the whole line.

Verdicts identical: differential tests below pin bulk
candidates and bulk/per-line verdicts against the old
passes on generated cases; the battery pins formula
cells at start/middle/end, quoted and spaced, for
+, -, =, @ across comma/semicolon/tab/pipe, with benign
prose still stored.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit29_data_lows_task615 -v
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

from gharbase.csv_import import cell_is_formula
from gharbase.storage import UploadJail, ValidationError

MB = 1024 * 1024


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


def many_cols(sep, tail, mib=1):
    return ((("a" + sep) * (mib * MB // 2)) + tail + "\n") \
        .encode("utf-8")


class TestManyColumnsFast(JailCase):
    """Formula at the end of a 1/2/4 MiB many-column
    line refuses at benign-control speed (best of 3,
    generous bounds for shared-VM timings; the ratio
    evidence is in the slice report)."""

    def timed_store(self, name, data):
        best = None
        verdict = None
        for _ in range(3):
            start = time.perf_counter()
            try:
                self.jail.store(
                    "owner1", name, io.BytesIO(data))
                verdict = "stored"
            except ValidationError:
                verdict = "refused"
            elapsed = time.perf_counter() - start
            best = elapsed if best is None else min(
                best, elapsed)
        return best, verdict

    def test_formula_end_fast(self):
        for mib in (1, 2, 4):
            for sep, name in ((",", "a.txt"), (";", "a.txt"),
                              ("\t", "a.txt"), ("|", "a.txt"),
                              (",", "a.md")):
                benign_t, verdict = self.timed_store(
                    name, many_cols(sep, "a", mib))
                self.assertEqual(verdict, "stored")
                for tail in ("=x", "+2+2", '"=x"'):
                    with self.subTest(mib=mib, sep=repr(sep),
                                      name=name, tail=tail):
                        elapsed, verdict = self.timed_store(
                            name, many_cols(sep, tail, mib))
                        self.assertEqual(verdict, "refused")
                        self.assertLess(elapsed, 5.0)
                        self.assertLess(
                            elapsed, max(4 * benign_t, 0.5))


# Formula cells refused in every separator, at the end
# of a many-column line (and, in the position test, at
# the start and middle too).
FORMULA_TAILS = ["=x", "@x", "+2+2", "-2-2", '"=x"',
                 "'=x", " =x", " +2+2", "\u00a0=x",
                 "+SUM(A1)", "-$A$1"]
# Benign prose tails stored in every separator.
PROSE_TAILS = ["a", "-5", "+5", "-5 degrees",
               "+91 98765 43210", "- item", '"a"']


class TestVerdictsKept(JailCase):
    def test_formula_tails_refused(self):
        for sep in (",", ";", "\t", "|"):
            for tail in FORMULA_TAILS:
                for name in ("a.txt", "a.md"):
                    with self.subTest(sep=repr(sep),
                                      tail=tail, name=name):
                        self.assertRefused(
                            name, many_cols(sep, tail))

    def test_prose_tails_stored(self):
        for sep in (",", ";", "|"):
            for tail in PROSE_TAILS:
                with self.subTest(sep=repr(sep), tail=tail):
                    self.assertStored(
                        "a.txt", many_cols(sep, tail))
        # Tab cells take the full predicate: signed
        # numbers and quoted text store, prose after a
        # sign refuses, exactly as before.
        for tail in ("a", "-5", "+5", '"a"'):
            self.assertStored("a.txt", many_cols("\t", tail))
        for tail in ("-5 degrees", "+91 98765 43210",
                     "- item"):
            self.assertRefused(
                "a.txt", many_cols("\t", tail))

    def test_tab_sign_cell_refused_comma_prose_stored(self):
        # Tab cells take the full predicate; comma cells
        # keep bare-name prose, exactly as before.
        self.assertRefused("a.txt", many_cols("\t", "-foo"))
        self.assertRefused("a.txt", many_cols("\t", "+foo"))
        for sep in (",", ";", "|"):
            self.assertStored("a.txt", many_cols(sep, "-foo"))

    def test_quoted_benign_cell_separator_rule(self):
        # A quoted span is suppressed only when its
        # content carries no other delimiter type.
        self.assertStored("a.txt", many_cols(",", '"a,=b"'))
        self.assertStored("a.txt", many_cols(";", '"a;=b"'))
        for sep in (";", "\t", "|"):
            self.assertRefused(
                "a.txt", many_cols(sep, '"a,=b"'))

    def test_formula_start_middle_end(self):
        pad = ["a"] * 3000
        for sep in (",", ";", "\t", "|"):
            for tail in ("=x", "@x", "+2+2", '"=x"', " =x"):
                for cells in ([tail] + pad,
                              pad + [tail] + pad,
                              pad + [tail]):
                    line = sep.join(cells) + "\n"
                    with self.subTest(sep=repr(sep),
                                      tail=tail,
                                      cells=len(cells)):
                        self.assertRefused(
                            "a.txt", line.encode("utf-8"))
                        self.assertRefused(
                            "a.md", line.encode("utf-8"))

    def test_inner_zip_many_columns(self):
        pad = ["a"] * 3000
        self.assertRefused("pack.zip", zip_of(
            [("note.txt",
              (",".join(pad + ["=x"]) + "\n").encode())]))
        self.assertRefused("pack.zip", zip_of(
            [("note.md",
              ("\t".join(pad + ["-foo"]) + "\n").encode())]))
        self.assertStored("pack.zip", zip_of(
            [("note.txt",
              (",".join(pad + ["-5 degrees"]) + "\n")
              .encode())]))

    def test_long_junk_and_chains(self):
        self.assertRefused(
            "a.txt", ("a," + " " * 100000 + "=x\n").encode())
        self.assertRefused(
            "a.txt",
            ("a," + "\u00a0" * 50000 + "+2+2\n")
            .encode("utf-8"))
        self.assertStored(
            "a.txt",
            ("a," + " " * 100000 + "hello\n").encode())
        # Long arithmetic near-miss prose stores; the
        # same chain without the prose tail refuses.
        self.assertStored(
            "a.txt",
            ("-" + "+1" * 200000 + " degrees\n").encode())
        self.assertRefused(
            "a.txt", ("+" + "1+" * 200000 + "1\n").encode())


class TestDenseShapes(JailCase):
    """Lead-dense benign shapes keep storing (gate /
    fallback paths), dense formula shapes refuse."""

    def test_dense_benign_stored_fast(self):
        shapes = [
            ("signed comma", ("-5," * (MB // 3)) + "-5\n"),
            ("signed tab", ("-5\t" * (MB // 3)) + "-5\n"),
            ("bullets", "- item one\n" * (MB // 11)),
            ("near miss",
             ("-" + "+1" * 40 + " degrees\n") * 12000),
            ("pipe benign", ("a|" * (MB // 2)) + "a\n"),
            ("spaced pipe", ("a | " * (MB // 4)) + "a\n"),
            ("a=b", ("a=b," * (MB // 4)) + "a=b\n"),
            ("quoted cells", '"a,=b",c\n' * (MB // 9)),
        ]
        for label, text in shapes:
            with self.subTest(label=label):
                start = time.perf_counter()
                self.assertStored(
                    "a.txt", text.encode("utf-8"))
                self.assertLess(
                    time.perf_counter() - start, 5.0)

    def test_dense_formula_refused(self):
        self.assertRefused(
            "a.txt", (("-foo\t" * (MB // 5)) + "-foo\n")
            .encode())
        self.assertRefused(
            "a.txt", (("-5\t" * (MB // 3)) + "-foo\n")
            .encode())
        self.assertRefused(
            "a.txt", (("-5," * (MB // 3)) + "+2+2\n")
            .encode())
        self.assertRefused(
            "a.txt", (("a | " * (MB // 4)) + "=x\n")
            .encode())


def old_line_check(line, in_quote, _effective=False):
    """The pre-Audit29 per-line verdict, from the old
    regex/predicate passes, as differential reference."""
    U = UploadJail
    if not any(c in line for c in "=@|+-"):
        return False, U._quote_transition(
            line, in_quote, segment_may_be_formula=False)
    raw_formula = _effective or (
        any(c in line for c in "=@|")
        and U._TXT_FORMULA_RE.search(line))
    raw_tab = False
    if not _effective and "\t" in line \
            and ("+" in line or "-" in line):
        raw_tab = any(
            cell.strip() and cell_is_formula(cell)
            for cell in line.rstrip("\r\n").split("\t"))
    raw_cell = False
    if not raw_formula and not raw_tab \
            and ("+" in line or "-" in line):
        raw_cell = bool(U._TXT_CELL_FORMULA_RE.search(
            U._strip_txt_near_miss(line)
            if len(line) > 1024 else line))
    if not raw_formula and not raw_tab and not raw_cell:
        return False, U._quote_transition(line, in_quote)
    effective = line
    if not _effective and (in_quote or '"' in line):
        effective, in_quote = U._suppress_safe_quoted(
            line, in_quote)
    if any(c in effective for c in "=@|") \
            and U._TXT_FORMULA_RE.search(effective):
        return True, in_quote
    if "\t" in effective and ("+" in effective
                               or "-" in effective):
        for cell in effective.rstrip("\r\n").split("\t"):
            if cell.strip() and cell_is_formula(cell):
                return True, in_quote
    if ("+" in effective or "-" in effective) \
            and U._TXT_CELL_FORMULA_RE.search(
                U._strip_txt_near_miss(effective)
                if len(effective) > 1024 else effective):
        return True, in_quote
    return False, in_quote


ALPHABET = list("a\",;\t|=@+-5 'b.e0()!%*/^&<>$:_[]\r") + [
    "\u00a0", "\u200b", "é", "५", "\x0b"]
FRAGMENTS = [
    "-1+1 degrees", "a,-2+3", "- item", "+91 98765",
    "a, -5 degrees", "+2+2", "-well-known", "a,+SUM(A1)",
    "a\t-foo", "-foo\tbar", "a\t-5", '"a,=b"', 'a,"=x"',
    "a, =x", "a,'+2+2", "| a | +2+2 |",
    "a|+cmd|' /C calc'!A0", "a\t-5\r", "-5\r\tb",
    '"a"" ,=x"', 'a;"b,=x"', '"unclosed,=x',
]


def random_segment(rng):
    lines = []
    for _ in range(rng.randrange(0, 5)):
        if rng.random() < 0.4:
            lines.append(rng.choice(FRAGMENTS))
        else:
            lines.append("".join(
                rng.choice(ALPHABET)
                for _ in range(rng.randrange(0, 20))))
    return "".join(line + "\n" for line in lines)


class TestDifferential(unittest.TestCase):
    def test_bulk_candidates_match_old_passes(self):
        rng = random.Random(615)
        mismatches = []
        for _trial in range(20000):
            seg = random_segment(rng)
            old_pos = UploadJail \
                ._txt_candidate_positions_old(seg)
            new_pos = UploadJail._txt_candidate_positions(seg)

            def line_set(positions):
                return sorted({
                    seg.count("\n", 0, pos)
                    for pos in positions})

            if line_set(old_pos) != line_set(new_pos) \
                    or bool(old_pos) != UploadJail \
                    ._txt_candidate_exists(seg):
                mismatches.append((seg, old_pos, new_pos))
        self.assertEqual(mismatches[:5], [])

    def test_bulk_verdict_matches_old_per_line(self):
        rng = random.Random(6151)
        mismatches = []
        for _trial in range(8000):
            seg = random_segment(rng)
            for in_quote in (False, True):
                bulk = UploadJail._bulk_lines_verdict(
                    seg, "txt", in_quote)
                state = in_quote
                want = None
                for line in seg.split("\n")[:-1]:
                    hit, state = old_line_check(
                        line + "\n", state)
                    if hit:
                        want = "formula"
                        break
                if bulk[0] != want or (
                        bulk[0] is None
                        and bulk[1] != state):
                    mismatches.append(
                        (seg, in_quote, bulk, want, state))
        self.assertEqual(mismatches[:5], [])

    def test_long_line_matches_old_per_line(self):
        rng = random.Random(6152)
        mismatches = []
        comparisons = 0
        for _trial in range(1500):
            core = rng.choice(FRAGMENTS) \
                if rng.random() < 0.5 else "".join(
                    rng.choice(ALPHABET)
                    for _ in range(rng.randrange(0, 24)))
            sep = rng.choice([",", ";", "\t", "|", " "])
            pad = ("a" + sep) * rng.randrange(2100, 2600)
            place = rng.choice(["start", "mid", "end"])
            if place == "start":
                line = core + sep + pad + "a\n"
            elif place == "mid":
                line = pad + core + sep + pad + "a\n"
            else:
                line = pad + core + "\n"
            for in_quote, effective in (
                    (False, False), (True, False),
                    (False, True)):
                comparisons += 1
                got = UploadJail._txt_line_check(
                    line, in_quote, _effective=effective)
                want = old_line_check(
                    line, in_quote, _effective=effective)
                if got != want:
                    mismatches.append(
                        (place, sep, in_quote, effective,
                         core, got, want))
        self.assertEqual(comparisons, 4500)
        self.assertEqual(mismatches[:5], [])


if __name__ == "__main__":
    unittest.main()
