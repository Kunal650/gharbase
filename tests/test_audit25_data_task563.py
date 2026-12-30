"""Task 563: Audit25 data Mediums M1/M2 regression pins.

M1: dense PDF /Next dicts paid the per-dict open-action
graph walk (~1 MB/s; a 141,016 B zip of eight ~1 MB inner
/Next PDFs stored in 6.494 s and extracted in 6.998 s).
Simple flat dicts are now judged in bulk regex passes
proved complete by header counts, with the original walk
kept for complex/truncated suffixes and every proof
failure.

M2: short-line txt formula check -- one tab/quote per
line defeated the inner bulk path (136,600 B delim-tab
zip 3.093 s store) and direct txt/csv had no bulk path
(2 MB empty lines 1.788 s). A candidate-anchored bulk
verdict now serves inner and direct streaming alike;
candidate lines take the exact per-line check.

Verdicts are unchanged: active/formula shapes after dense
runs still refuse, legitimate dense shapes still store.
Timing bounds are generous for the shared VM; they pin
the order of magnitude against the pre-fix seconds, not
a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit25_data_task563 -v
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


NEXT_DICT = b"1 0 obj<</Next 2 0 R>>endobj\n"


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

    def assertStoredUnder(self, name, data, bound=4.0):
        start = time.perf_counter()
        record = self.assertStored(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")
        return record

    def assertExtractUnder(self, record, bound=4.0):
        start = time.perf_counter()
        _record, names = self.jail.extract_zip(
            "owner1", record.id)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, bound,
                        f"extract took {elapsed:.3f}s")
        return names


class TestM1DenseNextFast(JailCase):
    def test_direct_next_dicts(self):
        self.assertStoredUnder(
            "a.pdf",
            b"%PDF-1.4\n" + NEXT_DICT * 70000 + b"%%EOF")

    def test_direct_next_dicts_distinct_numbers(self):
        data = b"%PDF-1.4\n" + b"".join(
            b"%d 0 obj<</Next %d 0 R>>endobj\n" % (i, i + 1)
            for i in range(1, 70001)) + b"%%EOF"
        self.assertStoredUnder("a.pdf", data)

    def test_zip_next_dicts_store_and_extract(self):
        inner = b"%PDF-1.4\n" + NEXT_DICT * 35000 + b"%%EOF"
        data = zip_of([(f"x{i}.pdf", inner)
                       for i in range(8)])
        self.assertEqual(len(data), 141016)
        record = self.assertStoredUnder("a.zip", data)
        names = self.assertExtractUnder(record)
        self.assertIn("x0.pdf", names)

    def test_openaction_dense_dicts_and_refs(self):
        self.assertStoredUnder(
            "a.pdf",
            b"%PDF-1.4\n"
            + b"/OpenAction<</Next 2 0 R>>\n" * 70000
            + b"%%EOF")
        self.assertStoredUnder(
            "a.pdf",
            b"%PDF-1.4\n" + b"/OpenAction 2 0 R\n" * 100000
            + b"%%EOF")

    def test_next_array_and_multi_still_store(self):
        self.assertStoredUnder(
            "a.pdf",
            b"%PDF-1.4\n"
            + b"1 0 obj<</Next[2 0 R 3 0 R]>>endobj\n"
            * 60000 + b"%%EOF")
        self.assertStoredUnder(
            "a.pdf",
            b"%PDF-1.4\n"
            + b"1 0 obj<</Next 2 0 R/Next 3 0 R>>endobj\n"
            * 60000 + b"%%EOF")


class TestM1RefusalsPreserved(JailCase):
    def test_openaction_uri_after_dense_next(self):
        data = (b"%PDF-1.4\n" + NEXT_DICT * 20000
                + b"/OpenAction 2 0 R\n"
                + b"2 0 obj<</S/URI/URI(https://e.com)>>"
                  b"endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_openaction_next_chain_to_uri(self):
        data = (b"%PDF-1.4\n"
                b"/OpenAction 1 0 R\n"
                + NEXT_DICT * 20000
                + b"2 0 obj<</S/URI>>endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_openaction_direct_uri_dict(self):
        self.assertRefused(
            "a.pdf",
            b"%PDF-1.4\n/OpenAction<</S/URI>>\n%%EOF")

    def test_openaction_named_action(self):
        data = (b"%PDF-1.4\n/OpenAction 3 0 R\n"
                b"3 0 obj<</S/Named/N/Print>>endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_click_only_uri_still_stores(self):
        data = (b"%PDF-1.4\n"
                b"2 0 obj<</S/URI/URI(https://e.com)>>"
                b"endobj\n%%EOF")
        self.assertStored("a.pdf", data)

    def test_javascript_uri_scheme_refused(self):
        data = (b"%PDF-1.4\n"
                b"2 0 obj<</S/URI/URI(javascript:alert)>>"
                b"endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_escaped_next_chain_refused(self):
        data = (b"%PDF-1.4\n/OpenAction 1 0 R\n"
                b"1 0 obj<</N#65xt 2 0 R>>endobj\n"
                b"2 0 obj<</S/URI>>endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_zip_inner_openaction_uri_refused(self):
        inner = (b"%PDF-1.4\n" + NEXT_DICT * 20000
                 + b"/OpenAction 2 0 R\n"
                 + b"2 0 obj<</S/URI>>endobj\n%%EOF")
        self.assertRefused(
            "a.zip", zip_of([("x.pdf", inner)]))


class TestM2ShortLinesFast(JailCase):
    def test_direct_empty_lines_txt(self):
        self.assertStoredUnder("a.txt", b"\n" * 2_000_000)

    def test_direct_a_lines_txt_and_csv(self):
        self.assertStoredUnder("a.txt", b"a\n" * 1_000_000)
        self.assertStoredUnder("a.csv", b"a\n" * 1_000_000)

    def test_direct_delim_tab_and_quotes_txt(self):
        self.assertStoredUnder(
            "a.txt", b"a,b;c\td|e\n" * 200000)
        self.assertStoredUnder(
            "a.txt", b'""""aaaa\n' * 222222)

    def test_zip_delim_tab_store_and_extract(self):
        inner = b"a,b;c\td|e\n" * 100000
        data = zip_of([(f"x{i}.txt", inner)
                       for i in range(8)])
        self.assertEqual(len(data), 136600)
        record = self.assertStoredUnder("a.zip", data)
        names = self.assertExtractUnder(record)
        self.assertIn("x0.txt", names)

    def test_zip_quotes_store(self):
        inner = b'""""aaaa\n' * (1_000_000 // 9)
        data = zip_of([(f"x{i}.txt", inner)
                       for i in range(8)])
        self.assertStoredUnder("a.zip", data)

    def test_quoted_candidate_dense_stores(self):
        self.assertStoredUnder(
            "a.txt", b'"a,=b"\n' * 285714)
        self.assertStoredUnder(
            "a.csv", b'"a,=b"\n' * 285714)

    def test_plain_signed_and_tab_numbers_store(self):
        self.assertStoredUnder("a.csv", b"a,-5\n" * 500000)
        self.assertStoredUnder("a.txt", b"a\t+5\n" * 333333)


class TestM2RefusalsPreserved(JailCase):
    def test_formula_after_dense_lines_txt(self):
        self.assertRefused(
            "a.txt", b"a,b;c\td|e\n" * 50000 + b"=2+2\n")

    def test_tab_formula_refused(self):
        self.assertRefused("a.txt", b"a\t-foo\n" * 1000)
        self.assertRefused("a.txt", b"-foo\tbar\n")

    def test_quoted_formula_segment_refused(self):
        self.assertRefused("a.txt", b'"=2+2"\n')
        self.assertRefused("a.csv", b'"=2+2",x\n')

    def test_benign_quoted_and_bullets_store(self):
        self.assertStored("a.txt", b'"a,=b"\n- bullet\n')
        self.assertStored("a.csv", b'"a,=b",-5\n')

    def test_multiline_quoted_cell_stores(self):
        self.assertStored(
            "a.txt", b'"a\n=b\n"c\nplain\n')

    def test_formula_after_multiline_quote_refused(self):
        self.assertRefused(
            "a.txt", b'"a\nb\n"c\n=2+2\n')

    def test_zip_inner_formula_refused(self):
        inner = b"a,b;c\td|e\n" * 50000 + b"@cmd\n"
        self.assertRefused(
            "a.zip", zip_of([("x.txt", inner)]))

    def test_cr_line_formula_refused_direct(self):
        self.assertRefused("a.txt", b"plain\r=2+2\r")

    def test_csv_huge_cell_refused(self):
        self.assertRefused(
            "a.csv", b"x" * 131073 + b"\n")


class TestBulkDifferential(unittest.TestCase):
    """Bulk verdict identical to per-line checks on
    deterministic random short-line runs."""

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
        rng = random.Random(20261230)
        alphabet = list("a\",;\t|=@+-5 'b.e0") + ["\r"]
        for _trial in range(1500):
            lines = [
                "".join(rng.choice(alphabet)
                        for _ in range(rng.randrange(0, 14)))
                for _ in range(rng.randrange(0, 7))]
            seg = "".join(line + "\n" for line in lines)
            for kind in ("txt", "csv"):
                for in_quote in (False, True):
                    bulk = UploadJail._bulk_lines_verdict(
                        seg, kind, in_quote)
                    want = self.per_line(seg, kind, in_quote)
                    self.assertEqual(bulk[0], want[0],
                                     (kind, in_quote, seg))
                    if bulk[0] is None:
                        self.assertEqual(
                            bulk[1], want[1],
                            (kind, in_quote, seg))


if __name__ == "__main__":
    unittest.main()
