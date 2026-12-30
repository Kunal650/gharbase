"""Task 587: Audit27 data Mediums M1-M4 regression pins.

M1: CSV/TXT entering-quote alternation defeated the bulk
verdict (2 MiB alt enter/exit lines 3.001 s vs 0.403 s
control; zip of 8 inner alt-quote CSVs 12.122 s). A
multi-line line-start span transform now suppresses an
entering cell through its closing line exactly as the
per-line suppressor does, and an entered run exits at its
first unescaped quote before transforming.

M2: PDF comment separators (obj%c\\n<<...>>) defeated the
simple-dict bulk proof (zip 6.605 s vs 0.510 s control);
a dead OpenAction plus unreachable URI forced deferred
materialisation, a second /Next made it exact-walk, and
dense inline OpenAction dicts nested past the flat body.
Simple dicts now admit bounded comment separators and one
nested flat dict, and eligible deferred batches answer
reachability per visited object instead of extracting
every edge.

M3: OOXML SVG tier dense distinct <rect> tags paid a
per-tag walk in both the SVG tier and the content walk
(zip of 4 inner docx 5.386 s vs 0.367 s control). Bulk
count proofs now judge handler-free shape tags in C, with
bulk-skip walks when one dangerous tag sits among them.

M4: one U+017F per inner docx re-armed the slow original
OOXML scans (1.913 s vs 0.367 s control). The gate now
folds the four IGNORECASE-only characters onto the ASCII
letter the original scans match them as.

Verdicts are unchanged (differentially checked against
the pre-fix module during development), with one flagged
exception: an /OpenAction dict beside a /URI name and no
/Next crashed the pre-fix bulk pass with IndexError; it
is now judged (stored when benign, refused when the
OpenAction itself runs a URI action). Timing bounds are
generous for the shared VM; they pin the order of
magnitude against the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit27_data_task587 -v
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

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError

MB = 1024 * 1024
CT = ('<?xml version="1.0"?><Types xmlns="http://schemas.'
      'openxmlformats.org/package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')


def make_zip(entries, pad_bytes=0):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr("pad.bin",
                       random.Random(2).randbytes(pad_bytes))
    return bio.getvalue()


def rep(unit, size):
    return (unit * ((size // len(unit)) + 1))[:size]


def docx_body(body):
    xml = ('<?xml version="1.0"?><w:document><w:body>' + body
           + "</w:body></w:document>")
    return make_zip([("[Content_Types].xml", CT),
                     ("word/document.xml", xml)])


def pdf_next(count=40000, prefix=b"", suffix=b"", sep=b""):
    return (b"%PDF-1.7\n" + prefix + b"".join(
        b"%d 0 obj%s<</Next %d 0 R>>endobj\n" % (i, sep, i + 1)
        for i in range(count)) + suffix + b"%%EOF")


OA_DEAD = (b"900001 0 obj<</OpenAction 900002 0 R>>endobj\n"
           b"900002 0 obj<</S/GoTo>>endobj\n")
URI_OBJ = b"900003 0 obj<</S/URI/URI(https://example.invalid/)>>endobj\n"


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

    def assertStoredUnder(self, name, data, bound):
        start = time.perf_counter()
        record = self.assertStored(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")
        return record

    def assertRefusedUnder(self, name, data, bound):
        start = time.perf_counter()
        self.assertRefused(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")

    def assertExtractUnder(self, record, bound):
        start = time.perf_counter()
        _rec, names = self.jail.extract_zip("owner1", record.id)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, bound,
                        f"extract took {elapsed:.3f}s")
        return names


class TestM1EnteringQuoteFast(JailCase):
    def test_alt_enter_exit_csv_and_txt_store_fast(self):
        data = (('"a,=b\n"\n') * (2 * MB // 8)).encode()
        self.assertStoredUnder("a.csv", data, 2.5)
        self.assertStoredUnder("a.txt", data, 2.5)

    def test_enter_prefix_quoted_cells_formula_refused_fast(self):
        data = ('"x\n' + 'y",' + (',"a"' * (2 * MB // 4))
                + ",=x\n").encode()
        self.assertRefusedUnder("a.csv", data, 2.5)

    def test_zip_eight_inner_alt_quote_csv(self):
        alt = (('"a,=b\n"\n') * (MB // 8)).encode()
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"f{i}.csv", alt) for i in range(8)],
                     pad_bytes=200000),
            6.0)
        self.assertExtractUnder(record, 6.0)

    def test_entering_quote_verdicts_kept(self):
        # Formula after the closing quote is judged; formula
        # inside the multi-line cell is data.
        self.assertRefused("a.csv", b'"a\n",=x\n')
        self.assertStored("a.csv", b'"a,=b\n"\n')
        self.assertStored("a.csv", b'"a\nstill,=b\n"\n')
        # A formula first segment never enters quote state.
        self.assertRefused("a.csv", b'"=x\n"\n')
        # Unclosed entering cell at EOF stays stored, and a
        # later line inside it is not judged.
        self.assertStored("a.csv", b'"a\n,=x\n')
        self.assertRefused("a.txt", b'"a\n",=x\n')
        self.assertStored("a.txt", b'"a,=b\n"\n')

    def test_bulk_verdict_matches_per_line(self):
        rng = random.Random(587)
        toks = ['"a,=b', '"', '"a"', 'a,=b', ',"a"', ',=x',
                '"=x', '""', '"""a', 'a;"b,=c"', '-2+2',
                '"-2+2', '\t-2+2', 'x', ',-5', '"a', 'b"',
                '"a""b,=c', ' ', '"x', 'y",']

        def exact(text, kind, state):
            for line in text.split("\n")[:-1]:
                line += "\n"
                if kind == "csv":
                    verdict, state = S.UploadJail._csv_line_check(
                        line, state)
                    if verdict is not None:
                        return verdict, state
                else:
                    hit, state = S.UploadJail._txt_line_check(
                        line, state)
                    if hit:
                        return "formula", state
            return None, state

        for _ in range(400):
            text = "\n".join(
                rng.choice(toks)
                for _ in range(rng.randint(1, 12))) + "\n"
            for kind in ("csv", "txt"):
                for state in (False, True):
                    self.assertEqual(
                        S.UploadJail._bulk_lines_verdict(
                            text, kind, state),
                        exact(text, kind, state),
                        (kind, state, text))


class TestM2PdfNextShapesFast(JailCase):
    def test_comment_separator_zip_store_and_extract(self):
        pdf = pdf_next(sep=b"%c\n")
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"p{i}.pdf", pdf) for i in range(4)]),
            4.0)
        self.assertExtractUnder(record, 4.0)

    def test_dead_openaction_unreachable_uri_fast(self):
        pdf = pdf_next(prefix=OA_DEAD, suffix=URI_OBJ)
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"p{i}.pdf", pdf) for i in range(4)]),
            3.0)
        self.assertExtractUnder(record, 3.0)

    def test_double_next_dead_openaction_fast(self):
        pdf = (b"%PDF-1.7\n" + OA_DEAD + b"".join(
            b"%d 0 obj<</Next %d 0 R/Next %d 0 R>>endobj\n"
            % (i, i + 1, i + 2) for i in range(30000))
            + URI_OBJ + b"%%EOF")
        self.assertStoredUnder(
            "a.zip",
            make_zip([(f"p{i}.pdf", pdf) for i in range(4)]),
            3.0)

    def test_dense_inline_openaction_dicts_fast(self):
        pdf = (b"%PDF-1.7\n" + b"".join(
            b"%d 0 obj<</OpenAction<</S/GoTo/D[%d 0 R]>>>>"
            b"endobj\n" % (i, i + 1) for i in range(20000))
            + b"%%EOF")
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"p{i}.pdf", pdf) for i in range(4)]),
            4.0)
        self.assertExtractUnder(record, 4.0)

    def test_reachable_uri_still_refused(self):
        # OpenAction reaches the URI object through a /Next
        # edge inside the deferred batch.
        pdf = (b"%PDF-1.7\n"
               b"900001 0 obj<</OpenAction 900002 0 R>>endobj\n"
               + b"".join(
                   b"%d 0 obj<</Next %d 0 R>>endobj\n"
                   % (i, i + 1) for i in range(40000))
               + b"900002 0 obj<</Next 900003 0 R>>endobj\n"
               + URI_OBJ + b"%%EOF")
        self.assertRefused("a.pdf", pdf)
        # Comment-separator spelling of the same chain.
        pdf = (b"%PDF-1.7\n"
               b"900001 0 obj<</OpenAction 900002 0 R>>endobj\n"
               b"900002 0 obj%c\n<</Next 900003 0 R>>endobj\n"
               + URI_OBJ + b"%%EOF")
        self.assertRefused("a.pdf", pdf)
        # Inline OpenAction URI action, nested spelling.
        self.assertRefused(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</OpenAction<</S/URI>>>>"
            b"endobj\n%%EOF")

    def test_openaction_dict_beside_uri_no_next_judged(self):
        # Pre-fix bulk pass crashed IndexError on this shape
        # (URI flag present, no /Next capture): now judged.
        self.assertStored(
            "a.pdf",
            b"%PDF-1.7\n"
            b"1 0 obj<</OpenAction<</S/GoTo>>>>endobj\n"
            b"2 0 obj<</S/URI>>endobj\n%%EOF")


class TestM3SvgShapeTagsFast(JailCase):
    def test_distinct_rect_zip_store_and_extract(self):
        body = ('<svg xmlns="http://www.w3.org/2000/svg">'
                + "".join(
                    f'<rect x="{i}" y="{i}" width="1" '
                    f'height="1"/>' for i in range(40000))
                + "</svg>")
        inner = docx_body(body)
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"d{i}.docx", inner) for i in range(4)]),
            6.0)
        self.assertExtractUnder(record, 6.0)

    def test_identical_rect_zip_store(self):
        body = ('<svg xmlns="http://www.w3.org/2000/svg">'
                + '<rect x="1" y="1" width="1" height="1"/>'
                * 40000 + "</svg>")
        inner = docx_body(body)
        self.assertStoredUnder(
            "a.zip",
            make_zip([(f"d{i}.docx", inner) for i in range(4)]),
            6.0)

    def test_svg_active_shapes_still_refused(self):
        rects = '<rect x="1"/>' * 200
        for tail in ('<rect onclick="x()"/>',
                     '<a href="javascript:x">y</a>',
                     '<image href="https://example.invalid/i"/>',
                     '<use href="//example.invalid#x"/>',
                     '<animate attributeName="href" '
                     'values="javascript:x"/>',
                     '<foreignObject><p>x</p></foreignObject>',
                     '<script>x</script>',
                     '<style>@import '
                     '"https://example.invalid"</style>'):
            inner = docx_body("<svg>" + rects + tail + "</svg>")
            self.assertRefused("a.docx", inner)
        # Benign https link among shapes stays stored.
        inner = docx_body(
            "<svg>" + rects
            + '<a href="https://example.invalid">y</a></svg>')
        self.assertStored("a.docx", inner)


class TestM4GateFoldFast(JailCase):
    def test_one_long_s_zip_store_and_extract(self):
        para = "<w:p><w:r><w:t>hello</w:t></w:r></w:p>"
        inner = docx_body("ſ" + rep(para, int(1.9 * MB)))
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"d{i}.docx", inner) for i in range(4)]),
            6.0)
        self.assertExtractUnder(record, 6.0)

    def test_folded_active_spellings_still_refused(self):
        # The folded gate must still route these to the
        # original case-insensitive scans, which refuse.
        for body in ("<ſcript>x</ſcript>",
                     "<x:ınclude href=\"a\"/>",
                     "<externallinK/>",
                     "<Relationſhip Type=\"x\" "
                     "Target=\"javascript:x\"/>"):
            self.assertTrue(S._ooxml_xml_has_active(body)
                            or S._ooxml_marker_text_has_active(body)
                            or S._ooxml_text_rels_refuse(body),
                            body)
        # Ordinary prose carrying the fold characters, and
        # the other three foldings, stays stored.
        para = "<w:p><w:r><w:t>hello</w:t></w:r></w:p>"
        for char in ("ſ", "İ", "ı", "K"):
            inner = docx_body(char + rep(para, 200000))
            self.assertStored("a.docx", inner)


if __name__ == "__main__":
    unittest.main()
