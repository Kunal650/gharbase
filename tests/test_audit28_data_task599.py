"""Task 599: Audit28 data Mediums M1-M3 regression pins.

M1: PDF non-simple dicts defeated the simple-dict bulk
proof (zip4 x 20,000 /Next objects, control 0.609 s store:
long comment separator 17.589 s, depth-2 nested 16.184 s,
string in body 13.004 s, #-escape name 23.612 s, 11-digit
object numbers 14.101 s; deferred-budget fallbacks for
all-/Next-to-one and a 20,000-long dead chain also paid
the exact walk). The simple grammar now admits tiered
long-comment separators within the gap cap, # escapes,
bounded string/hex/depth-2 body atoms and 32-digit
numbers, with escaped-spelling upper bounds and an
overlong-body guard in the count proof; past the targeted
budgets a guarded bulk index answers reachability and
materialisation instead of the exact walk.

M2: OOXML bulk grammar paid the per-tag walk for ordinary
spellings (zip4 docx x 20,000 tags, paragraph 2.374 s /
distinct-rect 3.682 s controls: apostrophe in a
double-quoted value 21.410 s, unicode attribute name
16.282 s, "<" in a value 10.387 s, dense animate 7.839 s,
image href="#..." 6.500 s). Bulk values are now
quote-aware with a reinterpretation guard, names take
unicode word characters, unquoted/valueless attributes
and fragment-only href/src are bulk, the SMIL family is
bulk when no value can spell a scheme, and a strip proof
covers tag starts inside quoted values.

M3: a CSV many-column long line with one candidate cell
at the end re-scanned every delimiter (formula end 12x
the benign control, ~20 s at the 10 MiB cap). Candidates
are now anchored on the formula lead and verified by
cell prefix, huge cells are proved by aligned blocks,
and a quote-free long line is judged by candidate alone.

Verdicts are unchanged (differentially checked against
the pre-fix module during development: 523 PDF, 124
OOXML and 1,334 CSV cases, 0 diffs). Timing bounds are
generous for the shared VM; they pin the order of
magnitude against the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit28_data_task599 -v
"""

from __future__ import annotations

import io
import itertools
import os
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
OA_DEAD = (b"900001 0 obj<</OpenAction 900002 0 R>>endobj\n"
           b"900002 0 obj<</S/GoTo>>endobj\n")
URI_OBJ = (b"900003 0 obj<</S/URI/URI(https://"
           b"example.invalid/)>>endobj\n")


def make_zip(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def docx_body(body):
    xml = ('<?xml version="1.0"?><w:document><w:body>' + body
           + "</w:body></w:document>")
    return make_zip([("[Content_Types].xml", CT),
                     ("word/document.xml", xml)])


def pdf_next(count=20000, prefix=b"", suffix=b"", sep=b"",
             body=None):
    if body is None:
        body = lambda i: b"<</Next %d 0 R>>" % (i + 1)
    return (b"%PDF-1.7\n" + prefix + b"".join(
        b"%d 0 obj%s%s endobj\n" % (i, sep, body(i))
        for i in range(count)) + suffix + b"%%EOF")


def svg(inner):
    return ('<svg xmlns="http://www.w3.org/2000/svg">'
            + inner + "</svg>")


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000,
            max_owner_extracts=1000)

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name,
                                 io.BytesIO(data))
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
        _rec, names = self.jail.extract_zip("owner1",
                                            record.id)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, bound,
                        f"extract took {elapsed:.3f}s")
        return names

    def assertZip4Fast(self, name, inner, bound=5.0):
        record = self.assertStoredUnder(
            "a.zip",
            make_zip([(f"f{i}.{name}", inner)
                      for i in range(4)]),
            bound)
        self.assertExtractUnder(record, bound)


class TestM1PdfNonSimpleFast(JailCase):
    def test_next_shapes_zip_store_and_extract(self):
        shapes = [
            pdf_next(sep=b"%" + b"x" * 100 + b"\n"),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/A<</B<</C 1>>>>>>"
                     % (i + 1)),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/T (x%d)>>" % (i + 1, i)),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/A#42 1>>" % (i + 1)),
            b"%PDF-1.7\n" + b"".join(
                b"%d 0 obj<</Next %d 0 R>>endobj\n"
                % (10000000000 + i, 10000000001 + i)
                for i in range(20000)) + b"%%EOF",
        ]
        for pdf in shapes:
            self.assertZip4Fast("pdf", pdf)

    def test_deferred_budget_shapes_fast(self):
        all_to_one = pdf_next(
            prefix=b"900001 0 obj<</OpenAction 5 0 R>>"
                   b"endobj\n",
            suffix=URI_OBJ,
            body=lambda i: b"<</Next 5 0 R>>")
        self.assertZip4Fast("pdf", all_to_one)
        chain = pdf_next(
            prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                   b"endobj\n",
            suffix=URI_OBJ)
        self.assertZip4Fast("pdf", chain)

    def test_dead_openaction_widened_bodies_fast(self):
        for body in (
                lambda i: b"<</Next %d 0 R/T (x%d)>>"
                          % (i + 1, i),
                lambda i: b"<</Next %d 0 R/A#42 1>>"
                          % (i + 1),
                lambda i: b"<</Next %d 0 R/A<</B<</C 1>>>>>>"
                          % (i + 1)):
            pdf = pdf_next(prefix=OA_DEAD, suffix=URI_OBJ,
                           body=body)
            self.assertZip4Fast("pdf", pdf)

    def test_reachable_uri_variants_still_refused(self):
        # OpenAction reaches a URI action through each
        # widened spelling; escaped /Next and escaped URI
        # names judge exactly as before.
        variants = [
            (b"", lambda i: b"<</Next %d 0 R>>" % (i + 1)),
            (b"%" + b"x" * 100 + b"\n",
             lambda i: b"<</Next %d 0 R>>" % (i + 1)),
            (b"", lambda i:
             b"<</Next %d 0 R/A<</B<</C 1>>>>>>" % (i + 1)),
            (b"", lambda i:
             b"<</Next %d 0 R/T (x%d)>>" % (i + 1, i)),
            (b"", lambda i:
             b"<</Next %d 0 R/A#42 1>>" % (i + 1)),
            (b"", lambda i: b"<</N#65xt %d 0 R>>" % (i + 1)),
        ]
        for sep, body in variants:
            pdf = pdf_next(
                count=100, sep=sep, body=body,
                prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                       b"endobj\n",
                suffix=b"100 0 obj<</S/URI/URI(https://"
                       b"example.invalid/)>>endobj\n")
            self.assertRefused("a.pdf", pdf)
        escaped_uri = pdf_next(
            count=100,
            body=lambda i: b"<</Next %d 0 R/A#42 1>>"
                           % (i + 1),
            prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                   b"endobj\n",
            suffix=b"100 0 obj<</S/#55#52#49/URI(https://"
                   b"example.invalid/)>>endobj\n")
        self.assertRefused("a.pdf", escaped_uri)

    def test_benign_variants_still_stored(self):
        # Dead OpenAction beside an unreachable URI, a fake
        # header inside a title string, and an oversized
        # gap that no OpenAction reaches all stay stored.
        self.assertStored(
            "a.pdf",
            pdf_next(count=100, prefix=OA_DEAD,
                     suffix=URI_OBJ,
                     body=lambda i:
                     b"<</Next %d 0 R/T (x%d)>>"
                     % (i + 1, i)))
        self.assertStored(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</T (5 0 obj<</S/URI>> "
            b"endobj)>>endobj\n%%EOF")
        self.assertStored(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj" + b" " * 5000
            + b"<</S/URI>>endobj\n%%EOF")


class TestM2OoxmlBulkGrammarFast(JailCase):
    def test_tag_shapes_zip_store_and_extract(self):
        shapes = [
            svg("".join(
                f'<rect x="{i}" title="it\'s {i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" café="{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" title="a<b{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<animate attributeName="x" from="{i}" '
                f'to="{i + 1}" dur="1s"/>'
                for i in range(20000))),
            svg("".join(
                f'<image href="#a{i}" width="1"/>'
                for i in range(20000))),
            svg("".join(
                f'<use href="#a{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x={i} y={i}/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" hidden/>'
                for i in range(20000))),
        ]
        for body in shapes:
            self.assertZip4Fast("docx", docx_body(body),
                                bound=4.0)

    def test_hostile_variants_still_refused(self):
        hostile = [
            # Handler hiding after dense apostrophe rects.
            svg("".join(
                f'<rect x="{i}" title="it\'s {i}"/>'
                for i in range(100))
                + '<rect onload="evil"/>'),
            # The walk's attribute regex re-reads this
            # value as a handler attribute.
            svg('<rect title="x\' onload=\'evil"/>' * 100),
            svg("<rect title='x\" onload=\"evil'/>" * 100),
            svg('<animate attributeName="href" '
                'values="javascript:evil"/>' * 100),
            svg('<animate attributeName="href" '
                'values="&#106;avascript:evil"/>' * 100),
            svg('<image href="https://example.invalid/x"/>'
                * 100),
            svg('<image href="javascript:evil"/>' * 100),
            svg('<use href="https://example.invalid/x"/>'
                * 100),
            svg('<foreignObject><div>x</div>'
                '</foreignObject>' * 100),
            svg("".join(
                f'<rect x="{i}" title="a<b{i}"/>'
                for i in range(100))
                + '<animate onbegin="evil"/>'),
            svg('<rect onſubmit="evil"/>' * 100),
            svg('<rect src="javascript:evil"/>' * 100),
        ]
        for body in hostile:
            self.assertRefused("a.docx", docx_body(body))

    def test_benign_variants_still_stored(self):
        benign = [
            svg('<rect title="a<animate onload=evil"/>'
                * 100),
            svg('<rect title="a=b it\'s c=d"/>' * 100),
            svg('<image href="#a" width="1"/>' * 100),
            svg('<animate attributeName="x" from="1" '
                'to="2" dur="1s"/>' * 100),
        ]
        for body in benign:
            self.assertStored("a.docx", docx_body(body))


class TestM3CsvManyColumnsFast(JailCase):
    def test_candidate_at_end_fast(self):
        for mib in (1, 2, 4):
            benign = (("a," * (mib * MB // 2)) + "a\n") \
                .encode()
            self.assertStoredUnder("a.csv", benign, 2.0)
            formula = (("a," * (mib * MB // 2)) + "=x\n") \
                .encode()
            self.assertRefusedUnder("a.csv", formula, 2.0)
            signed = (("a," * (mib * MB // 2)) + "-5\n") \
                .encode()
            self.assertStoredUnder("a.csv", signed, 2.0)

    def test_candidate_positions_match_old_regex(self):
        cells = ["a", "=x", "@x", "|x", "-5", "+5", "-x",
                 "+2+2", "-5.5e3", "- 5", " -x", "'=x'",
                 '"=x"', "", " ", "\u00a0=x", "\u00a0-x",
                 "-" + "1" * 70, "a=b", "x-y", "-", "+"]
        lines = []
        for first, second in itertools.product(cells,
                                               repeat=2):
            lines.append(f"{first},{second}\n")
            lines.append(f"{first};{second}\n")
        for cell in cells:
            lines.append("a," * 5000 + cell + "\n")
        for line in lines:
            old = [match.end() - 1 for match in
                   UploadJail._CSV_CANDIDATE_RE
                   .finditer(line)]
            self.assertEqual(
                UploadJail._csv_candidate_positions(line),
                old, line[:80])

    def test_verdicts_kept(self):
        self.assertRefused("a.csv", b"a,a,=x\n")
        self.assertStored("a.csv", b"a,a,-5\n")
        self.assertRefused("a.csv", b"a,a,-x\n")
        self.assertStored("a.csv", b'"a,=b",c\n')
        self.assertRefused(
            "a.csv", ("a," * 5000 + "=x\n").encode())
        self.assertStored(
            "a.csv", ("a," * 5000 + "-5\n").encode())
        # Huge cell still refuses as too large, in order
        # ahead of a formula verdict on the same line.
        verdict, _state = UploadJail._csv_line_check(
            "a" * 200000 + ",=x\n", False)
        self.assertEqual(verdict, "too_large")
        verdict, _state = UploadJail._csv_line_check(
            "a," * 100000 + "b" * 200000 + "\n", False)
        self.assertEqual(verdict, "too_large")


if __name__ == "__main__":
    unittest.main()
