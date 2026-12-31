"""Task 611: Audit29 data Mediums M1-M2 regression pins.

M1: PDF simple-dict proof exclusions re-armed the exact
per-object walk (zip4 x 20,000 /Next objects, 0.386 s
control store: 17 sibling nested dicts 18.511 s store /
27.615 s extract, 33-digit object numbers 12.399 s, a
nested-paren title string 4.858 s, depth-3 nesting
4.187 s, a /Next array with two references 4.500 s).
The bulk grammar now admits 63 body atoms / 32 atoms per
nested dict / six nested dict levels / four literal
string paren levels, 128-digit numbers, and plain
reference /Next arrays of any count captured whole;
the count proof's body-length guard still keeps a
simple dict inside the span cap.

M2: OOXML bulk grammar paid the per-tag walk for
ordinary spellings (zip4 docx x 20,000 tags, 0.517 s
rect control: relative link href 4.369 s, relative
image href 3.704 s, apostrophe plus spaced equals in a
title 3.786 s, two-colon attribute name 3.519 s).
Relative href/src/location values (no colon, no entity,
no leading "//"), spaced equals after an inner quote
where no quote follows, and multi-colon attribute
names judged by local name are now bulk; the
handler-smuggling guard (title="x' onload = 'evil"
stays non-bulk and refuses) holds.

Verdicts are unchanged (differentially checked against
the pre-fix module during development: 1,411 PDF and
144 OOXML cases, 0 diffs). Timing bounds are generous
for the shared VM; they pin the order of magnitude
against the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit29_data_task611 -v
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.storage import UploadJail, ValidationError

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


def pdf_next(count=20000, prefix=b"", suffix=b"", body=None,
             num=None):
    if body is None:
        body = lambda i: b"<</Next %d 0 R>>" % (i + 1)
    if num is None:
        num = lambda i: i
    return (b"%PDF-1.7\n" + prefix + b"".join(
        b"%d 0 obj%s endobj\n" % (num(i), body(i))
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

    def assertZip4Fast(self, name, inner, bound=6.0):
        start = time.perf_counter()
        record = self.assertStored(
            "a.zip",
            make_zip([(f"f{i}.{name}", inner)
                      for i in range(4)]))
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"zip4 {name} store took {elapsed:.3f}s")
        start = time.perf_counter()
        _rec, names = self.jail.extract_zip("owner1",
                                            record.id)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"zip4 {name} extract took {elapsed:.3f}s")
        self.assertEqual(len(names), 4)


class TestM1PdfProofExclusionsFast(JailCase):
    def test_next_shapes_zip_store_and_extract(self):
        shapes = [
            # 17 sibling nested dicts (16-atom cap + 1).
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R" % (i + 1)
                     + b"".join(b"/K%d<</A 1>>" % k
                                for k in range(17))
                     + b">>"),
            # 33-digit object and generation numbers.
            pdf_next(num=lambda i: 10 ** 32 + i,
                     body=lambda i:
                     b"<</Next %d 0 R>>" % (10 ** 32 + i + 1)),
            b"%PDF-1.7\n" + b"".join(
                b"%d %d obj<</Next %d 0 R>>endobj\n"
                % (i, 10 ** 32 + i, i + 1)
                for i in range(20000)) + b"%%EOF",
            # Nested-paren title string.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/T (Report (final) %d)>>"
                     % (i + 1, i)),
            # Depth-3 (and deeper) nesting.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/A<</B<</C<</D 1>>>>>>>>"
                     % (i + 1)),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R"
                     b"/A<</B<</C<</D<</E<</F 1>>>>>>>>>>>>"
                     % (i + 1)),
            # /Next arrays with several references.
            pdf_next(body=lambda i:
                     b"<</Next [%d 0 R %d 0 R]>>"
                     % (i + 1, i + 2)),
            pdf_next(body=lambda i:
                     b"<</Next [%d 0 R %d 0 R %d 0 R "
                     b"%d 0 R %d 0 R]>>"
                     % (i + 1, i + 2, i + 3, i + 4, i + 5)),
        ]
        for pdf in shapes:
            self.assertZip4Fast("pdf", pdf)

    def test_dead_openaction_widened_bodies_fast(self):
        # A dead OpenAction beside an unreachable URI
        # forces deferred-batch reachability; the widened
        # bodies must answer from the bulk index/targeted
        # proof, not the exact walk, and stay stored.
        for body in (
                lambda i: b"<</Next [%d 0 R %d 0 R]>>"
                          % (i + 1, i + 2),
                lambda i: b"<</Next %d 0 R" % (i + 1)
                          + b"".join(b"/K%d<</A 1>>" % k
                                     for k in range(17))
                          + b">>",
                lambda i:
                b"<</Next %d 0 R/T (Report (final) %d)>>"
                % (i + 1, i),
                lambda i:
                b"<</Next %d 0 R/A<</B<</C<</D 1>>>>>>>>"
                % (i + 1)):
            pdf = pdf_next(prefix=OA_DEAD, suffix=URI_OBJ,
                           body=body)
            self.assertZip4Fast("pdf", pdf)

    def test_reachable_uri_variants_still_refused(self):
        # OpenAction reaches a URI action through each
        # widened spelling, including the second reference
        # of a /Next array and a direct OpenAction dict
        # whose /Next array carries the reachable ref.
        variants = [
            lambda i: b"<</Next [%d 0 R %d 0 R]>>"
                      % (i + 1, i + 2),
            lambda i: b"<</Next %d 0 R" % (i + 1)
                      + b"".join(b"/K%d<</A 1>>" % k
                                 for k in range(17))
                      + b">>",
            lambda i:
            b"<</Next %d 0 R/T (Report (final) %d)>>"
            % (i + 1, i),
            lambda i:
            b"<</Next %d 0 R/A<</B<</C<</D 1>>>>>>>>"
            % (i + 1),
        ]
        for body in variants:
            pdf = pdf_next(
                count=100, body=body,
                prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                       b"endobj\n",
                suffix=b"100 0 obj<</S/URI/URI(https://"
                       b"example.invalid/)>>endobj\n")
            self.assertRefused("a.pdf", pdf)
        direct = (
            b"%PDF-1.7\n"
            b"900001 0 obj<</OpenAction"
            b"<</Next [900002 0 R 900003 0 R]>>>>endobj\n"
            b"900002 0 obj<</S/GoTo>>endobj\n"
            + URI_OBJ + b"%%EOF")
        self.assertRefused("a.pdf", direct)
        big = 10 ** 32
        pdf = (
            b"%%PDF-1.7\n"
            b"900001 0 obj<</OpenAction %d 0 R>>endobj\n"
            b"%d 0 obj<</Next %d 0 R>>endobj\n"
            b"%d 0 obj<</S/URI/URI(https://"
            b"example.invalid/)>>endobj\n%%%%EOF"
            % (big, big, big + 1, big + 1))
        self.assertRefused("a.pdf", pdf)

    def test_benign_variants_still_stored(self):
        # Dead OpenAction beside an unreachable URI, a
        # fake header inside a nested-paren title, an
        # empty /Next array, and a /Next array carrying
        # an inline dict (exact walk) all stay stored.
        self.assertStored(
            "a.pdf",
            pdf_next(count=100, prefix=OA_DEAD,
                     suffix=URI_OBJ,
                     body=lambda i:
                     b"<</Next [%d 0 R %d 0 R]>>"
                     % (i + 1, i + 2)))
        self.assertStored(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</T (5 0 obj<</S/URI>> "
            b"endobj (nested))>>endobj\n%%EOF")
        self.assertStored(
            "a.pdf",
            pdf_next(count=100,
                     body=lambda i: b"<</Next []>>"))
        self.assertStored(
            "a.pdf",
            pdf_next(count=100,
                     body=lambda i:
                     b"<</Next [<</S/GoTo>> %d 0 R]>>"
                     % (i + 1)))


class TestM2OoxmlBulkGrammarFast(JailCase):
    def test_tag_shapes_zip_store_and_extract(self):
        shapes = [
            svg("".join(
                f'<a href="page{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<image href="img{i}.png" width="1"/>'
                for i in range(20000))),
            svg("".join(
                f'<use href="icons.svg#a{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" title="it\'s a = b {i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" a:b:c="{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<a href="../dir/page-{i}.html?x=1#s{i}">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
        ]
        for body in shapes:
            self.assertZip4Fast("docx", docx_body(body))

    def test_hostile_variants_still_refused(self):
        hostile = [
            # Handler smuggled after an inner quote, in
            # every equals spacing.
            svg('<rect title="x\' onload=\'evil"/>' * 100),
            svg('<rect title="x\' onload = \'evil"/>'
                * 100),
            svg('<rect title="x\' onload= \'evil"/>'
                * 100),
            svg("<rect title='x\" onload=\"evil'/>"
                * 100),
            svg('<rect title="x\' href='
                '\'javascript:evil"/>' * 100),
            # Multi-colon names judge by local name.
            svg('<rect a:b:onload="evil"/>' * 100),
            svg('<a a:b:href="javascript:evil">x</a>'
                * 100),
            # Relative grammar must not admit schemes,
            # entities or protocol-relative targets.
            svg('<image href="https://example.invalid/x"/>'
                * 100),
            svg('<image href="//example.invalid/x"/>'
                * 100),
            svg('<image href="javascript:evil"/>' * 100),
            svg('<image href="&#104;ttp://'
                'example.invalid/x"/>' * 100),
            svg('<image href="h&#116;tp://'
                'example.invalid/x"/>' * 100),
            svg('<hyperlink location="javascript:evil"/>'
                * 100),
            svg('<a:b:foreignObject><div>x</div>'
                '</a:b:foreignObject>' * 100),
            # One hostile tag after dense benign shapes.
            svg("".join(
                f'<a href="page{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(100))
                + '<rect onload="evil"/>'),
            svg("".join(
                f'<rect x="{i}" title="it\'s a = b {i}"/>'
                for i in range(100))
                + '<image href="https://'
                  'example.invalid/x"/>'),
        ]
        for body in hostile:
            self.assertRefused("a.docx", docx_body(body))

    def test_benign_variants_still_stored(self):
        benign = [
            svg('<rect title="it\'s a = b"/>' * 100),
            svg('<rect a:b:c="1" a:onload:x="2"/>' * 100),
            svg('<a href="page.html"><rect x="1"/></a>'
                * 100),
            svg('<image href="img.png" width="1"/>' * 100),
            svg('<image href="/img.png"/>' * 100),
            svg('<hyperlink location="page.html"/>'
                * 100),
            svg('<a a:b:href="page.html">x</a>' * 100),
        ]
        for body in benign:
            self.assertStored("a.docx", docx_body(body))


if __name__ == "__main__":
    unittest.main()
