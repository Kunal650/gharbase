"""Task 623: Audit30 data Mediums M1-M2 regression pins.

M1: PDF simple-dict caps re-armed the exact walk one
past each cap (zip4 x 20,000 /Next objects, 0.409 s
control store/extract: 33 sibling nested dicts
45.010/35.919 s, 33 strings 29.997/20.543 s, depth-7
nesting 6.617 s, paren-5 strings 5.007 s, 129-digit
object numbers 10.875 s). The proof is span-bounded
now: grammar atom counts are unbounded, numbers widen
to the int() conversion limit, and bodies past the
grammar nesting depth take a one-pass segment proof
whose spans are the exact walk's spans (arbitrary
dict/paren nesting, malformed /Next arrays included),
so no cap widening cliff remains.

M2: OOXML ordinary href spellings past the
relative-value charset paid the per-tag walk (zip4
docx x 20,000 tags, 0.575 s rect control: query-amp
href 3.567/3.519 s, ordinary https href 3.379 s,
paren href 3.214 s, brackets/space/unquoted/
colon-in-path/entity-amp shapes ~5.4-9.8 s). The
link grammar is judgement-shaped now: a quoted
href/src/location value is bulk when its decoded
form provably cannot fire the dangerous-scheme or
image/use external judgement (https values only on
locals the external judgement does not apply to,
animate values segment by segment), unquoted/
valueless link attributes are bulk like other
unquoted attributes, a benign inner name='value'
shape after an inner quote is bulk, and attribute
names take empty/trailing colon segments judged by
local name. The handler-smuggling guard
(title="x' onload = 'evil" stays non-bulk and
refuses) holds.

Verdicts are unchanged against the exact walks
(differentially checked against the pre-fix module
during development; the one deliberate alignment is
an animate fragment href carrying a ;-separated
dangerous segment, which the exact walk refuses and
the old fragment grammar bulk-passed at density).
Timing bounds are generous for the shared VM; they
pin the order of magnitude against the pre-fix
seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit30_data_task623 -v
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


def nest(depth, i):
    inner = b"1"
    for _ in range(depth):
        inner = b"<</A " + inner + b">>"
    return b"<</Next %d 0 R/A " % (i + 1) + inner + b">>"


def paren(depth, i):
    inner = b"x%d" % i
    for _ in range(depth):
        inner = b"(a" + inner + b")"
    return b"<</Next %d 0 R/T " % (i + 1) + inner + b">>"


def pdf_next(count=20000, prefix=b"", suffix=b"", body=None,
             num=None):
    if body is None:
        body = lambda i: b"<</Next %d 0 R>>" % (i + 1)
    if num is None:
        num = lambda i: i
    return (b"%PDF-1.7\n" + prefix + b"".join(
        b"%d 0 obj %s endobj\n" % (num(i), body(i))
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

    def assertZip4Fast(self, name, inner, bound=25.0):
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


class TestM1PdfSpanBoundedProofFast(JailCase):
    def test_next_shapes_zip_store_and_extract(self):
        shapes = [
            # 33 sibling nested dicts (32-atom cap + 1)
            # and a wider sibling count.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R" % (i + 1)
                     + b"".join(b"/K%d<</A 1>>" % k
                                for k in range(33))
                     + b">>"),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R" % (i + 1)
                     + b"".join(b"/K%d<</A %d>>"
                                % (k, i if k == 0 else 1)
                                for k in range(34))
                     + b">>"),
            # 33 sibling strings.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R" % (i + 1)
                     + b"".join(b"/K%d(v)" % k
                                for k in range(33))
                     + b">>"),
            # Nesting past the grammar depth.
            pdf_next(body=lambda i: nest(7, i)),
            pdf_next(body=lambda i: nest(20, i)),
            # Paren nesting past the grammar depth.
            pdf_next(body=lambda i: paren(5, i)),
            pdf_next(body=lambda i: paren(20, i)),
            # 129-digit object and reference numbers.
            pdf_next(num=lambda i: 10 ** 128 + i,
                     body=lambda i:
                     b"<</Next %d 0 R>>"
                     % (10 ** 128 + i + 1)),
            # /Next array with a string element (not a
            # plain-reference array).
            pdf_next(body=lambda i:
                     b"<</Next [%d 0 R (x%d)]>>"
                     % (i + 1, i)),
            # Combined siblings + depth + parens.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R" % (i + 1)
                     + b"".join(
                         b"/K%d " % k
                         + (lambda s: [s := b"<</A " + s
                                       + b">>"
                                       for _ in range(7)][-1]
                            )(b"1")
                         for k in range(5))
                     + b"/T "
                     + (lambda s: [s := b"(a" + s + b")"
                                   for _ in range(5)][-1]
                        )(b"x%d" % i)
                     + b">>"),
        ]
        for pdf in shapes:
            self.assertZip4Fast("pdf", pdf)

    def test_dead_openaction_deep_bodies_fast(self):
        # A dead OpenAction beside an unreachable URI
        # forces deferred-batch reachability; deep
        # bodies must answer from the segment index /
        # targeted spans, not the exact walk.
        for body in (
                lambda i: nest(7, i),
                lambda i: paren(5, i),
                lambda i: b"<</Next %d 0 R" % (i + 1)
                          + b"".join(b"/K%d<</A 1>>" % k
                                     for k in range(33))
                          + b">>",
                lambda i: b"<</Next [%d 0 R (x%d)]>>"
                          % (i + 1, i)):
            pdf = pdf_next(prefix=OA_DEAD, suffix=URI_OBJ,
                           body=body)
            self.assertZip4Fast("pdf", pdf)

    def test_reachable_uri_variants_still_refused(self):
        # OpenAction reaches a URI action through each
        # widened spelling, including a /Next array
        # carrying a string element and 129-digit
        # numbers.
        variants = [
            lambda i: nest(7, i),
            lambda i: paren(5, i),
            lambda i: b"<</Next %d 0 R" % (i + 1)
                      + b"".join(b"/K%d<</A 1>>" % k
                                 for k in range(33))
                      + b">>",
            lambda i: b"<</Next [%d 0 R (x%d)]>>"
                      % (i + 1, i),
        ]
        for body in variants:
            pdf = pdf_next(
                count=200, body=body,
                prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                       b"endobj\n",
                suffix=b"200 0 obj<</S/URI/URI(https://"
                       b"example.invalid/)>>endobj\n")
            self.assertRefused("a.pdf", pdf)
        big = 10 ** 128
        pdf = (
            b"%%PDF-1.7\n"
            b"900001 0 obj<</OpenAction %d 0 R>>endobj\n"
            b"%d 0 obj<</Next %d 0 R>>endobj\n"
            b"%d 0 obj<</S/URI/URI(https://"
            b"example.invalid/)>>endobj\n%%%%EOF"
            % (big, big, big + 1, big + 1))
        self.assertRefused("a.pdf", pdf)
        # Dangerous click-only /URI schemes still refuse
        # at paren depth; https at depth still stores.
        self.assertRefused(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI "
                     b"(javascript:alert(((((1)))))>>"))
        self.assertRefused(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI "
                     b"(java\tscript:alert(1))>>"))

    def test_benign_variants_still_stored(self):
        self.assertStored(
            "a.pdf",
            pdf_next(count=200, prefix=OA_DEAD,
                     suffix=URI_OBJ,
                     body=lambda i: nest(9, i)))
        # Fake header inside a deep string, an overlong
        # unreachable dict, and an https URI at paren
        # depth all stay stored.
        self.assertStored(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</T (a(a(a(5 0 obj"
            b"<</S/URI>> endobj))))>>endobj\n%%EOF")
        self.assertStored(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Next %d 0 R/T " % (i + 1)
                     + b"a" * 17000 + b">>"))
        self.assertStored(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI "
                     b"(https://example.invalid/"
                     b"((((((x)))))))>>"))


class TestM2OoxmlLinkGrammarFast(JailCase):
    def test_tag_shapes_zip_store_and_extract(self):
        shapes = [
            svg("".join(
                f'<a href="page{i}.html?a=1&b=2">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="page{i}.html?a=1&amp;b=2">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="https://example.invalid/p{i}">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="page({i}).html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<image href="img[{i}].png" width="1"/>'
                for i in range(20000))),
            svg("".join(
                f'<a href="a$b!c*{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="my page {i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href=page{i}.html>'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="dir{i}/file:name.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" title="it\'s a = '
                f'\'b{i}\'"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" a::b="{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}" a:b:="{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<animate attributeName="href" '
                f'values="a{i};b{i}" '
                f'href="page{i}.html"/>'
                for i in range(20000))),
            svg("".join(
                f'<use href="icons.svg?a=1&b={i}#x"/>'
                for i in range(20000))),
            svg("".join(
                f'<animate dur="0:05" '
                f'values="https://example.invalid/{i};'
                f'https://example.invalid/{i}"/>'
                for i in range(20000))),
        ]
        for body in shapes:
            self.assertZip4Fast("docx", docx_body(body))

    def test_hostile_variants_still_refused(self):
        hostile = [
            # Handler/link smuggled after an inner quote,
            # in every equals spacing.
            svg('<rect title="x\' onload=\'evil"/>' * 100),
            svg('<rect title="x\' onload = \'evil"/>'
                * 100),
            svg('<rect title="x\' onload= \'evil"/>'
                * 100),
            svg("<rect title='x\" onload=\"evil'/>"
                * 100),
            svg('<rect title="x\' href = '
                '\'javascript:evil"/>' * 100),
            # Empty-segment prefixes judge by local name.
            svg('<rect a::onload="evil"/>' * 100),
            svg('<a a::href="javascript:evil">x</a>'
                * 100),
            # Scheme spellings the link grammar must not
            # admit: entity, tab-split, leading space.
            svg('<a href="&#106;avascript:evil">x</a>'
                * 100),
            svg('<a href="java\tscript:evil">x</a>'
                * 100),
            svg('<a href=" javascript:evil">x</a>'
                * 100),
            svg('<a href="javascript:evil">x</a>' * 100),
            # External image/use targets, https included.
            svg('<image href="https://example.invalid/x"/>'
                * 100),
            svg('<use href="https://example.invalid/x#y"/>'
                * 100),
            svg('<image href="//example.invalid/x"/>'
                * 100),
            svg('<a:b:image href="https://example.invalid/x"/>'
                * 100),
            svg('<a:b:foreignObject><div>x</div>'
                '</a:b:foreignObject>' * 100),
            # Animate segments judge per segment.
            svg('<animate href="#x;javascript:evil"/>'
                * 100),
            svg('<animate values="a;javascript:evil"/>'
                * 100),
            svg('<hyperlink location="javascript:evil"/>'
                * 100),
            # One hostile tag after dense benign shapes.
            svg("".join(
                f'<a href="page{i}.html?a=1&b=2">'
                f'<rect x="{i}"/></a>'
                for i in range(100))
                + '<rect onload="evil"/>'),
            svg("".join(
                f'<a href="https://example.invalid/p{i}">'
                f'<rect x="{i}"/></a>'
                for i in range(100))
                + '<image href="https://'
                  'example.invalid/x"/>'),
        ]
        for body in hostile:
            self.assertRefused("a.docx", docx_body(body))

    def test_benign_variants_still_stored(self):
        benign = [
            svg('<rect title="it\'s a = \'b\'"/>' * 100),
            svg('<rect a::b="1" a:b:="2"/>' * 100),
            svg('<a href="page.html?a=1&b=2">x</a>'
                * 100),
            svg('<a href="https://example.invalid/">x</a>'
                * 100),
            svg('<image href="img[1].png" width="1"/>'
                * 100),
            svg('<a href="my page.html">x</a>' * 100),
            svg('<a href=page.html>x</a>' * 100),
            svg('<hyperlink location="page.html?a=1&b=2"/>'
                * 100),
            svg('<animate href="#x;https://example.invalid/"/>'
                * 100),
            svg('<a:b:rect x="1"/>' * 100),
        ]
        for body in benign:
            self.assertStored("a.docx", docx_body(body))


if __name__ == "__main__":
    unittest.main()
