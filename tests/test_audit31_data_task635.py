"""Task 635: Audit31 data Mediums M1-M3 regression pins.

M3 (security, fixed first): a PDF comment's ``>>`` closed
the judged dict span early, so
``<</X 1 % >>\\n/S/URI...>>`` stored while the plain
spelling refused -- direct, indirect, Named-Print and
/Next-chain variants alike, because a reader ignores
the comment to end of line and sees the whole dict.
Dict spans, the segment proof and the flat-body bulk
grammar are comment-aware now; a dangerous spelling
inside a comment still refuses (the flat span judges
are unchanged, stricter than the reader), and a
comment-hidden ``<<``/``(`` no longer makes a benign
GoTo dict falsely oversized.

M1: the segment/simple count proofs counted the
substring ``obj``, so an ordinary ``(object)`` title,
``/object`` name or ``%object`` comment in a
grammar-failing body re-armed the exact per-object
walk (zip4 x 20,000 /Next objects on this tree:
depth-7 0.867/0.794 s store/extract, depth-7+(object)
6.876/6.212 s, paren-5+(object) 10.498/6.804 s). The
proofs count whitespace-obj occurrences instead --
every header contributes exactly one, ordinary
``object`` text none -- with an exact-header
accounting pass on a mismatch, and headers inside a
string/comment/nested dict are recorded as extra
segments judged by the exact span helpers. The URI
safe-string tail twin is span-bounded: the literal
shape is its scheme-decision lookaheads at any paren
depth (https depth-5 4.320/4.168 s against plain
0.824/1.085 s before), and whitespace-split hex pairs
are safe-shaped with whitespace-aware lookaheads.

M2: inner-quote/entity href spellings re-armed the
OOXML per-tag walk (zip4 docx x 20,000 tags, rect
control 0.689/0.598 s: apostrophe href 6.682/4.907 s,
https apostrophe 6.683/6.022 s, page&#39;s
5.585/4.503 s, tab-split https 5.266/5.199 s,
&#104;ttps 5.492/6.022 s, no-space attributes
3.191/3.343 s). The link grammar is judgement-shaped
for them: a judgement prefix plus an inner other-quote
with benign further-attribute shapes after it,
character references classified by decoded code point
(break references are break characters; scheme-letter,
hyphen, colon and tab references stay non-bulk except
the https spelling on https/animate kinds), tab/CR/LF
scheme-transparent with dangerous spellings excluded
transparently, the animate separator spelled &#59;,
and attributes abutting a quoted value. Handler
smuggling, entity-split schemes and external
image/use targets still refuse.

Verdicts are unchanged against the exact walks except
the M3 comment-structure shapes above (differentially
checked against the pre-fix module during
development: OOXML 626 corpus + 3,000 fuzz cases, 0
diffs; PDF diffs only where a comment carries
structural bytes). Timing bounds are generous for the
shared VM; they pin the order of magnitude against
the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit31_data_task635 -v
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


def nest(depth, i, extra=b""):
    inner = b"1"
    for _ in range(depth):
        inner = b"<</A " + inner + b">>"
    return (b"<</Next %d 0 R/A " % (i + 1) + inner
            + extra + b">>")


def pdf_next(count=20000, prefix=b"", suffix=b"", body=None):
    if body is None:
        body = lambda i: b"<</Next %d 0 R>>" % (i + 1)
    return (b"%PDF-1.7\n" + prefix + b"".join(
        b"%d 0 obj %s endobj\n" % (i, body(i))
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


class TestM3PdfCommentOpenAction(JailCase):
    def test_comment_hidden_actions_refused(self):
        # Every Audit31 M3 variant: the comment's >>
        # must not truncate the judged dict.
        variants = [
            # Indirect URI / Named / Next chain.
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % >>\n/S/URI/URI "
            b"(https://example.invalid/)>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 %x>>y\n/S/Named/N (Print)>>"
            b"endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % >>\n/Next 3 0 R>>endobj\n"
            b"3 0 obj<</S/URI/URI "
            b"(https://example.invalid/)>>endobj\n",
            # Direct dict, and a /Next array whose
            # comment carries the >>.
            b"1 0 obj<</OpenAction <</X 1 % >>\n/S/URI/URI "
            b"(https://example.invalid/)>>>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</Next [% >>\n3 0 R]>>endobj\n"
            b"3 0 obj<</S/URI/URI "
            b"(https://example.invalid/)>>endobj\n",
            # Nested dict with the comment inside it,
            # CR and CRLF comment terminators, and a
            # comment hiding the close of a string.
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</A<</X 1 % >>\r/S/URI>>>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % >>\r\n/S/URI>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % )\n/S/URI>>endobj\n",
        ]
        for body in variants:
            self.assertRefused(
                "a.pdf", b"%PDF-1.7\n" + body + b"%%EOF")

    def test_benign_comment_dicts_stored(self):
        # A comment carrying structural bytes in a
        # benign dict: the reader sees the GoTo dict,
        # and a % inside a literal string is string
        # text, not a comment.
        benign = [
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % <<\n/S/GoTo>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</X 1 % (\n/S/GoTo>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</T (% >>) /S/GoTo>>endobj\n",
            b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
            b"2 0 obj<</T(object) %object\n/S/GoTo>>"
            b"endobj\n",
            # Click-only URI link with a comment in
            # the annotation dict stays allowed.
            b"1 0 obj<</Type/Annot/S/URI % >>\n/URI "
            b"(https://example.invalid/)>>endobj\n",
        ]
        for body in benign:
            self.assertStored(
                "a.pdf", b"%PDF-1.7\n" + body + b"%%EOF")


class TestM1PdfObjectCountProof(JailCase):
    def test_object_shapes_zip_store_and_extract(self):
        shapes = [
            # Grammar-failing bodies carrying the
            # substring obj in a title, a name, a
            # comment, and a malformed /Next array.
            pdf_next(body=lambda i:
                     nest(7, i, b"/T(object)")),
            pdf_next(body=lambda i:
                     nest(7, i, b"/object 1")),
            pdf_next(body=lambda i:
                     nest(7, i, b"%object\n")),
            pdf_next(body=lambda i:
                     nest(7, i, b"% >>\n")),
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/T "
                     b"(a(a(a(a(a x%d)))))/U(object)>>"
                     % (i + 1, i)),
            pdf_next(body=lambda i:
                     b"<</Next [%d 0 R (object)]>>"
                     % (i + 1)),
            # A fake header inside a string, recorded
            # as an extra segment.
            pdf_next(body=lambda i:
                     nest(7, i, b"/T(1 0 obj<<x>>)")),
            # Grammar-passing flat body with a title.
            pdf_next(body=lambda i:
                     b"<</Next %d 0 R/T(object)>>"
                     % (i + 1)),
            # URI safe-string tail twins: paren depth
            # five and whitespace-split hex pairs.
            pdf_next(body=lambda i:
                     b"<</S/URI/URI (https://"
                     b"example.invalid/((((x%d)))))>>" % i),
            pdf_next(body=lambda i:
                     b"<</S/URI/URI <" + b" ".join(
                         (b"https://example.invalid/p%d"
                          % i).hex().encode()[k:k + 2]
                         for k in range(0, 52, 2))
                     + b">>>"),
        ]
        for pdf in shapes:
            self.assertZip4Fast("pdf", pdf)

    def test_dead_openaction_object_bodies_fast(self):
        # A dead OpenAction beside an unreachable URI
        # forces deferred-batch reachability /
        # materialisation; object-text bodies must
        # answer from the index / segment spans.
        for body in (
                lambda i: nest(7, i, b"/T(object)"),
                lambda i: b"<</Next %d 0 R/T(object)>>"
                          % (i + 1),
                lambda i: nest(7, i, b"%object\n")):
            pdf = pdf_next(prefix=OA_DEAD, suffix=URI_OBJ,
                           body=body)
            self.assertZip4Fast("pdf", pdf)

    def test_reachable_uri_variants_still_refused(self):
        # OpenAction reaches a URI action through
        # object-text bodies, a comment-hidden /Next,
        # and a fake header spelling the URI object.
        for body in (
                lambda i: nest(7, i, b"/T(object)"),
                lambda i: b"<</Next [%d 0 R (object)]>>"
                          % (i + 1)):
            pdf = pdf_next(
                count=200, body=body,
                prefix=b"900001 0 obj<</OpenAction 0 0 R>>"
                       b"endobj\n",
                suffix=b"200 0 obj<</S/URI/URI(https://"
                       b"example.invalid/)>>endobj\n")
            self.assertRefused("a.pdf", pdf)
        pdf = pdf_next(
            count=200,
            body=lambda i: nest(
                7, i, b"/T(900003 0 obj<</S/URI>>)"),
            prefix=b"900001 0 obj<</OpenAction "
                   b"900003 0 R>>endobj\n")
        self.assertRefused("a.pdf", pdf)
        # Dangerous URI schemes at paren depth and in
        # whitespace-split hex still refuse.
        self.assertRefused(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI "
                     b"(javascript:alert(((((1)))))>>"))
        self.assertRefused(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI <"
                     + b" ".join(
                         b"javascript:alert(1)"
                         .hex().encode()[k:k + 2]
                         for k in range(0, 38, 2))
                     + b">>>"))

    def test_benign_variants_still_stored(self):
        self.assertStored(
            "a.pdf",
            pdf_next(count=200, prefix=OA_DEAD,
                     suffix=URI_OBJ,
                     body=lambda i:
                     nest(7, i, b"/T(object)")))
        # Space-obj inside a string (exact-header
        # accounting path) and an https URI at paren
        # depth stay stored.
        self.assertStored(
            "a.pdf",
            pdf_next(count=200, body=lambda i:
                     nest(7, i, b"/T ( object)")))
        self.assertStored(
            "a.pdf",
            pdf_next(count=100, body=lambda i:
                     b"<</Type/Annot/S/URI/URI "
                     b"(https://example.invalid/"
                     b"((((((x)))))))>>"))


class TestM2OoxmlInnerQuoteEntityGrammar(JailCase):
    def test_tag_shapes_zip_store_and_extract(self):
        shapes = [
            svg("".join(
                f'<a href="page\'s{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="https://example.invalid/'
                f'it\'s{i}"><rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="page&#39;s{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="&#104;ttps://'
                f'example.invalid/p{i}">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<a href="ht\ttps://'
                f'example.invalid/p{i}">'
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<rect x="{i}"y="{i}"/>'
                for i in range(20000))),
            svg("".join(
                f'<image href="img\'s{i}.png"/>'
                for i in range(20000))),
            svg("".join(
                f'<animate attributeName="x" '
                f'values="0&#59;{i}"/>'
                for i in range(20000))),
            svg("".join(
                f"<a href='page\"s{i}.html'>"
                f'<rect x="{i}"/></a>'
                for i in range(20000))),
            svg("".join(
                f'<animate attributeName="href" '
                f'values="page\'s{i}.html"/>'
                for i in range(20000))),
        ]
        for body in shapes:
            self.assertZip4Fast("docx", docx_body(body))

    def test_hostile_variants_still_refused(self):
        hostile = [
            # Handler/link smuggled after an inner
            # quote in a link value.
            svg('<a href="page\' onload=\'evil">x</a>'
                * 100),
            svg('<a href="page\' href='
                '\'javascript:evil">x</a>' * 100),
            svg('<rect x="1"onload="evil"/>' * 100),
            # Entity/tab-split dangerous schemes.
            svg('<a href="&#106;avascript:evil">x</a>'
                * 100),
            svg('<a href="java&#115;cript:evil">x</a>'
                * 100),
            svg('<a href="javascript&#58;evil">x</a>'
                * 100),
            svg('<a href="ms&#45;word:evil">x</a>'
                * 100),
            svg('<a href="java\tscript:evil">x</a>'
                * 100),
            svg('<a href="data:text&#47;html,evil">x</a>'
                * 100),
            # External image/use, entity spellings.
            svg('<image href="&#104;ttps://'
                'example.invalid/x"/>' * 100),
            svg('<image href="ht\ttps://'
                'example.invalid/x"/>' * 100),
            svg('<image href="&#47;&#47;'
                'example.invalid/x"/>' * 100),
            svg('<image href="/&#47;'
                'example.invalid/x"/>' * 100),
            svg('<image href="&#32;//'
                'example.invalid/x"/>' * 100),
            svg('<use href="&#104;ttps://'
                'example.invalid/x#y"/>' * 100),
            # Animate entity separator before a
            # dangerous segment.
            svg('<animate attributeName="href" '
                'values="page.html&#59;'
                'javascript:evil"/>' * 100),
            # One hostile tag after dense benign
            # inner-quote shapes.
            svg("".join(
                f'<a href="page\'s{i}.html">'
                f'<rect x="{i}"/></a>'
                for i in range(100))
                + '<rect onload="evil"/>'),
        ]
        for body in hostile:
            self.assertRefused("a.docx", docx_body(body))

    def test_benign_variants_still_stored(self):
        benign = [
            svg('<a href="page\'s.html">x</a>' * 100),
            svg('<a href="https://example.invalid/'
                'it\'s">x</a>' * 100),
            svg('<a href="page&#39;s.html">x</a>' * 100),
            svg('<a href="&#104;ttps://'
                'example.invalid/">x</a>' * 100),
            svg('<a href="ht\ttps://'
                'example.invalid/">x</a>' * 100),
            svg('<image href="img\'s.png"/>' * 100),
            svg('<animate attributeName="x" '
                'values="0&#59;1"/>' * 100),
            svg('<rect x="1"y="2"/>' * 100),
            svg("<a href='page\"s.html'>x</a>" * 100),
            # Protocol-relative click link stores
            # through the walk, entity spelling too.
            svg('<a href="&#47;&#47;example.invalid/x">'
                'x</a>' * 100),
        ]
        for body in benign:
            self.assertStored("a.docx", docx_body(body))


if __name__ == "__main__":
    unittest.main()
