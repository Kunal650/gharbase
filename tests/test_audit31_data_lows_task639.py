"""Task 639 (data slice): Audit31 data Low L1 regression pin.

L1 OOXML duplicate attributes last-wins: the SVG/content
walks built a dict keyed by local name, so a dangerous
first occurrence hid behind a benign second one --
<a href="javascript:..." href="page.html">,
xlink:href/href collisions, <image href="https://..."
href="img.png">, animate values duplicates and duplicate
src all stored, while each reversed order refused. The
walks now judge every attribute occurrence (list, not
dict), so any occurrence a lenient/first-wins consumer
could honour refuses in either order, while benign
duplicates and every non-duplicate document keep their
old verdict (the bulk grammar already judged each
occurrence, so bulk and walk agree; dense shapes pinned
below). The same last-wins pattern in the content walk's
attribute shapes / fields, the marker twin, the
relationships parse and the content-types parse is fixed
the same way; duplicate fldCharType values that disagree
refuse fail-closed (applying both state transitions
could hide an instruction).

Fake data only, offline. Run:
python3 -m unittest tests.test_audit31_data_lows_task639 -v
"""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UnsafeArchiveError, UploadJail  # noqa: E402

JS = "java" + "script:alert(1)"
HTTPS = "https://evil.example/x.png"


def docx(document, extra=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/'
            'package/2006/content-types">'
            '<Default Extension="xml" '
            'ContentType="application/xml"/>'
            '<Default Extension="svg" '
            'ContentType="image/svg+xml"/>'
            '<Default Extension="rels" ContentType="application/'
            'vnd.openxmlformats-package.relationships+xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-'
            'officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>")
        z.writestr("word/document.xml", document)
        for key, value in (extra or {}).items():
            z.writestr(key, value)
    return buf.getvalue()


MAIN = ('<w:document xmlns:w="urn:x"><w:body><w:p><w:r>'
        "<w:t>namaste</w:t></w:r></w:p></w:body></w:document>")


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(str(Path(self.tmp.name) / "jail"))
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.jail.close)


class TestSvgDuplicateAttributes(unittest.TestCase):
    """The five Audit31 L1 shapes, both orders, in the XML
    walk and its binary-marker twin."""

    SHAPES = (
        # a href javascript / local
        '<svg><a href="{js}" href="page.html">x</a></svg>',
        '<svg><a href="page.html" href="{js}">x</a></svg>',
        # xlink:href / href local-name collision
        '<svg><a xlink:href="{js}" href="page.html">x</a></svg>',
        '<svg><a href="page.html" xlink:href="{js}">x</a></svg>',
        # image href https (external) / local
        '<svg><image href="{https}" href="img.png"/></svg>',
        '<svg><image href="img.png" href="{https}"/></svg>',
        '<svg><image xlink:href="{https}" href="img.png"/></svg>',
        '<svg><use href="{https}" href="#a"/></svg>',
        # animate values javascript / benign
        '<svg><animate values="{js}" values="0;1"/></svg>',
        '<svg><animate values="0;1" values="{js}"/></svg>',
        '<svg><animate to="{js}" to="1"/></svg>',
        '<svg><set values="0;{js}" values="0;1"/></svg>',
        # duplicate src
        '<svg><image src="{js}" src="img.png"/></svg>',
        '<svg><image src="img.png" src="{js}"/></svg>',
        # handler duplicate, benign second
        '<svg><rect onclick="alert(1)" onclick=""/></svg>',
        # spelling variants of the first occurrence
        '<svg><a HREF="{js}" href="page.html">x</a></svg>',
        "<svg><a href='{js}' href=\"page.html\">x</a></svg>",
        '<svg><a href="&#106;avascript:alert(1)" '
        'href="page.html">x</a></svg>',
    )

    def test_every_duplicate_dangerous_value_refuses(self):
        for shape in self.SHAPES:
            xml = shape.format(js=JS, https=HTTPS)
            with self.subTest(xml=xml):
                self.assertTrue(S._ooxml_xml_has_active(xml))
                self.assertTrue(
                    S._ooxml_marker_text_has_active(xml))

    def test_ordinary_single_attribute_controls(self):
        # Refuse controls: single dangerous attribute.
        for xml in (
                f'<svg><a href="{JS}">x</a></svg>',
                f'<svg><image href="{HTTPS}"/></svg>',
                f'<svg><animate values="{JS}"/></svg>',
                f'<svg><image src="{JS}"/></svg>'):
            with self.subTest(xml=xml):
                self.assertTrue(S._ooxml_xml_has_active(xml))
        # Store controls: single benign attribute, and
        # benign duplicates (bulk grammar stores these too,
        # so the walk must not over-refuse them).
        for xml in (
                '<svg><a href="https://example.com/">x</a></svg>',
                '<svg><a href="page.html">x</a></svg>',
                '<svg><image href="img.png"/></svg>',
                '<svg><animate values="0;1"/></svg>',
                '<svg><a href="page.html" '
                'href="other.html">x</a></svg>',
                '<svg><rect x="1" x="2"/></svg>',
                '<svg><image href="img.png" '
                'xlink:href="img2.png"/></svg>'):
            with self.subTest(xml=xml):
                self.assertFalse(S._ooxml_xml_has_active(xml))
                self.assertFalse(
                    S._ooxml_marker_text_has_active(xml))


class TestContentDuplicateAttributes(unittest.TestCase):
    """Attribute-shape / field duplicates in the content
    walk (and marker twin), dangerous occurrence first."""

    SHAPES = (
        f'<w:hyperlink w:location="{JS}" location="page.html"/>',
        f'<w:hyperlink location="page.html" w:location="{JS}"/>',
        f'<v:shape href="{JS}" href="page.html"/>',
        '<w:frame w:src="other.xml" src=""/>',
        '<w:frame src="" w:src="other.xml"/>',
        '<dataRef ref="[Book.xlsx]Sheet1!A1" ref="Sheet1!A1"/>',
        '<dataRef ref="Sheet1!A1" ref="[Book.xlsx]Sheet1!A1"/>',
        '<webPublishItem destinationFile="x.html" '
        'destinationFile=""/>',
        '<w:updateFields w:val="true" val="false"/>',
        '<w:updateFields w:val="false" val="true"/>',
        '<w:fldSimple w:instr="DDEAUTO x" instr="PAGE"/>',
        '<w:fldSimple instr="PAGE" w:instr="DDEAUTO x"/>',
        # Ambiguous field state: disagreeing duplicates.
        '<w:fldChar w:fldCharType="begin" '
        'fldCharType="separate"/>'
        '<w:instrText>DDEAUTO x</w:instrText>'
        '<w:fldChar w:fldCharType="end"/>',
    )

    def test_content_duplicates_refuse(self):
        for xml in self.SHAPES:
            with self.subTest(xml=xml):
                self.assertTrue(S._ooxml_xml_has_active(xml))
                self.assertTrue(
                    S._ooxml_marker_text_has_active(xml))

    def test_content_controls_store(self):
        for xml in (
                '<w:hyperlink w:location="https://example.com/"/>',
                '<w:hyperlink location="page.html" '
                'w:location="other.html"/>',
                '<dataRef ref="Sheet1!A1"/>',
                '<w:updateFields w:val="false" val="0"/>',
                '<w:fldSimple w:instr="PAGE"/>',
                # Same-value fldCharType duplicate: one state.
                '<w:fldChar w:fldCharType="begin" '
                'fldCharType="begin"/>'
                '<w:instrText>PAGE</w:instrText>'
                '<w:fldChar w:fldCharType="end"/>'):
            with self.subTest(xml=xml):
                self.assertFalse(S._ooxml_xml_has_active(xml))
                self.assertFalse(
                    S._ooxml_marker_text_has_active(xml))


class TestRelsAndContentTypesDuplicates(unittest.TestCase):
    """Same last-wins pattern in the relationships and
    content-types parses."""

    def test_relationship_target_duplicate_refuses(self):
        for target in (f'Target="{JS}" Target="page.html"',
                       f'Target="page.html" Target="{JS}"'):
            rels = ('<Relationship Type="http://x/hyperlink" '
                    + target + ' TargetMode="External"/>')
            with self.subTest(rels=rels):
                self.assertTrue(S._ooxml_text_rels_refuse(rels))
                self.assertTrue(
                    S._ooxml_marker_text_has_active(rels))

    def test_relationship_controls(self):
        benign = ('<Relationship Type="http://x/hyperlink" '
                  'Target="https://example.com/" '
                  'TargetMode="External"/>')
        self.assertFalse(S._ooxml_text_rels_refuse(benign))
        self.assertFalse(S._ooxml_marker_text_has_active(benign))
        # Non-duplicate parse is exactly the old tuple.
        self.assertEqual(
            S._ooxml_parse_rels(benign),
            [("http://x/hyperlink", "https://example.com/",
              "External")])

    def test_content_type_duplicate_declares_both(self):
        parsed = S._ooxml_parse_content_types(
            '<Types><Override PartName="/word/vba.bin" '
            'ContentType="application/vnd.ms-office.vbaProject" '
            'ContentType="application/xml"/></Types>')
        self.assertIn("application/vnd.ms-office.vbaProject",
                      parsed[1]["word/vba.bin"])
        self.assertIn("application/xml",
                      parsed[1]["word/vba.bin"])


class TestBulkPathsDoNotBypass(unittest.TestCase):
    """Dense documents take the bulk/fast paths; a
    duplicate-attribute dangerous tag among dense benign
    shapes must still refuse, and dense benign duplicates
    must still store (bulk judges every occurrence)."""

    RECTS = '<rect x="1" y="2" width="3" height="4"/>' * 100

    def test_dense_svg_duplicate_refuses(self):
        for tail in (
                f'<a href="{JS}" href="page.html">x</a>',
                f'<image href="{HTTPS}" href="img.png"/>',
                f'<animate values="{JS}" values="0;1"/>'):
            with self.subTest(tail=tail):
                self.assertTrue(S._ooxml_xml_has_active(
                    "<svg>" + self.RECTS + tail + "</svg>"))

    def test_dense_benign_duplicates_store(self):
        self.assertFalse(S._ooxml_xml_has_active(
            "<svg>" + '<a href="page.html" '
            'href="other.html">x</a>' * 100 + "</svg>"))
        self.assertFalse(S._ooxml_xml_has_active(
            "<svg>" + self.RECTS + "</svg>"))

    def test_dense_content_duplicate_refuses(self):
        self.assertTrue(S._ooxml_xml_has_active(
            "<w:doc>" + '<v:rect x="1"/>' * 100
            + f'<w:hyperlink w:location="{JS}" '
            'location="p.html"/></w:doc>'))

    def test_dense_formula_hyperlink_duplicate_refuses(self):
        # Residual-window hyperlink judgement in the dense
        # formula bulk verdict.
        body = ("<x>" + "<f>SUM(A1:A2)</f>" * 2000
                + f'<hyperlink href="{JS}" '
                'href="https://example.com/"/></x>')
        self.assertTrue(S._ooxml_xml_has_active(body))


class TestEndToEnd(JailCase):
    def test_docx_svg_duplicate_and_legit_refused(self):
        # Audit38 data-L4: even the benign .svg part now
        # refuses by segment (stronger behaviour).
        bad_svg = ('<svg xmlns="http://www.w3.org/2000/svg">'
                   f'<a href="{JS}" href="page.html">x</a></svg>')
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "1", "b.docx",
                docx(MAIN, {"word/media/i.svg": bad_svg}))
        legit_svg = ('<svg xmlns="http://www.w3.org/2000/svg" '
                     'viewBox="0 0 10 10">'
                     '<rect width="10" height="10" fill="red"/>'
                     '<a href="https://example.com">'
                     "<text>x</text></a>"
                     '<image href="data:image/png;base64,AAAA"/>'
                     "</svg>")
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "1", "ok.docx",
                docx(MAIN, {"word/media/i.svg": legit_svg}))

    def test_docx_rels_duplicate_refused(self):
        rels = ('<Relationships xmlns="http://schemas.'
                'openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.'
                'openxmlformats.org/officeDocument/2006/'
                'relationships/hyperlink" '
                f'Target="{JS}" Target="page.html" '
                'TargetMode="External"/></Relationships>')
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "1", "bad.docx",
                docx(MAIN, {"word/_rels/document.xml.rels": rels}))


if __name__ == "__main__":
    unittest.main()
