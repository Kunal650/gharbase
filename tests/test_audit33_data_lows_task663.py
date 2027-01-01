#!/usr/bin/env python3
"""Task 663 (data slice): Audit33 data Lows L1-L3.

L1: a data: navigation/link target carrying a
script-bearing document under a MIME type other than
text/html (image/svg+xml, application/xhtml+xml,
text/xhtml, application/xml, text/xml) stored on every
surface its text/html twin refused -- PDF /URI, OOXML
<a href> / hyperlink relationship / HYPERLINK field and
formula, txt/md markdown link. Those targets now refuse
everywhere the text/html rule ran. Image contexts keep
data:image/svg+xml allowed exactly as before (img
src/srcset/poster, style url(), OOXML image/use/feImage
href, markdown image embed); the non-image document
types refuse there too, like text/html always did. A
reference definition refuses fail-closed even for svg:
the definition alone does not say whether a link or an
image use consumes it.
L2: the txt/md autolink spelling <data:...> stored while
the inline-link and reference-definition twins refused;
the autolink branch (literal and entity passes) now
judges the same data: document set.
L3: PDF page geometry digit shapes past the old number
pattern (16+ integer digits, 7+ fraction digits,
leading zeros, trailing-dot reals) never matched the
box/UserUnit patterns and were never judged; every PDF
number spelling now matches and is judged in bounded
form, so no digit run bypasses the cap or reaches
float() unbounded.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit33_data_lows_task663 -v
"""
from __future__ import annotations

import base64
import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

DATA = "da" + "ta:"
SVG = "image/" + "svg+xml"
DOC_MIMES = (
    "text/" + "html", SVG, "application/" + "xhtml+xml",
    "text/" + "xhtml", "application/" + "xml",
    "text/" + "xml")
NON_SVG_MIMES = tuple(m for m in DOC_MIMES if m != SVG)
B64 = base64.b64encode(b"fake-document-body").decode()
HTTPS = "https://example.invalid/x"


def payload(mime, form="base64"):
    if form == "base64":
        return DATA + mime + ";base64," + B64
    if form == "pct":
        return DATA + mime + ",%3Cfake%3E"
    return DATA + mime + ",fake"


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/'
      'package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')


def docx(body):
    return zip_of([
        ("[Content_Types].xml", CT),
        ("word/document.xml",
         '<?xml version="1.0"?>'
         "<w:document><w:body>" + body
         + "</w:body></w:document>")])


def docx_rels(target):
    rels = (
        '<?xml version="1.0"?>'
        '<Relationships xmlns="http://schemas.'
        'openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.'
        'openxmlformats.org/officeDocument/2006/'
        'relationships/hyperlink" Target="' + target
        + '" TargetMode="External"/></Relationships>')
    return zip_of([
        ("[Content_Types].xml", CT),
        ("word/document.xml",
         '<?xml version="1.0"?>'
         "<w:document><w:body/></w:document>"),
        ("word/_rels/document.xml.rels", rels)])


def xlsx_formula(formula):
    return zip_of([
        ("[Content_Types].xml", "<Types/>"),
        ("_rels/.rels", "<Relationships/>"),
        ("xl/workbook.xml", "<workbook><sheets/></workbook>"),
        ("xl/worksheets/sheet1.xml",
         "<worksheet><sheetData><row><c><f>" + formula
         + "</f></c></row></sheetData></worksheet>")])


def pdf_uri(value: bytes) -> bytes:
    return (b"%PDF-1.7\n1 0 obj<</Type/Annot/S/URI/URI "
            + value + b">>endobj\n%%EOF")


def pdf_box(box: str, extra: str = "") -> bytes:
    return ("%PDF-1.7\n1 0 obj<</Type/Page/MediaBox" + box
            + extra + ">>endobj\n%%EOF").encode()


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=10 ** 9, max_owner_files=100000)
        self.count = 0

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def _owner(self):
        self.count += 1
        return "owner%d" % self.count

    def assertStored(self, name, data):
        if isinstance(data, str):
            data = data.encode()
        record = self.jail.store(
            self._owner(), name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        if isinstance(data, str):
            data = data.encode()
        with self.assertRaises(ValidationError):
            self.jail.store(
                self._owner(), name, io.BytesIO(data))


class TestL1SchemeJudge(unittest.TestCase):
    def test_navigation_targets_refuse_every_doc_mime(self):
        for mime in DOC_MIMES:
            for value in (payload(mime), payload(mime, "pct"),
                          payload(mime.upper()),
                          "  " + payload(mime),
                          DATA + "\t" + mime + ",x",
                          DATA + " " + mime + ",x"):
                with self.subTest(value=value[:48]):
                    self.assertTrue(S._active_url_scheme(value))

    def test_image_context_keeps_svg_only(self):
        self.assertFalse(S._active_url_scheme(
            payload(SVG), image_context=True))
        self.assertFalse(S._active_url_scheme(
            payload(SVG.upper()), image_context=True))
        for mime in NON_SVG_MIMES:
            with self.subTest(mime=mime):
                self.assertTrue(S._active_url_scheme(
                    payload(mime), image_context=True))

    def test_ordinary_targets_stay_allowed(self):
        for value in (HTTPS, "mailto:a@example.invalid",
                      "/relative", "#frag",
                      DATA + "image/png;base64,AAAA",
                      DATA + "text/plain,hello",
                      DATA + ";base64,AAAA", ""):
            with self.subTest(value=value):
                self.assertFalse(S._active_url_scheme(value))
                self.assertFalse(S._active_url_scheme(
                    value, image_context=True))


class TestL1L2TextSurfaces(JailCase):
    def test_markdown_link_and_autolink_refuse(self):
        for mime in DOC_MIMES:
            for form in ("base64", "pct", "plain"):
                target = payload(mime, form)
                for text in ("[x](" + target + ")",
                             "<" + target + ">",
                             "[x][r]\n\n[r]: " + target):
                    for name in ("a.txt", "a.md"):
                        with self.subTest(
                                mime=mime, form=form,
                                text=text[:24], name=name):
                            self.assertRefused(name, text)

    def test_markdown_uppercase_and_tab_spellings(self):
        for text in ("[x](" + payload(SVG.upper()) + ")",
                     "<" + payload(SVG.upper()) + ">",
                     "[x](" + DATA + "image/svg+\txml,x)",
                     "[x](\t" + payload(SVG) + ")"):
            with self.subTest(text=text[:40]):
                self.assertRefused("a.md", text)

    def test_markdown_image_embed_keeps_svg(self):
        for text in ("![alt](" + payload(SVG) + ")",
                     "![alt](" + payload(SVG.upper()) + ")",
                     "![a [nested] b](" + payload(SVG) + ")",
                     "![alt](&#100;ata:" + SVG + ",x)",
                     "&#33;[alt](" + payload(SVG) + ")",
                     "![alt](" + DATA + "image/png;base64,AAAA)"):
            with self.subTest(text=text[:48]):
                self.assertStored("a.md", text)

    def test_markdown_image_embed_refuses_non_svg_docs(self):
        for mime in NON_SVG_MIMES:
            with self.subTest(mime=mime):
                self.assertRefused(
                    "a.md", "![alt](" + payload(mime) + ")")

    def test_escaped_bang_is_a_link_not_an_image(self):
        self.assertRefused(
            "a.md", "\\![alt](" + payload(SVG) + ")")

    def test_entity_spelled_link_and_autolink_refuse(self):
        for text in ("[x](&#100;ata:" + SVG + ",x)",
                     "[x](" + DATA + "image/svg&#43;xml,x)",
                     "[x](" + DATA + "image&#47;svg+xml,x)",
                     "<&#100;ata:text/html,x>",
                     "<" + DATA[:-1] + "&#58;text/html,x>",
                     "<" + DATA + "text&#47;html,x>",
                     "<" + DATA + "image/svg&#43;xml,x>",
                     "[r]: &#100;ata:" + SVG + ",x"):
            with self.subTest(text=text[:48]):
                self.assertRefused("a.md", text)

    def test_entity_pass_agrees_with_decoded_oracle(self):
        corpus = [
            "<" + DATA + "text/html,x>",
            "<&#100;ata:" + SVG + ",x>",
            "[x](" + payload(SVG) + ")",
            "![x](" + payload(SVG) + ")",
            "![x](&#100;ata:" + SVG + ",x)",
            "&#33;[x](" + payload(SVG) + ")",
            "[x](&#100;ata:application/xhtml+xml,x)",
            "[ref]: " + payload(SVG),
            "<https://example.invalid>",
            "plain text",
        ]
        for text in corpus:
            window = text.lower()
            oracle = S._md_link_has_active(
                S._html_decode_for_scan(window))
            with self.subTest(text=text[:48]):
                self.assertEqual(
                    S._entity_md_link_has_active(window), oracle)

    def test_html_navigation_attrs_refuse(self):
        for mime in DOC_MIMES:
            target = payload(mime)
            for text in ('<a href="' + target + '">x</a>',
                         '<area href="' + target + '">',
                         '<button formaction="' + target
                         + '">x</button>',
                         '<blockquote cite="' + target
                         + '">x</blockquote>'):
                with self.subTest(mime=mime, text=text[:32]):
                    self.assertRefused("a.txt", text)

    def test_html_image_attrs_keep_svg_refuse_other_docs(self):
        svg = payload(SVG)
        for text in ('<img src="' + svg + '">',
                     '<img srcset="a.png 1x, ' + svg + ' 2x">',
                     '<video poster="' + svg + '"></video>',
                     '<input type="image" src="' + svg + '">',
                     '<div style="background:url(' + svg
                     + ')">x</div>'):
            with self.subTest(text=text[:48]):
                self.assertStored("a.txt", text)
        for mime in NON_SVG_MIMES:
            target = payload(mime)
            for text in ('<img src="' + target + '">',
                         '<img srcset="' + target + ' 1x">',
                         '<div style="background:url(' + target
                         + ')">x</div>'):
                with self.subTest(mime=mime, text=text[:32]):
                    self.assertRefused("a.txt", text)

    def test_html_entity_tab_space_spellings(self):
        for text in ('<a href="&#100;ata:' + SVG + ',x">x</a>',
                     '<a href="' + DATA
                     + 'image/svg&#43;xml,x">x</a>',
                     '<a href="' + DATA + ' ' + SVG + ',x">x</a>',
                     '<a href="' + DATA
                     + 'image/svg + xml,x">x</a>',
                     '<p title="href=' + payload(SVG)
                     + '">x</p>'):
            with self.subTest(text=text[:56]):
                self.assertRefused("a.txt", text)
        self.assertStored(
            "a.txt", '<img src="&#100;ata:' + SVG + ',x">')
        self.assertStored(
            "a.txt", '<p title="' + payload(SVG) + '">x</p>')

    def test_dense_image_svg_tags_store(self):
        text = ('<img src="' + payload(SVG) + '">') * 300
        self.assertStored("a.txt", text)


class TestL1PdfUri(JailCase):
    def test_literal_uri_refuses_every_doc_mime(self):
        for mime in DOC_MIMES:
            for form in ("base64", "pct"):
                with self.subTest(mime=mime, form=form):
                    self.assertRefused(
                        "a.pdf",
                        pdf_uri(("(" + payload(mime, form)
                                 + ")").encode()))

    def test_hex_uppercase_and_split_spellings_refuse(self):
        target = payload(SVG)
        hexed = "<" + target.encode().hex() + ">"
        upper = "<" + payload(SVG.upper()).encode().hex() + ">"
        # A control split past the old 20-char decision
        # span: the longest target is 28 chars.
        split = ("(" + DATA
                 + "application/xhtml+\txml,x)")
        split_hex = "<" + (
            DATA + "application/xhtml+\txml,x"
        ).encode().hex() + ">"
        for value in (hexed, upper, split, split_hex):
            with self.subTest(value=value[:48]):
                self.assertRefused(
                    "a.pdf", pdf_uri(value.encode()))

    def test_indirect_string_object_refuses(self):
        data = (b"%PDF-1.7\n1 0 obj<</Type/Annot/S/URI/URI "
                b"2 0 R>>endobj\n2 0 obj("
                + payload(SVG).encode()
                + b")endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_ordinary_uri_targets_store(self):
        for target in (HTTPS, DATA + "image/png;base64,AAAA",
                       "mailto:a@example.invalid"):
            with self.subTest(target=target[:40]):
                self.assertStored(
                    "a.pdf",
                    pdf_uri(("(" + target + ")").encode()))


class TestL1Ooxml(JailCase):
    def test_link_href_refuses_every_doc_mime(self):
        for mime in DOC_MIMES:
            body = ('<svg><a href="' + payload(mime)
                    + '"><rect/></a></svg>')
            with self.subTest(mime=mime):
                self.assertRefused("a.docx", docx(body))

    def test_image_like_href_keeps_svg(self):
        for local in ("image", "use", "feImage", "img",
                      "input", "video", "audio", "source",
                      "track"):
            attr = "src" if local in (
                "img", "input", "video", "audio", "source",
                "track") else "href"
            body = ('<svg><' + local + " " + attr + '="'
                    + payload(SVG) + '"/></svg>')
            with self.subTest(local=local):
                self.assertStored("a.docx", docx(body))

    def test_image_like_href_refuses_other_docs(self):
        for mime in NON_SVG_MIMES:
            body = ('<svg><image href="' + payload(mime)
                    + '"/></svg>')
            with self.subTest(mime=mime):
                self.assertRefused("a.docx", docx(body))

    def test_click_and_location_targets_refuse_svg(self):
        for body in (
                '<svg><shape href="' + payload(SVG)
                + '"/></svg>',
                '<svg><hyperlink location="' + payload(SVG)
                + '"/></svg>',
                '<svg><image location="' + payload(SVG)
                + '"/></svg>',
                '<svg><animate values="' + payload(SVG)
                + '"/></svg>',
                '<svg><a href=' + payload(SVG)
                + '><rect/></a></svg>'):
            with self.subTest(body=body[:56]):
                self.assertRefused("a.docx", docx(body))

    def test_entity_and_space_spellings(self):
        for body in (
                '<svg><a href="&#100;ata:' + SVG
                + ',x"><rect/></a></svg>',
                '<svg><a href="' + DATA
                + 'image/svg&#43;xml,x"><rect/></a></svg>',
                '<svg><a href="' + DATA + " " + SVG
                + ',x"><rect/></a></svg>'):
            with self.subTest(body=body[:56]):
                self.assertRefused("a.docx", docx(body))
        self.assertStored(
            "a.docx",
            docx('<svg><image href="&#100;ata:' + SVG
                 + ',x"/></svg>'))

    def test_hyperlink_relationship_refuses(self):
        for mime in DOC_MIMES:
            with self.subTest(mime=mime):
                self.assertRefused(
                    "a.docx", docx_rels(payload(mime)))

    def test_hyperlink_field_and_formula_refuse(self):
        for mime in DOC_MIMES:
            body = ('<w:p><w:fldSimple w:instr=" HYPERLINK '
                    "&quot;" + payload(mime) + "&quot; \">"
                    "<w:r><w:t>x</w:t></w:r>"
                    "</w:fldSimple></w:p>")
            with self.subTest(mime=mime, surface="field"):
                self.assertRefused("a.docx", docx(body))
            formula = ('HYPERLINK("' + payload(mime)
                       + '","x")')
            with self.subTest(mime=mime, surface="formula"):
                self.assertRefused(
                    "a.xlsx", xlsx_formula(formula))

    def test_style_url_context(self):
        self.assertStored(
            "a.docx",
            docx("<svg><style>.x{background:url("
                 + payload(SVG) + ")}</style></svg>"))
        for mime in NON_SVG_MIMES:
            with self.subTest(mime=mime):
                self.assertRefused(
                    "a.docx",
                    docx("<svg><style>.x{background:url("
                         + payload(mime)
                         + ")}</style></svg>"))

    def test_dense_image_svg_bulk_stores_link_refuses(self):
        image = ('<svg>' + ('<image href="' + payload(SVG)
                            + '"/>') * 300 + "</svg>")
        self.assertStored("a.docx", docx(image))
        link = ('<svg>' + ('<a href="' + payload(SVG)
                           + '"><rect/></a>') * 300 + "</svg>")
        self.assertRefused("a.docx", docx(link))

    def test_zip_inner_surfaces_refuse(self):
        self.assertRefused(
            "a.zip",
            zip_of([("inner.md",
                     "[x](" + payload(SVG) + ")")]))
        self.assertRefused(
            "a.zip",
            zip_of([("inner.docx", docx(
                '<svg><a href="' + payload(SVG)
                + '"><rect/></a></svg>'))]))
        self.assertRefused(
            "a.zip",
            zip_of([("inner.pdf", pdf_uri(
                ("(" + payload(SVG) + ")").encode()))]))


class TestL3PdfGeometry(JailCase):
    def test_box_digit_shapes_refuse(self):
        huge = "9" * 16
        boxes = [
            "[0 0 %s %s]" % (huge, huge),
            "[0 0 %s %s]" % ("9" * 20, "9" * 20),
            "[0 0 %s 612]" % ("9" * 100),
            "[0 0 99999999.9999999 99999999.9999999]",
            "[0 0 000000000000000099999999 612]",
            "[0 0 +9999999999999999 612]",
            "[0 0 99999999. 612]",
            "[-9999999999999999 0 9999999999999999 612]",
            "[1000000000000000 0 2000000000000000 612]",
            "[0 0 612 9999999999999999]",
        ]
        for box in boxes:
            with self.subTest(box=box[:48]):
                self.assertRefused("a.pdf", pdf_box(box))

    def test_every_box_name_judged(self):
        for name in ("MediaBox", "CropBox", "TrimBox",
                     "BleedBox", "ArtBox"):
            data = ("%PDF-1.7\n1 0 obj<</Type/Page/" + name
                    + "[0 0 9999999999999999 612]>>"
                    "endobj\n%%EOF").encode()
            with self.subTest(name=name):
                self.assertRefused("a.pdf", data)

    def test_escaped_box_and_user_unit_names_refuse(self):
        self.assertRefused(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</Type/Page/Media#42ox"
            b"[0 0 9999999999999999 612]>>endobj\n%%EOF")
        self.assertRefused(
            "a.pdf",
            pdf_box("[0 0 612 792]",
                    "/User#55nit 0000000000000099999"))

    def test_user_unit_digit_shapes_refuse(self):
        for unit in ("0000000000000099999", "9" * 16,
                     "99999.9999999", "101", "-5", "0",
                     "99999999."):
            with self.subTest(unit=unit):
                self.assertRefused(
                    "a.pdf",
                    pdf_box("[0 0 612 792]",
                            "/UserUnit " + unit))

    def test_ordinary_geometry_stores(self):
        for box, extra in (
                ("[0 0 612 792]", ""),
                ("[0 0 000612 000792]", ""),
                ("[0 0 612.5 792.25]", ""),
                ("[0 0 612. 792.]", ""),
                ("[.5 .5 612 792]", ""),
                # Equal huge coordinates: the declared
                # page size is small, as a renderer
                # parsing doubles would compute it.
                ("[9999999999999999 0 "
                 "9999999999999999 612]", ""),
                ("[0 0 100 100]", "/UserUnit 000100"),
                ("[0 0 612 792]", "/UserUnit 1.5"),
                ("[0 0 612 792]", "/UserUnit .0000001")):
            with self.subTest(box=box, extra=extra):
                self.assertStored(
                    "a.pdf", pdf_box(box, extra))

    def test_number_value_is_bounded(self):
        for raw in (b"9" * 5000, b"0." + b"9" * 5000,
                    b"0" * 5000 + b"612", b"-" + b"9" * 500,
                    b"612.", b".5", b"+.5"):
            value = S._pdf_number_value(raw)
            self.assertTrue(value == value)  # not NaN
            self.assertLessEqual(abs(value), 1e301)
        self.assertEqual(S._pdf_number_value(b"000612"), 612.0)
        self.assertEqual(S._pdf_number_value(b"612."), 612.0)
        self.assertGreater(
            S._pdf_number_value(b"9" * 100), 20000)

    def test_dense_normal_boxes_store(self):
        page = b"1 0 obj<</Type/Page/MediaBox[0 0 612 792]>>endobj\n"
        self.assertStored(
            "a.pdf", b"%PDF-1.7\n" + page * 2000 + b"%%EOF")


if __name__ == "__main__":
    unittest.main()
