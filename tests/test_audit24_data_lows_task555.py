"""Task 555 (data slice): Audit24 data Lows L1-L5 regression pins.

L1 Slash-separator handler/ping shapes stored: <p //onclick=...>,
   <details/open/ontoggle=...>, <p a=b //onclick=...>,
   <img /src=x /onerror=...> (direct txt/md and zip-inner)
   refuse; a slash inside an unquoted value stays value text.
L2 PDF click-only /URI target scheme unjudged: javascript:,
   vbscript:, data:text/html and file: targets refuse in
   literal, hex-string, escaped-name, escape-spelled,
   UTF-16 and indirect string-object forms; https/mailto/
   data:text/plain click links and unreferenced scheme
   strings stay allowed.
L3 CSV preview blessed NFC-expanding text (U+0344 x6,000)
   that insert refused post-NFC: preview now NFC-normalises
   text cells and judges the normalised length, so preview
   and insert agree at and past the cap.
L4 search_hi plural-stem misses (किताबें/दुकानें/लड़कियों/
   गाड़ियों) and Bengali/Punjabi/fullwidth digit fold misses:
   plural/oblique stems (plus synonym groups of stems) and
   Indic/fullwidth digit folds meet singular/ASCII stored
   text; exact contains is unchanged. Limit: folded shadows
   written before the fold keep the old form until the row
   is rewritten or the shadow rebuilt.
L5 APNG fcTL frame geometry over the IHDR canvas stored
   (40,000x40,000 over 1x1, direct and zip-inner): fcTL
   width/height/x/y are judged against the canvas and the
   global caps in the head walk and the whole-stream walk,
   including a frame past ancillary padding; fitting APNG
   frames and plain PNGs still store.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit24_data_lows_task555 -v
"""

from __future__ import annotations

import binascii
import io
import os
import struct
import sys
import tempfile
import unicodedata
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.csv_import import _CellError, coerce_cell, preview_csv
from gharbase.hindi_search import expand_term, fold_text
from gharbase.storage import UploadJail, ValidationError
from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("1", "admin")
MEMBER = Actor("2", "member")


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(os.path.join(self.td.name, "jail"))

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))


class TestL1SlashSeparatorHandler(JailCase):
    def test_slash_run_handlers_refused(self):
        for text in (
                "<p //onclick=alert(1)>x",
                "<details/open/ontoggle=alert(1)>x",
                "<p a=b //onclick=alert(1)>x",
                "<img /src=x /onerror=alert(1)>",
                "<details//open//ontoggle=alert(1)>x",
                "<p /open/ontoggle=alert(1)>x",
                "<p a='b'/open/ontoggle=alert(1)>x",
                "<p // onclick=alert(1)>x",
                "<a href='x' //ping='https://example.invalid'>x</a>",
                "<p &#47;&#47;onclick=alert(1)>x",
                # Audit20 shapes stay refused.
                '<img src="x"//onerror=alert(1)>',
                "<details open/ontoggle=alert(1)>x"):
            with self.subTest(text=text):
                self.assertTrue(S._text_has_active(text.lower()))
                self.assertRefused("notes.txt", text.encode())

    def test_slash_handler_zip_inner_and_md_refused(self):
        self.assertRefused("notes.md",
                           b"<details/open/ontoggle=alert(1)>x")
        self.assertRefused("a.zip", zip_of(
            [("a.txt", b"<p //onclick=alert(1)>x")]))

    def test_legit_slash_shapes_stored(self):
        for text in (
                # Slash inside an unquoted value is value text,
                # not an attribute separator.
                "<img src=photo/onerror=x>",
                "<a href=/online=1>x</a>",
                "<p a=b/open/ontoggle=x>hi</p>",
                "<p a= /onclick=x>hi</p>",
                '<img src="photo.png" alt="onerror=x caption">',
                '<img src="a.png"/>',
                "<details open><summary>hi</summary></details>",
                '<a href="https://example.invalid/path">x</a>',
                # Valueless handler/ping attributes fire nothing.
                "<p onclick>hi</p>",
                "<a ping>hi</a>",
                "plain notes, onerror and ping= mentioned\n"):
            with self.subTest(text=text):
                self.assertFalse(S._text_has_active(text.lower()))
                self.assertStored("notes.txt", text.encode())


def pdf_with_uri(value: bytes) -> bytes:
    return (b"%PDF-1.4\n1 0 obj<</Type/Annot/Subtype/Link"
            b"/A<</S/URI/URI" + value + b">>>>endobj\n%%EOF")


class TestL2PdfUriScheme(JailCase):
    def test_dangerous_schemes_refused(self):
        for uri in (b"javascript:alert(1)", b"vbscript:msgbox",
                    b"data:text/html,<script>alert(1)</script>",
                    b"file:///etc/passwd", b"JaVaScRiPt:alert(1)",
                    b"  javascript:alert(1)",
                    b"java\tscript:alert(1)"):
            with self.subTest(uri=uri):
                self.assertTrue(S._pdf_window_has_active(
                    pdf_with_uri(b"(" + uri + b")")))
                self.assertRefused(
                    "a.pdf", pdf_with_uri(b"(" + uri + b")"))

    def test_hex_and_escaped_spellings_refused(self):
        hexuri = b"javascript:alert(1)".hex().encode()
        for data in (
                pdf_with_uri(b"<" + hexuri + b">"),
                pdf_with_uri(b"<6a 61 76 61 73 63 72 69 70 74 3a>"),
                b"%PDF-1.4\n1 0 obj<</A<</S/URI/UR#49"
                b"(javascript:x)>>>>endobj\n%%EOF",
                b"%PDF-1.4\n1 0 obj<</A<</S/URI/#55RI"
                b"(file:///x)>>>>endobj\n%%EOF",
                pdf_with_uri(b"(java\\163cript:x)"),
                pdf_with_uri(b"(\\152avascript:x)"),
                pdf_with_uri(
                    b"(\xfe\xff\x00j\x00a\x00v\x00a\x00s\x00c"
                    b"\x00r\x00i\x00p\x00t\x00:)")):
            with self.subTest(data=data[:60]):
                self.assertRefused("a.pdf", data)

    def test_indirect_string_object_refused(self):
        for data in (
                b"%PDF-1.4\n1 0 obj<</A<</S/URI/URI 5 0 R>>>>"
                b"endobj\n5 0 obj (javascript:x) endobj\n%%EOF",
                b"%PDF-1.4\n5 0 obj <"
                + b"file:///etc/passwd".hex().encode()
                + b"> endobj\n1 0 obj<</A<</S/URI/URI 5 0 R>>>>"
                b"endobj\n%%EOF"):
            with self.subTest(data=data[:60]):
                self.assertRefused("a.pdf", data)
        # Zip-inner PDF gets the same scheme judge.
        self.assertRefused("a.zip", zip_of(
            [("a.pdf", pdf_with_uri(b"(javascript:x)"))]))

    def test_safe_click_links_stored(self):
        for uri in (b"https://example.com", b"http://example.com",
                    b"mailto:a@example.com",
                    b"data:text/plain,hello", b"/relative/path",
                    b"#page=2"):
            with self.subTest(uri=uri):
                self.assertFalse(S._pdf_window_has_active(
                    pdf_with_uri(b"(" + uri + b")")))
                self.assertStored(
                    "a.pdf", pdf_with_uri(b"(" + uri + b")"))
        hexuri = b"https://example.com".hex().encode()
        self.assertStored("a.pdf", pdf_with_uri(b"<" + hexuri + b">"))
        # Indirect safe target, and an unreferenced string
        # object spelling a scheme (page text), stay allowed.
        self.assertStored(
            "a.pdf",
            b"%PDF-1.4\n1 0 obj<</A<</S/URI/URI 5 0 R>>>>endobj\n"
            b"5 0 obj (https://example.com) endobj\n%%EOF")
        self.assertStored(
            "a.pdf",
            b"%PDF-1.4\n5 0 obj (javascript:x) endobj\n"
            b"1 0 obj<</Type/Catalog>>endobj\n%%EOF")


TEXT_COLS = [{"name": "c", "type": "text", "writable": True,
              "hidden": False, "required": False, "unique": False,
              "has_default": False}]


class TestL3CsvPreviewNfc(unittest.TestCase):
    def test_nfc_expanding_cell_is_row_error(self):
        for count in (6000, 10000):
            cell = "\u0344" * count
            plan = preview_csv(
                ('c\n"' + cell + '"\n').encode(), TEXT_COLS)
            with self.subTest(count=count):
                self.assertEqual(plan["valid_count"], 0)
                self.assertEqual(plan["error_count"], 1)
                self.assertIn("too long",
                              plan["errors"][0]["message_en"])
            with self.assertRaises(_CellError):
                coerce_cell("text", cell, "c")

    def test_preview_insert_agree_at_cap(self):
        # U+0344 x5,000 NFC-expands to exactly 10,000 chars:
        # preview blesses it and insert stores it.
        cell = "\u0344" * 5000
        plan = preview_csv(('c\n"' + cell + '"\n').encode(),
                           TEXT_COLS)
        self.assertEqual(plan["valid_count"], 1)
        self.assertEqual(plan["error_count"], 0)
        value = plan["valid_rows"][0][1]["c"]
        self.assertEqual(value, unicodedata.normalize("NFC", cell))
        self.assertEqual(len(value), 10000)
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [Column("c", "text")], ADMIN)
            api.insert("t", {"c": value}, ADMIN)
            rows = api.list_rows("t", ADMIN)["rows"]
            self.assertEqual(rows[0]["c"], value)
        finally:
            api.close()

    def test_text_preserved_but_nfc(self):
        self.assertEqual(coerce_cell("text", "  मोहल्ला  ", "c"),
                         "  मोहल्ला  ")
        self.assertEqual(coerce_cell("text", "cafe\u0301", "c"),
                         "café")


class TestL4SearchHiPluralAndDigits(unittest.TestCase):
    def test_plural_stems_expand(self):
        self.assertIn("किताब", expand_term("किताबें"))
        self.assertIn("पुस्तक", expand_term("किताबें"))
        self.assertIn("दुकान", expand_term("दुकानें"))
        self.assertIn("लडकी", expand_term("लड़कियों"))
        self.assertIn("लडकी", expand_term("लड़कियाँ"))
        self.assertIn("गाडी", expand_term("गाड़ियों"))
        self.assertIn("माता", expand_term("माताओं"))
        self.assertIn("घर", expand_term("घरों"))
        # Short function words gain no stem variant.
        self.assertEqual(expand_term("हैं"), ["हैं"])
        self.assertEqual(expand_term("में"), ["में"])

    def test_digit_folds(self):
        # Devanagari, Bengali, Gurmukhi, Gujarati, Oriya,
        # Tamil, Telugu, Kannada, Malayalam, Sinhala,
        # fullwidth -- each spelling of 100 folds to ASCII.
        for spelling in ("१००", "১০০", "੧੦੦", "૧૦૦", "୧୦୦",
                         "௧௦௦", "౧౦౦", "೧೦೦", "൧൦൦",
                         "\u0de7\u0de6\u0de6", "１００"):
            with self.subTest(spelling=spelling):
                self.assertEqual(fold_text(spelling), "100")
        self.assertEqual(fold_text("１２３"), "123")
        self.assertEqual(fold_text("ＡＢＣ"), "abc")
        self.assertIn("100", expand_term("১০০"))

    def test_live_table_query(self):
        api = TableAPI(":memory:")
        try:
            api.create_table(
                "t", [Column("c", "text", searchable=True)], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            for value in ("किताब दुकान", "लड़की गाड़ी", "bill 100"):
                api.insert("t", {"c": value}, MEMBER)

            def rows(term, op="search_hi"):
                return [r["c"] for r in api.list_rows(
                    "t", MEMBER, filters=[("c", op, term)],
                    limit=100)["rows"]]

            self.assertEqual(rows("किताबें"), ["किताब दुकान"])
            self.assertEqual(rows("दुकानें"), ["किताब दुकान"])
            self.assertEqual(rows("लड़कियों"), ["लड़की गाड़ी"])
            self.assertEqual(rows("गाड़ियों"), ["लड़की गाड़ी"])
            self.assertEqual(rows("১০০"), ["bill 100"])
            self.assertEqual(rows("੧੦੦"), ["bill 100"])
            self.assertEqual(rows("１００"), ["bill 100"])
            # Exact contains keeps its distinction.
            self.assertEqual(rows("किताबें", "contains"), [])
            self.assertEqual(rows("১০০", "contains"), [])
        finally:
            api.close()


def png_bytes(chunks):
    out = b"\x89PNG\r\n\x1a\n"
    for typ, data in chunks:
        body = typ + data
        out += (struct.pack(">I", len(data)) + body
                + struct.pack(">I", binascii.crc32(body) & 0xFFFFFFFF))
    return out


def ihdr(width, height):
    return struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)


def fctl(width, height, x=0, y=0):
    return struct.pack(">IIIIIHHBB", 0, width, height, x, y,
                       1, 30, 0, 0)


class TestL5ApngFrameGeometry(JailCase):
    def test_frame_over_canvas_refused_direct_and_inner(self):
        apng = png_bytes([
            (b"IHDR", ihdr(1, 1)),
            (b"acTL", struct.pack(">II", 2, 0)),
            (b"fcTL", fctl(40000, 40000)),
            (b"IDAT", b"x"), (b"IEND", b"")])
        self.assertTrue(S._image_dimensions_too_large(".png", apng))
        self.assertTrue(S._image_stream_too_large(
            ".png", io.BytesIO(apng)))
        self.assertRefused("a.png", apng)
        self.assertRefused("a.zip", zip_of([("a.png", apng)]))

    def test_offset_and_malformed_frames_refused(self):
        for chunks in (
                # Frame fits the caps but hangs off the canvas.
                [(b"IHDR", ihdr(10, 10)), (b"fcTL", fctl(5, 5, 6, 0)),
                 (b"IEND", b"")],
                [(b"IHDR", ihdr(10, 10)), (b"fcTL", fctl(5, 5, 0, 6)),
                 (b"IEND", b"")],
                # Zero-size frame and wrong fcTL length.
                [(b"IHDR", ihdr(10, 10)), (b"fcTL", fctl(0, 5)),
                 (b"IEND", b"")],
                [(b"IHDR", ihdr(10, 10)), (b"fcTL", b"short"),
                 (b"IEND", b"")],
                # Frame past ancillary padding (stream walk,
                # not just the head window).
                [(b"IHDR", ihdr(1, 1)), (b"tEXt", b"a" * 600),
                 (b"fcTL", fctl(40000, 40000)), (b"IEND", b"")]):
            data = png_bytes(chunks)
            with self.subTest(size=len(data)):
                self.assertTrue(S._image_stream_too_large(
                    ".png", io.BytesIO(data)))
                self.assertRefused("a.png", data)

    def test_fitting_apng_and_plain_png_stored(self):
        apng = png_bytes([
            (b"IHDR", ihdr(10, 10)),
            (b"acTL", struct.pack(">II", 2, 0)),
            (b"fcTL", fctl(10, 10)),
            (b"IDAT", b"x"),
            (b"fcTL", fctl(5, 5, 5, 5)),
            (b"fdAT", b"\x00\x00\x00\x01x"),
            (b"IEND", b"")])
        self.assertFalse(S._image_dimensions_too_large(".png", apng))
        self.assertFalse(S._image_stream_too_large(
            ".png", io.BytesIO(apng)))
        self.assertStored("a.png", apng)
        self.assertStored("a.zip", zip_of([("a.png", apng)]))
        plain = png_bytes([(b"IHDR", ihdr(4, 4)),
                           (b"IDAT", b"x"), (b"IEND", b"")])
        self.assertStored("a.png", plain)


if __name__ == "__main__":
    unittest.main()
