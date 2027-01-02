#!/usr/bin/env python3
"""Task 675 (data slice): Audit34 data Lows L1-L3.

L1: embedded-image geometry was unjudged one container
over -- PDF image XObject /Width//Height (direct,
indirect, hex-escaped, inline BI /W//H, /SMask,
JPX/JBIG2 twins), OOXML media parts, and a JPEG EXIF
thumbnail SOF all stored at dimensions whose direct /
zip-inner twins refuse. Those surfaces now judge
against MAX_IMAGE_DIMENSION / MAX_IMAGE_PIXELS; OOXML
media is judged by sniffed magic, not part name; an
indirect PDF dimension resolves against number objects
in the scan window and refuses fail-closed when it
cannot. Dense APP1 segments are capped (64) so the
thumbnail scan stays bounded.
L2: PNG compressed ancillary chunks (iCCP/zTXt/
compressed iTXt) decompressed without limit downstream
(50 MiB from a 51 KB file). The PNG walk now
bounded-decompresses them streaming and refuses past
1 MiB per chunk / 4 MiB aggregate / 256 such chunks.
L3: zip-inner next container/macro/build set stored and
extracted (.ott/.pages/.cbz/.blend/.aar/.mobi/.qcow/
.sqlite3/.pst, source/build extensions, and build
basenames Makefile/Dockerfile/package.json/...). The
extension and basename sets now refuse them; build
files are refused explicitly, consistent with the
.js/.py/.sh source twins.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit34_data_lows_task675 -v
"""
from __future__ import annotations

import io
import os
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

CT = ('<?xml version="1.0"?>'
      '<Types xmlns="http://schemas.openxmlformats.org/'
      'package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def docx(extra=()):
    return zip_of(
        [("[Content_Types].xml", CT),
         ("word/document.xml",
          '<w:document><w:body/></w:document>')] + list(extra))


def xlsx(extra=()):
    return zip_of(
        [("[Content_Types].xml", CT),
         ("xl/workbook.xml",
          '<?xml version="1.0"?><workbook><sheets/></workbook>'),
         ("xl/worksheets/sheet1.xml",
          '<?xml version="1.0"?>'
          '<worksheet><sheetData/></worksheet>')]
        + list(extra))


def png_chunk(kind, data):
    return (struct.pack(">I", len(data)) + kind + data
            + struct.pack(">I", zlib.crc32(kind + data)
                          & 0xFFFFFFFF))


def png(width=10, height=10, extra=b""):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr)
            + extra + png_chunk(b"IEND", b""))


def jpeg_sof(width, height):
    return (b"\xff\xc0" + struct.pack(">H", 17) + b"\x08"
            + struct.pack(">HH", height, width)
            + b"\x03\x01\x22\x00\x02\x11\x01\x03\x11\x01")


def jpeg(width=10, height=10, app1_payloads=(),
         app1_after_sof=()):
    out = b"\xff\xd8"
    for payload in app1_payloads:
        out += (b"\xff\xe1" + struct.pack(">H", len(payload) + 2)
                + payload)
    out += jpeg_sof(width, height)
    for payload in app1_after_sof:
        out += (b"\xff\xe1" + struct.pack(">H", len(payload) + 2)
                + payload)
    return out + b"\xff\xd9"


def exif_thumb(width, height):
    return (b"Exif\x00\x00" + b"\xff\xd8"
            + jpeg_sof(width, height) + b"\xff\xd9")


def pdf(body):
    return b"%PDF-1.7\n" + body + b"\n%%EOF"


def pdf_image(width, height, extra=b""):
    return pdf(b"1 0 obj<</Type/XObject/Subtype/Image/Width "
               + str(width).encode() + b"/Height "
               + str(height).encode() + extra
               + b"/Length 4>>stream\nxxxx\nendstream endobj")


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.td.cleanup)
        self.jail = UploadJail(
            os.path.join(self.td.name, "j"),
            max_owner_bytes=10 ** 9, max_owner_files=100000)

    def stored(self, name, data):
        self.jail.store("o", name, io.BytesIO(data))

    def refused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("o", name, io.BytesIO(data))


class PdfImageGeometry(StoreCase):
    def test_xobject_huge_refuses_small_stores(self):
        self.refused("a.pdf", pdf_image(100000, 100000))
        self.stored("a.pdf", pdf_image(100, 100))

    def test_dimension_boundary(self):
        # 32768 a side is the cap; its square is past the
        # pixel cap, so pair it with a short side.
        self.stored("a.pdf", pdf_image(32768, 100))
        self.refused("a.pdf", pdf_image(32769, 100))
        self.refused("a.pdf", pdf_image(100, 32769))

    def test_pixel_boundary(self):
        self.stored("a.pdf", pdf_image(10000, 10000))
        self.refused("a.pdf", pdf_image(10001, 10000))
        self.refused("a.pdf", pdf_image(20000, 20000))

    def test_two_legit_images_do_not_cross_pair(self):
        body = (b"1 0 obj<</Subtype/Image/Width 20000"
                b"/Height 100>>endobj\n"
                b"2 0 obj<</Subtype/Image/Width 100"
                b"/Height 20000>>endobj")
        self.stored("a.pdf", pdf(body))

    def test_indirect_resolved(self):
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 2 0 R"
            b"/Height 100>>endobj\n2 0 obj 100000 endobj"))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 2 0 R"
            b"/Height 100>>endobj\n2 0 obj 100 endobj"))
        # Indirect pair past the pixel cap, each side legal.
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 2 0 R"
            b"/Height 3 0 R>>endobj\n2 0 obj 20000 endobj\n"
            b"3 0 obj 20000 endobj"))

    def test_indirect_unresolved_fails_closed(self):
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 2 0 R"
            b"/Height 100>>endobj"))

    def test_hex_escaped_spellings(self):
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Wid#74h 100000"
            b"/Height 100000>>endobj"))
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 100000"
            b"/Hei#67ht 100000>>endobj"))
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image#2FWidth 100000"
            b"/Height 100>>endobj"))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Wid#74h 100"
            b"/Height 100>>endobj"))

    def test_inline_image(self):
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length 60>>stream\n"
            b"q BI /W 100000 /H 100000 /CS /RGB /BPC 8 "
            b"ID xxxx EI Q\nendstream endobj"))
        self.stored("a.pdf", pdf(
            b"1 0 obj<</Length 60>>stream\n"
            b"q BI /W 10 /H 10 /CS /RGB /BPC 8 "
            b"ID xxxx EI Q\nendstream endobj"))
        # Inline pixel cap, each side legal.
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Length 60>>stream\n"
            b"q BI /W 20000 /H 20000 ID xxxx EI Q\n"
            b"endstream endobj"))

    def test_smask_and_filter_twins(self):
        self.refused("a.pdf", pdf(
            b"1 0 obj<</Subtype/Image/Width 10/Height 10"
            b"/SMask 2 0 R>>endobj\n"
            b"2 0 obj<</Subtype/Image/Width 100000"
            b"/Height 100000>>endobj"))
        for filt in (b"JPXDecode", b"JBIG2Decode",
                     b"FlateDecode", b"DCTDecode"):
            with self.subTest(filter=filt):
                self.refused("a.pdf", pdf_image(
                    100000, 100000, b"/Filter/" + filt))

    def test_zip_inner_pdf_twin(self):
        self.refused("a.zip", zip_of(
            [("x.pdf", pdf_image(100000, 100000))]))
        self.stored("a.zip", zip_of(
            [("x.pdf", pdf_image(100, 100))]))

    def test_dense_dicts_verdicts(self):
        unit = (b"1 0 obj<</Subtype/Image/Width 100"
                b"/Height 100/Length 4>>stream\nxxxx\n"
                b"endstream endobj\n")
        self.stored("a.pdf", pdf(unit * 20000))
        self.stored("a.pdf", pdf(
            unit.replace(b"/Width", b"/Wid#74h") * 20000))
        self.refused("a.pdf", pdf(
            unit.replace(b"100", b"100000") * 20000))


class OoxmlMediaGeometry(StoreCase):
    def test_docx_media_each_format(self):
        cases = [
            ("word/media/image1.png", png(100000, 100000)),
            ("word/media/image1.jpg",
             jpeg(65535, 65535)),
            ("word/media/image1.gif",
             b"GIF89a" + struct.pack("<HH", 65535, 65535)
             + b"\x00\x00\x00;"),
            ("word/media/image1.webp",
             b"RIFF" + struct.pack("<I", 22) + b"WEBP"
             + b"VP8X" + struct.pack("<I", 10) + b"\x00" * 4
             + (99999).to_bytes(3, "little")
             + (99999).to_bytes(3, "little")),
        ]
        for name, data in cases:
            with self.subTest(name=name):
                self.refused("a.docx", docx([(name, data)]))

    def test_docx_media_small_stores(self):
        self.stored("a.docx", docx(
            [("word/media/image1.png", png(100, 100)),
             ("word/media/image1.jpg", jpeg(100, 100))]))

    def test_media_judged_by_magic_not_name(self):
        # Huge PNG under a binary name, and under a text
        # name, still refuses; a small PNG under a .bin
        # name refuses too since Audit38 data-L4 (generic
        # .bin parts refused, printerSettings excepted;
        # stronger than the old magic-judged acceptance).
        self.refused("a.docx", docx(
            [("word/media/image1.bin", png(100000, 100000))]))
        self.refused("a.docx", docx(
            [("word/embeddings/oleObject1.bin",
              jpeg(65535, 65535))]))
        self.refused("a.docx", docx(
            [("word/media/image1.bin", png(100, 100))]))

    def test_xlsx_media(self):
        self.refused("a.xlsx", xlsx(
            [("xl/media/image1.png", png(100000, 100000))]))
        self.stored("a.xlsx", xlsx(
            [("xl/media/image1.png", png(100, 100))]))

    def test_zip_inner_docx_media_twin(self):
        self.refused("a.zip", zip_of([("x.docx", docx(
            [("word/media/image1.png",
              png(100000, 100000))]))]))

    def test_media_pixel_boundary(self):
        self.stored("a.docx", docx(
            [("word/media/image1.png", png(10000, 10000))]))
        self.refused("a.docx", docx(
            [("word/media/image1.png", png(10001, 10000))]))


class JpegThumbnailGeometry(StoreCase):
    def test_exif_thumbnail_huge_refuses(self):
        self.refused("a.jpg", jpeg(
            10, 10, [exif_thumb(65535, 65535)]))

    def test_exif_thumbnail_small_stores(self):
        self.stored("a.jpg", jpeg(
            10, 10, [exif_thumb(160, 120)]))

    def test_thumbnail_pixel_cap(self):
        self.stored("a.jpg", jpeg(
            10, 10, [exif_thumb(10000, 10000)]))
        self.refused("a.jpg", jpeg(
            10, 10, [exif_thumb(20000, 20000)]))

    def test_app1_after_main_sof(self):
        self.refused("a.jpg", jpeg(
            10, 10, (), [exif_thumb(65535, 65535)]))
        self.stored("a.jpg", jpeg(
            10, 10, (), [exif_thumb(160, 120)]))

    def test_xmp_app1_without_thumbnail_stores(self):
        self.stored("a.jpg", jpeg(
            10, 10,
            [b"http://ns.adobe.com/xap/1.0/\x00<x/>"]))

    def test_zip_inner_and_ooxml_thumbnail_twins(self):
        data = jpeg(10, 10, [exif_thumb(65535, 65535)])
        self.refused("a.zip", zip_of([("x.jpg", data)]))
        self.refused("a.docx", docx(
            [("word/media/image1.jpg", data)]))

    def test_app1_density_cap(self):
        seg = exif_thumb(160, 120)
        self.stored("a.jpg", jpeg(
            10, 10, [seg] * S.MAX_JPEG_APP1_SEGMENTS))
        self.refused("a.jpg", jpeg(
            10, 10, [seg] * (S.MAX_JPEG_APP1_SEGMENTS + 1)))
        # Tiny APP1s with no SOI stay on the C run and
        # store at density (no thumbnail to judge).
        self.stored("a.jpg", jpeg(
            10, 10, [b"Exif\x00\x00"] * 20000))


class PngAncillaryAmplification(StoreCase):
    def iccp(self, size):
        return png_chunk(
            b"iCCP", b"icc\x00\x00"
            + zlib.compress(b"\x00" * size))

    def test_iccp_amplification(self):
        self.refused("a.png", png(10, 10, self.iccp(
            50 * 1024 * 1024)))
        self.refused("a.png", png(10, 10, self.iccp(
            10 * 1024 * 1024)))

    def test_per_chunk_boundary(self):
        cap = S.MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES
        self.stored("a.png", png(10, 10, self.iccp(cap)))
        self.refused("a.png", png(10, 10, self.iccp(cap + 1)))

    def test_ztxt_and_itxt_twins(self):
        cap = S.MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES
        for kind, head in (
                (b"zTXt", b"Comment\x00\x00"),
                (b"iTXt", b"Comment\x00\x01\x00en\x00\x00")):
            with self.subTest(kind=kind):
                self.stored("a.png", png(10, 10, png_chunk(
                    kind, head + zlib.compress(b"A" * cap))))
                self.refused("a.png", png(10, 10, png_chunk(
                    kind,
                    head + zlib.compress(b"A" * (cap + 1)))))

    def test_uncompressed_itxt_not_amplification(self):
        # File-size bounded text stores, as before.
        self.stored("a.png", png(10, 10, png_chunk(
            b"iTXt", b"Comment\x00\x00\x00en\x00\x00"
            + b"A" * (2 * 1024 * 1024))))

    def test_many_chunks_aggregate(self):
        # 200 x 100 KB decompressed: each under the
        # per-chunk cap, aggregate past the total cap.
        self.refused("a.png", png(
            10, 10, self.iccp(100000) * 200))
        # Exact aggregate boundary: 4 x 1 MiB stores,
        # one more byte anywhere refuses.
        cap = S.MAX_PNG_ANCILLARY_DECOMPRESSED_BYTES
        self.stored("a.png", png(10, 10, self.iccp(cap) * 4))
        self.refused("a.png", png(
            10, 10, self.iccp(cap) * 4 + self.iccp(1)))
        self.stored("a.png", png(
            10, 10, self.iccp(100000) * 40))

    def test_chunk_count_cap(self):
        small = self.iccp(10)
        self.stored("a.png", png(
            10, 10, small * S.MAX_PNG_ANCILLARY_CHUNKS))
        self.refused("a.png", png(
            10, 10, small * (S.MAX_PNG_ANCILLARY_CHUNKS + 1)))

    def test_small_profile_and_text_store(self):
        self.stored("a.png", png(10, 10, self.iccp(1000)))
        self.stored("a.png", png(10, 10, png_chunk(
            b"zTXt", b"Comment\x00\x00"
            + zlib.compress(b"hello"))))
        self.stored("a.png", png(10, 10, png_chunk(
            b"tEXt", b"Comment\x00hello") * 20000))

    def test_corrupt_stream_produced_prefix_counts(self):
        # A stream that produces past the cap and then
        # corrupts still refuses; a small corrupt stream
        # keeps the magic-only limit.
        stream = zlib.compress(
            b"\x00" * (2 * 1024 * 1024))[:-4] + b"junk"
        self.refused("a.png", png(10, 10, png_chunk(
            b"iCCP", b"icc\x00\x00" + stream)))
        self.stored("a.png", png(10, 10, png_chunk(
            b"iCCP", b"icc\x00\x00not-zlib")))

    def test_zip_inner_and_ooxml_twins(self):
        data = png(10, 10, self.iccp(10 * 1024 * 1024))
        self.refused("a.zip", zip_of([("x.png", data)]))
        self.refused("a.docx", docx(
            [("word/media/image1.png", data)]))


class ZipInnerNextSet(StoreCase):
    EXTENSIONS = (
        "ott ots otp otg fodt pages numbers cbz cbr blend "
        "unitypackage aar apks xapk mobi azw3 qcow box "
        "sqlite3 pst ost ts tsx jsx go rs java kt swift cs "
        "tf hcl nix bzl mk cmake gradle").split()
    BASENAMES = (
        "Makefile Dockerfile package.json CMakeLists.txt "
        "Jenkinsfile Vagrantfile Gemfile Rakefile Procfile "
        ".gitlab-ci.yml Cargo.toml composer.json").split()

    def test_extensions_refuse(self):
        for ext in self.EXTENSIONS:
            with self.subTest(ext=ext):
                self.refused("a.zip", zip_of(
                    [(f"x.{ext}", b"hello")]))

    def test_extension_spellings_refuse(self):
        for name in ("X.OTT", "dir/x.Pages", "x.ts.txt",
                     "x.txt.ts", "archive.cbz.bak"):
            with self.subTest(name=name):
                self.refused("a.zip", zip_of([(name, b"hi")]))

    def test_basenames_refuse(self):
        for name in self.BASENAMES:
            with self.subTest(name=name):
                self.refused("a.zip", zip_of([(name, b"hi")]))
                self.refused("a.zip", zip_of(
                    [(f"sub/{name}", b"hi")]))
                self.refused("a.zip", zip_of(
                    [(name.lower(), b"hi")]))

    def test_legit_contents_still_store_and_extract(self):
        data = zip_of([
            ("a.txt", b"hi"), ("b.csv", b"a,b\n1,2"),
            ("c.png", png(10, 10)), ("d.json", b"{}"),
            ("e.toml", b"x=1"), ("notes.md", b"# hi"),
            ("config.json", b"{}"), ("data.yaml", b"x: 1"),
            ("photo.jpg", jpeg(10, 10)),
            ("doc.pdf", pdf_image(100, 100)),
            ("sheet.docx", docx()),
        ])
        record = self.jail.store("o", "a.zip", io.BytesIO(data))
        _dest, extracted = self.jail.extract_zip(
            "o", record.id)
        names = sorted(extracted)
        self.assertEqual(names, sorted([
            "a.txt", "b.csv", "c.png", "d.json", "e.toml",
            "notes.md", "config.json", "data.yaml",
            "photo.jpg", "doc.pdf", "sheet.docx"]))


if __name__ == "__main__":
    unittest.main()
