#!/usr/bin/env python3
"""Task 723 (data slice): Audit38 Data Lows L1-L4.

Before (v125, own harness over the audit candidate
lists): L1 gap/comment/padded-array/Length-lie shapes
stored a 20 MiB expansion past the 16 MiB/stream cap;
L2 zip-inner next-next set 494/594 stored; L3 handler
schemes 98/98 stored on md/docx-rel/xlsx-HYPERLINK/
PDF-URI surfaces; L4 OOXML non-XML parts 13/15 stored.
After: L1 shapes refused, legit small Flate/RL/LZW/DCT
store; L2 2/594 stored (generic x.bin and text-scanned
x.vcard, documented limits); L3 only https/mailto/tel
store; L4 parts refused, legit docx/xlsx and
printerSettings.bin store.

Fake/inert data only, offline. Run:
python3 -m unittest tests.test_audit38_data_task723 -v
"""
from __future__ import annotations

import base64
import io
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S  # noqa: E402
from gharbase.storage import UploadJail, ValidationError  # noqa: E402

BIG = 20 * 1024 * 1024
FLATE_BIG = zlib.compress(b"\x00" * BIG, 9)
RL_BIG = bytes([129, 0]) * (BIG // 128) + bytes([128])

# Audit38 L3: the 98 next handler schemes.
SCHEMES_98 = (
    "ms-msdt", "ms-cxh", "ms-cxh-full", "ms-settings",
    "ms-windows-store", "ms-photos", "ms-teams",
    "ms-outlook", "ms-onenote", "ms-infopath", "ms-spd",
    "ms-lync", "ms-sip", "ms-call", "ms-chat", "ms-people",
    "ms-drive", "ms-officeapp", "ms-whiteboard",
    "ms-meetnow", "callto", "skype", "zoommtg", "zoomus",
    "steam", "vscode", "vscode-insiders", "cursor", "idea",
    "jetbrains", "obsidian", "notion", "slack", "discord",
    "tg", "whatsapp", "sgnl", "facetime", "jar", "mhtml",
    "view-source", "blob", "filesystem", "chrome",
    "chrome-extension", "moz-extension",
    "safari-extension", "about", "res", "feed", "apt",
    "snap", "flatpak", "appstream", "gnome-software",
    "itms", "itmss", "macappstore", "market", "intent",
    "android-app", "fb", "instagram", "twitter", "spotify",
    "magnet", "bitcoin", "ethereum", "ipfs", "ipns", "dat",
    "ssb", "gemini", "gopher", "finger", "dict", "ldap",
    "ldaps", "smb", "nfs", "afp", "dav", "davs", "sftp",
    "ssh", "telnet", "tn3270", "rdp", "vnc", "pcast",
    "itpc", "zune", "x-apple-data-detectors",
    "com-apple-finder", "x-mac-help", "help", "man", "info",
)


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def rl_literal(data):
    out = bytearray()
    for i in range(0, len(data), 128):
        part = data[i:i + 128]
        out.append(len(part) - 1)
        out += part
    out.append(128)
    return bytes(out)


def lzw_encode(data):
    table = {bytes([i]): i for i in range(256)}
    nxt, width, codes, w = 258, 9, [(256, 9)], b""
    for byte in data:
        wc = w + bytes([byte])
        if wc in table:
            w = wc
        else:
            codes.append((table[w], width))
            if nxt < 4096:
                table[wc] = nxt
                nxt += 1
                if nxt >= (1 << width) and width < 12:
                    width += 1
            else:
                codes.append((256, width))
                table = {bytes([i]): i for i in range(256)}
                nxt, width = 258, 9
            w = bytes([byte])
    if w:
        codes.append((table[w], width))
    codes.append((257, width))
    bits = nbits = 0
    out = bytearray()
    for code, wd in codes:
        bits = (bits << wd) | code
        nbits += wd
        while nbits >= 8:
            nbits -= 8
            out.append((bits >> nbits) & 0xFF)
    if nbits:
        out.append((bits << (8 - nbits)) & 0xFF)
    return bytes(out)


def pdf(body):
    return b"%PDF-1.7\n" + body + b"\n%%EOF\n"


def sobj(filt, data, length=None, gap=b""):
    ln = len(data) if length is None else length
    return (b"1 0 obj<</Length %d/Filter%s>>%sstream\n"
            % (ln, filt, gap) + data
            + b"\nendstream endobj\n")


CT_DOCX = (
    '<?xml version="1.0"?><Types xmlns="http://schemas.'
    'openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.'
    'openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.'
    'wordprocessingml.document.main+xml"/></Types>')
DOC = (
    '<?xml version="1.0"?><w:document xmlns:w="http://schemas.'
    'openxmlformats.org/wordprocessingml/2006/main"><w:body>'
    '<w:p><w:r><w:t>MARKER</w:t></w:r></w:p></w:body>'
    '</w:document>')
CT_XLSX = CT_DOCX.replace(
    "/word/document.xml", "/xl/workbook.xml").replace(
    "wordprocessingml.document.main", "spreadsheetml.sheet.main")
WB = (
    '<?xml version="1.0"?><workbook xmlns="http://schemas.'
    'openxmlformats.org/spreadsheetml/2006/main"><sheets/>'
    '</workbook>')
SHEET = (
    '<?xml version="1.0"?><worksheet xmlns="http://schemas.'
    'openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
    '<row><c><v>1</v></c></row></sheetData></worksheet>')


def docx(extra=()):
    return zip_of([("[Content_Types].xml", CT_DOCX),
                   ("word/document.xml", DOC)] + list(extra))


def xlsx(extra=(), sheet=SHEET):
    return zip_of([("[Content_Types].xml", CT_XLSX),
                   ("xl/workbook.xml", WB),
                   ("xl/worksheets/sheet1.xml", sheet)]
                  + list(extra))


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail = UploadJail(
            str(Path(self.tmp.name) / "jail"),
            max_owner_bytes=10 ** 10, max_owner_files=1000000)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.jail.close)

    def stored(self, name, data):
        if isinstance(data, str):
            data = data.encode()
        return self.jail.store("o", name, io.BytesIO(data))

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.stored(name, data)


class TestL1PdfJudge(JailCase):
    def test_gap_and_comment_shapes_refused(self):
        shapes = [
            sobj(b"/FlateDecode", FLATE_BIG, gap=b" " * 4097),
            sobj(b"/FlateDecode", FLATE_BIG, gap=b" " * 100000),
            sobj(b"/FlateDecode", FLATE_BIG, gap=b" " * 300000),
            sobj(b"/FlateDecode", FLATE_BIG,
                 gap=b"\n%" + b"A" * 100 + b"\n"),
            sobj(b"/FlateDecode", FLATE_BIG,
                 gap=b"\n" + b"%MARKER\n" * 12000),
            sobj(b"/FlateDecode", FLATE_BIG,
                 gap=b"\n%" + b"A" * 100000 + b"\n"),
        ]
        for shape in shapes:
            with self.subTest(gap=len(shape)):
                self.assertRefused("a.pdf", pdf(shape))

    def test_padded_filter_array_refused(self):
        shapes = [
            sobj(b"[/FlateDecode/RunLengthDecode"
                 + b" " * 5000 + b"]",
                 zlib.compress(RL_BIG, 9)),
            sobj(b"[/FlateDecode %" + b"A" * 5000
                 + b"\n/RunLengthDecode]",
                 zlib.compress(RL_BIG, 9)),
            sobj(b"[/RunLengthDecode/FlateDecode"
                 + b" " * 5000 + b"]",
                 rl_literal(FLATE_BIG)),
            # Task 711 same-root shapes stay refused.
            sobj(b"[/LZWDecode/FlateDecode]",
                 lzw_encode(FLATE_BIG)),
            sobj(b"[/ASCII85Decode/LZWDecode/FlateDecode]",
                 base64.a85encode(lzw_encode(FLATE_BIG))
                 + b"~>"),
            # Unknown filter in an amplifying chain fails
            # closed, even with transformed-looking data.
            sobj(b"[/FooDecode/FlateDecode]", FLATE_BIG),
            sobj(b"[/FlateDecode/FooDecode]",
                 zlib.compress(RL_BIG, 9)),
        ]
        for shape in shapes:
            with self.subTest(shape=shape[:60]):
                self.assertRefused("a.pdf", pdf(shape))

    def test_length_lie_and_duplicates_refused(self):
        shapes = [
            sobj(b"/FlateDecode", FLATE_BIG, length=10),
            sobj(b"/RunLengthDecode", RL_BIG, length=10),
            sobj(b"/LZWDecode", lzw_encode(b"\x00" * BIG),
                 length=10),
            b"1 0 obj<</Length %d/Length 10"
            b"/Filter/FlateDecode>>stream\n" % len(FLATE_BIG)
            + FLATE_BIG + b"\nendstream endobj\n",
            b"1 0 obj<</Length 10/Length %d"
            b"/Filter/FlateDecode>>stream\n" % len(FLATE_BIG)
            + FLATE_BIG + b"\nendstream endobj\n",
            # Duplicate /Filter: judged under every chain.
            b"1 0 obj<</Length %d/Filter/RunLengthDecode"
            b"/Filter/FlateDecode>>stream\n" % len(RL_BIG)
            + RL_BIG + b"\nendstream endobj\n",
            b"1 0 obj<</Length %d/Filter/FlateDecode"
            b"/Filter/RunLengthDecode>>stream\n" % len(RL_BIG)
            + RL_BIG + b"\nendstream endobj\n",
        ]
        for shape in shapes:
            with self.subTest(shape=shape[:60]):
                self.assertRefused("a.pdf", pdf(shape))

    def test_legit_streams_store(self):
        shapes = [
            sobj(b"/FlateDecode",
                 zlib.compress(b"MARKER" * 10)),
            sobj(b"/RunLengthDecode",
                 rl_literal(b"MARKER" * 10)),
            sobj(b"/LZWDecode", lzw_encode(b"MARKER" * 10)),
            sobj(b"/DCTDecode", b"\xff\xd8\xff" + b"MARKER" * 10),
            # Small stream behind a long gap / comment gap.
            sobj(b"/FlateDecode",
                 zlib.compress(b"MARKER" * 10),
                 gap=b" " * 100000),
            sobj(b"/FlateDecode",
                 zlib.compress(b"MARKER" * 10),
                 gap=b"\n%MARKER comment\n"),
            # Correct Length, whitespace before endstream.
            b"1 0 obj<</Length %d/Filter/FlateDecode>>stream\n"
            % len(zlib.compress(b"MARKER" * 10))
            + zlib.compress(b"MARKER" * 10)
            + b"   \nendstream endobj\n",
        ]
        for shape in shapes:
            with self.subTest(shape=shape[:60]):
                self.stored("a.pdf", pdf(shape))
        # Control: plain 20 MiB Flate still refused.
        self.assertRefused(
            "a.pdf", pdf(sobj(b"/FlateDecode", FLATE_BIG)))


class TestL2ZipInner(JailCase):
    # Representative next-next names per audit group; the
    # full 594-name candidate list was re-run in the
    # slice harness (494/594 stored before, 2/594 after:
    # generic x.bin + text-scanned x.vcard).
    NAMES = (
        # shell/term + editor/IDE
        ".inputrc", ".screenrc", ".direnvrc", ".xdefaults",
        ".config/Code/User/settings.json",
        ".config/Code/User/tasks.json",
        ".config/Code/User/launch.json",
        ".config/kitty/kitty.conf", ".classpath", ".project",
        ".vscode/argv.json", "x.vue", "x.svelte", "x.mdx",
        # CI/build
        ".circleci/config.yml", "bitbucket-pipelines.yml",
        ".github/dependabot.yml", "codeowners",
        "requirements.txt", "tsconfig.json", "x.lock",
        "Dockerfile.dev", "compose.override.yml",
        "chart.yaml", "values.yaml", "ansible.yml",
        "hosts.ini", ".git/config", ".git/hooks/pre-commit",
        "fastlane/Fastfile", "x.crate", "x.pex",
        # credential
        ".claude/.credentials.json", ".credentials.json",
        "Cookies", "History", "Bookmarks",
        ".config/google-chrome/Default/History",
        ".kube/config", "krb5cc_1000", "x.kdb", "x.der",
        "random_seed", ".azure/accessTokens.json",
        # launch/package + script/data + office
        "x.clickonce", "x.vsto", "x.nuspec", "x.parquet",
        "x.proto", "x.fbx", "x.gltf", "x.dwg", "x.wpd",
        "x.odg", "x.oxps", "package-lock.json", "go.sum",
    )

    def test_next_next_names_refused(self):
        for name in self.NAMES:
            with self.subTest(name=name):
                self.assertRefused(
                    "a.zip", zip_of([(name, b"MARKER\n")]))

    def test_legit_zip_stores_and_extracts(self):
        entries = [("notes.txt", b"namaste duniya"),
                   ("data.csv", b"a,b\n1,2\n"),
                   ("config.json", b"{}"),
                   ("settings.json", b"{}"),
                   (".config/a.txt", b"hello"),
                   ("photo.png",
                    b"\x89PNG\r\n\x1a\n" + b"\x00" * 40),
                   # Documented limits: generic binary and
                   # the text-scanned .vcf twin.
                   ("x.bin", b"MARKER"),
                   ("x.vcard", b"BEGIN:VCARD\nFN:MARKER\n"
                               b"END:VCARD\n")]
        record = self.stored("a.zip", zip_of(entries))
        _dest, extracted = self.jail.extract_zip(
            "o", record.id)
        self.assertEqual(set(extracted),
                         {name for name, _ in entries})


class TestL3HandlerSchemes(JailCase):
    def test_scheme_judge(self):
        self.assertEqual(len(SCHEMES_98), 98)
        for scheme in SCHEMES_98:
            with self.subTest(scheme=scheme):
                self.assertTrue(
                    S._active_url_scheme(scheme + ":MARKER"))
        for target in ("https://example.invalid",
                       "mailto:a@example.invalid",
                       "tel:12345", "filex:MARKER"):
            with self.subTest(target=target):
                self.assertFalse(S._active_url_scheme(target))
        # Prefix twins: file/filesystem, ms-cxh/-full.
        self.assertTrue(S._active_url_scheme("file:///x"))
        self.assertTrue(
            S._active_url_scheme("filesystem:MARKER"))
        self.assertTrue(S._active_url_scheme("ms-cxh:MARKER"))
        self.assertTrue(
            S._active_url_scheme("ms-cxh-full:MARKER"))

    def test_md_surface(self):
        for scheme in SCHEMES_98:
            with self.subTest(scheme=scheme):
                self.assertRefused(
                    "a.md", f"[x]({scheme}:MARKER)\n")
        for scheme in ("https", "mailto", "tel"):
            self.stored("a.md", f"[x]({scheme}:MARKER)\n")
        for scheme in ("ms-word", "search-ms", "shell",
                       "file", "javascript", "vbscript"):
            self.assertRefused(
                "a.md", f"[x]({scheme}:MARKER)\n")
        # Tab/entity-split spellings stay refused.
        self.assertRefused("a.md", "[x](st\team:MARKER)\n")
        self.assertRefused("a.md", "[x](&#115;team:MARKER)\n")
        self.assertRefused(
            "a.md", '<a href="tn3270:MARKER">y</a>\n')

    def test_docx_hyperlink_rel_surface(self):
        def rels(target):
            return (
                '<Relationships xmlns="http://schemas.'
                'openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.'
                'openxmlformats.org/officeDocument/2006/'
                'relationships/hyperlink" '
                f'Target="{target}" TargetMode="External"/>'
                "</Relationships>")
        for scheme in SCHEMES_98:
            with self.subTest(scheme=scheme):
                self.assertRefused("a.docx", docx([
                    ("word/_rels/document.xml.rels",
                     rels(scheme + ":MARKER"))]))
        self.stored("a.docx", docx([
            ("word/_rels/document.xml.rels",
             rels("https://example.invalid/"))]))

    def test_xlsx_hyperlink_surface(self):
        def sheet(target):
            return SHEET.replace(
                "<c><v>1</v></c>",
                '<c><f>HYPERLINK("%s","x")</f></c>' % target)
        for scheme in SCHEMES_98:
            with self.subTest(scheme=scheme):
                self.assertRefused(
                    "a.xlsx",
                    xlsx(sheet=sheet(scheme + ":MARKER")))
        self.stored(
            "a.xlsx",
            xlsx(sheet=sheet("https://example.invalid/")))

    def test_pdf_uri_surface(self):
        def uri_pdf(target):
            return pdf(
                b"1 0 obj<</Type/Annot/Subtype/Link/A"
                b"<</S/URI/URI(" + target.encode()
                + b")>>>>endobj\n")
        for scheme in SCHEMES_98:
            with self.subTest(scheme=scheme):
                self.assertRefused(
                    "a.pdf", uri_pdf(scheme + ":MARKER"))
        self.stored("a.pdf",
                    uri_pdf("https://example.invalid/"))


class TestL4OoxmlParts(JailCase):
    PARTS = (
        ("word/media/image1.svg",
         b"<svg><animate>MARKER</animate></svg>"),
        ("word/media/image1.emf", b"MARKER"),
        ("word/media/image1.wmf", b"MARKER"),
        ("xl/media/image1.svg",
         b"<svg><animate>MARKER</animate></svg>"),
        ("word/x.html", b"<html>MARKER</html>"),
        ("xl/x.html", b"<html>MARKER</html>"),
        ("word/altChunk1.html", b"<html>MARKER</html>"),
        ("customXml/item1.html", b"<html>MARKER</html>"),
        ("docProps/x.html", b"<html>MARKER</html>"),
        ("word/media/x.bin", b"MARKER"),
        ("customXml/item1.bin", b"MARKER"),
        ("word/x.svg", b"<svg>MARKER</svg>"),
        ("xl/x.svg", b"<svg>MARKER</svg>"),
        ("x.svg", b"<svg>MARKER</svg>"),
        # Benign SVG refuses by segment too (zip-inner
        # parity; stronger than the old XML-scanned pin).
        ("word/media/image1.svg",
         b'<svg xmlns="http://www.w3.org/2000/svg">'
         b'<rect width="10" height="10"/></svg>'),
        ("word/attachedToolbars.bin", b"MARKER"),
    )

    def test_non_xml_parts_refused(self):
        for part, body in self.PARTS:
            with self.subTest(part=part):
                if part.startswith("xl/"):
                    self.assertRefused(
                        "a.xlsx", xlsx([(part, body)]))
                else:
                    self.assertRefused(
                        "a.docx", docx([(part, body)]))

    def test_legit_packages_store(self):
        self.stored("a.docx", docx())
        self.stored("a.xlsx", xlsx())
        # The one legitimate binary part shape.
        self.stored("a.docx", docx([
            ("word/printerSettings/printerSettings1.bin",
             b"\x00" * 64)]))
        self.stored("a.xlsx", xlsx([
            ("xl/printerSettings/printerSettings1.bin",
             b"\x00" * 64)]))


if __name__ == "__main__":
    unittest.main()
