"""Task 435 slice-data: Audit15 data Medium M1 fix.

The OOXML active-content scan was gated by part name:
``_validate_ooxml_parts`` XML-scanned only ``*.xml`` parts,
external-rel-checked only ``_rels/*.rels`` parts, and
name-matched active fragments. A renamed part --
xl/worksheets/sheet1.dat declared worksheet+xml carrying a
DDE formula, word/main.dat carrying a DDEAUTO field -- was
accepted by UploadJail.store unscanned, although OPC
parsers resolve parts by declared content type and
relationship type, not by file name.

The scan is now extension-agnostic: declared content types
are resolved from [Content_Types].xml (Default + every
Override) and relationship types from every part carrying
Relationship tags; an active declared/relationship type
refuses under any name; a part any signal calls XML (name,
declared type, relationship type, missing declaration with
XML-shaped bytes, sniffed XML) gets the full
_ooxml_xml_has_active + external/active relationship scan;
every other part gets a binary active-marker scan that
does not false-refuse legitimate media. Every part read
charges the existing scanned-XML budget, fail-closed.
Legitimate docx/xlsx -- renamed legit parts and real media
included -- stay accepted. Fake data only.
"""
from __future__ import annotations

import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as storage_module  # noqa: E402
from gharbase.storage import UnsafeArchiveError, UploadJail  # noqa: E402

CT = "application/vnd.openxmlformats-officedocument."
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
WORKSHEET_CT = CT + "spreadsheetml.worksheet+xml"
MAIN_WORD_CT = CT + "wordprocessingml.document.main+xml"
RELS_CT = ("application/vnd.openxmlformats-package."
           "relationships+xml")

DDE_SHEET = ("<worksheet><sheetData><row><c>"
             "<f>cmd|'/C calc'!A1</f>"
             "</c></row></sheetData></worksheet>")
OK_SHEET = ("<worksheet><sheetData><row><c>"
            "<f>SUM(A1:A9)</f>"
            "</c></row></sheetData></worksheet>")
DDE_DOC = ('<w:document xmlns:w="urn:w"><w:p><w:r>'
           "<w:instrText>DDEAUTO c:\\\\evil.exe</w:instrText>"
           "</w:r></w:p></w:document>")
OK_DOC = ('<w:document xmlns:w="urn:w"><w:body><w:p><w:r>'
          "<w:t>namaste duniya</w:t></w:r></w:p>"
          "</w:body></w:document>")
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64


def content_types(defaults=(), overrides=()):
    """[Content_Types].xml with the usual xml/rels defaults
    plus caller-supplied (extension, type) defaults and
    (part, type) overrides, duplicates included."""
    entries = [("xml", "application/xml"), ("rels", RELS_CT)]
    entries.extend(defaults)
    parts = ['<Types xmlns="http://schemas.openxmlformats.org/'
             'package/2006/content-types">']
    for extension, content_type in entries:
        parts.append(f'<Default Extension="{extension}" '
                     f'ContentType="{content_type}"/>')
    for part, content_type in overrides:
        parts.append(f'<Override PartName="{part}" '
                     f'ContentType="{content_type}"/>')
    parts.append("</Types>")
    return "".join(parts)


def rels(*relationships):
    """A relationships part from (id, type, target) or
    (id, type, target, target_mode) tuples."""
    parts = ['<Relationships xmlns="http://schemas.'
             'openxmlformats.org/package/2006/relationships">']
    for rel in relationships:
        mode = (f' TargetMode="{rel[3]}"'
                if len(rel) > 3 else "")
        parts.append(f'<Relationship Id="{rel[0]}" '
                     f'Type="{rel[1]}" Target="{rel[2]}"'
                     f"{mode}/>")
    parts.append("</Relationships>")
    return "".join(parts)


def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


def xlsx_with_sheet_dat(sheet=DDE_SHEET, defaults=(),
                        overrides=(("/xl/worksheets/sheet1.dat",
                                    WORKSHEET_CT),),
                        sheet_rel=True):
    """The reported shape: the worksheet part renamed off
    .xml, declared (or not) and targeted (or not) as the
    worksheet. xl/workbook.xml stays as the required part."""
    workbook_rels = rels(
        ("rId2", REL + "worksheet", "worksheets/sheet1.dat")
    ) if sheet_rel else rels()
    return make_zip({
        "[Content_Types].xml": content_types(
            defaults,
            (("/xl/workbook.xml",
              CT + "spreadsheetml.sheet.main+xml"),)
            + tuple(overrides)),
        "_rels/.rels": rels(
            ("rId1", REL + "officeDocument", "xl/workbook.xml")),
        "xl/workbook.xml": "<workbook><sheets/></workbook>",
        "xl/_rels/workbook.xml.rels": workbook_rels,
        "xl/worksheets/sheet1.dat": sheet,
    })


def docx_with_main_dat(document=DDE_DOC, defaults=(),
                       overrides=(("/word/main.dat",
                                   MAIN_WORD_CT),),
                       main_rel=True):
    """The second reported shape: the main document part
    renamed off .xml. word/document.xml stays as the
    required part."""
    root_rels = rels(
        ("rId1", REL + "officeDocument", "word/main.dat")
    ) if main_rel else rels(
        ("rId1", REL + "officeDocument", "word/document.xml"))
    return make_zip({
        "[Content_Types].xml": content_types(
            defaults,
            (("/word/document.xml", MAIN_WORD_CT),)
            + tuple(overrides)),
        "_rels/.rels": root_rels,
        "word/document.xml": OK_DOC,
        "word/main.dat": document,
    })


def realistic_docx(extra=None, defaults=(), overrides=()):
    entries = {
        "[Content_Types].xml": content_types(
            defaults,
            (("/word/document.xml", MAIN_WORD_CT),)
            + tuple(overrides)),
        "_rels/.rels": rels(
            ("rId1", REL + "officeDocument",
             "word/document.xml")),
        "word/document.xml": OK_DOC,
        "word/_rels/document.xml.rels": rels(
            ("rId5", REL + "hyperlink",
             "https://example.invalid/", "External")),
        "word/styles.xml": "<w:styles/>",
        "docProps/core.xml": "<cp:coreProperties/>",
    }
    entries.update(extra or {})
    return make_zip(entries)


def realistic_xlsx(extra=None, defaults=(), overrides=()):
    entries = {
        "[Content_Types].xml": content_types(
            defaults,
            (("/xl/workbook.xml",
              CT + "spreadsheetml.sheet.main+xml"),)
            + tuple(overrides)),
        "_rels/.rels": rels(
            ("rId1", REL + "officeDocument", "xl/workbook.xml")),
        "xl/workbook.xml": "<workbook><sheets/></workbook>",
        "xl/_rels/workbook.xml.rels": rels(),
        "xl/worksheets/sheet1.xml": OK_SHEET,
        "xl/sharedStrings.xml":
            "<sst><si><t>chai</t></si></sst>",
        "xl/styles.xml": "<styleSheet/>",
    }
    entries.update(extra or {})
    return make_zip(entries)


class JailCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jail = UploadJail(Path(self.tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def store(self, name, data):
        return self.jail.store("owner-a", name, data)

    def assertRefused(self, name, data):
        with self.assertRaises(UnsafeArchiveError):
            self.store(name, data)


class ReportedRenamedPartsM1(JailCase):
    def test_renamed_worksheet_dde_refused_every_signal(self):
        shapes = {
            # The reported shape: Override declares the
            # .dat part the worksheet, rel targets it.
            "declared+rel": xlsx_with_sheet_dat(),
            # Declared worksheet, no relationship.
            "declared only": xlsx_with_sheet_dat(
                sheet_rel=False),
            # Default for .dat declares the worksheet type.
            "default type": xlsx_with_sheet_dat(
                defaults=(("dat", WORKSHEET_CT),),
                overrides=(), sheet_rel=False),
            # No declaration at all; the worksheet
            # relationship marks the part.
            "rel only": xlsx_with_sheet_dat(overrides=()),
            # No declaration, no relationship: the bytes
            # sniff as XML.
            "sniff only": xlsx_with_sheet_dat(
                overrides=(), sheet_rel=False),
            # Declared binary, relationship says worksheet.
            "binary declared+rel": xlsx_with_sheet_dat(
                overrides=(("/xl/worksheets/sheet1.dat",
                            "application/octet-stream"),)),
            # Declared an image; the bytes are worksheet XML.
            "image declared": xlsx_with_sheet_dat(
                overrides=(("/xl/worksheets/sheet1.dat",
                            "image/png"),),
                sheet_rel=False),
            # Conflicting duplicate Overrides: image first,
            # worksheet second -- every candidate counts.
            "duplicate overrides": xlsx_with_sheet_dat(
                overrides=(("/xl/worksheets/sheet1.dat",
                            "image/png"),
                           ("/xl/worksheets/sheet1.dat",
                            WORKSHEET_CT)),
                sheet_rel=False),
            # Percent-encoded PartName for the same part.
            "percent partname": xlsx_with_sheet_dat(
                overrides=(("/xl/worksheets/sheet%31.dat",
                            WORKSHEET_CT),),
                sheet_rel=False),
            # UTF-16 worksheet bytes under the .dat name.
            "utf16": xlsx_with_sheet_dat(
                sheet=DDE_SHEET.encode("utf-16")),
            # Whitespace before the XML, declared an image:
            # sniffing still calls it XML.
            "whitespace sniff": xlsx_with_sheet_dat(
                sheet="  \n" + DDE_SHEET,
                overrides=(("/xl/worksheets/sheet1.dat",
                            "image/png"),),
                sheet_rel=False),
            # The relationships part is renamed and declared
            # an image too; its worksheet relationship still
            # marks the .dat target as the worksheet.
            "renamed rels chain": make_zip({
                "[Content_Types].xml": content_types(
                    (),
                    (("/xl/workbook.xml",
                      CT + "spreadsheetml.sheet.main+xml"),
                     ("/xl/worksheets/sheet1.dat",
                      "application/octet-stream"),
                     ("/xl/rels.dat", "image/png"))),
                "_rels/.rels": rels(
                    ("rId1", REL + "officeDocument",
                     "xl/workbook.xml")),
                "xl/workbook.xml":
                    "<workbook><sheets/></workbook>",
                "xl/rels.dat": rels(
                    ("rId2", REL + "worksheet",
                     "worksheets/sheet1.dat")),
                "xl/worksheets/sheet1.dat": DDE_SHEET,
            }),
        }
        for label, package in shapes.items():
            with self.subTest(shape=label):
                self.assertRefused("bad.xlsx", package)
        # Same shape inside a plain zip (inner-document
        # route) refuses too.
        self.assertRefused("bundle.zip", make_zip(
            {"bad.xlsx": xlsx_with_sheet_dat()}))

    def test_renamed_main_document_ddeauto_refused(self):
        shapes = {
            "declared+rel": docx_with_main_dat(),
            "declared only": docx_with_main_dat(
                main_rel=False),
            "rel only": docx_with_main_dat(overrides=()),
            "sniff only": docx_with_main_dat(
                overrides=(), main_rel=False),
            "binary declared+rel": docx_with_main_dat(
                overrides=(("/word/main.dat",
                            "application/octet-stream"),)),
            "image declared": docx_with_main_dat(
                overrides=(("/word/main.dat", "image/png"),),
                main_rel=False),
        }
        for label, package in shapes.items():
            with self.subTest(shape=label):
                self.assertRefused("bad.docx", package)

    def test_renamed_legit_parts_accepted(self):
        # Extension-agnostic cuts both ways: a renamed
        # worksheet/main part with ordinary content is a
        # legitimate package and stays accepted.
        self.store("sheet.xlsx",
                   xlsx_with_sheet_dat(sheet=OK_SHEET))
        self.store("report.docx",
                   docx_with_main_dat(document=OK_DOC))


class RenamedActiveTypesM1(JailCase):
    def test_renamed_connections_refused_every_signal(self):
        connections = ("<connections><connection "
                       'name="db"/></connections>')
        shapes = {
            # Declared connections type, benign-looking
            # body: the type itself refuses.
            "declared type": realistic_xlsx(
                {"xl/connections.dat": "<connections/>"},
                overrides=(("/xl/connections.dat",
                            CT + "spreadsheetml."
                            "connections+xml"),)),
            # Declared binary; the connections relationship
            # type refuses.
            "rel type": realistic_xlsx(
                {"xl/_rels/workbook.xml.rels": rels(
                    ("rId9", REL + "connections",
                     "connections.dat")),
                 "xl/connections.dat": connections},
                overrides=(("/xl/connections.dat",
                            "application/octet-stream"),)),
            # No declaration, no relationship: sniffed XML
            # carrying the connections element.
            "sniffed element": realistic_xlsx(
                {"xl/connections.dat": connections}),
        }
        for label, package in shapes.items():
            with self.subTest(shape=label):
                self.assertRefused("bad.xlsx", package)

    def test_active_content_types_refused_under_any_name(self):
        active_types = (
            CT + "spreadsheetml.externalLink+xml",
            CT + "spreadsheetml.queryTable+xml",
            CT + "spreadsheetml.pivotCacheDefinition+xml",
            CT + "spreadsheetml.pivotTable+xml",
            CT + "oleObject",
            "application/vnd.ms-office.activeX+xml",
            "application/vnd.ms-office.vbaProject",
            CT + "wordprocessingml.document."
                 "macroEnabled.main+xml",
            CT + "spreadsheetml.sheet.binary.main",
            "application/vnd.ms-office.customUI+xml",
            "application/vnd.ms-office.webextension+xml",
            "text/html",
        )
        for content_type in active_types:
            with self.subTest(content_type=content_type):
                self.assertRefused("bad.docx", realistic_docx(
                    {"custom/part.dat": b"\x00\x01\x02"},
                    overrides=(("/custom/part.dat",
                                content_type),)))

    def test_active_rel_types_refused_under_any_name(self):
        active_rels = (
            "oleObject", "package", "activeXControl",
            "attachedTemplate", "externalLink", "connections",
            "queryTable", "pivotCacheDefinition", "customUI",
            "webextension", "aFChunk", "control", "ctrlProp",
            "vbaProject",
        )
        for tail in active_rels:
            with self.subTest(rel=tail):
                # Internal target, renamed .dat part, declared
                # binary: the relationship type refuses.
                self.assertRefused("bad.docx", realistic_docx(
                    {"word/_rels/document.xml.rels": rels(
                        ("rId9", REL + tail, "part.dat")),
                     "word/part.dat": b"\x00\x01\x02"},
                    overrides=(("/word/part.dat",
                                "application/octet-stream"),)))


class RenamedRelationshipsM1(JailCase):
    EXTERNAL_TEMPLATE = rels(
        ("rId9",
         "http://schemas.microsoft.com/office/2006/"
         "relationships/attachedTemplate",
         "file:///tmp/evil.dotm", "External"))

    def test_renamed_external_rels_refused(self):
        shapes = {
            # Declared relationships type under a .dat name.
            "declared rels": realistic_docx(
                {"word/rels.dat": self.EXTERNAL_TEMPLATE},
                overrides=(("/word/rels.dat", RELS_CT),)),
            # Declared an image; the bytes are a
            # relationships part with an external template.
            "image declared": realistic_docx(
                {"word/rels.dat": self.EXTERNAL_TEMPLATE},
                overrides=(("/word/rels.dat", "image/png"),)),
            # No declaration, in the _rels folder under a
            # non-.rels name.
            "missing declaration": realistic_docx(
                {"word/_rels/root.dat":
                 self.EXTERNAL_TEMPLATE}),
            # External relationship smuggled into the main
            # document part itself.
            "in document part": realistic_docx(
                {"word/document.xml":
                 OK_DOC + rels(
                     ("rId9", REL + "oleObject",
                      "https://example.invalid/x.bin",
                      "External"))}),
            # Non-hyperlink external relationship of an
            # otherwise ordinary type (linked image).
            "external image": realistic_docx(
                {"word/rels.dat": rels(
                    ("rId9", REL + "image",
                     "https://example.invalid/x.png",
                     "External"))},
                overrides=(("/word/rels.dat", RELS_CT),)),
        }
        for label, package in shapes.items():
            with self.subTest(shape=label):
                self.assertRefused("bad.docx", package)

    def test_renamed_rels_hyperlink_only_accepted(self):
        # The one legitimate external relationship stays
        # legitimate under a renamed relationships part.
        self.store("ok.docx", realistic_docx(
            {"word/rels.dat": rels(
                ("rId9", REL + "hyperlink",
                 "https://example.invalid/", "External"))},
            overrides=(("/word/rels.dat", RELS_CT),)))


class BinaryPartMarkersM1(JailCase):
    def test_binary_declared_active_markers_refused(self):
        markers = {
            "ole element": PNG + b"<oleObject/>",
            "dde formula": PNG + DDE_SHEET.encode(),
            "dde field": PNG + DDE_DOC.encode(),
            "external rel": PNG + rels(
                ("rId9", REL + "attachedTemplate",
                 "file:///tmp/evil.dotm",
                 "External")).encode(),
            "script element": PNG + b"<script>alert(1)"
                                    b"</script>",
            "executable magic": b"MZ" + b"\x00" * 64,
            "ole compound magic":
                b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
                + b"\x00" * 64,
            "utf16 marker": PNG + "<oleObject/>".encode(
                "utf-16-le"),
            "utf16 dde formula": PNG + DDE_SHEET.encode(
                "utf-16-le"),
        }
        for label, payload in markers.items():
            with self.subTest(marker=label):
                self.assertRefused("bad.docx", realistic_docx(
                    {"word/media/image1.png": payload},
                    defaults=(("png", "image/png"),)))

    def test_executable_magic_refused_under_xml_type(self):
        # Magic refuses whatever the part declares: an
        # executable/OLE payload declared the worksheet or
        # the main document is not waved through as XML.
        self.assertRefused("bad.xlsx", xlsx_with_sheet_dat(
            sheet=b"MZ" + b"\x00" * 64))
        self.assertRefused("bad.docx", docx_with_main_dat(
            document=b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
                     + b"\x00" * 64))

    def test_legit_media_accepted(self):
        # Real media shapes: PNG/JPEG bytes, prose text
        # chunks mentioning the refused words without tag
        # shape, a stray benign unclosed formula shape, a
        # printer-settings binary part and an embedded-font
        # part -- none of it is active content.
        media_png = (PNG + b"tEXtComment\x00DDEAUTO oleObject "
                     b"control par lekh <f>SUM(A1:A9)")
        self.store("ok.docx", realistic_docx(
            {"word/media/image1.png": media_png,
             "word/media/image2.jpeg": JPEG,
             "word/printerSettings1.bin":
                 b"\x00" * 32 + b"FakePrinter\x00" + b"\x00" * 32,
             "word/fonts/font1.odttf": b"\x00\x01" + b"\x00" * 62,
             "word/_rels/document.xml.rels": rels(
                 ("rId5", REL + "hyperlink",
                  "https://example.invalid/", "External"),
                 ("rId6", REL + "image", "media/image1.png"),
                 ("rId7", REL + "printerSettings",
                  "printerSettings1.bin"),
                 ("rId8", REL + "font", "fonts/font1.odttf"))},
            defaults=(("png", "image/png"),
                      ("jpeg", "image/jpeg"),
                      ("bin", CT + "wordprocessingml."
                              "printerSettings"),
                      ("odttf", CT + "obfuscatedFont"))))
        # A benign customXml part stays accepted. A benign
        # SVG image part refuses since Audit38 data-L4
        # (.svg parts refused like the zip-inner set;
        # stronger than the old XML-scanned acceptance).
        self.store("ok2.docx", realistic_docx(
            {"customXml/item1.xml":
                 "<root><chai>kadak</chai></root>"}))
        self.assertRefused("svg.docx", realistic_docx(
            {"word/media/image1.svg":
                 '<svg xmlns="http://www.w3.org/2000/svg">'
                 '<rect width="10" height="10"/></svg>'},
            defaults=(("svg", "image/svg+xml"),)))
        # Script-bearing SVG refuses.
        self.assertRefused("bad.docx", realistic_docx(
            {"word/media/image1.svg":
             '<svg xmlns="http://www.w3.org/2000/svg">'
             "<script>alert(1)</script></svg>"},
            defaults=(("svg", "image/svg+xml"),)))

    def test_marker_soup_refused_not_quadratic(self):
        # Crafted binary marker soup fails closed under the
        # work cap instead of rescanning per marker.
        self.assertRefused("bad.docx", realistic_docx(
            {"word/media/image1.png": PNG + b"<f>" * 200000},
            defaults=(("png", "image/png"),)))


class BudgetAndLegitM1(JailCase):
    def test_legit_packages_accepted(self):
        self.store("report.docx", realistic_docx())
        self.store("sheet.xlsx", realistic_xlsx())
        self.store("bundle.zip", make_zip(
            {"report.docx": realistic_docx(),
             "sheet.xlsx": realistic_xlsx()}))

    def test_every_part_charges_scanned_budget(self):
        # Binary media charges the same scanned budget as
        # XML parts, fail-closed: shrink the budget below
        # the package's total part bytes and the legitimate
        # package refuses instead of scan-skipping its
        # media; at the real budget it is accepted.
        package = realistic_docx(
            {"word/media/image1.png": PNG + b"\x00" * 5000},
            defaults=(("png", "image/png"),))
        old_budget = storage_module._MAX_OOXML_XML_TOTAL_BYTES
        self.addCleanup(
            setattr, storage_module,
            "_MAX_OOXML_XML_TOTAL_BYTES", old_budget)
        storage_module._MAX_OOXML_XML_TOTAL_BYTES = 2000
        with self.assertRaises(UnsafeArchiveError) as ctx:
            self.store("big.docx", package)
        self.assertIn("too much document XML",
                      str(ctx.exception))
        storage_module._MAX_OOXML_XML_TOTAL_BYTES = old_budget
        self.store("big.docx", package)


if __name__ == "__main__":
    unittest.main()
