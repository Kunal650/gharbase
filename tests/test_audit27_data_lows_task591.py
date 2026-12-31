"""Task 591: Audit27 data Low L1 regression pins.

L1: dense OOXML content tags (formula cells) walked per tag
even when identical -- zip of 4 inner .xlsx, ~2.1 MB sheet
XML of <f>SUM(...)</f> cells: 1.372 s store / 1.519 s
extract identical, 1.799 s / 1.808 s distinct, vs 0.367 s
paragraph control (bounded by the 16 MiB XML budget).

Fix: a count-proof bulk verdict for dense plain-spelling
formula elements (and https hyperlink elements) outside
windows around active-call matches; stripped elements plus
content-tag openings inside the residual windows must equal
every content-tag opening in the part, residual windows are
judged tag by tag, and anything unaccounted (refuse/field/
attr-shape tags, prefixed or upper-case spellings, nested/
unclosed/oversized formulas, structured-reference or
quoted-sheet content, a gate-bypass character) falls back
to the original per-tag walk. No verdict changes: the
tails below are differential verdicts (dense benign base
plus one hostile/benign shape, at the end and at the
start), checked against the pre-fix module during
development. Audit27 Mediums (CSV entering-quote, PDF
comment-separator, SVG shape tags, gate-bypass folding)
are Task 587's parallel branch and are not touched here;
the gate-bypass shape below pins only that this slice
falls back on it.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit27_data_lows_task591 -v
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

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError

CT = ('<?xml version="1.0"?><Types xmlns="http://schemas.'
      'openxmlformats.org/package/2006/content-types">'
      '<Default Extension="xml" ContentType="application/xml"/>'
      '</Types>')

DENSE = '<c r="A1"><f>SUM(B1:B9)</f><v>1</v></c>' * 2000
DENSE_DISTINCT = "".join(
    f'<c r="A{i}"><f>SUM(B{i}:B{i + 9})</f><v>{i}</v></c>'
    for i in range(2000))


def bulk(body):
    return S._ooxml_dense_content_bulk_verdict(
        body, S._ooxml_lowered_gate_text(body))


def zip_of(entries):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return bio.getvalue()


def xlsx_of(body):
    return zip_of([
        ("[Content_Types].xml", CT),
        ("xl/workbook.xml", "<workbook/>"),
        ("xl/worksheets/sheet1.xml",
         "<sheet>" + body + "</sheet>")])


class BulkProofEngages(unittest.TestCase):
    """The dense shapes from the finding take the bulk
    proof (not merely a faster walk) and stay benign."""

    def assertBulkBenign(self, body):
        self.assertIs(bulk(body), False)
        self.assertFalse(S._ooxml_xml_has_active(body))
        self.assertFalse(S._ooxml_marker_text_has_active(body))

    def test_identical_formula_cells(self):
        self.assertBulkBenign(DENSE)

    def test_distinct_formula_cells(self):
        self.assertBulkBenign(DENSE_DISTINCT)

    def test_shared_formula_attrs(self):
        self.assertBulkBenign("".join(
            f'<c r="A{i}"><f t="shared" ref="A{i}:B{i}" '
            f'si="{i}">SUM(B{i}:B{i + 9})</f><v>{i}</v></c>'
            for i in range(2000)))

    def test_entity_comparison_formulas(self):
        self.assertBulkBenign(
            "<c><f>IF(A1&gt;1,B1,C1)</f></c>" * 2000)

    def test_trigger_substring_names(self):
        # copy/caller/cell1 defeat the judge's substring fast
        # path but are not active calls.
        self.assertBulkBenign(
            "<c><f>COPY1+CALLER(1)+CELL1</f></c>" * 2000)

    def test_defined_names_and_formula1(self):
        self.assertBulkBenign(
            '<definedName name="x">Sheet1!$A$1</definedName>'
            * 1000
            + "<formula1>SUM(A1:A9)</formula1>" * 1000)

    def test_https_hyperlink_elements(self):
        self.assertBulkBenign(
            '<hyperlink href="https://e.invalid/x">y'
            "</hyperlink>" * 2000)
        self.assertBulkBenign(
            '<hyperlink href="https://e.invalid/x"/>' * 2000)

    def test_trigger_prose_elsewhere(self):
        # One trigger-word paragraph does not re-arm the walk.
        self.assertBulkBenign(
            DENSE + "<w:t>copy cell info hyperlink</w:t>")


# (tail, xml verdict, marker verdict) with the tail after a
# dense benign base; the same verdicts hold at the start
# except the unclosed/mismatched shapes, whose close is
# supplied by the dense base there (pinned separately).
TAILS = [
    ('<f>WEBSERVICE("x")</f>', True, True),
    ("<f>DDE|1</f>", True, True),
    ("<f>[Book.xlsx]Sheet1!A1</f>", True, True),
    ("<f>'C:\\Book'!A1</f>", True, True),
    ("<f>&apos;C:\\Book&apos;!A1</f>", True, True),
    ('<f>HYPERLINK("javascript:x","y")</f>', True, True),
    ('<f>HYPERLINK("https://e.invalid","y")</f>',
     False, False),
    ('<f>CELL("filename")</f>', True, True),
    ('<f>CELL("width")</f>', False, False),
    ("<script>x</script>", True, True),
    ('<hyperlink href="javascript:x">y</hyperlink>',
     True, True),
    ('<hyperlink href="https://e.invalid">y</hyperlink>',
     False, False),
    ('<hyperlink location="javascript:x">y</hyperlink>',
     True, True),
    ("<w:instrText> DDEAUTO </w:instrText>", True, True),
    ("<w:instrText> PAGE </w:instrText>", False, False),
    # Nested formula: the walk ends the outer formula at
    # the inner close, so the trailing call is plain text.
    ("<f>SUM(A1)+<f>SUM(B1)</f>+WEBSERVICE(1)</f>",
     False, False),
    ("<f>SUM(A1)</formula>", True, False),
    ("<f>Table1[Amount]</f>", False, False),
    ("<f>'My Sheet'!A1</f>", False, False),
    ("<f>IF(A1&gt;1,B1,C1)</f>", False, False),
    ("<f>COPY1+CALLER(1)</f>", False, False),
    ('<f>REGISTER.ID("x")</f>', True, True),
    ('<f>DDEAUTO("x")</f>', True, True),
    ('<f>_xlfn.PY("x")</f>', True, True),
    ("<f>INDIRECT(A1)</f>", True, True),
    ('<c note="<f>WEBSERVICE(1)</f>">x</c>', True, True),
    ('<f a=">SUM(A1)</f>">DDE|1</f>', True, True),
    ("<F>SUM(A1)</F>", False, False),
    ("<x:f>SUM(A1)</x:f>", False, False),
    ("<f/>", False, False),
    ("<f>SUM(A1)", True, False),
    ('<definedName name="x">[Book]Sheet1!$A$1'
     "</definedName>", True, True),
    ("<w:t>copy cell info hyperlink prose</w:t>",
     False, False),
    ('<f>SUM("WEBSERVICE(")</f>', False, False),
    ('<w:fldChar w:fldCharType="begin"/>'
     "<w:instrText> DDEAUTO </w:instrText>"
     '<w:fldChar w:fldCharType="end"/>', True, True),
]


class DifferentialTails(unittest.TestCase):
    def test_tails_after_dense_base(self):
        for tail, xml, marker in TAILS:
            with self.subTest(tail=tail):
                self.assertIs(
                    S._ooxml_xml_has_active(DENSE + tail), xml)
                self.assertIs(
                    S._ooxml_marker_text_has_active(
                        DENSE + tail), marker)

    def test_tails_before_dense_base(self):
        for tail, xml, marker in TAILS:
            if tail in ("<f>SUM(A1)</formula>", "<f>SUM(A1)"):
                continue  # dense base supplies the close
            with self.subTest(tail=tail):
                self.assertIs(
                    S._ooxml_xml_has_active(tail + DENSE), xml)
                self.assertIs(
                    S._ooxml_marker_text_has_active(
                        tail + DENSE), marker)

    def test_active_at_end_takes_bulk_proof(self):
        # The hostile tail is judged in its residual window;
        # the dense base does not fall back to the walk.
        body = DENSE + '<f>WEBSERVICE("x")</f>'
        self.assertIs(bulk(body), True)
        body = '<f>WEBSERVICE("x")</f>' + DENSE
        self.assertIs(bulk(body), True)


class FallbackShapes(unittest.TestCase):
    """Shapes the bulk proof does not summarise keep the
    original walk and its verdicts."""

    def assertFallback(self, body, xml):
        self.assertIsNone(bulk(body))
        self.assertIs(S._ooxml_xml_has_active(body), xml)

    def test_dense_cell_width_calls(self):
        self.assertFallback(
            '<c><f>CELL("width")</f></c>' * 2000, False)

    def test_dense_structured_refs(self):
        self.assertFallback(
            "<c><f>Table1[Amount]</f></c>" * 2000, False)

    def test_dense_quoted_sheet_refs(self):
        self.assertFallback(
            "<c><f>'My Sheet'!A1</f></c>" * 2000, False)

    def test_dense_instr_text(self):
        self.assertFallback(
            "<w:instrText> PAGE </w:instrText>" * 2000, False)

    def test_dense_uppercase_and_prefixed(self):
        self.assertFallback("<c><F>SUM(A1)</F></c>" * 2000,
                            False)
        self.assertFallback(
            "<c><x:f>SUM(A1)</x:f></c>" * 2000, False)

    def test_gate_bypass_char_falls_back(self):
        # Audit27 data-M4 (Task 587) merged canonical v93
        # folds the bypass character at the gate, so at
        # merge v94 the bulk proof decides (benign False)
        # instead of falling back; verdict unchanged.
        self.assertIs(bulk("ſ" + DENSE), False)
        self.assertIs(S._ooxml_xml_has_active("ſ" + DENSE),
                      False)

    def test_small_part_falls_back(self):
        self.assertFallback("<f>SUM(A1)</f>" * 3, False)


class StoreExtractShapes(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000)

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def test_zip_of_dense_xlsx_store_extract(self):
        # The Audit27 L1 shape: 4 inner .xlsx, ~2.1 MB sheet
        # XML each, identical and distinct cells. Generous
        # bound for the shared VM; the bulk-engagement pins
        # above carry the order-of-magnitude claim.
        for label, body in (
                ("identical",
                 '<c r="A1"><f>SUM(B1:B9)</f><v>1</v></c>'
                 * 40000),
                ("distinct", "".join(
                    f'<c r="A{i}"><f>SUM(B{i}:B{i + 9})</f>'
                    f"<v>{i}</v></c>" for i in range(40000)))):
            with self.subTest(label=label):
                inner = xlsx_of(body)
                data = zip_of([(f"s{i}.xlsx", inner)
                               for i in range(4)])
                start = time.perf_counter()
                record = self.jail.store(
                    "owner1", "a.zip", io.BytesIO(data))
                _rec, names = self.jail.extract_zip(
                    "owner1", record.id)
                elapsed = time.perf_counter() - start
                self.assertEqual(len(names), 4)
                self.assertLess(elapsed, 6.0)

    def test_dense_xlsx_active_tail_refused(self):
        inner = xlsx_of(DENSE + '<f>WEBSERVICE("x")</f>')
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", "a.xlsx",
                            io.BytesIO(inner))

    def test_dense_xlsx_benign_stored(self):
        record = self.jail.store(
            "owner1", "a.xlsx",
            io.BytesIO(xlsx_of(DENSE_DISTINCT)))
        self.assertGreater(record.size, 0)

    def test_marker_relationship_still_judged(self):
        # A proven-benign content tier in a binary-declared
        # part still takes the relationship-marker walk.
        rel = ('<Relationship Type="http://e.invalid/'
               'oleObject" Target="x.bin"/>')
        self.assertTrue(
            S._ooxml_marker_text_has_active(DENSE + rel))
        self.assertFalse(
            S._ooxml_marker_text_has_active(DENSE))


if __name__ == "__main__":
    unittest.main()
