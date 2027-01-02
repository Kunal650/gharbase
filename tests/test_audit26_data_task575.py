"""Task 575: Audit26 data Mediums M1/M2/M3 regression pins.

M1: nested OOXML -- a 3,958 B outer zip with eight inner
.docx (~15.2 MiB ordinary <w:p> XML) stored in 14.493 s,
extract re-paid 10.584 s, and the inner XML expansion
escaped scanned-inner accounting (quota charged 54,046 B).
The content-tag vocabulary is now a letter-trie gate on
the lowered part (original walk on gate hits), and the
expanded inner part total is charged against the
scanned-inner cap before any part is scanned.

M2: quoted-cells line + formula at end -- 1 MiB CSV
refused in 4.589 s, 4 MiB in 19.420 s, per-quoted-span
suppressor walk. Long lines now take the Audit25 bulk
transform, which is exactly the suppressor's effective
line when the line does not enter quote state; the bulk
verdict judges the transformed lines directly instead
of re-transforming the candidate line.

M3: PDF obj-header + distinct /Next refs defeated the
Audit25 bulk proof's eager edge extraction -- a
1,425,918 B zip of eight inner PDFs stored in 5.281 s,
extract re-paid. Simple-dict prefixes are now proved
complete by count and their edges deferred until
OpenAction refs and URI/oversized targets coexist (or
the graph cap needs the exact count).

Verdicts are unchanged (differentially checked against
the pre-fix module on benign + hostile shapes during
development); the one intended verdict change is M1
accounting: combined scanned content past the
scanned-inner cap now refuses where the inner OOXML
expansion previously escaped the charge. Timing bounds
are generous for the shared VM; they pin the order of
magnitude against the pre-fix seconds, not a race.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit26_data_task575 -v
"""

from __future__ import annotations

import io
import os
import random
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError

MB = 1024 * 1024
CT = ('<?xml version="1.0"?><Types xmlns="http://schemas.'
      'openxmlformats.org/package/2006/content-types">'
      '<Default Extension="xml" '
      'ContentType="application/xml"/></Types>')


def make_zip(entries, pad_bytes=0):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if pad_bytes:
            z.writestr("word/printerSettings/printerSettings1.bin",
                       random.Random(1).randbytes(pad_bytes))
    return bio.getvalue()


def rep(unit, size):
    return (unit * ((size // len(unit)) + 1))[:size]


def docx(xml_bytes, unit="<w:p><w:r><w:t>hello</w:t></w:r></w:p>",
         pad_bytes=0):
    xml = ('<?xml version="1.0"?><w:document><w:body>'
           + rep(unit, xml_bytes) + "</w:body></w:document>")
    return make_zip([("[Content_Types].xml", CT),
                     ("word/document.xml", xml)],
                    pad_bytes=pad_bytes)


def next_pdf(count=40000):
    return (b"%PDF-1.7\n" + b"".join(
        b"%d 0 obj<</Next %d 0 R>>endobj\n" % (i, i + 1)
        for i in range(count)) + b"\n%%EOF")


class JailCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir="/tmp")
        self.jail = UploadJail(
            os.path.join(self.td.name, "jail"),
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000)

    def tearDown(self):
        self.jail.close()
        self.td.cleanup()

    def assertStored(self, name, data):
        record = self.jail.store("owner1", name, io.BytesIO(data))
        self.assertEqual(record.size, len(data))
        return record

    def assertRefused(self, name, data):
        with self.assertRaises(ValidationError):
            self.jail.store("owner1", name, io.BytesIO(data))

    def assertStoredUnder(self, name, data, bound=6.0):
        start = time.perf_counter()
        record = self.assertStored(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")
        return record

    def assertRefusedUnder(self, name, data, bound=4.0):
        start = time.perf_counter()
        self.assertRefused(name, data)
        elapsed = time.perf_counter() - start
        self.assertLess(
            elapsed, bound,
            f"{name} ({len(data)} B) took {elapsed:.3f}s")


class TestM1NestedOoxmlFast(JailCase):
    def test_zip_eight_inner_docx_store_and_extract(self):
        inner = docx(int(1.9 * MB))
        data = make_zip([(f"d{i}.docx", inner)
                         for i in range(8)])
        self.assertLess(len(data), 10000)
        record = self.assertStoredUnder("a.zip", data, bound=8.0)
        start = time.perf_counter()
        _record, names = self.jail.extract_zip(
            "owner1", record.id)
        self.assertLess(time.perf_counter() - start, 8.0)
        self.assertEqual(len(names), 8)

    def test_direct_docx_paragraph_xml(self):
        # Distinct paragraph text, as a real document
        # carries (identical repeats trip the per-entry
        # compression-ratio cap before the XML scan).
        rng = random.Random(5)
        words = ["nadi", "gaon", "raat", "kahani", "dost",
                 "bazaar", "subah", "kitaab", "mohalla",
                 "safar", "chai", "mausam"]
        body = "".join(
            "<w:p><w:r><w:t>"
            + " ".join(rng.choice(words) for _ in range(12))
            + "</w:t></w:r></w:p>"
            for _ in range(30000))
        xml = ('<?xml version="1.0"?><w:document><w:body>'
               + body + "</w:body></w:document>")
        data = make_zip([("[Content_Types].xml", CT),
                         ("word/document.xml", xml)])
        self.assertStoredUnder("a.docx", data, bound=6.0)

    def test_dense_formula_cells_store(self):
        unit = '<c r="A1"><f>SUM(B1:B9)</f><v>1</v></c>'
        xml = ('<?xml version="1.0"?><Types/>')
        sheet = ('<sheet>' + rep(unit, 900000) + '</sheet>')
        data = make_zip([("[Content_Types].xml", CT),
                         ("xl/workbook.xml", "<workbook/>"),
                         ("xl/worksheets/sheet1.xml", sheet)],
                        pad_bytes=50000)
        self.assertStoredUnder("a.xlsx", data, bound=6.0)

    def test_gate_vocabulary_sync(self):
        # Every content-tag name hits both the walk pattern
        # and the lowered gate; benign paragraph tags hit
        # neither.
        for name in S._OOXML_CONTENT_TAG_NAMES:
            self.assertTrue(
                S._OOXML_CONTENT_TAG_RE.search(f"<w:{name}>"),
                name)
            self.assertTrue(
                S._OOXML_CONTENT_GATE_RE.search(f"<w:{name}>"),
                name)
        for benign in ("<w:p>", "<w:r>", "<w:t>", "<w:body>",
                       "<c>", "<v>", "<row>"):
            self.assertFalse(
                S._OOXML_CONTENT_GATE_RE.search(benign), benign)


class TestM1RefusalsPreserved(JailCase):
    def test_inner_docx_dde_field_refused(self):
        evil = docx(2000, unit="<w:p><w:r><w:t>hello</w:t>"
                               "</w:r></w:p>")
        xml = ('<?xml version="1.0"?><w:document><w:body>'
               '<w:instrText>DDEAUTO c</w:instrText>'
               + rep("<w:p><w:r><w:t>hello</w:t></w:r></w:p>",
                     MB)
               + "</w:body></w:document>")
        evil = make_zip([("[Content_Types].xml", CT),
                         ("word/document.xml", xml)])
        self.assertRefused(
            "a.zip", make_zip([("d0.docx", evil)]))

    def test_formula_active_function_refused(self):
        sheet = ('<sheet><c><f>WEBSERVICE('
                 '"https://example.invalid")</f></c></sheet>')
        data = make_zip([("[Content_Types].xml", CT),
                         ("xl/workbook.xml", "<workbook/>"),
                         ("xl/worksheets/sheet1.xml", sheet)])
        self.assertRefused("a.xlsx", data)

    def test_svg_handler_and_escaped_script_refused(self):
        self.assertTrue(S._ooxml_xml_has_active(
            '<svg><rect onclick="x"/></svg>'))
        # IGNORECASE-only foldings bypass the lowered gate.
        self.assertTrue(S._ooxml_xml_has_active('<ſcript/>'))
        self.assertFalse(S._ooxml_xml_has_active(
            '<w:p>form line image shape group</w:p>'))

    def test_expanded_inner_xml_charged_to_scanned_cap(self):
        # Scanned-inner cap is 4x max_file_bytes. With a
        # 1 MiB per-file cap the cap is 4 MiB: ~2.5 MiB of
        # inner PDFs plus a docx expanding to ~1.9 MiB of
        # XML crosses it only when the expansion is
        # charged honestly (the docx file itself is ~7 KB).
        jail = UploadJail(
            os.path.join(self.td.name, "small"),
            max_file_bytes=MB,
            max_owner_bytes=2_000_000_000,
            max_owner_files=100000)
        try:
            pdf = (b"%PDF-1.7\n"
                   + rep(b"1 0 obj<</Type/Page>>endobj\n",
                         850000)
                   + b"%%EOF")
            entries = [(f"p{i}.pdf", pdf) for i in range(3)]
            entries.append(("d.docx", docx(int(1.9 * MB))))
            data = make_zip(entries, pad_bytes=120000)
            with self.assertRaises(ValidationError):
                jail.store("owner1", "a.zip", io.BytesIO(data))
            # The same docx alone is well under the cap.
            record = jail.store(
                "owner1", "b.zip",
                io.BytesIO(make_zip(
                    [("d.docx", docx(int(1.9 * MB)))])))
            self.assertGreater(record.size, 0)
        finally:
            jail.close()


class TestM2QuotedCellsFast(JailCase):
    def test_quoted_cells_formula_at_end_refused_fast(self):
        line = ((',"a"' * (MB // 4)) + ',=x\n').encode()
        self.assertRefusedUnder("a.csv", line, bound=4.0)
        self.assertRefusedUnder("a.txt", line, bound=4.0)

    def test_quoted_cells_no_formula_stores(self):
        line = ((',"a"' * (MB // 4)) + '\n').encode()
        self.assertStoredUnder("a.csv", line, bound=4.0)

    def test_textjoin_args_refused_fast(self):
        line = ('=TEXTJOIN(",",TRUE' + ',"a"' * 100000
                + ')\n').encode()
        self.assertRefusedUnder("a.csv", line, bound=4.0)

    def test_other_delim_and_formula_segment_refused_fast(self):
        self.assertRefusedUnder(
            "a.csv", ((';"a,b"' * (MB // 6)) + ',=x\n').encode(),
            bound=4.0)
        self.assertRefusedUnder(
            "a.csv", ((',"=a"' * (MB // 5)) + ',x\n').encode(),
            bound=4.0)

    def test_benign_quoted_formula_text_stores(self):
        # Quoted cells whose content merely mentions a
        # formula are data, not formula cells.
        line = ((',"a,=b"' * 50000) + '\n').encode()
        self.assertStoredUnder("a.csv", line, bound=4.0)
        self.assertStored("a.csv", b'"a,=b","c,=d"\n')
        self.assertRefused("a.csv", b'"a",=b\n')
        self.assertRefused("a.csv", b'a,"b;=c"\n')

    def test_suppressor_semantics_kept(self):
        cases = [
            ('"a,=b"', False, ("x", False)),
            ('x;"a,=b"', False, ('x;"a,=b"', False)),
            ('a,"b;=c"', False, ('a,"b;=c"', False)),
            ('"=a,b"', False, ('"=a,b"', False)),
            ('"abc', False, ("x", True)),
            ('abc",def', True, ("x,def", False)),
            ('abc', True, ("x", True)),
            (',"x",,"y",', False, (",x,,x,", False)),
            ('""', False, ("x", False)),
            ('"""', False, ("x", True)),
        ]
        for line, in_quote, expected in cases:
            self.assertEqual(
                UploadJail._suppress_safe_quoted(line, in_quote),
                expected, line)
        # Long-line bulk transform is the exact effective
        # line, residual quotes included.
        long_line = ',"a"' * 5000 + ',"=b",x\n'
        self.assertEqual(
            UploadJail._suppress_safe_quoted(long_line, False),
            (',x' * 5000 + ',"=b",x\n', False))


class TestM3DistinctNextFast(JailCase):
    def test_direct_distinct_next_stores_fast(self):
        self.assertStoredUnder("a.pdf", next_pdf(), bound=4.0)

    def test_zip_eight_inner_pdfs_store_and_extract(self):
        pdf = next_pdf()
        data = make_zip([(f"p{i}.pdf", pdf) for i in range(8)])
        record = self.assertStoredUnder("a.zip", data, bound=6.0)
        start = time.perf_counter()
        _record, names = self.jail.extract_zip(
            "owner1", record.id)
        self.assertLess(time.perf_counter() - start, 6.0)
        self.assertEqual(len(names), 8)

    def test_dense_cropbox_stores_big_cropbox_refused(self):
        dense = (b"%PDF-1.7\n"
                 + b"1 0 obj<</CropBox[0 0 1 1]>>endobj\n"
                 * 40000 + b"%%EOF")
        self.assertStoredUnder("a.pdf", dense, bound=4.0)
        self.assertRefused(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</CropBox[0 0 99999 1]>>"
            b"endobj\n%%EOF")
        self.assertRefused(
            "a.pdf",
            b"%PDF-1.7\n1 0 obj<</CropBox[0 0 1 1]"
            b"/UserUnit 1000>>endobj\n%%EOF")


class TestM3RefusalsPreserved(JailCase):
    def test_reachable_uri_via_distinct_chain_refused(self):
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
                + b"".join(
                    b"%d 0 obj<</Next %d 0 R>>endobj\n"
                    % (i, i + 1) for i in range(2, 2002))
                + b"2002 0 obj<</S/URI/URI(https://"
                  b"example.invalid/)>>endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_unreachable_uri_stores(self):
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
                b"2 0 obj<</Next 3 0 R>>endobj\n"
                b"4 0 obj<</S/URI/URI(https://"
                  b"example.invalid/)>>endobj\n%%EOF")
        self.assertStored("a.pdf", data)

    def test_multi_next_reachable_uri_refused(self):
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
                b"2 0 obj<</Next 3 0 R/Next 4 0 R>>endobj\n"
                b"4 0 obj<</S/URI>>endobj\n%%EOF")
        self.assertRefused("a.pdf", data)

    def test_chain_across_chunks_refused(self):
        # OpenAction in the first chunk, URI object after
        # >256 KiB of distinct /Next dicts: deferred
        # batches materialise when the target arrives.
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
                + b"".join(
                    b"%d 0 obj<</Next %d 0 R>>endobj\n"
                    % (i, i + 1) for i in range(2, 12002))
                + b"12002 0 obj<</S/URI>>endobj\n%%EOF")
        self.assertGreater(len(data), 256 * 1024)
        self.assertRefused("a.pdf", data)

    def test_graph_cap_distinct_refused_repeated_stores(self):
        distinct = next_pdf(100005)
        self.assertRefused("a.pdf", distinct)
        repeated = (b"%PDF-1.7\n"
                    + b"1 0 obj<</Next 2 0 R>>endobj\n"
                    * 100005 + b"%%EOF")
        self.assertStoredUnder("a.pdf", repeated, bound=6.0)

    def test_malformed_next_not_deferred_past_refusal(self):
        data = (b"%PDF-1.7\n"
                b"1 0 obj<</OpenAction 2 0 R>>endobj\n"
                b"2 0 obj<</Next foo>>endobj\n"
                b"3 0 obj<</S/URI>>endobj\n%%EOF")
        # Malformed /Next breaks the count proof and takes
        # the exact walk; the URI object is unreachable
        # through it, exactly as before.
        self.assertStored("a.pdf", data)


if __name__ == "__main__":
    unittest.main()
