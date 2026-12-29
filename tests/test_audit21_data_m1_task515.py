"""Task 515: Audit21 data Medium M1 regression pins.

M1 Upload validation scans ran ~0.1-0.5 MB/s on quote/tag-dense
shapes: fully-quoted CSV paid per-line suppressor index builds,
srcset-dense text paid per-candidate URL judging with a rebuilt
lstrip set, and OpenAction-dense PDFs paid duplicate gap/main
walks plus per-dict span judges. The fix is fast paths that are
provably verdict-identical: a formula-char / raw-regex gate
before CSV/TXT suppression (suppression replaces spans with x,
which can only block a formula match), a scheme-prefix gate
for srcset candidates, substring gates for style/srcset/
handler/scheme judges, an anchored-regex scheme judge, and
flat-dict / escaped-present / gap-skip gates for PDF dicts.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit21_data_m1_task515 -v
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import storage as S
from gharbase.storage import UploadJail, ValidationError


class CsvGateSemantics(unittest.TestCase):
    def test_quoted_benign_and_formula_shapes(self):
        cases = [
            ('"a","b"\n', None),
            ('"a=1","b=2"\n', None),
            ('"a,=b"\n', None),          # safe quoted span
            ('x;"a,=b"\n', "formula"),   # other-delim span
            ('"=a,b"\n', "formula"),     # formula segment
            ('a,=2+2\n', "formula"),
            ('"a",-5\n', None),          # signed number
            ('"a",-x\n', "formula"),
            ('a,@cmd\n', "formula"),
            ('plain,text\n', None),
        ]
        for line, expected in cases:
            verdict, _ = UploadJail._csv_line_check(line, False)
            self.assertEqual(verdict, expected, line)

    def test_multiline_quote_state_kept(self):
        # A quoted cell spanning lines: the formula-looking
        # middle line is data, the line after the close is not.
        text = '"abc\n,=not-a-formula\ndef",x\n'
        self.assertIsNone(UploadJail._csv_stream_check(
            lambda: io.StringIO(text)))
        text = '"abc\ndef",x\n,=formula\n'
        self.assertEqual(UploadJail._csv_stream_check(
            lambda: io.StringIO(text)), "formula")
        # Unclosed quote from line start stays in quote; a
        # quote after a delimiter does not enter.
        self.assertEqual(
            UploadJail._csv_line_check('"abc\n', False),
            (None, True))
        self.assertEqual(
            UploadJail._csv_line_check('a,"abc\n', False),
            (None, False))
        self.assertEqual(
            UploadJail._csv_line_check('def"\n', True),
            (None, False))
        self.assertEqual(
            UploadJail._csv_line_check('def\n', True),
            (None, True))

    def test_huge_cell_and_nul_still_refused(self):
        verdict, _ = UploadJail._csv_line_check(
            "a" * 200000 + "\n", False)
        self.assertEqual(verdict, "too_large")
        verdict, _ = UploadJail._csv_line_check("a\x00b\n", False)
        self.assertEqual(verdict, "formula")

    def test_txt_gate_semantics(self):
        cases = [
            ('<img srcset="a.png 1x, b.png 2x">', False),
            ('notes = draft\n', False),
            ('a\t-5\n', False),
            ('a\t-x\n', True),
            ('x,=cmd\n', True),
            ('"a\t-x"\n', False),   # quoted tab cell is data
        ]
        for line, expected in cases:
            hit, _ = UploadJail._txt_line_check(line, False)
            self.assertEqual(hit, expected, line)


class TextGateSemantics(unittest.TestCase):
    def test_srcset_and_style_shapes(self):
        benign = [
            '<img srcset="a.png 1x, b.png 2x">',
            '<img srcset="d.png 1x, e.png 2x">',
            '<div style="color:red">',
            '<p title="onerror=x">',
            '<a title="ping=x">',
            '<span>on javascript data ping style srcset</span>',
        ]
        active = [
            '<img srcset="a.png 1x, javascript:x 2x">',
            '<img srcset="data:text/html,x 1x">',
            '<a href="java\tscript:x">',
            '<a href="javaſcript:x">',
            '<img srcset="&#106;avascript:x 1x">',
            '<div style="width:expression(x)">',
            '<div style="behavior:url(x)">',
            '<div style="background:url(\\00006aavascript:x)">',
            '<p onmouseover="x">',
            '<a ping="https://example.invalid">',
        ]
        for tag in benign:
            self.assertFalse(S._text_has_active(tag.lower()), tag)
        for tag in active:
            self.assertTrue(S._text_has_active(tag.lower()), tag)

    def test_scheme_judge_spellings(self):
        for value in ("javascript:x", "JaVaScRiPt:x",
                      "java\tscript:x", " javascript:x",
                      "\x01javascript:x", "javaſcript:x",
                      "vbscript:x", "data:text/html,x",
                      "data:\ttext/html"):
            self.assertTrue(S._active_url_scheme(value), value)
        for value in ("javascript :x", "java\x01script:x",
                      "javascrİpt:x", "d.png", "https://x", ""):
            self.assertFalse(S._active_url_scheme(value), value)


class PdfGateSemantics(unittest.TestCase):
    def store(self, jail, data):
        return jail.store("u1", "a.pdf", data).size

    def test_openaction_shapes(self):
        benign = [
            b"/OpenAction << /S /GoTo >> ",
            b"/OpenAction << /S /GoTo >> #x ",
            b"/OpenAction [1 0 R /XYZ] ",
            b"/OpenAction" + b" " * 5000 + b"[1 0 R] ",
        ]
        active = [
            b"/OpenAction << /S /URI /URI (x) >> ",
            b"/OpenAction << /S /Named /N /Print >> ",
            b"/Open#41ction << /S /URI >> ",
            b"#2FOpenAction << /S /URI >> ",
            b"/OpenAction #20 << /S /URI >> ",
            b"/OpenAction" + b" " * 5000 + b"<< /S /GoTo >> ",
            b"/OpenAction 1 0 R 1 0 obj << /S /URI >> endobj ",
        ]
        with tempfile.TemporaryDirectory() as td:
            jail = UploadJail(os.path.join(td, "jail"),
                              max_owner_bytes=50 * 1024 * 1024)
            for body in benign:
                data = b"%PDF-1.4\n" + body * 20 + b"\n%%EOF"
                self.assertEqual(self.store(jail, data),
                                 len(data), body[:40])
            for body in active:
                data = b"%PDF-1.4\n" + body + b"\n%%EOF"
                with self.assertRaises(ValidationError,
                                       msg=body[:40]):
                    self.store(jail, data)


class DenseShapesFast(unittest.TestCase):
    """Audit21 probe shapes at quarter scale. Pre-fix these
    took ~4 s (CSV), ~7 s (TXT) and ~3 s (PDF) on the audit
    VM; the bound pins the order of magnitude, not a race."""

    def test_dense_uploads(self):
        shapes = [
            ("a.csv", b'"a","b"\n' * 50000),
            ("a.txt",
             b'<img srcset="a.png 1x, b.png 2x">' * 50000),
            ("a.pdf", b"%PDF-1.4\n"
             + b"/OpenAction << /S /GoTo >> " * 50000
             + b"\n%%EOF"),
        ]
        with tempfile.TemporaryDirectory() as td:
            jail = UploadJail(os.path.join(td, "jail"),
                              max_owner_bytes=500 * 1024 * 1024)
            for name, data in shapes:
                start = time.monotonic()
                stored = jail.store("u1", name, data)
                elapsed = time.monotonic() - start
                self.assertEqual(stored.size, len(data), name)
                self.assertLess(elapsed, 4.0,
                                f"{name}: {elapsed:.2f}s")


if __name__ == "__main__":
    unittest.main()
