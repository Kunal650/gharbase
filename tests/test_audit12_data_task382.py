"""Task 382: Audit12 data Mediums M1-M3 fixes. Fake data only.

M1 OOXML external-rel scan evaded by XML NameChar namespace
prefixes (U+00B7, combining marks) and prolog-less UTF-16 .rels;
M2 search_hi many-small-rows per-row cost uncharged;
M3 inner-zip text validation quadratic in short lines and the
total compression-ratio check running after inner scans.
"""
from __future__ import annotations

import io
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import table_api as ta  # noqa: E402
from gharbase.storage import (UnsafeArchiveError, UploadJail)  # noqa: E402
from gharbase.table_api import (Actor, Column, TableAPI,  # noqa: E402
                               ValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")

TEMPLATE_TYPE = ("http://schemas.microsoft.com/office/2006"
                 "/relationships/attachedTemplate")
HYPERLINK_TYPE = ("http://schemas.openxmlformats.org/officeDocument"
                  "/2006/relationships/hyperlink")


def make_zip(entries, compression=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buffer.getvalue()


def make_docx(rels: bytes) -> bytes:
    return make_zip({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "word/_rels/document.xml.rels": rels,
    })


def rels_text(rel_type, prefix="r", attr_prefix=""):
    a = f"{attr_prefix}:" if attr_prefix else ""
    return (
        f'<{prefix}:Relationships xmlns:{prefix}="http://schemas.'
        'openxmlformats.org/package/2006/relationships">'
        f'<{prefix}:Relationship Id="r1" {a}Type="{rel_type}" '
        f'{a}Target="https://example.invalid/x" '
        f'{a}TargetMode="External"/>'
        f'</{prefix}:Relationships>')


class JailBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(Path(self._tmp.name) / "jail")
        self.addCleanup(self.jail.close)


# ---------------------------------------------------------------- M1
class RelsSpellingM1(JailBase):
    def test_namechar_prefix_external_template_refused(self):
        # U+00B7 middle dot and combining U+0301 are XML
        # NameChars: well-formed prefixes Word/Excel resolve.
        for prefix in ("r\u00b7x", "r\u0301x", "r\u203fx"):
            with self.subTest(prefix=prefix):
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store(
                        "owner-a", "bad.docx",
                        make_docx(rels_text(
                            TEMPLATE_TYPE, prefix=prefix).encode()))
                # Prefixed attribute spellings too.
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store(
                        "owner-a", "bad.docx",
                        make_docx(rels_text(
                            TEMPLATE_TYPE, prefix=prefix,
                            attr_prefix=prefix).encode()))

    def test_namechar_prefix_hyperlink_still_allowed(self):
        self.jail.store(
            "owner-a", "ok.docx",
            make_docx(rels_text(
                HYPERLINK_TYPE, prefix="r\u00b7x").encode()))

    def test_prologless_utf16_rels_refused(self):
        # No BOM, no <?xml prolog: XML readers still autodetect
        # UTF-16 from the leading "<\0" / "\0<" pattern.
        for encoding in ("utf-16-le", "utf-16-be",
                         "utf-32-le", "utf-32-be"):
            with self.subTest(encoding=encoding):
                rels = rels_text(TEMPLATE_TYPE).encode(encoding)
                with self.assertRaises(UnsafeArchiveError):
                    self.jail.store("owner-a", "bad.docx",
                                    make_docx(rels))

    def test_prologless_utf16_hyperlink_still_allowed(self):
        for encoding in ("utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                rels = rels_text(HYPERLINK_TYPE).encode(encoding)
                self.jail.store("owner-a", "ok.docx",
                                make_docx(rels))

    def test_inner_zip_route_same_refusal(self):
        rels = rels_text(TEMPLATE_TYPE,
                         prefix="r\u00b7x").encode("utf-16-le")
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store(
                "owner-a", "bundle.zip",
                make_zip({"bad.docx": make_docx(rels)}))


# ---------------------------------------------------------------- M2
class SearchHiRowChargeM2(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("notes", [
            Column("title", "text", searchable=True, indexed=False),
        ], ADMIN)
        self.api.set_permissions("notes", ADMIN, read_rule="member",
                                 write_rule="member")
        # Audit12 shape, scaled down: many small rows whose
        # folded shadow is ~20 bytes. 200 rows x 20 B charged
        # only ~16 KB by bytes for one term pre-fix.
        for _ in range(200):
            self.api.insert(
                "notes", {"title": "x bus tel car ghar y"}, RAM)
        self.old = ta.MAX_AGGREGATE_SCAN_BYTES
        self.addCleanup(
            setattr, ta, "MAX_AGGREGATE_SCAN_BYTES", self.old)

    def total(self, actor, filters):
        return self.api.list_rows(
            "notes", actor, filters=filters, limit=100)["total"]

    def test_many_small_rows_charged_per_row(self):
        # Owner-scoped shadow verify: byte charge alone fits a
        # 150 KB budget; the per-row term (200 x 1024) refuses.
        ta.MAX_AGGREGATE_SCAN_BYTES = 150000
        with self.assertRaises(ValidationError) as ctx:
            self.total(RAM, [("title", "search_hi", "bus")])
        self.assertIn("search budget khatam", str(ctx.exception))
        # A budget covering bytes + row term passes, exact total.
        ta.MAX_AGGREGATE_SCAN_BYTES = 300000
        self.assertEqual(
            self.total(RAM, [("title", "search_hi", "bus")]), 200)

    def test_multi_term_multiplies_row_charge(self):
        # Four terms = four shadow subqueries, each paying the
        # per-row term: refused at a budget one term fits.
        ta.MAX_AGGREGATE_SCAN_BYTES = 300000
        with self.assertRaises(ValidationError):
            self.total(RAM, [("title", "search_hi",
                              "bus tel car ghar")])

    def test_admin_fts_matched_rows_charged_per_row(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable")
        ta.MAX_AGGREGATE_SCAN_BYTES = 150000
        with self.assertRaises(ValidationError):
            self.total(ADMIN, [("title", "search_hi", "bus")])
        ta.MAX_AGGREGATE_SCAN_BYTES = 1000000
        self.assertEqual(
            self.total(ADMIN, [("title", "search_hi", "bus")]), 200)


# ---------------------------------------------------------------- M3
class InnerTextLinearM3(JailBase):
    def test_short_lines_inner_text_fast_and_clean(self):
        # 512 KiB of "a\n" took 6.78 s pre-fix (quadratic
        # remainder copying); linear split is well under 2 s
        # even on a loaded shared VM.
        payload = make_zip({"notes.txt": b"a\n" * (256 * 1024)})
        start = time.monotonic()
        self.jail.store("owner-a", "bundle.zip", payload)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_short_lines_formula_still_refused(self):
        payload = make_zip(
            {"notes.txt": b"a\n" * 1000 + b"=2+2\n"})
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bundle.zip", payload)

    def test_long_line_spanning_chunks_still_checked(self):
        payload = make_zip(
            {"notes.txt": b"x" * (300 * 1024) + b"\n=2+2\n"})
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bundle.zip", payload)

    def test_bulk_verdict_matches_per_line(self):
        samples = [
            "a\nb\nc\n", "a,=2+2\n", "x;y\n@cmd\n",
            "a,+5\n", "a,-x\n", "plain text\nmore\n",
            "a|b\n c, |pipe\n", "- bullet\n+91 99999\n",
            "a\r\n=cmd\r\n", "x" * 200 + "\n",
        ]
        for kind in ("txt", "csv"):
            for text in samples:
                with self.subTest(kind=kind, text=text[:20]):
                    bulk = UploadJail._bulk_text_verdict(text, kind)
                    per_line = None
                    for line in text.split("\n")[:-1]:
                        if kind == "csv":
                            verdict, _ = UploadJail._csv_line_check(
                                line + "\n", False)
                        else:
                            hit, _ = UploadJail._txt_line_check(
                                line + "\n", False)
                            verdict = "formula" if hit else None
                        if verdict is not None:
                            per_line = verdict
                            break
                    self.assertEqual(bulk, per_line)

    def test_total_ratio_refused_before_inner_scans(self):
        # Two 1 MiB short-line entries in a tiny zip: pre-fix
        # the ratio refusal came after ~20 s of inner scans.
        # The verdict must now arrive before scanning (and be
        # the ratio verdict, not a content verdict).
        payload = make_zip({
            "a.txt": b"a\n" * (512 * 1024),
            "b.txt": b"a\n" * (512 * 1024),
        })
        self.assertLess(len(payload), 10000)
        start = time.monotonic()
        with self.assertRaises(UnsafeArchiveError) as ctx:
            self.jail.store("owner-a", "bundle.zip", payload)
        self.assertIn("compression ratio", str(ctx.exception))
        self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
