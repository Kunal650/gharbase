"""Task 331: Audit10 data Mediums M1-M3 fixes. Fake data only."""
from __future__ import annotations

import io
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.storage import (UnsafeArchiveError, UploadJail,  # noqa: E402
                             ValidationError)
from gharbase.table_api import (Actor, Column, TableAPI,  # noqa: E402
                               ValidationError as TableValidationError)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")


def make_api():
    api = TableAPI(":memory:")
    api.create_table("samaan", [
        Column("name", "text", searchable=True, indexed=True),
        Column("plain", "text", searchable=False, indexed=False),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


class IdEqPushdownM1(unittest.TestCase):
    def test_clause_pushes_id_into_subqueries(self):
        api = make_api()
        try:
            meta = api._load_table("samaan", api._conn)
            # Fallback (non-searchable): id equality inside the
            # fold subquery, not only on the outer row.
            clause, params = api._filter_clause(
                meta, RAM,
                [("plain", "search_hi", "kitab"), ("id", "eq", 7)],
                api._conn, [])
            self.assertIn('WHERE "owner_id" = ? AND "id" = ?', clause)
            self.assertIn(7, params)
            # Indexed: shadow lookup narrowed by row_id and the
            # un-narrowable FTS MATCH branch not used at all.
            clause, params = api._filter_clause(
                meta, ADMIN,
                [("name", "search_hi", "kitab"), ("id", "eq", 7)],
                api._conn, [])
            self.assertIn('s."row_id" = ?', clause)
            self.assertNotIn("gb_hi_fts", clause)
            self.assertIn(7, params)
            # Without id equality, Audit20 data-M4: this small
            # (empty) partition verifies on its own shadow rows
            # instead of scanning the global gb_hi_fts postings;
            # only large partitions take the FTS branch.
            clause, _ = api._filter_clause(
                meta, ADMIN, [("name", "search_hi", "kitab")],
                api._conn, [])
            self.assertIn("gb_hi_shadow", clause)
            self.assertNotIn("gb_hi_fts", clause)
        finally:
            api.close()

    def test_fallback_id_eq_fast_and_exact(self):
        api = make_api()
        try:
            big = "क" * 8100
            api.insert_many(
                "samaan",
                [{"name": "kitab", "plain": "kitab " + big}]
                + [{"name": "x", "plain": big} for _ in range(999)],
                RAM, return_ids_only=True)
            # Whole-column fallback is over the 2 MiB budget.
            with self.assertRaises(TableValidationError):
                api.list_rows(
                    "samaan", RAM,
                    filters=[("plain", "search_hi", "kitab")])
            # With id equality only that row folds (was ~9.8 s:
            # budget credited the narrowing, subquery did not).
            start = time.monotonic()
            hit = api.list_rows(
                "samaan", RAM,
                filters=[("plain", "search_hi", "kitab"),
                         ("id", "eq", 1)])
            miss = api.list_rows(
                "samaan", RAM,
                filters=[("plain", "search_hi", "kitab"),
                         ("id", "eq", 2)])
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(hit["total"], 1)
            self.assertEqual(miss["total"], 0)
            # Indexed column, same exactness through the shadow.
            self.assertEqual(api.list_rows(
                "samaan", ADMIN,
                filters=[("name", "search_hi", "kitab"),
                         ("id", "eq", 1)])["total"], 1)
            self.assertEqual(api.list_rows(
                "samaan", ADMIN,
                filters=[("name", "search_hi", "kitab"),
                         ("id", "eq", 2)])["total"], 0)
        finally:
            api.close()


class SuppressSafeQuotedM2(unittest.TestCase):
    def test_semantics_kept(self):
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

    def test_quote_dense_lines_fast(self):
        # Audit10 shapes: 32 KB of a" took ~6 s, many small
        # quoted cells were quadratic too.
        for line in ('a"' * 16000, ',"x",' * 4000,
                     ',"=a,,""' * 4000, ',"' + "a," * 64000 + '"'):
            start = time.monotonic()
            UploadJail._csv_line_check(line, False)
            self.assertLess(time.monotonic() - start, 2, line[:20])


def make_zip(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_docx(rels: bytes) -> bytes:
    return make_zip({
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
        "word/_rels/document.xml.rels": rels,
    })


TEMPLATE_TYPE = ("http://schemas.microsoft.com/office/2006"
                 "/relationships/attachedTemplate")
HYPERLINK_TYPE = ("http://schemas.openxmlformats.org/officeDocument"
                  "/2006/relationships/hyperlink")


def rels_bytes(target_mode: str, rel_type: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org'
        '/package/2006/relationships">'
        f'<Relationship Id="r1" Type="{rel_type}" '
        f'Target="https://example.invalid/x" '
        f'TargetMode="{target_mode}"/></Relationships>'
    ).encode()


class EncodedActiveContentM3(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(Path(self._tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def test_pdf_hex_escaped_keys_refused(self):
        for marker in (b"/S/Java#53cript/J#53(app.alert())",
                       b"/J#53 (app.alert())",
                       b"#2FJavaScript (app.alert())",
                       b"/JavaScr#69pt (app.alert())",
                       b"/#4A#53 (app.alert())"):
            pdf = (b"%PDF-1.7\n1 0 obj<</Type/Catalog" + marker
                   + b">>endobj\n%%EOF")
            with self.assertRaises(ValidationError, msg=marker):
                self.jail.store("owner-a", "evil.pdf", pdf)
        # Plain PDF and a hex escape that spells no marker pass.
        self.jail.store(
            "owner-a", "ok.pdf",
            b"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R"
            b"/Note (100#25 sure)>>endobj\n%%EOF")

    def test_pdf_hex_escaped_inner_refused(self):
        pdf = (b"%PDF-1.7\n<</S/Java#53cript>>\n%%EOF")
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bundle.zip",
                            make_zip({"evil.pdf": pdf}))

    def test_docx_entity_encoded_target_mode_refused(self):
        for mode in ("Exter&#110;al", "External&#32;",
                     "&#x45;xternal"):
            with self.assertRaises(UnsafeArchiveError, msg=mode):
                self.jail.store(
                    "owner-a", "bad.docx",
                    make_docx(rels_bytes(mode, TEMPLATE_TYPE)))
        # Entity-encoded hyperlink type stays allowed.
        self.jail.store(
            "owner-a", "ok.docx",
            make_docx(rels_bytes("Exter&#110;al", HYPERLINK_TYPE)))

    def test_docx_utf16_rels_refused(self):
        text = rels_bytes("External", TEMPLATE_TYPE).decode()
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.assertRaises(UnsafeArchiveError, msg=encoding):
                self.jail.store(
                    "owner-a", "bad.docx",
                    make_docx(text.encode(encoding)))
        ok = rels_bytes("External", HYPERLINK_TYPE).decode()
        self.jail.store("owner-a", "ok.docx",
                        make_docx(ok.encode("utf-16")))


if __name__ == "__main__":
    unittest.main()
