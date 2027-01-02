"""Task 300: Audit9 data Mediums M1-M5 fixes. Fake data only."""
from __future__ import annotations

import hashlib
import io
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.storage import UnsafeArchiveError, UploadJail  # noqa: E402
from gharbase.table_api import (Actor, Column, QuotaExceededError,  # noqa: E402
                               TableAPI)

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")


def make_api(**kw):
    api = TableAPI(":memory:", **kw)
    api.create_table("samaan", [
        Column("name", "text", searchable=True, indexed=True),
        Column("plain", "text", searchable=False, indexed=False),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def total(api, col, value):
    return api.list_rows("samaan", RAM,
                         filters=[(col, "search_hi", value)],
                         limit=100)["total"]


class SearchHiLinearM1(unittest.TestCase):
    def test_long_needle_indexed_and_fallback_fast(self):
        api = make_api()
        try:
            # Audit13 data-M4: the original 300-row shape now
            # charges ~16x for the 1,000-char needle and is
            # refused by the scan budget (see
            # test_audit13_data_task404). 30 rows keep the same
            # long-needle exactness/linearity proof inside the
            # needle-factored budget; only 20 carry the fallback
            # column so its visible bytes stay inside both the
            # 2 MiB fallback budget and the factored charge.
            api.insert_many(
                "samaan",
                [{"name": "a" * 10000, "plain": "a" * 10000}
                 for _ in range(20)]
                + [{"name": "a" * 10000} for _ in range(10)],
                RAM, return_ids_only=True)
            start = time.monotonic()
            # Owner-scoped shadow verify (was 47 s LIKE quadratic).
            self.assertEqual(total(api, "name", "a" * 999 + "b"), 0)
            self.assertLess(time.monotonic() - start, 5)
            start = time.monotonic()
            # Fallback scan inside the 2 MiB budget (was 28.7 s).
            self.assertEqual(total(api, "plain", "a" * 999 + "b"), 0)
            self.assertLess(time.monotonic() - start, 5)
            # A real long needle still matches exactly.
            self.assertEqual(total(api, "name", "a" * 999), 30)
        finally:
            api.close()

    def test_short_latin_whole_word_semantics_kept(self):
        api = make_api()
        try:
            for name in ("business centre", "bus stand", "xbus",
                         "bus2", "2bus", "BUS!", "bus"):
                api.insert("samaan", {"name": name, "plain": name}, RAM)
            self.assertEqual(total(api, "name", "bus"), 3)
            self.assertEqual(total(api, "plain", "bus"), 3)
            # Long values full of near-misses stay fast and exact.
            api.insert_many(
                "samaan",
                [{"name": "business " * 1000} for _ in range(100)],
                RAM, return_ids_only=True)
            start = time.monotonic()
            self.assertEqual(total(api, "name", "bus"), 3)
            self.assertLess(time.monotonic() - start, 5)
        finally:
            api.close()

    def test_wildcards_are_literal(self):
        api = make_api()
        try:
            api.insert("samaan", {"name": "xa_ax", "plain": "xa_ax"}, RAM)
            api.insert("samaan", {"name": "xaaax", "plain": "xaaax"}, RAM)
            self.assertEqual(total(api, "name", "a_a"), 1)
            self.assertEqual(total(api, "plain", "a_a"), 1)
        finally:
            api.close()


class QuotaNullReferenceUniqueM2(unittest.TestCase):
    def test_value_bytes_charges(self):
        vb = TableAPI._value_bytes
        self.assertEqual(vb(Column("c", "text", searchable=True,
                                   indexed=True), None), 112)
        self.assertEqual(vb(Column("c", "text", searchable=True,
                                   indexed=False), None), 76)
        self.assertEqual(vb(Column("c", "text", searchable=False,
                                   indexed=True), None), 52)
        self.assertEqual(vb(Column("c", "text", searchable=False,
                                   indexed=False, unique=True),
                            "x" * 2000), 4 * 2000 + 24)
        self.assertEqual(vb(Column("c", "text", searchable=False,
                                   indexed=False, unique=True),
                            None), 28)
        ref_idx = Column("c", "reference", indexed=True)
        self.assertEqual(vb(ref_idx, 7), 64)
        self.assertEqual(vb(ref_idx, None), 64)  # set_null delta-0
        self.assertEqual(vb(Column("c", "reference"), 7), 16)
        self.assertEqual(vb(Column("c", "reference"), None), 16)
        # Audit19 data-L6: plain cells charge ceil(size*5/4)+16
        # (cell header + page slack), so a 1-char/NULL plain
        # value is 18, not the old size-only 8.
        self.assertEqual(vb(Column("c", "text", searchable=False,
                                   indexed=False), None), 18)
        self.assertEqual(vb(Column("c", "text", searchable=False,
                                   indexed=False), "x"), 18)
        self.assertEqual(vb(Column("c", "int", indexed=True), None), 48)
        self.assertEqual(vb(Column("c", "int", unique=True), 7), 40)

    def test_wide_null_row_accounted(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [
                Column(f"c{i}", "text", searchable=True, indexed=True)
                for i in range(32)], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("t", {}, RAM)
            _r, used, _tr, _tb = api._usage_totals("2", "t")
            # +131 owner entries (3 + 32 indexed x2 + 32 shadow
            # x2, 1-char owner) +130 contributor (Audit10 L2)
            self.assertEqual(used, 128 + 32 * 112 + 131 + 130)
        finally:
            api.close()

    def test_set_null_reference_no_drift(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("grahak", [Column("name", "text")], ADMIN)
            api.create_table("udhaar", [
                Column("grahak_id", "reference", references="grahak",
                       on_delete="set_null", indexed=True),
                Column("note", "text", searchable=False, indexed=False),
            ], ADMIN)
            for table in ("grahak", "udhaar"):
                api.set_permissions(table, ADMIN, read_rule="member",
                                    write_rule="member")
            parent = api.insert("grahak", {"name": "Ram"}, RAM)
            child = api.insert(
                "udhaar",
                {"grahak_id": parent["id"], "note": "x" * 10}, RAM)
            _r, _ob, _tr, before = api._usage_totals("2", "udhaar")
            api.delete("grahak", parent["id"], RAM)
            row = api.get("udhaar", child["id"], RAM)
            self.assertIsNone(row["grahak_id"])
            _r, _ob, _tr, after = api._usage_totals("2", "udhaar")
            self.assertEqual(after, before)
            api.delete("udhaar", child["id"], RAM)
            _r, _ob, _tr, final = api._usage_totals("2", "udhaar")
            self.assertEqual(final, 0)
        finally:
            api.close()


class PerInsertScansM3(unittest.TestCase):
    def test_charge_and_usage_indexes_used(self):
        api = make_api()
        try:
            names = {r[0] for r in api._conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'")}
            self.assertIn("gb_charge_seq_idx", names)
            self.assertIn("gb_usage_table_idx", names)
            plan = " ".join(str(r[-1]) for r in api._conn.execute(
                'EXPLAIN QUERY PLAN SELECT COALESCE(MAX("seq"), 0) + 1 '
                'FROM "gb_charge"'))
            self.assertIn("gb_charge_seq_idx", plan)
            plan = " ".join(str(r[-1]) for r in api._conn.execute(
                'EXPLAIN QUERY PLAN SELECT COALESCE(SUM("rows"), 0) '
                'FROM "gb_usage" WHERE "table_name" = ?', ("samaan",)))
            self.assertIn("gb_usage_table_idx", plan)
        finally:
            api.close()

    def test_insert_many_quota_checked_per_chunk(self):
        api = make_api()
        try:
            calls = []
            original = api._check_quota

            def counting(*args):
                calls.append(args)
                return original(*args)

            api._check_quota = counting
            api.insert_many(
                "samaan", [{"name": f"r{i}"} for i in range(250)],
                RAM, return_ids_only=True)
            self.assertEqual(len(calls), 3)  # 100 + 100 + 50
            self.assertEqual(api.list_rows("samaan", RAM)["total"], 250)
        finally:
            api.close()

    def test_insert_many_atomic_quota_still_refuses(self):
        api = make_api(max_owner_bytes=5000)
        try:
            with self.assertRaises(QuotaExceededError):
                api.insert_many(
                    "samaan", [{"name": "x" * 100} for _ in range(50)],
                    RAM, return_ids_only=True)
            self.assertEqual(api.list_rows("samaan", RAM)["total"], 0)
        finally:
            api.close()


def make_zip(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_docx(rels: bytes = b"", extra: dict | None = None,
              stored: bool = False) -> bytes:
    entries = {
        "[Content_Types].xml": b"<Types/>",
        "word/document.xml": b"<w:document/>",
    }
    if rels:
        entries["word/_rels/document.xml.rels"] = rels
    if extra:
        entries.update(extra)
    if not stored:
        return make_zip(entries)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def rel_tag(target_mode: str, rel_type: str,
            target: str = "https://example.invalid/x") -> bytes:
    return (
        f'<Relationship Id="r1" Type="{rel_type}" '
        f'Target="{target}" TargetMode="{target_mode}"/>'
    ).encode()


class OoxmlRelsM4(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.jail = UploadJail(Path(self._tmp.name) / "jail")
        self.addCleanup(self.jail.close)

    def test_unclosed_fragments_refused_fast(self):
        rels = b"<Relationship a='x' " * 8000  # ~168 KB, no '>'
        start = time.monotonic()
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "crafted.docx",
                            make_docx(rels))
        self.assertLess(time.monotonic() - start, 5)

    def test_external_hyperlink_allowed_template_refused(self):
        ok = make_docx(rel_tag(
            "External",
            "http://schemas.openxmlformats.org/officeDocument"
            "/2006/relationships/hyperlink"))
        self.jail.store("owner-a", "ok.docx", ok)
        bad = make_docx(rel_tag(
            "External",
            "http://schemas.microsoft.com/office/2006"
            "/relationships/attachedTemplate"))
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bad.docx", bad)

    def test_quoted_gt_does_not_hide_target_mode(self):
        # '>' inside a quoted Target before TargetMode: the old
        # regex ended the tag there and missed the external rel.
        bad = make_docx(rel_tag(
            "External",
            "http://schemas.microsoft.com/office/2006"
            "/relationships/attachedTemplate",
            target="a>b"))
        with self.assertRaises(UnsafeArchiveError):
            self.jail.store("owner-a", "bad.docx", bad)

    def test_total_rels_cap(self):
        # Five ~250 KB rels parts (incompressible hex padding so
        # the ratio cap does not fire first) exceed the 1 MiB
        # total rels scan cap.
        extra = {}
        for part in range(5):
            seed = f"part{part}".encode()
            padding = b""
            while len(padding) < 250_000:
                seed = hashlib.sha256(seed).digest()
                padding += seed.hex().encode()
            extra[f"word/_rels/p{part}.xml.rels"] = (
                b"<!--" + padding[:250_000] + b"-->" + rel_tag(
                    "External",
                    "http://schemas.openxmlformats.org/officeDocument"
                    "/2006/relationships/hyperlink"))
        with self.assertRaises(UnsafeArchiveError) as ctx:
            self.jail.store("owner-a", "many.docx",
                            make_docx(extra=extra))
        self.assertIn("relationship data", str(ctx.exception))


class ZipInnerScanM5(unittest.TestCase):
    def make_jail(self, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        jail = UploadJail(Path(tmp.name) / "jail", **kw)
        self.addCleanup(jail.close)
        return jail

    def test_inner_pdf_scanned_cap(self):
        jail = self.make_jail(max_file_bytes=100_000)
        pdf = b"%PDF-1.7\n" + b"\x00" * 90_000 + b"\n%%EOF\n"  # valid tail: Task 307 inner validation passes, cap must fire
        archive = make_zip({f"f{i}.pdf": pdf for i in range(6)})
        start = time.monotonic()
        with self.assertRaises(UnsafeArchiveError) as ctx:
            jail.store("owner-a", "many.zip", archive)
        self.assertIn("too much content", str(ctx.exception))
        self.assertLess(time.monotonic() - start, 5)

    def test_inner_docx_scanned_cap(self):
        jail = self.make_jail(max_file_bytes=100_000)
        # Stored (uncompressed) pad inside the docx, so each inner
        # document is ~90 KB while the outer zip still deflates.
        docx = make_docx(extra={"word/printerSettings/printerSettings1.bin": b"\x00" * 90_000},
                         stored=True)
        self.assertLess(len(docx), 100_000)
        archive = make_zip({f"d{i}.docx": docx for i in range(6)})
        with self.assertRaises(UnsafeArchiveError) as ctx:
            jail.store("owner-a", "many.zip", archive)
        self.assertIn("too much content", str(ctx.exception))

    def test_total_cap_refuses_before_later_inner_scan(self):
        jail = self.make_jail(max_zip_uncompressed_bytes=250_000)
        archive = make_zip({
            "a.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 100_000,
            "b.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 100_000,
            "c.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 100_000,
            # Would refuse as formula if the loop reached it; the
            # incremental total cap must fire first.
            "d.csv": b"=cmd,1\n",
        })
        with self.assertRaises(UnsafeArchiveError) as ctx:
            jail.store("owner-a", "big.zip", archive)
        self.assertIn("uncompressed size exceeds", str(ctx.exception))

    def test_small_inner_pdf_and_docx_still_pass(self):
        jail = self.make_jail(max_file_bytes=100_000)
        archive = make_zip({
            "a.pdf": b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n",
            "b.docx": make_docx(),
        })
        record = jail.store("owner-a", "ok.zip", archive)
        self.assertEqual(record.extension, ".zip")


if __name__ == "__main__":
    unittest.main()
