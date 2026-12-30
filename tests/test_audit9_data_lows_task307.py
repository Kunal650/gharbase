"""Audit9 data Lows L1-L5 (Task 307, Wave 39).

L1 contains/search FTS global timing oracle: owner-scoped actors
   skip the all-owner FTS probe and scan own rows under the
   substring row cap.
L2 aggregate scan budget across contains/search/search_hi filters
   (identical filters/terms deduped; typed Hindi refusal).
L3 inner-zip content validation: image/PDF/OOXML magic, PDF EOF,
   text+formula rules for text-shaped and extensionless entries,
   all under the scanned-inner-bytes cap.
L4 deep-path zip entries: component-trie collision/dir counting
   instead of O(depth^2) ancestor materialisation (validate +
   extract).
L5 committed-file orphan reconciliation at startup, age-graced,
   against the metadata DB.
"""

import io
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

import gharbase.table_api as ta
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import Actor, Column, TableAPI, ValidationError

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 64
GIF = b"GIF89a" + b"\x00" * 64
WEBP = b"RIFF" + b"\x40\x00\x00\x00" + b"WEBP" + b"\x00" * 32
PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
HTML = b"<!DOCTYPE html><html><script>alert(1)</script></html>"
DOCX_OK = {
    "[Content_Types].xml": b"<Types/>",
    "word/document.xml": b"<w:document/>",
}


def zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def make_api():
    api = TableAPI(":memory:")
    api.create_table("notes", [
        Column("title", "text", required=True),   # searchable
        Column("plain", "text", searchable=False),
    ], ADMIN)
    api.set_permissions("notes", ADMIN, read_rule="member",
                        write_rule="member")
    return api


def total(api, actor, filters):
    return api.list_rows("notes", actor, filters=filters,
                         limit=100)["total"]


class L1OwnerScopedFtsOracle(unittest.TestCase):
    def setUp(self):
        self.api = make_api()

    def tearDown(self):
        self.api.close()

    def traced(self, actor, filters):
        sqls = []
        self.api._conn.set_trace_callback(sqls.append)
        try:
            result = total(self.api, actor, filters)
        finally:
            self.api._conn.set_trace_callback(None)
        return result, sqls

    def test_member_never_probes_global_fts(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable")
        self.api.insert("notes", {"title": "meri kitab"}, RAM)
        # Another owner floods the term past the candidate cap:
        # previously this flipped RAM's query into a full scan
        # (timing oracle), total still 0.
        self.api.insert_many(
            "notes", [{"title": "guptashabd wala"}] * 300, SITA)
        result, sqls = self.traced(
            RAM, [("title", "contains", "guptashabd")])
        self.assertEqual(result, 0)
        self.assertFalse(any("MATCH" in s for s in sqls))
        self.assertFalse(any("gb_fts" in s for s in sqls))
        result, sqls = self.traced(
            RAM, [("title", "search", "meri kitab")])
        self.assertEqual(result, 1)
        self.assertFalse(any("MATCH" in s for s in sqls))
        # Admin visibility is the whole table: probe stays.
        result, sqls = self.traced(
            ADMIN, [("title", "contains", "guptashabd")])
        self.assertEqual(result, 300)
        self.assertTrue(any("MATCH" in s for s in sqls))

    def test_public_table_member_keeps_fts(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable")
        self.api.set_permissions("notes", ADMIN, owner_only=False)
        self.api.insert("notes", {"title": "meri kitab"}, SITA)
        result, sqls = self.traced(
            RAM, [("title", "contains", "kitab")])
        self.assertEqual(result, 1)
        self.assertTrue(any("MATCH" in s for s in sqls))

    def test_scan_row_cap_applies_to_owner_scoped_searchable(self):
        old = ta.MAX_SUBSTRING_SCAN_ROWS
        ta.MAX_SUBSTRING_SCAN_ROWS = 5
        try:
            for _ in range(5):
                self.api.insert("notes", {"title": "kitab"}, RAM)
            # Other owners' rows do not count against RAM's cap.
            self.api.insert_many(
                "notes", [{"title": "kitab"}] * 50, SITA)
            self.assertEqual(
                total(self.api, RAM,
                      [("title", "contains", "kitab")]), 5)
            self.api.insert("notes", {"title": "kitab"}, RAM)
            with self.assertRaises(ValidationError) as ctx:
                total(self.api, RAM,
                      [("title", "contains", "kitab")])
            self.assertIn("bahut badi hai", str(ctx.exception))
            # Admin is not owner-scoped: FTS path, no scan cap.
            self.assertEqual(
                total(self.api, ADMIN,
                      [("title", "contains", "kitab")]), 56)
        finally:
            ta.MAX_SUBSTRING_SCAN_ROWS = old


class L2AggregateScanBudget(unittest.TestCase):
    def setUp(self):
        self.api = make_api()
        self.old = ta.MAX_AGGREGATE_SCAN_BYTES
        self.row_ids = []
        for _ in range(5):
            row = self.api.insert("notes", {
                "title": "kitab " + "x" * 1000,
                "plain": "kitab " + "x" * 1000}, RAM)
            self.row_ids.append(row["id"])
        # Visible bytes per column for RAM: 5 * 1006 = 5030;
        # Audit11 data-M2 substring charge weighs 4x = 20120,
        # plus Audit12 data-M2 per-row term 5 * 128 = 640.

    def tearDown(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = self.old
        self.api.close()

    def test_many_distinct_contains_refused_identical_deduped(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 21000
        self.assertEqual(
            total(self.api, RAM, [("plain", "contains", "kitab")]), 5)
        # 20 copies of the identical filter scan once.
        self.assertEqual(
            total(self.api, RAM,
                  [("plain", "contains", "kitab")] * 20), 5)
        # 20 distinct filters each re-scan the column: refused.
        with self.assertRaises(ValidationError) as ctx:
            total(self.api, RAM, [
                ("plain", "contains", f"kitab{i}") for i in range(20)])
        self.assertIn("search budget khatam", str(ctx.exception))
        self.assertIn("bahut bada hai", str(ctx.exception))

    def test_repeated_search_terms_deduped(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 21000
        self.assertEqual(
            total(self.api, RAM,
                  [("plain", "search", "kitab kitab kitab")]), 5)
        # Distinct terms each re-scan: 2 terms = 40240 > 21000.
        with self.assertRaises(ValidationError):
            total(self.api, RAM,
                  [("plain", "search", "kitab xxxx")])

    def test_mixed_contains_and_search_hi_fallback(self):
        # Fallback search_hi charges 32x visible bytes plus
        # the per-row term: 5030 * 32 + 5 * 1024 = 166080.
        # Budget fits it alone, not plus two contains scans
        # (2 * (5030 * 4 + 5 * 128) with substring weight/rows).
        ta.MAX_AGGREGATE_SCAN_BYTES = 171000
        self.assertEqual(
            total(self.api, RAM,
                  [("plain", "search_hi", "kitab")]), 5)
        with self.assertRaises(ValidationError) as ctx:
            total(self.api, RAM, [
                ("plain", "search_hi", "kitab"),
                ("plain", "contains", "kitab"),
                ("title", "contains", "kitab"),
            ])
        self.assertIn("search budget khatam", str(ctx.exception))

    def test_search_hi_indexed_owner_partition_charged(self):
        ta.MAX_AGGREGATE_SCAN_BYTES = 100
        with self.assertRaises(ValidationError):
            total(self.api, RAM, [("title", "search_hi", "kitab")])

    def test_admin_fts_rare_term_charges_candidates_only(self):
        if not self.api.fts_available:
            self.skipTest("FTS5 unavailable")
        self.api.insert(
            "notes", {"title": "durlaabhshabd " + "y" * 1000}, RAM)
        # Visible title bytes now ~6044; the one candidate row is
        # ~1014 bytes (x4 substring weight = ~4056). Budget fits
        # candidates, not a full scan.
        ta.MAX_AGGREGATE_SCAN_BYTES = 5000
        self.assertEqual(
            total(self.api, ADMIN,
                  [("title", "contains", "durlaabhshabd")]), 1)
        # RAM is owner-scoped and scans his own rows: refused.
        with self.assertRaises(ValidationError):
            total(self.api, RAM,
                  [("title", "contains", "durlaabhshabd")])

    def test_other_owner_bytes_and_id_narrowing(self):
        for _ in range(5):
            self.api.insert("notes", {
                "title": "kitab " + "z" * 1000,
                "plain": "kitab " + "z" * 1000}, SITA)
        ta.MAX_AGGREGATE_SCAN_BYTES = 21000
        # SITA's bytes are not charged to RAM.
        self.assertEqual(
            total(self.api, RAM, [("plain", "contains", "kitab")]), 5)
        # An id equality narrows the scan to one row's bytes
        # (2 columns x (1006 x 4 weight + 128 row term) = 8304,
        # not the full 5030 per column).
        ta.MAX_AGGREGATE_SCAN_BYTES = 9000
        self.assertEqual(
            total(self.api, RAM, [
                ("id", "eq", self.row_ids[0]),
                ("plain", "contains", "kitab"),
                ("title", "contains", "kitab"),
            ]), 1)


class StorageBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.jail_dir = Path(self.tmp.name) / "jail"
        self.jail = UploadJail(self.jail_dir)

    def tearDown(self):
        self.jail.close()
        self.tmp.cleanup()

    def assert_zip_refused(self, entries, jail=None):
        with self.assertRaises(UnsafeArchiveError, msg=str(entries)):
            (jail or self.jail).store(
                "owner-a", "pack.zip", zip_bytes(entries))

    def assert_zip_accepted(self, entries, jail=None):
        record = (jail or self.jail).store(
            "owner-a", "pack.zip", zip_bytes(entries))
        self.assertTrue(record.id)
        return record


class L3InnerContentValidation(StorageBase):
    def test_inner_image_magic(self):
        for name, data in (
                ("x.png", HTML), ("x.jpg", PNG), ("x.jpeg", HTML),
                ("x.gif", HTML), ("x.webp", HTML), ("x.png", b"")):
            self.assert_zip_refused({name: data})
        record = self.assert_zip_accepted({
            "a.png": PNG, "b.jpg": JPEG, "c.gif": GIF,
            "d.webp": WEBP})
        _dest, extracted = self.jail.extract_zip("owner-a", record.id)
        self.assertEqual(
            extracted, ["a.png", "b.jpg", "c.gif", "d.webp"])

    def test_inner_pdf_magic_eof_active(self):
        self.assert_zip_refused({"x.pdf": HTML})
        self.assert_zip_refused({"x.pdf": b"%PDF-1.7\nno eof here\n"})
        self.assert_zip_refused(
            {"x.pdf": b"%PDF-1.7\n/JavaScript (x)\n%%EOF\n"})
        self.assert_zip_accepted({"x.pdf": PDF})

    def test_inner_text_shaped_and_extensionless_formula(self):
        for name in ("README", "LICENSE", "notes.md", "data.log",
                     "config.json", "list.tsv", "sheet.csv",
                     "notes.txt", "doc.rst"):
            self.assert_zip_refused({name: b"=cmd\t2\n"})
        self.assert_zip_refused({"README": HTML})
        self.assert_zip_refused({"notes.txt": HTML})
        self.assert_zip_refused({"README": b"#!/bin/sh\nrm -rf /\n"})
        self.assert_zip_refused({"README": b"\x00\x01\x02binary"})
        self.assert_zip_refused({"README": "caf\xe9\n".encode("latin-1")})
        record = self.assert_zip_accepted({
            "README": b"yeh dukaan ka pack hai\n- item one\n",
            "notes.md": b"# Hisaab\n- aata\n+91 98765 43210\n",
            "config.json": b'{"dukaan": "ram", "rate": 5}\n',
            "data.log": b"subah khula\nshaam band\n",
            "empty.txt": b"",
            "EMPTYREADME": b"",
        })
        _dest, extracted = self.jail.extract_zip("owner-a", record.id)
        self.assertIn("README", extracted)

    def test_inner_ooxml_magic_and_required_parts(self):
        # A plain zip renamed .docx inside a zip: no required parts.
        self.assert_zip_refused(
            {"inner.docx": zip_bytes({"hello.txt": b"hi"})})
        self.assert_zip_refused({"inner.docx": HTML})
        self.assert_zip_refused(
            {"inner.xlsx": zip_bytes(DOCX_OK)})
        self.assert_zip_accepted(
            {"inner.docx": zip_bytes(DOCX_OK)})

    def test_scanned_cap_charges_pdf_and_text_before_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "j", max_file_bytes=4096)
            try:
                # Scanned cap = 4 * 4096 = 16384.
                pdf = b"%PDF-1.7\n%" + b"x" * 3980 + b"\n%%EOF\n"
                self.assertLessEqual(len(pdf), 4096)
                self.assert_zip_accepted(
                    {f"f{i}.pdf": pdf for i in range(4)}, jail)
                self.assert_zip_refused(
                    {f"f{i}.pdf": pdf for i in range(5)}, jail)
                text = b"line\n" * 800  # 4000 bytes
                self.assert_zip_refused(
                    {f"f{i}.log": text for i in range(5)}, jail)
                # Audit22 Data M1 (Task 527) superseded the old
                # 512-byte magic-head charge: inner images now
                # charge their full size against the scanned cap,
                # like PDF/text above. 4 fit, 5 do not.
                big_png = PNG + b"\x00" * 4000
                self.assert_zip_accepted(
                    {f"f{i}.png": big_png for i in range(4)}, jail)
                self.assert_zip_refused(
                    {f"f{i}.png": big_png for i in range(5)}, jail)
                # Inner text-shaped entry over the direct cap.
                self.assert_zip_refused(
                    {"README": b"x\n" * 3000}, jail)
            finally:
                jail.close()

    def test_unknown_binary_extension_still_extension_only(self):
        # Documented limit: .bin/.dat remain extension-only.
        self.assert_zip_accepted({"data.bin": b"\x00\x01\x02" * 100})


class L4DeepPathTrie(StorageBase):
    def test_deep_path_validation_fast_and_extracts(self):
        prefix = "aa/" * 300
        entries = {f"{prefix}f{i}.txt": b"x" for i in range(1000)}
        start = time.monotonic()
        record = self.assert_zip_accepted(entries)
        elapsed = time.monotonic() - start
        # Old ancestor materialisation: 14.4 s validation alone
        # (Audit9 probe7). Trie walk is well under a second;
        # 5 s leaves generous headroom for a loaded VM.
        self.assertLess(elapsed, 5.0)
        self.assertTrue(record.id)

    def test_deep_extract_and_inode_count(self):
        prefix = "aa/" * 100
        record = self.assert_zip_accepted({
            f"{prefix}a.txt": b"1", f"{prefix}b.txt": b"2",
            "top.txt": b"3"})
        dest, extracted = self.jail.extract_zip("owner-a", record.id)
        self.assertEqual(len(extracted), 3)
        self.assertTrue((dest / prefix / "a.txt").exists())
        # 3 files + 100 implicit dirs.
        self.assertEqual(
            self.jail.list_extracts("owner-a")[0].file_count, 103)

    def test_collision_semantics_preserved_and_tightened(self):
        self.assert_zip_refused({"a": b"x", "a/b.txt": b"y"})
        self.assert_zip_refused({"a/b.txt": b"y", "a": b"x"})
        self.assert_zip_refused({"a": b"x", "a/": b""})
        self.assert_zip_refused({"a//b.txt": b"x", "a/b.txt": b"y"})
        self.assert_zip_refused({"A.txt": b"x", "a.txt": b"y"})
        self.assert_zip_accepted({"a/": b"", "a/b.txt": b"y"})
        self.assert_zip_accepted({"a/b.txt": b"y", "a/c.txt": b"z"})

    def test_extract_inode_count_dirs(self):
        record = self.assert_zip_accepted({
            "a/b/c.txt": b"1", "a/d.txt": b"2", "e.txt": b"3"})
        self.jail.extract_zip("owner-a", record.id)
        # 3 files + dirs a, a/b.
        self.assertEqual(
            self.jail.list_extracts("owner-a")[0].file_count, 5)


class L5OrphanFileReconciliation(StorageBase):
    def plant(self, relative, data=b"orphan", age_seconds=7200):
        path = self.jail_dir / "files" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        old = time.time() - age_seconds
        os.utime(path, (old, old))
        return path

    def test_startup_reconciles_old_orphans_only(self):
        record = self.jail.store("owner-a", "photo.png", PNG)
        registered = (self.jail_dir / "files" / record.id[:2]
                      / (record.id + ".png"))
        old = time.time() - 7200
        os.utime(registered, (old, old))  # old but registered: keep
        orphan = self.plant("ab/" + "ab" * 16 + ".png")
        wrong_ext = self.plant(
            f"{record.id[:2]}/{record.id}.jpg")
        stray = self.plant("stray.png")
        fresh = self.plant("cd/" + "cd" * 16 + ".png",
                           age_seconds=60)
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_bytes(b"keep me")
        link = self.jail_dir / "files" / "ef" / ("ef" * 16 + ".png")
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(outside)
        os.utime(link, (old, old), follow_symlinks=False)
        self.jail.close()

        self.jail = UploadJail(self.jail_dir)
        self.assertFalse(orphan.exists())
        self.assertFalse(wrong_ext.exists())
        self.assertFalse(stray.exists())
        self.assertFalse(link.is_symlink())
        self.assertEqual(outside.read_bytes(), b"keep me")
        # Within the grace period: kept for the next startup.
        self.assertTrue(fresh.exists())
        # Registered file untouched and still readable.
        self.assertTrue(registered.exists())
        self.assertEqual(
            self.jail.read_bytes("owner-a", record.id), PNG)

    def test_grace_boundary(self):
        now = time.time()
        young = self.plant("ab/" + "ab" * 16 + ".png",
                           age_seconds=0)
        os.utime(young, (now - 3599, now - 3599))
        self.assertEqual(
            self.jail._reconcile_orphan_files(now=now), 0)
        self.assertTrue(young.exists())
        os.utime(young, (now - 3601, now - 3601))
        self.assertEqual(
            self.jail._reconcile_orphan_files(now=now), 1)
        self.assertFalse(young.exists())


if __name__ == "__main__":
    unittest.main()
