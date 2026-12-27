"""Task 204: Audit5 data Mediums M1-M5 fixes. Fake data only."""
import io
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from gharbase.csv_import import (CsvImportError, cell_is_formula,
                                formula_safe_cell, parse_csv_bytes)
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


class SearchHiOwnerPartition(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("samaan", [
            Column("name", "text", required=True)], ADMIN)
        self.api.set_permissions("samaan", ADMIN, read_rule="member",
                                 write_rule="member")
        self.api.insert("samaan", {"name": "पुस्तक घर"}, RAM)
        for _ in range(50):
            self.api.insert("samaan", {"name": "पुस्तक दुकान"}, SITA)

    def tearDown(self):
        self.api.close()

    def test_shadow_carries_owner_and_member_search_own_only(self):
        owners = {r[0] for r in self.api._conn.execute(
            "SELECT DISTINCT owner_id FROM gb_hi_shadow")}
        self.assertEqual(owners, {"2", "3"})
        res = self.api.list_rows(
            "samaan", RAM, filters=[("name", "search_hi", "kitab")],
            limit=100)
        self.assertEqual(res["total"], 1)
        self.assertEqual(res["rows"][0]["owner_id"], "2")
        # Admin still sees all (FTS path).
        res = self.api.list_rows(
            "samaan", ADMIN, filters=[("name", "search_hi", "kitab")],
            limit=100)
        self.assertEqual(res["total"], 51)

    def test_owner_change_updates_shadow_partition(self):
        row = self.api.list_rows("samaan", RAM, limit=1)["rows"][0]
        self.api._conn.execute(
            'UPDATE "samaan" SET "owner_id" = ? WHERE "id" = ?',
            ("3", row["id"]))
        self.api._conn.commit()
        got = self.api._conn.execute(
            "SELECT owner_id FROM gb_hi_shadow WHERE row_id = ?",
            (row["id"],)).fetchone()[0]
        self.assertEqual(got, "3")


class SearchHiMigration(unittest.TestCase):
    def test_pre_audit5_shadow_gains_owner_on_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path)
            api.create_table("samaan", [
                Column("name", "text", required=True)], ADMIN)
            api.set_permissions("samaan", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("samaan", {"name": "पुस्तक घर"}, RAM)
            api.close()
            # Simulate pre-fix DB: drop owner column + old triggers.
            raw = sqlite3.connect(path)
            for trig in ("gb_hi_t_samaan_ai", "gb_hi_t_samaan_ad",
                         "gb_hi_t_samaan_au"):
                raw.execute(f'DROP TRIGGER IF EXISTS "{trig}"')
            raw.execute('DROP INDEX IF EXISTS "gb_hi_shadow_owner_idx"')
            raw.execute(
                'ALTER TABLE "gb_hi_shadow" DROP COLUMN "owner_id"')
            raw.commit()
            raw.close()
            api = TableAPI(path)
            try:
                got = api._conn.execute(
                    "SELECT owner_id FROM gb_hi_shadow").fetchall()
                self.assertEqual([r[0] for r in got], ["2"])
                res = api.list_rows(
                    "samaan", RAM,
                    filters=[("name", "search_hi", "kitab")], limit=10)
                self.assertEqual(res["total"], 1)
            finally:
                api.close()


class CsvImportCaps(unittest.TestCase):
    def test_shape_error_flood_capped_during_iteration(self):
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(b"a,b\n" + b"x\n" * 20_000)
        self.assertEqual(ctx.exception.code, "csv_too_many_rows")

    def test_blank_line_flood_capped(self):
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(b"a,b\n" + b"\n" * 20_000)
        self.assertEqual(ctx.exception.code, "csv_too_many_rows")
        with self.assertRaises(CsvImportError):
            parse_csv_bytes(b"\n" * 20_000 + b"a,b\n1,2\n")

    def test_normal_shape_errors_still_reported(self):
        parsed = parse_csv_bytes(b"a,b\n1,2\n3\n\n4,5\n")
        self.assertEqual(len(parsed["rows"]), 2)
        self.assertEqual(len(parsed["shape_errors"]), 1)
        self.assertEqual(parsed["skipped_empty_rows"], 1)


class FormulaPredicateShared(unittest.TestCase):
    def test_jail_matches_export_rule(self):
        for cell in ("=1+1", "@SUM(A1)", "|cmd", "\x0c=1+1",
                     "\u00a0@x", "\ufeff|y", "\x01+2+3", "-2+3+cmd"):
            self.assertTrue(cell_is_formula(cell), repr(cell))
            self.assertTrue(
                UploadJail._csv_has_formula(f"a,b\n{cell},2"), repr(cell))
            self.assertTrue(formula_safe_cell(cell).startswith("'"))
        for cell in ("-5", "+3.14", "राम", "", "  kitab"):
            self.assertFalse(cell_is_formula(cell), repr(cell))
            self.assertFalse(
                UploadJail._csv_has_formula(f"a;b\nx;{cell}"), repr(cell))


class StorageCsvStreaming(unittest.TestCase):
    def _jail(self, tmp, **kw):
        return UploadJail(Path(tmp) / "jail", **kw)

    def test_inner_csv_over_cap_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = self._jail(tmp, max_file_bytes=1024)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.csv", "a,b\n" + "x,y\n" * 1000)
            with self.assertRaises(Exception):
                jail.store("owner1", "pack.zip", buf.getvalue())

    def test_inner_csv_formula_pipe_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = self._jail(tmp)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("data.csv", "a,b\n|cmd,2\n")
            with self.assertRaises(UnsafeArchiveError):
                jail.store("owner1", "pack.zip", buf.getvalue())

    def test_direct_csv_pipe_formula_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = self._jail(tmp)
            with self.assertRaises(Exception):
                jail.store("owner1", "data.csv", b"a,b\n|cmd,2\n")
            rec = jail.store("owner1", "ok.csv", b"naam,rakam\nkitab,100\n")
            self.assertEqual(rec.extension, ".csv")


class ImportKeyScope(unittest.TestCase):
    def test_key_without_target_read_refused_preview_and_execute(self):
        import http.client
        import json
        from gharbase.api_keys import Actor as KeyActor
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        token = app.issue_setup_token_if_needed()
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        conn.request("POST", "/api/v1/setup",
                     body=json.dumps({
                         "email": "admin@example.com",
                         "password": "Kitaab-Mohalla-7391-Chai",
                         "setup_token": token}).encode(),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 201)
        app.tables.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], ADMIN)
        app.tables.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True},
            {"name": "rakam", "type": "int"}], ADMIN)
        for t in ("grahak", "udhaar"):
            app.tables.set_permissions(
                t, ADMIN, read_rule="member", write_rule="member",
                owner_only=False)
        app.tables.insert("grahak", {"naam": "Ram"}, ADMIN)
        record = app.storage.store(
            "1", "data.csv", b"grahak_id,rakam\n1,100\n999,50\n")
        narrow = app.api_keys.create_key(
            KeyActor("1", "admin"), "narrow", ["write:udhaar"])

        def req(path, key):
            conn = http.client.HTTPConnection(app.host, app.port,
                                              timeout=10)
            conn.request("POST", path,
                         body=json.dumps(
                             {"file_id": record.id,
                              "mode": "skip_errors"}).encode(),
                         headers={
                             "Content-Type": "application/json",
                             "Authorization": f"Bearer {key}"})
            resp = conn.getresponse()
            payload = resp.read()
            conn.close()
            return resp.status, json.loads(payload) if payload else None

        for path in ("/api/v1/tables/udhaar/import/preview",
                     "/api/v1/tables/udhaar/import"):
            status, parsed = req(path, narrow.raw_key)
            self.assertEqual(status, 403, (path, parsed))
        wide = app.api_keys.create_key(
            KeyActor("1", "admin"), "wide",
            ["write:udhaar", "read:grahak"])
        status, parsed = req("/api/v1/tables/udhaar/import/preview",
                             wide.raw_key)
        self.assertEqual(status, 200, parsed)


if __name__ == "__main__":
    unittest.main()
