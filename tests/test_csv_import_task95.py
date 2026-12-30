"""Task 95 tests: CSV import — dry-run preview, mapping, coercion,
row errors, permissions/owner, caps, formula safety. Fake data only.

    python3 -m unittest tests.test_csv_import_task95 -v
"""
from __future__ import annotations

import http.client
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.csv_import import (  # noqa: E402
    CsvImportError, coerce_cell, formula_safe_cell, parse_csv_bytes,
    preview_csv, suggest_mapping)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "mera-lamba-p" + "assphrase-42"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "dusra-lamba-passphrase-43"
DEVANAGARI = re.compile(r"[\u0900-\u097f]")

COLUMNS = [
    {"name": "naam", "type": "text", "required": True, "unique": False,
     "writable": True, "hidden": False, "has_default": False},
    {"name": "rakam", "type": "int", "required": False, "unique": False,
     "writable": True, "hidden": False, "has_default": False},
    {"name": "paid", "type": "bool", "required": False, "unique": False,
     "writable": True, "hidden": False, "has_default": True},
    {"name": "secret_note", "type": "text", "required": False,
     "unique": False, "writable": True, "hidden": True,
     "has_default": False},
]


class ParseAndCoerceTest(unittest.TestCase):
    def test_semicolon_bom_and_empty_rows(self):
        data = "﻿Naam;Rakam\nकिताब;१००\n\nचाय;50\n".encode("utf-8")
        parsed = parse_csv_bytes(data)
        self.assertEqual(parsed["delimiter"], ";")
        self.assertEqual(parsed["headers"], ["Naam", "Rakam"])
        self.assertEqual(parsed["skipped_empty_rows"], 1)
        self.assertEqual([ln for ln, _ in parsed["rows"]], [2, 4])

    def test_duplicate_and_empty_header_refused(self):
        for bad in (b"a,a\n1,2\n", b"a,\n1,2\n", b"", b"\xff\xfe\x00x"):
            with self.assertRaises(CsvImportError):
                parse_csv_bytes(bad)

    def test_row_cap(self):
        data = ("naam\n" + "x\n" * 10_001).encode()
        with self.assertRaises(CsvImportError) as ctx:
            parse_csv_bytes(data)
        self.assertEqual(ctx.exception.code, "csv_too_many_rows")
        self.assertRegex(ctx.exception.message_hi, DEVANAGARI)

    def test_coercion_hindi_friendly(self):
        self.assertEqual(coerce_cell("int", "१,००,०००", "rakam"), 100000)
        self.assertEqual(coerce_cell("int", "-50", "rakam"), -50)
        self.assertEqual(coerce_cell("real", "१२.५", "w"), 12.5)
        self.assertIs(coerce_cell("bool", "हाँ", "paid"), True)
        self.assertIs(coerce_cell("bool", "nahi", "paid"), False)
        self.assertEqual(coerce_cell("datetime", "27/12/2026", "d"),
                         "2026-12-27T00:00:00")
        self.assertEqual(coerce_cell("json", '{"a": 1}', "j"), {"a": 1})
        self.assertEqual(coerce_cell("text", "  मोहल्ला  ", "t"),
                         "  मोहल्ला  ")
        for col_type, raw in (("int", "12.5"), ("int", "abc"),
                              ("bool", "shayad"), ("datetime", "kal"),
                              ("json", "{nope"), ("real", "nan")):
            with self.assertRaises(Exception, msg=(col_type, raw)):
                coerce_cell(col_type, raw, "c")

    def test_formula_safe_export_cell(self):
        self.assertEqual(formula_safe_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)")
        self.assertEqual(formula_safe_cell("  @cmd"), "'  @cmd")
        self.assertEqual(formula_safe_cell("-2+3"), "'-2+3")
        self.assertEqual(formula_safe_cell(-50), "-50")
        self.assertEqual(formula_safe_cell("मोहल्ला चाय"), "मोहल्ला चाय")
        self.assertEqual(formula_safe_cell(None), "")


class PreviewTest(unittest.TestCase):
    def test_suggest_mapping_normalised_exact_only(self):
        mapping = suggest_mapping(["Naam", "RAKAM", "owner_id", "xyz"],
                                  COLUMNS)
        self.assertEqual(mapping, {"Naam": "naam", "RAKAM": "rakam",
                                   "owner_id": None, "xyz": None})

    def test_preview_errors_warnings_and_no_write_shape(self):
        data = ("Naam,Rakam,Paid,owner_id,Extra\n"
                "किताब,१००,हाँ,999,x\n"
                ",50,nahi,999,x\n"
                "चाय,galat,shayad,999,x\n"
                "छोटी row\n").encode("utf-8")
        plan = preview_csv(data, COLUMNS)
        self.assertEqual(plan["total_rows"], 4)
        self.assertEqual(plan["valid_count"], 1)
        # required-empty (row3) + bad int + bad bool (row4) + shape (row5)
        self.assertEqual(plan["error_count"], 4)
        rows_with_errors = {e["row"] for e in plan["errors"]}
        self.assertEqual(rows_with_errors, {3, 4, 5})
        for error in plan["errors"]:
            self.assertRegex(error["message_hi"], DEVANAGARI)
        codes = {w["code"] for w in plan["warnings"]}
        self.assertIn("reserved_header_ignored", codes)
        self.assertIn("header_ignored", codes)
        self.assertEqual(plan["sample"][0]["naam"], "किताब")
        self.assertEqual(plan["sample"][0]["rakam"], 100)
        self.assertIs(plan["sample"][0]["paid"], True)
        self.assertNotIn("owner_id", plan["sample"][0])

    def test_mapping_to_hidden_or_duplicate_refused(self):
        data = b"Naam,Note\nx,y\n"
        with self.assertRaises(CsvImportError):
            preview_csv(data, COLUMNS,
                        {"Naam": "naam", "Note": "secret_note"})
        with self.assertRaises(CsvImportError):
            preview_csv(data, COLUMNS,
                        {"Naam": "naam", "Note": "naam"})
        with self.assertRaises(CsvImportError):
            preview_csv(data, COLUMNS, {"Naam": None, "Note": None})


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, raw=False,
                use_cookie=True, use_csrf=True, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = body if raw else json.dumps(body).encode()
            if not raw:
                hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        rh = {}
        for k, v in resp.getheaders():
            rh.setdefault(k.lower(), []).append(v)
        conn.close()
        parsed = None
        if payload and "application/json" in rh.get(
                "content-type", [""])[0]:
            parsed = json.loads(payload.decode())
        return resp.status, rh, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpImportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task95-")
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def login(self, email, password):
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def make_table(self, admin, unique=False):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [
                 {"name": "naam", "type": "text", "required": True,
                  "unique": unique},
                 {"name": "rakam", "type": "int"},
                 {"name": "paid", "type": "bool",
                  "default": False}]})
        self.assertEqual(status, 201, parsed)

    def upload(self, client, filename, data: bytes):
        return client.request(
            "POST", f"/api/v1/files?filename={filename}",
            data, raw=True)

    def upload_csv(self, client, text: str, filename="data.csv"):
        status, _, parsed, _ = self.upload(
            client, filename, text.encode("utf-8"))
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["file"]["id"]

    def rows(self, client):
        status, _, parsed, _ = client.request(
            "GET", "/api/v1/tables/grahak/rows?limit=100")
        self.assertEqual(status, 200, parsed)
        return parsed["data"]["rows"]

    def test_preview_dry_run_then_all_or_nothing_then_skip(self):
        admin = self.setup_admin()
        self.make_table(admin)
        file_id = self.upload_csv(
            admin,
            "Naam,Rakam,Paid\nकिताब,१००,हाँ\nचाय,galat,nahi\n"
            "मोहल्ला,50,yes\n")
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import/preview",
            {"file_id": file_id})
        self.assertEqual(status, 200, parsed)
        plan = parsed["data"]["import"]
        self.assertEqual(plan["total_rows"], 3)
        self.assertEqual(plan["valid_count"], 2)
        self.assertEqual(plan["error_count"], 1)
        self.assertEqual(plan["errors"][0]["row"], 3)
        self.assertRegex(plan["errors"][0]["message_hi"], DEVANAGARI)
        self.assertEqual(self.rows(admin), [])  # dry-run wrote nothing

        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id, "mode": "all_or_nothing"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["import"]["imported"], 0)
        self.assertEqual(self.rows(admin), [])

        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id, "mode": "skip_errors"})
        self.assertEqual(status, 200, parsed)
        result = parsed["data"]["import"]
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["error_count"], 1)
        rows = self.rows(admin)
        self.assertEqual([r["naam"] for r in rows],
                         ["किताब", "मोहल्ला"])
        self.assertEqual(rows[0]["rakam"], 100)
        self.assertIs(rows[0]["paid"], True)

    def test_unique_conflict_rolls_back_whole_batch(self):
        admin = self.setup_admin()
        self.make_table(admin, unique=True)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/rows", {"naam": "किताब"})
        self.assertEqual(status, 201, parsed)
        file_id = self.upload_csv(admin, "Naam\nनया\nकिताब\n")
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id, "mode": "all_or_nothing"})
        self.assertEqual(status, 200, parsed)
        result = parsed["data"]["import"]
        self.assertEqual(result["imported"], 0)
        self.assertRegex(result["errors"][-1]["message_hi"], DEVANAGARI)
        self.assertEqual([r["naam"] for r in self.rows(admin)],
                         ["किताब"])  # नया did not land

    def test_permissions_owner_and_foreign_file(self):
        admin = self.setup_admin()
        self.make_table(admin)
        member = self.make_member(admin)
        member_file = self.upload_csv(member, "Naam\nसदस्य row\n")
        # Private table: member cannot preview/import.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/grahak/import/preview",
            {"file_id": member_file})
        self.assertEqual(status, 403, parsed)
        # Admin cannot use member's jailed file (owner-scoped jail).
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import/preview",
            {"file_id": member_file})
        self.assertEqual(status, 404, parsed)
        # Open read+write, owner-only: member imports own rows only.
        status, _, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/grahak/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": True, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": member_file, "mode": "all_or_nothing"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["import"]["imported"], 1)
        member_rows = self.rows(member)
        self.assertEqual([r["naam"] for r in member_rows], ["सदस्य row"])
        admin_rows = self.rows(admin)
        self.assertEqual(len(admin_rows), 1)
        self.assertNotEqual(str(admin_rows[0]["owner_id"]), "1")

    def test_formula_csv_refused_at_upload_and_non_csv_refused(self):
        admin = self.setup_admin()
        self.make_table(admin)
        status, _, parsed, _ = self.upload(
            admin, "evil.csv", b"Naam\n=SUM(A1:A2)\n")
        self.assertEqual(status, 400, parsed)
        self.assertFalse(parsed["ok"])
        txt_id = self.upload_csv(admin, "Naam\nx\n", filename="data.txt")
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import/preview",
            {"file_id": txt_id})
        self.assertEqual(status, 400, parsed)
        error = parsed["error"]
        self.assertEqual(error["code"], "csv_not_csv")
        self.assertRegex(error["message_hi"], DEVANAGARI)
        self.assertTrue(error["message_hinglish"].strip())

    def test_explicit_mapping_and_bad_mode(self):
        admin = self.setup_admin()
        self.make_table(admin)
        file_id = self.upload_csv(admin, "Customer,Amount\nकिताब,42\n")
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id, "mode": "kabhi_bhi"})
        self.assertEqual(status, 400, parsed)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id,
             "mapping": {"Customer": "naam", "Amount": "rakam"},
             "mode": "all_or_nothing"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["import"]["imported"], 1)
        self.assertEqual(self.rows(admin)[0]["rakam"], 42)


if __name__ == "__main__":
    unittest.main()
