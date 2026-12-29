"""Task 252: Audit7 data Mediums M1-M6 fixes. Fake data only.

M1 CSV skip_errors + quota partial result (never 413-with-rows).
M2 quota factors meet measured physical growth.
M3 byte-budgeted paging + insert_many ids-only receipts.
M4 shared-table growth charged to the acting member, not victim.
M5 SSE oversize row publishes a truncated stub, not silence.
M6 zip inner-CSV formula scan is one pass + total scanned cap.
"""
from __future__ import annotations

import http.client
import io
import json
import queue
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.storage import UnsafeArchiveError, UploadJail  # noqa: E402
from gharbase.table_api import (Actor, Column, QuotaExceededError,  # noqa: E402
                               TableAPI)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")


def make_api(**kw):
    api = TableAPI(":memory:", **kw)
    api.create_table("samaan", [
        Column("name", "text", required=True),
        Column("data", "json"),
    ], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member", owner_only=False)
    return api


class QuotaFactorsM2(unittest.TestCase):
    def test_searchable_indexed_charged_16x(self):
        api = make_api(max_owner_bytes=2000)
        try:
            api.insert("samaan", {"name": "x" * 100}, RAM)
            _r, used, _tr, _tb = api._usage_totals("2", "samaan")
            self.assertEqual(used, 100 * 16 + 96 + 128 + 18 + 7 + 130)  # +18 NULL json (Audit9 M2 + Audit19 L6 plain charge), +7 owner entries +130 contributor (Audit10 L2)
        finally:
            api.close()

    def test_indexed_only_4x_searchable_only_12x_plain_5_4x(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [
                Column("idx", "text", indexed=True, searchable=False),
                Column("srch", "text", indexed=False, searchable=True),
                Column("plain", "text", indexed=False, searchable=False),
            ], ADMIN)
            api.set_permissions("t", ADMIN, read_rule="member",
                                write_rule="member")
            api.insert("t", {"idx": "a" * 10, "srch": "b" * 10,
                             "plain": "c" * 10}, RAM)
            _r, used, _tr, _tb = api._usage_totals("2", "t")
            # plain: ceil(10*5/4)+16 = 29 (Audit19 data-L6)
            self.assertEqual(used, 10 * 4 + 48 + 10 * 12 + 64 + 29 + 128 + 7 + 130)  # +Audit10 L2 identity
        finally:
            api.close()


class ByteBudgetPagingM3(unittest.TestCase):
    def test_wide_rows_page_stops_at_budget_cursor_continues(self):
        api = make_api()
        try:
            for i in range(5):
                api.insert("samaan",
                           {"name": f"row{i}",
                            "data": {"blob": "x" * 5000}}, RAM)
            page = api.list_rows("samaan", RAM, limit=100,
                                 max_bytes=12_000)
            self.assertTrue(page["byte_truncated"])
            self.assertEqual(page["total"], 5)
            self.assertLess(len(page["rows"]), 5)
            self.assertGreaterEqual(len(page["rows"]), 1)
            self.assertIsNotNone(page["next_cursor"])
            seen = [r["id"] for r in page["rows"]]
            cursor = page["next_cursor"]
            while cursor:
                page = api.list_rows("samaan", RAM, limit=100,
                                     cursor=cursor, max_bytes=12_000)
                seen += [r["id"] for r in page["rows"]]
                cursor = page["next_cursor"]
            self.assertEqual(seen, [1, 2, 3, 4, 5])
        finally:
            api.close()

    def test_single_row_over_budget_still_returned(self):
        api = make_api()
        try:
            api.insert("samaan", {"name": "big",
                                  "data": {"blob": "x" * 5000}}, RAM)
            page = api.list_rows("samaan", RAM, max_bytes=100)
            self.assertEqual(len(page["rows"]), 1)
            self.assertFalse(page["byte_truncated"])
        finally:
            api.close()

    def test_insert_many_ids_only_receipts(self):
        api = make_api()
        try:
            receipts = api.insert_many(
                "samaan",
                [{"name": f"r{i}", "data": {"blob": "x" * 5000}}
                 for i in range(3)],
                RAM, return_ids_only=True)
            self.assertEqual([r["id"] for r in receipts], [1, 2, 3])
            for receipt in receipts:
                self.assertEqual(set(receipt), {"id", "owner_id"})
        finally:
            api.close()


class SharedTableChargeM4(unittest.TestCase):
    def test_member_growth_charges_actor_not_victim(self):
        # Cap 3000 -> 3200: Audit10 data-L2 identity charges.
        api = make_api(max_owner_bytes=3200)
        try:
            row = api.insert("samaan", {"name": "x" * 100}, RAM)
            # Sita inflates Ram's shared row: delta 100*16=1600.
            api.update("samaan", row["id"], {"name": "y" * 200}, SITA)
            _r, ram_used, _tr, _tb = api._usage_totals("2", "samaan")
            _r, sita_used, _tr, _tb = api._usage_totals("3", "samaan")
            self.assertEqual(ram_used, 100 * 16 + 96 + 128 + 18 + 7 + 130)  # +Audit9 M2 NULL, +Audit19 L6 plain, +Audit10 L2 identity
            self.assertEqual(sita_used, 1600 + 130)  # +contributor charge (Audit10 L2)
            # Ram can still insert within his own quota; Sita's
            # growth did not exhaust him.
            api.insert("samaan", {"name": "z" * 50}, RAM)
            # Delete credits both contributors: nothing leaks.
            api.delete("samaan", row["id"], RAM)
            _r, sita_used, _tr, table_bytes = api._usage_totals(
                "3", "samaan")
            self.assertEqual(sita_used, 0)
            self.assertEqual(table_bytes, 50 * 16 + 96 + 128 + 18 + 7 + 130)  # +Audit9 M2 NULL, +Audit19 L6 plain, +Audit10 L2 identity
        finally:
            api.close()

    def test_actor_growth_refused_at_actor_cap(self):
        api = make_api(max_owner_bytes=2000)
        try:
            row = api.insert("samaan", {"name": "x" * 10}, RAM)
            with self.assertRaises(QuotaExceededError):
                api.update("samaan", row["id"],
                           {"name": "y" * 200}, SITA)
            # Row unchanged.
            self.assertEqual(
                api.get("samaan", row["id"], RAM)["name"], "x" * 10)
        finally:
            api.close()

    def test_shrink_credits_grower_first(self):
        api = make_api()
        try:
            row = api.insert("samaan", {"name": "x" * 100}, RAM)
            api.update("samaan", row["id"], {"name": "y" * 200}, SITA)
            api.update("samaan", row["id"], {"name": "z" * 100}, SITA)
            _r, sita_used, _tr, _tb = api._usage_totals("3", "samaan")
            _r, ram_used, _tr, _tb = api._usage_totals("2", "samaan")
            self.assertEqual(sita_used, 0)
            self.assertEqual(ram_used, 100 * 16 + 96 + 128 + 18 + 7 + 130)  # +Audit9 M2 NULL, +Audit19 L6 plain, +Audit10 L2 identity
        finally:
            api.close()

    def test_charge_split_survives_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db.sqlite")
            api = TableAPI(path)
            api.create_table("samaan", [
                Column("name", "text", required=True)], ADMIN)
            api.set_permissions("samaan", ADMIN, read_rule="member",
                                write_rule="member", owner_only=False)
            row = api.insert("samaan", {"name": "x" * 100}, RAM)
            api.update("samaan", row["id"], {"name": "y" * 200}, SITA)
            api.close()
            api = TableAPI(path)
            try:
                _r, ram_used, _tr, _tb = api._usage_totals("2", "samaan")
                _r, sita_used, _tr, _tb = api._usage_totals(
                    "3", "samaan")
                self.assertEqual(ram_used, 100 * 16 + 96 + 128 + 7 + 130)
                self.assertEqual(sita_used, 1600 + 130)  # +contributor charge (Audit10 L2)
            finally:
                api.close()


class ZipScanM6(unittest.TestCase):
    def test_single_open_pass(self):
        calls = []

        def opener():
            calls.append(1)
            return io.StringIO("a,b\nx,=2+5\n")

        self.assertEqual(UploadJail._csv_stream_check(opener), "formula")
        self.assertEqual(len(calls), 1)

    def test_all_delimiters_and_numbers(self):
        for text in ("a,b\nx,=2+5\n", "a;b\nx;@cmd\n", "a\tb\nx\t|cmd\n",
                     "a|b\nx|+cmd\n", "a,b\nx,\u00a0=cmd\n"):
            self.assertTrue(UploadJail._csv_has_formula(text), text)
        for text in ("a,b\nx,-5\ny,+3.14\n", "naam,rakam\nkitab,100\n"):
            self.assertFalse(UploadJail._csv_has_formula(text), text)

    def test_total_inner_csv_cap_refused_not_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "jail", max_file_bytes=4096)
            try:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w",
                                     zipfile.ZIP_DEFLATED) as zf:
                    for i in range(6):
                        zf.writestr(f"f{i}.csv",
                                    "a,b\n" + "x,y\n" * 900)
                with self.assertRaises(UnsafeArchiveError):
                    jail.store("owner1", "pack.zip", buf.getvalue())
            finally:
                jail.close()


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, raw=False,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            if raw:
                data = body
            else:
                data = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {}
        for name, value in resp.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = None
        if payload and "application/json" in (
                headers.get("content-type", [""])[0]):
            parsed = json.loads(payload.decode("utf-8"))
        return resp.status, headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpImportQuotaM1AndSseM5(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task252-")
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.admin = self._setup_admin()

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = client.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "Nakli-Mazboot-Chabi-9876",
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def test_skip_errors_quota_partial_not_413(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [{"name": "naam", "type": "text",
                          "required": True}]})
        self.assertEqual(status, 201, parsed)
        # Each row: 4 chars * 16 + 96 + 128 + 7 owner entries
        # + 130 contributor (Audit10 L2) = 425 accounted bytes;
        # cap 900 -> 1300 keeps exactly 3 rows fitting.
        self.app.tables.max_owner_bytes = 1300
        sub = self.app.bus.subscribe("table.grahak")
        self.addCleanup(sub.close)
        csv_text = "Naam\n" + "".join(f"row{i}\n" for i in range(10))
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/files?filename=data.csv",
            csv_text.encode("utf-8"), raw=True)
        self.assertEqual(status, 201, parsed)
        file_id = parsed["data"]["file"]["id"]
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables/grahak/import",
            {"file_id": file_id, "mode": "skip_errors"})
        self.assertEqual(status, 200, parsed)
        result = parsed["data"]["import"]
        self.assertEqual(result["imported"], 3)
        self.assertEqual(len(result["imported_ids"]), 3)
        self.assertTrue(result["quota_exceeded"])
        self.assertEqual(result["not_attempted"], 7)
        # Landed rows were published, exactly 3 events.
        events = []
        while True:
            try:
                events.append(sub.get(timeout=0.5))
            except queue.Empty:
                break
        self.assertEqual(len(events), 3)
        # Audit recorded the partial import honestly.
        audit = self.app.audit.query(caller_role="admin",
                                     action="data.import")
        details = audit["events"][0]["details"]
        self.assertEqual(details["imported"], 3)
        self.assertTrue(details["quota_exceeded"])
        self.assertEqual(details["not_attempted"], 7)

    def test_oversize_row_publishes_truncated_stub(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "data", "type": "json"}]})
        self.assertEqual(status, 201, parsed)
        sub = self.app.bus.subscribe("table.notes")
        self.addCleanup(sub.close)
        row = {"id": 7, "owner_id": "1",
               "data": {"blob": "x" * 70_000}}
        self.app.publish_row_event("notes", "row.created", row,
                                   actor="1")
        event = sub.get(timeout=2)
        self.assertIsNotNone(event)
        self.assertEqual(event.type, "row.created")
        self.assertEqual(event.data["row"]["id"], 7)
        self.assertTrue(event.data["row"]["truncated"])
        self.assertNotIn("data", event.data["row"])


if __name__ == "__main__":
    unittest.main()
