"""Task 103 tests: formula-safe CSV export — permissions/owner/hidden
columns, injection-safe cells, caps/truncation honesty, headers,
audit. Fake data only.

    python3 -m unittest tests.test_csv_export_task103 -v
"""
from __future__ import annotations

import csv
import http.client
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.csv_export import export_columns, render_csv  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "neeli kitaab " + "103 export wala"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "hari dukaan " + "103 export wala"


def parse_csv(body: bytes):
    text = body.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text)))


class RenderCsvTest(unittest.TestCase):
    def test_formula_cells_quoted_numbers_stay_numbers(self):
        rows = [{"id": 1, "naam": "=SUM(A1:A2)", "rakam": -50},
                {"id": 2, "naam": "  @cmd", "rakam": 100},
                {"id": 3, "naam": "-2+3", "rakam": None},
                {"id": 4, "naam": "+2+3", "rakam": 3.5},
                {"id": 5, "naam": "\t=HYPERLINK(x)", "rakam": 0},
                {"id": 6, "naam": "मोहल्ला, \"चाय\"\nदुकान", "rakam": 7}]
        out = render_csv(["id", "naam", "rakam"], rows)
        self.assertFalse(out["truncated"])
        self.assertEqual(out["exported_rows"], 6)
        self.assertTrue(out["body"].startswith(b"\xef\xbb\xbf"))
        parsed = parse_csv(out["body"])
        self.assertEqual(parsed[0], ["id", "naam", "rakam"])
        self.assertEqual(parsed[1], ["1", "'=SUM(A1:A2)", "-50"])
        self.assertEqual(parsed[2][1], "'  @cmd")
        self.assertEqual(parsed[3], ["3", "'-2+3", ""])
        self.assertEqual(parsed[4][1], "'+2+3")
        # Audit35 data-L4: marker after the tab delimiter
        # (tab-separator parsing), not only at cell lead.
        self.assertEqual(parsed[5][1], "\t'=HYPERLINK(x)")
        # Comma/quote/newline cell round-trips as ONE cell.
        self.assertEqual(parsed[6][1], "मोहल्ला, \"चाय\"\nदुकान")
        self.assertEqual(len(parsed), 7)

    def test_row_and_byte_caps_report_truncated(self):
        rows = [{"id": i, "naam": "क" * 50} for i in range(10)]
        out = render_csv(["id", "naam"], rows, max_rows=3)
        self.assertEqual(out["exported_rows"], 3)
        self.assertTrue(out["truncated"])
        out = render_csv(["id", "naam"], rows, max_bytes=200)
        self.assertTrue(out["truncated"])
        self.assertLess(out["exported_rows"], 10)
        self.assertLessEqual(len(out["body"]), 200)

    def test_export_columns_owner_admin_only(self):
        cols = [{"name": "naam"}, {"name": "rakam"}]
        self.assertEqual(
            export_columns(cols, is_admin=False),
            ["id", "naam", "rakam", "created_at", "updated_at"])
        self.assertEqual(
            export_columns(cols, is_admin=True),
            ["id", "owner_id", "naam", "rakam",
             "created_at", "updated_at"])


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None,
                use_cookie=True, use_csrf=True, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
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


class HttpExportTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task103-")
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

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def make_table(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [
                 {"name": "naam", "type": "text", "required": True},
                 {"name": "rakam", "type": "int"},
                 {"name": "secret_note", "type": "text",
                  "hidden": True, "default": "chhupa-raaz"}]})
        self.assertEqual(status, 201, parsed)

    def add_row(self, client, naam, rakam=None, secret=None):
        body = {"naam": naam}
        if rakam is not None:
            body["rakam"] = rakam
        if secret is not None:
            body["secret_note"] = secret
        status, _, parsed, _ = client.request(
            "POST", "/api/v1/tables/grahak/rows", body)
        self.assertEqual(status, 201, parsed)

    def test_admin_export_headers_formula_and_hidden(self):
        admin = self.setup_admin()
        self.make_table(admin)
        self.add_row(admin, "=SUM(A1:A2)", -50)
        self.add_row(admin, "किताब", 100)
        status, headers, _, payload = admin.request(
            "GET", "/api/v1/tables/grahak/export.csv")
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers["content-type"][0])
        self.assertIn('filename="grahak.csv"',
                      headers["content-disposition"][0])
        self.assertEqual(headers["x-gharbase-exported-rows"], ["2"])
        self.assertEqual(headers["x-gharbase-total-rows"], ["2"])
        self.assertEqual(headers["x-gharbase-truncated"], ["false"])
        parsed = parse_csv(payload)
        self.assertEqual(parsed[0],
                         ["id", "owner_id", "naam", "rakam",
                          "secret_note", "created_at", "updated_at"])
        self.assertEqual(parsed[1][2], "'=SUM(A1:A2)")
        self.assertEqual(parsed[1][3], "-50")
        self.assertEqual(parsed[1][4], "chhupa-raaz")  # admin sees hidden
        self.assertEqual(parsed[2][2], "किताब")

    def test_member_owner_only_no_hidden_no_owner_id(self):
        admin = self.setup_admin()
        self.make_table(admin)
        member = self.make_member(admin)
        # Private by default: member export refused, nothing leaked.
        status, _, parsed, payload = member.request(
            "GET", "/api/v1/tables/grahak/export.csv")
        self.assertEqual(status, 403, parsed)
        self.assertNotIn(b"naam", payload)
        # Open read+write owner-only.
        status, _, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/grahak/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": True, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        self.add_row(admin, "admin-row", 1)
        self.add_row(member, "@member-row", 2)
        status, headers, _, payload = member.request(
            "GET", "/api/v1/tables/grahak/export.csv")
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-gharbase-total-rows"], ["1"])
        parsed = parse_csv(payload)
        self.assertEqual(parsed[0],
                         ["id", "naam", "rakam",
                          "created_at", "updated_at"])
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[1][1], "'@member-row")
        self.assertNotIn("admin-row", payload.decode("utf-8-sig"))
        self.assertNotIn("chhupa-raaz", payload.decode("utf-8-sig"))
        self.assertNotIn("secret_note", payload.decode("utf-8-sig"))

    def test_unauth_and_evil_origin_refused(self):
        admin = self.setup_admin()
        self.make_table(admin)
        anon = Client(self.app)
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/grahak/export.csv",
            use_cookie=False, use_csrf=False)
        self.assertIn(status, (401, 403))
        status, _, _, payload = admin.request(
            "GET", "/api/v1/tables/grahak/export.csv",
            headers={"Origin": "https://evil.example.com"})
        self.assertEqual(status, 403)
        self.assertNotIn(b"naam", payload)

    def test_empty_table_header_only(self):
        admin = self.setup_admin()
        self.make_table(admin)
        status, headers, _, payload = admin.request(
            "GET", "/api/v1/tables/grahak/export.csv")
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-gharbase-exported-rows"], ["0"])
        self.assertEqual(len(parse_csv(payload)), 1)


if __name__ == "__main__":
    unittest.main()
