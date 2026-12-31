#!/usr/bin/env python3
"""Task 632: Hindi table-schema overview milestone (admin, counts).

Dashboard #/schema-overview over the existing table list
(GET /api/v1/tables) + per-table describe (GET /api/v1/tables/<n>,
first 50) + latest report table total (GET /api/v1/reports).
Distinct from Task 564 (#/tables-overview rules/totals): column
kinds, required/unique/indexed/searchable posture, table width
and reference-link shape. Describe payloads are reduced to counts
at load; table/column names and row data never stored or
rendered. Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
private tables invisible to unauthenticated/member sessions,
admin describe answers with the counted shapes, member describe
of a private table is refused.
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

DASH = HERE.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "schov-admin@example.com"
MEMBER = "schov-member@example.com"
PASSWORD = "lambi-" + "chabi-632x"
MEMBER_PW = "dusri-" + "lambi-chabi-632x"


class StaticSchOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-schema-overview"',
                       'data-nav="schema-overview"',
                       'href="#/schema-overview"',
                       'id="schov-list"', 'id="schov-gate"',
                       'id="schov-main"', 'id="schov-verdict"',
                       'id="schov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"schema-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "schema-overview") loadSchOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadSchOv()", 1)[1] \
            .split('el("schov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/tables")',
                    'api("GET", "/api/v1/tables/"',
                    'api("GET", "/api/v1/reports")'):
            self.assertIn(src, block)
        self.assertIn('t("schov_need_admin")', JS)
        self.assertIn('t("schov_need_login")', JS)
        self.assertIn('t("schov_unknown")', JS)
        self.assertIn("clearSchOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.schOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderSchOv()", 1)[1] \
            .split("function loadSchOv()", 1)[0]
        # Counts only: no table/column names rendered.
        for forbidden in (".name", ".references"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_schov", "schov_title", "schov_note",
                    "schov_unknown", "schov_total", "schov_columns",
                    "schov_reference", "schov_required",
                    "schov_set_null", "schov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSchOvTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=None, csrf=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf and method != "GET":
            hdrs["X-CSRF-Token"] = csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in hdrs_out.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, hdrs_out, parsed, payload

    def table_names(self, payload):
        data = payload["data"]
        rows = data.get("tables", data) if isinstance(data, dict) else data
        return [t if isinstance(t, str) else t["name"] for t in rows]

    def test_schema_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task632-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-schema-overview"', body.decode())

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Two private tables: a parent and a linked child carrying
        # every column kind the overview counts.
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "graahak", "columns": [
                {"name": "naam", "type": "text", "required": True,
                 "unique": True},
                {"name": "gupt_note", "type": "text", "hidden": True}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "order_book", "columns": [
                {"name": "graahak_id", "type": "reference",
                 "references": "graahak", "on_delete": "set_null"},
                {"name": "daam_paise", "type": "int", "required": True},
                {"name": "score", "type": "real"},
                {"name": "paid", "type": "bool", "default": False},
                {"name": "kab", "type": "datetime"},
                {"name": "extra", "type": "json"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Admin list + describe the overview counts from.
        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=cookie)
        self.assertEqual(s, 200, p)
        names = self.table_names(p)
        self.assertIn("graahak", names)
        self.assertIn("order_book", names)

        s, _, p, _ = self.req("GET", "/api/v1/tables/order_book",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        desc = p["data"].get("table") or p["data"]
        cols = {c["name"]: c for c in desc["columns"]}
        self.assertEqual(len(cols), 6)
        self.assertEqual(cols["graahak_id"]["type"], "reference")
        self.assertEqual(cols["graahak_id"]["references"], "graahak")
        self.assertEqual(cols["graahak_id"]["on_delete"], "set_null")
        self.assertTrue(cols["daam_paise"]["required"])
        self.assertEqual(cols["extra"]["type"], "json")
        for col in cols.values():
            for field in ("unique", "writable", "hidden", "has_default",
                          "indexed", "searchable"):
                self.assertIn(field, col)

        s, _, p, _ = self.req("GET", "/api/v1/tables/graahak",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        desc = p["data"].get("table") or p["data"]
        cols = {c["name"]: c for c in desc["columns"]}
        self.assertTrue(cols["naam"]["unique"])
        self.assertTrue(cols["gupt_note"]["hidden"])
        self.assertIn("warnings", desc)

        # Reports aggregate the overview reads the table total from.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Unauthenticated: private tables invisible, reports refuse.
        s, _, p, _ = self.req("GET", "/api/v1/tables")
        self.assertEqual(s, 401, p)
        s, _, p, _ = self.req("GET", "/api/v1/reports")
        self.assertEqual(s, 401, p)

        # Member session: private tables invisible, describe refused.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/tables",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("graahak", self.table_names(p))
        self.assertNotIn("order_book", self.table_names(p))
        s, _, p, _ = self.req("GET", "/api/v1/tables/graahak",
                              cookie=member_cookie)
        self.assertIn(s, (401, 403, 404), p)
        s, _, p, _ = self.req("GET", "/api/v1/reports",
                              cookie=member_cookie)
        self.assertIn(s, (401, 403), p)


if __name__ == "__main__":
    unittest.main()
