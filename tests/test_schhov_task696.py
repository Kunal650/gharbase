#!/usr/bin/env python3
"""Task 696: Hindi schema-health overview (admin, counts/rates).

Dashboard #/schema-health-overview over existing aggregates:
table list + per-table describe (first 50), quota aggregate and
latest report totals. Distinct from Task 632 #/schema-overview
(kind/posture totals): this page is rates and health -- checked
coverage, required/unique/indexed/searchable/hidden shares,
linked-table and set-null shares, warning density, wide/narrow
shares, table-limit use and report freshness. Static view/nav/
trilingual/textContent-only/clear-on-non-admin checks, plus live
(fake data, temp dir): unauthenticated sources refuse, admin
sources answer with the counted fields (incl. a real row so the
quota totals move), member sessions see no private tables, no
describe, no reports and no admin quota aggregates.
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
EMAIL = "schhov-admin@example.com"
MEMBER = "schhov-member@example.com"
PASSWORD = "lambi-" + "chabi-696x"
MEMBER_PW = "dusri-" + "lambi-chabi-696x"


class StaticSchhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-schema-health-overview"',
                       'data-nav="schema-health-overview"',
                       'href="#/schema-health-overview"',
                       'id="schhov-list"', 'id="schhov-gate"',
                       'id="schhov-main"', 'id="schhov-verdict"',
                       'id="schhov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"schema-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "schema-health-overview") loadSchhOv()', JS)

    def test_permission_safe_counts_only(self):
        for call in ('api("GET", "/api/v1/tables")',
                     'api("GET", "/api/v1/quota")',
                     'api("GET", "/api/v1/reports")'):
            self.assertIn(call, JS)
        self.assertIn('t("schhov_need_admin")', JS)
        self.assertIn('t("schhov_need_login")', JS)
        self.assertIn('t("schhov_unknown")', JS)
        self.assertIn("clearSchhOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.schhOvSeq", JS)
        block = JS.split("function renderSchhOv()", 1)[1] \
            .split("function loadSchhOv()", 1)[0]
        # Counts/rates only: no table/column names or row data.
        for forbidden in (".name", ".email", ".url", ".references",
                          "desc.columns", "row.title"):
            self.assertNotIn(forbidden, block)
        load = JS.split("function loadSchhOv()", 1)[1] \
            .split("var VIEWS = [", 1)[0]
        self.assertIn("e.status === 401", load)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_schhov", "schhov_title", "schhov_note",
                    "schhov_unknown", "schhov_coverage",
                    "schhov_required_share", "schhov_set_null",
                    "schhov_warn_tables", "schhov_refresh",
                    "schhov_warn_partial"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSchhOvTest(unittest.TestCase):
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

    @staticmethod
    def table_names(payload):
        data = payload["data"]
        rows = data if isinstance(data, list) else data["tables"]
        return [r if isinstance(r, str) else r["name"] for r in rows]

    def test_schema_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task696-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-schema-health-overview"',
                      body.decode())

        # Unauthenticated: every source refuses.
        for path in ("/api/v1/tables", "/api/v1/quota",
                     "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Parent + linked child carrying the counted shapes, and a
        # real row so the quota totals move.
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "graahak", "columns": [
                {"name": "naam", "type": "text", "required": True,
                 "unique": True},
                {"name": "gupt_note", "type": "text",
                 "hidden": True}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "order_book", "columns": [
                {"name": "graahak_id", "type": "reference",
                 "references": "graahak", "on_delete": "set_null"},
                {"name": "daam_paise", "type": "int",
                 "required": True},
                {"name": "paid", "type": "bool", "default": False},
                {"name": "extra", "type": "json"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("POST", "/api/v1/tables/graahak/rows",
                              {"naam": "namaste"},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Admin list + describe the rates count from.
        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("graahak", self.table_names(p))
        self.assertIn("order_book", self.table_names(p))
        s, _, p, _ = self.req("GET", "/api/v1/tables/order_book",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        desc = p["data"].get("table") or p["data"]
        cols = {c["name"]: c for c in desc["columns"]}
        self.assertEqual(cols["graahak_id"]["type"], "reference")
        self.assertEqual(cols["graahak_id"]["on_delete"], "set_null")
        self.assertTrue(cols["daam_paise"]["required"])
        for col in cols.values():
            for field in ("unique", "writable", "hidden",
                          "has_default", "indexed", "searchable"):
                self.assertIn(field, col)
        self.assertIn("warnings", desc)

        # Quota aggregate: all-rows, table cap, per-table totals.
        s, _, p, _ = self.req("GET", "/api/v1/quota", cookie=cookie)
        self.assertEqual(s, 200, p)
        quota = p["data"]["quota"]
        self.assertGreaterEqual(quota["all"]["rows"], 1)
        self.assertIn("max_tables", quota["caps"])
        self.assertTrue(any(r["rows"] > 0 or r["bytes"] > 0
                            for r in quota["table_totals"]))

        # Reports aggregate the freshness/difference reads.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: no private tables, describe/reports
        # refuse, quota carries no admin aggregates.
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
        s, _, p, _ = self.req("GET", "/api/v1/quota",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("table_totals", p["data"]["quota"])
        self.assertNotIn("all", p["data"]["quota"])


if __name__ == "__main__":
    unittest.main()
