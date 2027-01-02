#!/usr/bin/env python3
"""Task 732: Hindi search-reach overview milestone (admin,
counts/rates-only).

Dashboard #/search-reach-overview over the existing aggregates:
table list + describe (first 50), quota aggregate
(GET /api/v1/quota), user list (GET /api/v1/auth/users), latest
report totals (GET /api/v1/reports), admin health disk state
(GET /health) and latest-50 audit table events
(GET /api/v1/audit?limit=50). Distinct from Task 600
(#/search-overview totals) and Task 668
(#/search-health-overview coverage rates): audience reach --
everyone/member/admin/own-rows searchable tables and columns,
people who can search, row burden per searchable table.
Payloads are reduced to counts at load; table/column names,
row data and emails never stored or rendered; audit actors
counted transiently and discarded. Static view/nav/trilingual/
textContent-only/clear-on-non-admin checks, plus live (fake
data, temp dir): unauthenticated sources refuse or stay bare,
admin creates a real table + row and sources answer with the
counted shapes, member session gets no admin detail (no quota
totals, bare health, users/reports/audit refused) and the
private table stays invisible.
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
EMAIL = "srov-admin@example.com"
MEMBER = "srov-member@example.com"
PASSWORD = "lambi-" + "chabi-732x"
MEMBER_PW = "dusri-" + "lambi-chabi-732x"


class StaticSrOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-search-reach-overview"',
                       'data-nav="search-reach-overview"',
                       'href="#/search-reach-overview"',
                       'id="srov-list"', 'id="srov-gate"',
                       'id="srov-main"', 'id="srov-verdict"',
                       'id="srov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"search-reach-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "search-reach-overview") loadSrOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadSrOv()", 1)[1] \
            .split('el("srov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/tables")',
                    'api("GET", "/api/v1/tables/"',
                    'api("GET", "/api/v1/quota")',
                    'api("GET", "/api/v1/auth/users")',
                    'api("GET", "/api/v1/reports")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/audit?limit=50")'):
            self.assertIn(src, block)
        self.assertIn('t("srov_need_admin")', JS)
        self.assertIn('t("srov_need_login")', JS)
        self.assertIn('t("srov_unknown")', JS)
        self.assertIn("clearSrOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.srOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        self.assertIn("isSessionDead(e)", block)
        render = JS.split("function renderSrOv()", 1)[1] \
            .split("function loadSrOv()", 1)[0]
        # Counts/rates only: no names, emails or row data rendered.
        for forbidden in (".name", ".columns", ".actor", ".email",
                          "desc.", "names"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_srov", "srov_title", "srov_note",
                    "srov_unknown", "srov_reach_share",
                    "srov_public_tables", "srov_member_tables",
                    "srov_owner_tables", "srov_public_cols",
                    "srov_text_share", "srov_indexed_share",
                    "srov_hidden_searchable", "srov_largest_share",
                    "srov_users_members", "srov_rows_per",
                    "srov_report_diff", "srov_audit_table",
                    "srov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSrOvTest(unittest.TestCase):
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

    def test_search_reach_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task732-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-search-reach-overview"',
                      body.decode())

        # Unauthenticated: admin sources refuse; health is bare;
        # no private table names leak.
        for path in ("/api/v1/quota", "/api/v1/auth/users",
                     "/api/v1/reports", "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        self.assertNotIn("version", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/tables")
        self.assertIn(s, (200, 401), p)
        if s == 200:
            names = p["data"].get("tables", p["data"])
            self.assertEqual(names, [])

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)

        # Real table + row the overview counts from (fake data).
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "saaman", "columns": [
                {"name": "naam", "type": "text", "required": True},
                {"name": "daam_paise", "type": "int"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("POST", "/api/v1/tables/saaman/rows",
                              {"naam": "kitaab", "daam_paise": 500},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=cookie)
        self.assertEqual(s, 200, p)
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertIn("saaman", names)

        s, _, p, _ = self.req("GET", "/api/v1/tables/saaman",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        desc = p["data"].get("table") or p["data"]
        self.assertIn(desc["read_rule"], ("admin", "member", "public"))
        self.assertIn("owner_only", desc)
        cols = {c["name"]: c for c in desc["columns"]}
        self.assertTrue(cols["naam"]["searchable"], cols)
        self.assertEqual(cols["naam"]["type"], "text")
        self.assertIn("hidden", cols["naam"])
        self.assertIn("indexed", cols["naam"])

        s, _, p, _ = self.req("GET", "/api/v1/quota", cookie=cookie)
        self.assertEqual(s, 200, p)
        quota = p["data"]["quota"]
        self.assertGreaterEqual(quota["all"]["rows"], 1)
        self.assertGreater(quota["all"]["bytes"], 0)

        s, _, p, _ = self.req("GET", "/api/v1/auth/users",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        users = p["data"].get("users", p["data"])
        self.assertEqual(len(users), 2)
        self.assertTrue(all(u["is_active"] for u in users))
        self.assertEqual(
            sum(1 for u in users if u["role"] == "admin"), 1)

        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("disk_low", p["data"])
        self.assertIn("version", p["data"])

        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("events", p["data"])
        actions = [e.get("action", "") for e in p["data"]["events"]]
        self.assertIn("table.create", actions)

        # Member session: no admin detail; private table invisible.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        for path in ("/api/v1/auth/users", "/api/v1/reports",
                     "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))
        s, _, p, _ = self.req("GET", "/api/v1/quota",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("all", p["data"]["quota"])
        self.assertNotIn("table_totals", p["data"]["quota"])
        s, _, p, _ = self.req("GET", "/api/v1/tables",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertNotIn("saaman", names)


if __name__ == "__main__":
    unittest.main()
