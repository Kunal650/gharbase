#!/usr/bin/env python3
"""Task 668: Hindi search-health overview milestone (admin,
counts-only).

Dashboard #/search-health-overview over the existing aggregates:
table list + describe (first 50), latest report totals
(GET /api/v1/reports), admin health disk state (GET /health) and
latest-50 audit table events (GET /api/v1/audit?limit=50).
Distinct from Task 600 (#/search-overview totals): search
coverage/readiness rates, hidden/indexed posture, public-read
exposure share, rows-per-searchable-table estimate. Payloads are
reduced to counts at load; table/column names and row data never
stored or rendered; audit actors counted transiently and
discarded. Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
unauthenticated sources refuse or stay bare, admin creates a
real table and sources answer with the counted shapes, member
session gets no admin detail and the private table stays
invisible.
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
EMAIL = "shov-admin@example.com"
MEMBER = "shov-member@example.com"
PASSWORD = "lambi-" + "chabi-668x"
MEMBER_PW = "dusri-" + "lambi-chabi-668x"


class StaticShOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-search-health-overview"',
                       'data-nav="search-health-overview"',
                       'href="#/search-health-overview"',
                       'id="shov-list"', 'id="shov-gate"',
                       'id="shov-main"', 'id="shov-verdict"',
                       'id="shov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"search-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "search-health-overview") loadShOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadShOv()", 1)[1] \
            .split('el("shov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/tables")',
                    'api("GET", "/api/v1/tables/"',
                    'api("GET", "/api/v1/reports")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/audit?limit=50")'):
            self.assertIn(src, block)
        self.assertIn('t("shov_need_admin")', JS)
        self.assertIn('t("shov_need_login")', JS)
        self.assertIn('t("shov_unknown")', JS)
        self.assertIn("clearShOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.shOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        self.assertIn("isSessionDead(e)", block)
        render = JS.split("function renderShOv()", 1)[1] \
            .split("function loadShOv()", 1)[0]
        # Counts/rates only: no names or row data rendered.
        for forbidden in (".name", ".columns", ".actor",
                          "desc.", "names"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_shov", "shov_title", "shov_note",
                    "shov_unknown", "shov_coverage",
                    "shov_searchable_share", "shov_text_share",
                    "shov_hidden_share", "shov_indexed_share",
                    "shov_public_share", "shov_owner_share",
                    "shov_rows_per", "shov_audit_table",
                    "shov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveShOvTest(unittest.TestCase):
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

    def test_search_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task668-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-search-health-overview"',
                      body.decode())

        # Unauthenticated: admin sources refuse; health is bare;
        # no private table names leak.
        for path in ("/api/v1/reports", "/api/v1/audit?limit=50"):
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

        # Real table the overview counts from (fake data).
        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "saaman", "columns": [
                {"name": "naam", "type": "text", "required": True},
                {"name": "daam_paise", "type": "int"}]},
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
        for path in ("/api/v1/reports", "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))
        s, _, p, _ = self.req("GET", "/api/v1/tables",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertNotIn("saaman", names)


if __name__ == "__main__":
    unittest.main()
