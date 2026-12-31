#!/usr/bin/env python3
"""Task 600: Hindi search overview milestone (admin, counts-only).

Dashboard #/search-overview over the existing table list +
per-table describe (searchable/text/hidden/indexed column
counts, read rules, first 50) + latest report totals. Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
unauthenticated list refused/empty, admin creates a table,
describe carries rules/columns/warnings, member cannot see a
private table in the list, reports aggregate answers.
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
EMAIL = "searchov-admin@example.com"
MEMBER = "searchov-member@example.com"
PASSWORD = "lambi-" + "chabi-600x"
MEMBER_PW = "dusri-" + "lambi-chabi-600x"


class StaticSearchOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-search-overview"',
                       'data-nav="search-overview"',
                       'href="#/search-overview"',
                       'id="searchov-list"', 'id="searchov-gate"',
                       'id="searchov-main"', 'id="searchov-verdict"',
                       'id="searchov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"search-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "search-overview") loadSearchOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/tables")', JS)
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("searchov_need_admin")', JS)
        self.assertIn('t("searchov_need_login")', JS)
        self.assertIn('t("searchov_unknown")', JS)
        self.assertIn("clearSearchOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.tablesOvSeq", JS)
        # Bounded describe fan-out, counts only.
        self.assertIn("names.slice(0, 50)", JS)
        block = JS.split("function renderSearchOv()", 1)[1] \
            .split("function loadSearchOv()", 1)[0]
        self.assertNotIn("/rows", block)
        for forbidden in ("d.name", "c.name", "desc.name"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_searchov", "searchov_title", "searchov_note",
                    "searchov_unknown", "searchov_total",
                    "searchov_searchable_cols", "searchov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSearchOvTest(unittest.TestCase):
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

    def test_tables_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task600-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-search-overview"', body.decode())

        # Unauthenticated: no private table names leak.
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

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "saaman", "columns": [
                {"name": "naam", "type": "text", "required": True},
                {"name": "daam_paise", "type": "int"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Admin list + describe the overview counts from.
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
        self.assertIn(desc["write_rule"], ("admin", "member", "public"))
        self.assertIn("owner_only", desc)
        self.assertEqual(len(desc["columns"]), 2)
        self.assertIn("warnings", desc)
        cols = {c["name"]: c for c in desc["columns"]}
        self.assertTrue(cols["naam"]["searchable"], cols)
        self.assertEqual(cols["naam"]["type"], "text")
        self.assertIn("hidden", cols["naam"])
        self.assertIn("indexed", cols["naam"])

        # Reports aggregate the overview reads totals from.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: private table stays invisible in list.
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
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertNotIn("saaman", names)


if __name__ == "__main__":
    unittest.main()
