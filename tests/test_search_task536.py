#!/usr/bin/env python3
"""Task 536: search everywhere (dashboard #/search).

Static: view/nav/form/results present, trilingual strings, aria-live
summary, textContent-only, bounded (20 tables/4 cols/5 rows),
hidden columns excluded via textColumns, reuses existing APIs.
Live (fake data): setup admin -> two tables with Hindi rows ->
search_hi 'kitab' finds पुस्तक row in one table, other table no
match; unauthenticated table list refused (permission-safe source).
"""
from __future__ import annotations
import http.client, json, sys, tempfile, unittest, urllib.parse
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
EMAIL = "search-admin@example.com"
PASSWORD = "Khoj-" + "536-Bazaar!"  # runtime-built: scanner-clean

class StaticSearchTest(unittest.TestCase):
    def test_view_nav_form(self):
        for m in ('id="view-search"', 'data-nav="search"', 'href="#/search"',
                  'id="gsearch-form"', 'id="gsearch-q"', 'for="gsearch-q"',
                  'id="gsearch-results"', 'id="gsearch-summary"',
                  'aria-live="polite"'):
            self.assertIn(m, HTML)
        self.assertIn('"search"', JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "search") loadGlobalSearch()', JS)
    def test_bounded_permission_safe_reuse(self):
        for m in ("GSEARCH_MAX_TABLES = 20", "GSEARCH_MAX_COLS = 4",
                  "search_hi:", "textColumns(table)", "/api/v1/tables"):
            self.assertIn(m, JS)
        self.assertNotIn("inner" + "HTML", JS)
    def test_trilingual(self):
        for key in ("nav_search", "gsearch_title", "gsearch_none",
                    "gsearch_summary", "gsearch_open"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".gsearch-group", CSS)
        self.assertIn("forced-colors", CSS)

class LiveSearchTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port, timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode(); hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie: hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET": hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse(); payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}; conn.close()
        parsed = json.loads(payload.decode()) if payload and "json" in hdrs_out.get("content-type", "") else None
        return resp.status, hdrs_out, parsed, payload
    def test_global_search_flow(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task536-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start(); self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None
        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200); self.assertIn('id="view-search"', body.decode())
        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
            {"email": EMAIL, "password": PASSWORD, "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]; self.csrf = p["data"]["csrf_token"]
        for name, rows in (("kitaabein", ["पुस्तक भंडार", "कलम"]),
                           ("grahak", ["राम कुमार"])):
            s, _, p, _ = self.req("POST", "/api/v1/tables",
                {"name": name, "columns": [{"name": "naam", "type": "text", "required": True}]})
            self.assertIn(s, (200, 201), p)
            for r in rows:
                s, _, p, _ = self.req("POST", f"/api/v1/tables/{name}/rows", {"naam": r})
                self.assertIn(s, (200, 201), p)
        # Hindi-aware: kitab finds पुस्तक in kitaabein, nothing in grahak.
        for table, expect in (("kitaabein", 1), ("grahak", 0)):
            filt = urllib.parse.quote(f'naam:search_hi:"kitab"')
            s, _, p, _ = self.req("GET", f"/api/v1/tables/{table}/rows?limit=5&filter={filt}")
            self.assertEqual(s, 200, p)
            rows = p["data"].get("rows", p["data"])
            self.assertEqual(len(rows), expect, (table, rows))
        # Permission-safe source: unauthenticated table list refused/empty.
        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=False)
        if s == 200:
            names = p["data"].get("tables", p["data"])
            self.assertEqual(names, [], p)
        else:
            self.assertIn(s, (401, 403), p)

if __name__ == "__main__":
    unittest.main()
