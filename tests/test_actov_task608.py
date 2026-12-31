#!/usr/bin/env python3
"""Task 608: Hindi activity overview milestone (admin, counts-only).

Dashboard #/activity-overview over the existing admin audit
query (latest 50) + report history: counts by result/kind/
window, distinct-actor/kind counts, newest/oldest. Static
view/nav/trilingual/textContent-only/clear-on-non-admin checks,
plus live (fake data, temp dir): unauthenticated audit refused,
admin setup + table create lands in the audit feed the overview
counts from, member audit refused, reports history present.
Actor/target names are never rendered by the overview.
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
EMAIL = "actov-admin@example.com"
MEMBER = "actov-member@example.com"
PASSWORD = "lambi-" + "chabi-608x"
MEMBER_PW = "dusri-" + "lambi-chabi-608x"


class StaticActOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-activity-overview"',
                       'data-nav="activity-overview"',
                       'href="#/activity-overview"',
                       'id="actov-list"', 'id="actov-gate"',
                       'id="actov-main"', 'id="actov-verdict"',
                       'id="actov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"activity-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "activity-overview") loadActOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/audit?limit=50")', JS)
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("actov_need_admin")', JS)
        self.assertIn('t("actov_need_login")', JS)
        self.assertIn('t("actov_unknown")', JS)
        self.assertIn("clearActOv()", JS)
        self.assertIn("state.actOvSeq", JS)
        block = JS.split("function renderActOv()", 1)[1] \
            .split("function loadActOv()", 1)[0]
        for forbidden in ("e.actor", "e.target", "e.action"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_actov", "actov_title", "actov_note",
                    "actov_unknown", "actov_total", "actov_fail",
                    "actov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveActOvTest(unittest.TestCase):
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

    def test_activity_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task608-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-activity-overview"', body.decode())

        # Unauthenticated audit feed is refused.
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50")
        self.assertIn(s, (401, 403), p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "grahak", "columns": [
                {"name": "naam", "type": "text", "required": True}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Admin audit feed the overview counts from.
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        events = data["events"]
        self.assertGreaterEqual(data["total"], len(events))
        self.assertIn("table.create", [e["action"] for e in events])
        for e in events:
            self.assertIn("actor", e)
            self.assertIn("result", e)
            self.assertIn("ts", e)

        # Report history source.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("history", p["data"]["schedule"])

        # Member session: audit feed refused server-side.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=member_cookie)
        self.assertIn(s, (401, 403), p)


if __name__ == "__main__":
    unittest.main()
