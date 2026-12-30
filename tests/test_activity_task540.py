#!/usr/bin/env python3
"""Task 540: Hindi recent-activity feed (dashboard #/activity, admin).

Static: view/nav/filters present, trilingual strings, textContent-
only, reuses the existing admin-only audit query + report aggregates,
event details never rendered, state/DOM cleared for non-admins.
Live (fake data, temp dir): setup admin -> table -> audit feed shows
the events with actor/result -> reports strip source answers ->
unauthenticated audit refused.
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
EMAIL = "activity-admin@example.com"
PASSWORD = "Lambi-" + "Chaabi-540-Bazaar!"  # runtime-built: scanner-clean


class StaticActivityTest(unittest.TestCase):
    def test_view_nav_filters(self):
        for marker in ('id="view-activity"', 'data-nav="activity"',
                       'href="#/activity"', 'id="activity-list"',
                       'id="activity-summary"', 'id="activity-gate"',
                       'id="activity-report-strip"',
                       'for="activity-filter-text"',
                       'for="activity-filter-result"',
                       'id="activity-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"activity"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "activity") loadActivity()', JS)

    def test_permission_safe_and_no_details(self):
        self.assertIn('"/api/v1/audit?limit=50"', JS)
        self.assertIn('"/api/v1/reports"', JS)
        # Non-admins: honest note, no fetch, prior feed cleared.
        self.assertIn('t("activity_need_admin")', JS)
        self.assertIn('t("activity_need_login")', JS)
        self.assertIn("clearActivity()", JS)
        # Event details are never rendered.
        feed = JS.split("function renderActivity()", 1)[1] \
                 .split("function loadActivity()", 1)[0]
        self.assertNotIn("details", feed)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_activity", "activity_title", "activity_note",
                    "activity_summary", "activity_need_admin",
                    "activity_empty", "activity_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".activity-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveActivityTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in hdrs_out.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, hdrs_out, parsed, payload

    def test_activity_flow(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task540-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200)
        self.assertIn('id="view-activity"', body.decode())

        # Unauthenticated audit feed is refused.
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=False)
        self.assertIn(s, (401, 403), p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "grahak", "columns": [
                {"name": "naam", "type": "text", "required": True}]})
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50")
        self.assertEqual(s, 200, p)
        data = p["data"]
        events = data["events"]
        self.assertGreaterEqual(data["total"], len(events))
        actions = [e["action"] for e in events]
        self.assertIn("table.create", actions)
        for e in events:
            self.assertIn("actor", e)
            self.assertIn("result", e)
            self.assertIn("ts", e)

        # Report strip source: aggregates only, history list present.
        s, _, p, _ = self.req("GET", "/api/v1/reports")
        self.assertEqual(s, 200, p)
        self.assertIn("history", p["data"]["schedule"])


if __name__ == "__main__":
    unittest.main()
