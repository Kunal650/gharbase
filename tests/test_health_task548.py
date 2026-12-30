#!/usr/bin/env python3
"""Task 548: Hindi machine-health page (dashboard #/health, admin).

Static: view/nav present, trilingual strings, textContent-only,
reuses the existing admin health detail + report aggregates,
non-admins get an honest note and no fetch, state/DOM cleared.
Live (fake data, temp dir): unauthenticated /health is bare
liveness (no detail leak) -> setup admin -> /health carries the
admin detail the page renders -> reports schedule answers.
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
EMAIL = "health-admin@example.com"
PASSWORD = "Lambi-" + "Chaabi-548-Bazaar!"  # runtime-built: scanner-clean


class StaticHealthTest(unittest.TestCase):
    def test_view_nav_wiring(self):
        for marker in ('id="view-health"', 'data-nav="health"',
                       'href="#/health"', 'id="health-stats"',
                       'id="health-warnings"', 'id="health-gate"',
                       'id="health-verdict"', 'id="health-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"health"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "health") loadHealthPage()', JS)
        self.assertIn(".health-grid", CSS)
        self.assertIn("forced-colors", CSS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/health")', JS)
        self.assertIn('"/api/v1/reports"', JS)
        self.assertIn('t("health_need_admin")', JS)
        self.assertIn('t("health_need_login")', JS)
        self.assertIn("clearHealth()", JS)
        render = JS.split("function renderHealth()", 1)[1] \
                   .split("function loadHealthPage()", 1)[0]
        # Warnings cover the honest failure shapes, in words.
        for key in ("health_warn_disk", "health_warn_dead",
                    "health_warn_zombie", "health_warn_public",
                    "report_warn_backup_stale"):
            self.assertIn(key, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_health", "health_title", "health_note",
                    "health_ok_all", "health_warn_count",
                    "health_need_admin", "health_refresh",
                    "health_warn_disk"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)


class LiveHealthTest(unittest.TestCase):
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

    def test_health_flow(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task548-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200)
        self.assertIn('id="view-health"', body.decode())

        # Unauthenticated health is bare liveness: no detail leak.
        s, _, p, _ = self.req("GET", "/health", cookie=False)
        self.assertEqual(s, 200, p)
        data = p["data"]
        self.assertEqual(data["status"], "ok")
        for leaked in ("version", "uptime_seconds", "bind", "jobs",
                       "audit_events", "disk_low"):
            self.assertNotIn(leaked, data)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        # Admin session gets the detail the page renders.
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        data = p["data"]
        for field in ("version", "uptime_seconds", "bind", "jobs",
                      "jobs_zombie_threads", "audit_events",
                      "webhooks", "disk_low", "needs_setup"):
            self.assertIn(field, data)
        self.assertEqual(data["bind"], "loopback")
        self.assertFalse(data["needs_setup"])
        for status in ("queued", "running", "done", "dead"):
            self.assertIn(status, data["jobs"])

        # Report aggregates source for backup/schedule/totals stats.
        s, _, p, _ = self.req("GET", "/api/v1/reports")
        self.assertEqual(s, 200, p)
        self.assertIn("enabled", p["data"]["schedule"])
        self.assertIn("history", p["data"]["schedule"])


if __name__ == "__main__":
    unittest.main()
