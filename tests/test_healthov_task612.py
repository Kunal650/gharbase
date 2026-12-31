#!/usr/bin/env python3
"""Task 612: Hindi health overview milestone (admin, counts-only).

Dashboard #/health-overview over the existing admin health
detail (GET /health) + backup aggregate (GET /api/v1/backup) +
report schedule/latest (GET /api/v1/reports). Static
view/nav/trilingual/textContent-only/clear-on-non-admin checks,
plus live (fake data, temp dir): unauthenticated health is bare
liveness, admin health carries detail, backup/reports aggregates
answer, member health stays bare and backup/reports refuse.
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
EMAIL = "healthov-admin@example.com"
MEMBER = "healthov-member@example.com"
PASSWORD = "lambi-" + "chabi-612x"
MEMBER_PW = "dusri-" + "lambi-chabi-612x"


class StaticHealthOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-health-overview"',
                       'data-nav="health-overview"',
                       'href="#/health-overview"',
                       'id="healthov-list"', 'id="healthov-gate"',
                       'id="healthov-main"', 'id="healthov-verdict"',
                       'id="healthov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "health-overview") loadHealthOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/health")', JS)
        self.assertIn('api("GET", "/api/v1/backup")', JS)
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("healthov_need_admin")', JS)
        self.assertIn('t("healthov_need_login")', JS)
        self.assertIn('t("healthov_unknown")', JS)
        self.assertIn("clearHealthOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.healthOvSeq", JS)
        block = JS.split("function renderHealthOv()", 1)[1] \
            .split("function loadHealthOv()", 1)[0]
        # Counts only: no names/addresses/error text rendered.
        for forbidden in (".email", ".name", "last_backup.name",
                          "recent_failures[", ".url", ".host"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_healthov", "healthov_title", "healthov_note",
                    "healthov_unknown", "healthov_server",
                    "healthov_jobs", "healthov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveHealthOvTest(unittest.TestCase):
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

    def test_health_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task612-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-health-overview"', body.decode())

        # Unauthenticated health: bare liveness, no detail leak.
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("version", p["data"])
        self.assertNotIn("jobs", p["data"])
        self.assertNotIn("disk_low", p["data"])

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Admin health detail the overview counts from.
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        health = p["data"]
        for key in ("version", "uptime_seconds", "bind", "disk_low",
                    "jobs", "jobs_zombie_threads", "jobs_registered",
                    "hooks_registered", "audit_events", "webhooks"):
            self.assertIn(key, health)
        self.assertEqual(health["bind"], "loopback")
        for key in ("queued", "running", "done", "dead"):
            self.assertIn(key, health["jobs"])
        self.assertIn("endpoints", health["webhooks"])

        # Backup + reports aggregates the overview reads.
        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("backups", p["data"])
        self.assertIn("schedule", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: health stays bare, aggregates refuse.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("version", p["data"])
        for path in ("/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
