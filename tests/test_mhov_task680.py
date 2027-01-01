#!/usr/bin/env python3
"""Task 680: Hindi machine-health overview milestone (admin,
counts-only).

Dashboard #/machine-health-overview over the existing
aggregates: admin health detail (GET /health), backup aggregate
(GET /api/v1/backup) and reports aggregate (GET /api/v1/reports).
Distinct from Task 612 (#/health-overview raw counts):
uptime/restart recency, job and webhook-delivery success rates,
outbox fill, backup freshness/encrypted share, report freshness.
Payloads are reduced to counts/rates/times at load; names, hosts
and addresses are never stored or rendered. Static
view/nav/trilingual/textContent-only/clear-on-non-admin checks,
plus live (fake data, temp dir): unauthenticated sources refuse
or stay bare, admin sources answer with the counted shapes,
member session gets no admin detail.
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
EMAIL = "mhov-admin@example.com"
MEMBER = "mhov-member@example.com"
PASSWORD = "lambi-" + "chabi-680x"
MEMBER_PW = "dusri-" + "lambi-chabi-680x"


class StaticMhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-machine-health-overview"',
                       'data-nav="machine-health-overview"',
                       'href="#/machine-health-overview"',
                       'id="mhov-list"', 'id="mhov-gate"',
                       'id="mhov-main"', 'id="mhov-verdict"',
                       'id="mhov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"machine-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "machine-health-overview") loadMhOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadMhOv()", 1)[1] \
            .split('el("mhov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/health")',
                    'api("GET", "/api/v1/backup")',
                    'api("GET", "/api/v1/reports")'):
            self.assertIn(src, block)
        self.assertIn('t("mhov_need_admin")', JS)
        self.assertIn('t("mhov_need_login")', JS)
        self.assertIn('t("mhov_unknown")', JS)
        self.assertIn("clearMhOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.mhOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderMhOv()", 1)[1] \
            .split("function loadMhOv()", 1)[0]
        # Counts/rates/times only: no names/hosts rendered.
        for forbidden in (".email", ".host", "jobs_registered",
                          "hooks_registered", ".backups"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_mhov", "mhov_title", "mhov_note",
                    "mhov_unknown", "mhov_uptime_hours",
                    "mhov_restart", "mhov_job_success",
                    "mhov_wh_success", "mhov_outbox_fill",
                    "mhov_backup_enc_share", "mhov_backup_age",
                    "mhov_report_age", "mhov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveMhOvTest(unittest.TestCase):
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

    def test_machine_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task680-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-machine-health-overview"',
                      body.decode())

        # Unauthenticated: admin sources refuse; health is bare.
        for path in ("/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        self.assertNotIn("version", p["data"])
        self.assertNotIn("jobs", p["data"])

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

        # A real manual backup so the backup aggregate has counts.
        s, _, p, _ = self.req("POST", "/api/v1/backup", {},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        for key in ("version", "uptime_seconds", "bind", "disk_low",
                    "jobs", "jobs_zombie_threads", "jobs_recovered",
                    "jobs_registered", "hooks_registered",
                    "audit_events", "webhooks"):
            self.assertIn(key, data)
        for key in ("queued", "running", "done", "dead"):
            self.assertIn(key, data["jobs"])
        self.assertIn("deliveries", data["webhooks"])
        self.assertIn("outbox_bytes", data["webhooks"])

        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIsInstance(p["data"]["backups"], list)
        self.assertTrue(p["data"]["backups"])
        self.assertIsInstance(p["data"]["encrypted_backups"], list)
        self.assertIn("schedule", p["data"])

        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])
        self.assertIn("enabled", p["data"]["schedule"])

        # Member session: no admin detail anywhere.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        self.assertNotIn("jobs", p["data"])
        for path in ("/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
