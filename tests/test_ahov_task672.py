#!/usr/bin/env python3
"""Task 672: Hindi activity-health overview milestone (admin,
counts-only).

Dashboard #/activity-health-overview over the existing
aggregates: latest-50 audit events (GET /api/v1/audit?limit=50),
reports aggregate (GET /api/v1/reports) and admin health disk
state (GET /health). Distinct from Task 608
(#/activity-overview totals/kinds): success/failure rates,
newest-event freshness, actor/kind concentration, login
failures, consecutive-failure streak. Events are reduced to
counts/rates/times at load; actor/target names are counted
transiently and never stored or rendered. Static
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
EMAIL = "ahov-admin@example.com"
MEMBER = "ahov-member@example.com"
PASSWORD = "lambi-" + "chabi-672x"
MEMBER_PW = "dusri-" + "lambi-chabi-672x"


class StaticAhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-activity-health-overview"',
                       'data-nav="activity-health-overview"',
                       'href="#/activity-health-overview"',
                       'id="ahov-list"', 'id="ahov-gate"',
                       'id="ahov-main"', 'id="ahov-verdict"',
                       'id="ahov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"activity-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "activity-health-overview") loadAhOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadAhOv()", 1)[1] \
            .split('el("ahov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/audit?limit=50")',
                    'api("GET", "/api/v1/reports")',
                    'api("GET", "/health")'):
            self.assertIn(src, block)
        self.assertIn('t("ahov_need_admin")', JS)
        self.assertIn('t("ahov_need_login")', JS)
        self.assertIn('t("ahov_unknown")', JS)
        self.assertIn("clearAhOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.ahOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderAhOv()", 1)[1] \
            .split("function loadAhOv()", 1)[0]
        # Counts/rates/times only: no actor/target names rendered.
        for forbidden in ("ev.actor", ".target", ".email", "resp.events"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn(".target", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_ahov", "ahov_title", "ahov_note",
                    "ahov_unknown", "ahov_checked", "ahov_coverage",
                    "ahov_success_rate", "ahov_failure_rate",
                    "ahov_fail_streak", "ahov_freshness",
                    "ahov_top_actor_share", "ahov_auth_fail",
                    "ahov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveAhOvTest(unittest.TestCase):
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

    def test_activity_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task672-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-activity-health-overview"',
                      body.decode())

        # Unauthenticated: admin sources refuse; health is bare.
        for path in ("/api/v1/audit?limit=50", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        self.assertNotIn("version", p["data"])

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

        # A real table create so the audit window has data events.
        s, _, p, _ = self.req(
            "POST", "/api/v1/tables",
            {"name": "ahov_demo",
             "columns": [{"name": "title", "type": "text"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        events = p["data"]["events"]
        self.assertIsInstance(events, list)
        self.assertTrue(events)
        self.assertGreaterEqual(p["data"]["total"], len(events))
        for key in ("actor", "action", "ts", "result"):
            self.assertIn(key, events[0])

        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIsInstance(p["data"]["schedule"]["history"], list)

        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("disk_low", p["data"])
        self.assertIn("version", p["data"])

        # Member session: no admin detail anywhere.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        for path in ("/api/v1/audit?limit=50", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
