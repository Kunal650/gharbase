#!/usr/bin/env python3
"""Task 716: Hindi backup restore-readiness overview milestone (admin,
counts-only).

Dashboard #/backup-readiness-overview over the existing aggregates:
backup aggregate (GET /api/v1/backup), admin health disk state
(GET /health), latest report backup figures (GET /api/v1/reports)
and latest-50 audit backup events (GET /api/v1/audit?limit=50).
Distinct from Task 584 (#/backups-overview) and Task 648
(#/backup-health-overview): copy mix, days of cover, newest-copy
age vs cadence, next-copy timing, restore events on record.
Payloads are reduced to counts/sizes/times at load; backup names
and error text never stored or rendered; audit actors counted
transiently and discarded. Static view/nav/trilingual/
textContent-only/clear-on-non-admin checks, plus live (fake
data, temp dir): unauthenticated sources refuse or stay bare,
admin sources answer with the counted shapes (a real manual
backup is created so audit + totals are non-empty), member
session gets no admin detail.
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
EMAIL = "brov-admin@example.com"
MEMBER = "brov-member@example.com"
PASSWORD = "lambi-" + "chabi-716x"
MEMBER_PW = "dusri-" + "lambi-chabi-716x"


class StaticBrOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-backup-readiness-overview"',
                       'data-nav="backup-readiness-overview"',
                       'href="#/backup-readiness-overview"',
                       'id="brov-list"', 'id="brov-gate"',
                       'id="brov-main"', 'id="brov-verdict"',
                       'id="brov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"backup-readiness-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "backup-readiness-overview") loadBrOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadBrOv()", 1)[1] \
            .split('el("brov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/backup")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/reports")',
                    'api("GET", "/api/v1/audit?limit=50")'):
            self.assertIn(src, block)
        self.assertIn('t("brov_need_admin")', JS)
        self.assertIn('t("brov_need_login")', JS)
        self.assertIn('t("brov_unknown")', JS)
        self.assertIn("clearBrOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.brOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderBrOv()", 1)[1] \
            .split("function loadBrOv()", 1)[0]
        # Counts/sizes/times only: no names or error text rendered.
        for forbidden in (".filename", ".last_error", ".actor",
                          ".backups", ".encrypted_backups"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn(".filename", block)
        self.assertNotIn(".last_error", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_brov", "brov_title", "brov_note",
                    "brov_unknown", "brov_total", "brov_enc_share",
                    "brov_cover_days", "brov_age_cadence",
                    "brov_next_in", "brov_restore_events",
                    "brov_failures", "brov_audit_rate",
                    "brov_rep_diff", "brov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveBrOvTest(unittest.TestCase):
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

    def test_backup_readiness_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task716-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-backup-readiness-overview"',
                      body.decode())

        # Unauthenticated: admin sources refuse; health is bare.
        for path in ("/api/v1/backup", "/api/v1/reports",
                     "/api/v1/audit?limit=50"):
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

        # One real manual backup so totals + audit are non-empty.
        s, _, p, _ = self.req("POST", "/api/v1/backup", {},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        self.assertGreaterEqual(len(data["backups"]), 1)
        self.assertIn("encrypted_backups", data)
        self.assertIn("encryption_available", data)
        sched = data["schedule"]
        for key in ("enabled", "cadence", "daily_at", "retention",
                    "next_run", "last_fired", "last_backup",
                    "scheduled_count", "scheduled_total_bytes",
                    "last_run", "recent_failures"):
            self.assertIn(key, sched)

        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("disk_low", p["data"])
        self.assertIn("version", p["data"])

        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        events = p["data"]["events"]
        self.assertTrue(any(
            str(e.get("action", "")).startswith("backup")
            for e in events), events)

        # Member session: no admin detail anywhere.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        for path in ("/api/v1/backup", "/api/v1/reports",
                     "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
