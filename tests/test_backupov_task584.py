#!/usr/bin/env python3
"""Task 584: Hindi backups overview milestone (admin, counts-only).

Dashboard #/backups-overview over the existing admin backup list
+ schedule status (plain vs encrypted counts, scheduled
count/size, schedule state, last/next run, failure count,
encryption availability). Static view/nav/trilingual/
textContent-only/clear-on-non-admin checks, plus live (fake
data, temp dir): unauthenticated backup list refused, admin
creates one plain backup and reads the aggregate payload,
member refused.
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
EMAIL = "backupov-admin@example.com"
MEMBER = "backupov-member@example.com"
PASSWORD = "lambi-" + "chabi-584x"
MEMBER_PW = "dusri-" + "lambi-chabi-584x"


class StaticBackupOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-backups-overview"',
                       'data-nav="backups-overview"',
                       'href="#/backups-overview"',
                       'id="backupov-list"', 'id="backupov-gate"',
                       'id="backupov-main"', 'id="backupov-verdict"',
                       'id="backupov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"backups-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "backups-overview") loadBackupOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/backup")', JS)
        self.assertIn('t("backupov_need_admin")', JS)
        self.assertIn('t("backupov_need_login")', JS)
        self.assertIn('t("backupov_unknown")', JS)
        self.assertIn("clearBackupOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.backupOvSeq", JS)
        block = JS.split("function renderBackupOv()", 1)[1] \
            .split("function loadBackupOv()", 1)[0]
        # Counts only: backup names / error text never rendered.
        self.assertNotIn("filename", block)
        self.assertNotIn("last_error", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_backupov", "backupov_title", "backupov_note",
                    "backupov_unknown", "backupov_total",
                    "backupov_encrypted", "backupov_warn_none",
                    "backupov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        # Hindi block first, English last (merge-v90 jobsov swap fix).
        import re
        nav = re.findall(r'"nav_backupov": "([^"]*)"', JS)
        self.assertEqual(nav[0], "Backup का हाल")
        self.assertEqual(nav[2], "Backups overview")
        jobs = re.findall(r'"nav_jobsov": "([^"]*)"', JS)
        self.assertEqual(jobs[0], "कामों का हाल")
        self.assertEqual(jobs[2], "Jobs overview")
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveBackupOvTest(unittest.TestCase):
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

    def test_backups_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task584-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-backups-overview"', body.decode())

        # Unauthenticated: admin backup aggregate refused.
        s, _, p, _ = self.req("GET", "/api/v1/backup")
        self.assertEqual(s, 401, p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Create one plain backup, then read aggregates.
        s, _, p, _ = self.req("POST", "/api/v1/backup", {},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        for key in ("backups", "encrypted_backups", "schedule",
                    "encryption_available"):
            self.assertIn(key, data)
        self.assertGreaterEqual(len(data["backups"]), 1)
        self.assertIsInstance(data["encrypted_backups"], list)
        self.assertIsInstance(data["encryption_available"], bool)
        sched = data["schedule"]
        for key in ("enabled", "cadence", "retention", "next_run",
                    "last_backup", "scheduled_count",
                    "scheduled_total_bytes", "last_run",
                    "recent_failures"):
            self.assertIn(key, sched)
        self.assertIsInstance(sched["scheduled_count"], int)
        self.assertIsInstance(sched["recent_failures"], list)

        # Member session: backup aggregate refused (admin only).
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/backup",
                              cookie=member_cookie)
        self.assertEqual(s, 403, p)


if __name__ == "__main__":
    unittest.main()
