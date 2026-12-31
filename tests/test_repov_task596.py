#!/usr/bin/env python3
"""Task 596: Hindi reports overview milestone (admin, counts-only).

Dashboard #/reports-overview over the existing admin reports
status (schedule state, kept-report counts by cadence, last
report totals, recent failure counts). Static view/nav/
trilingual/textContent-only/clear-on-non-admin checks, plus
live (fake data, temp dir): unauthenticated refused, admin
runs one report and reads the aggregate payload, member
refused. No external network call is made.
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
EMAIL = "repov-admin@example.com"
MEMBER = "repov-member@example.com"
PASSWORD = "lambi-" + "chabi-596x"
MEMBER_PW = "dusri-" + "lambi-chabi-596x"


class StaticRepOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-reports-overview"',
                       'data-nav="reports-overview"',
                       'href="#/reports-overview"',
                       'id="repov-list"', 'id="repov-gate"',
                       'id="repov-main"', 'id="repov-verdict"',
                       'id="repov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"reports-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "reports-overview") loadRepOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("repov_need_admin")', JS)
        self.assertIn('t("repov_need_login")', JS)
        self.assertIn('t("repov_unknown")', JS)
        self.assertIn("clearRepOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.repOvSeq", JS)
        block = JS.split("function renderRepOv()", 1)[1] \
            .split("function loadRepOv()", 1)[0]
        # Counts only: report name / error text never rendered.
        for forbidden in ("row.filename", "row.last_error",
                          "latest.text_hi", "sched.note_hi"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_repov", "repov_title", "repov_note",
                    "repov_unknown", "repov_history", "repov_failures",
                    "repov_warn_failures", "repov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveRepOvTest(unittest.TestCase):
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

    def test_reports_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task596-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-reports-overview"', body.decode())

        # Unauthenticated: admin reports aggregate refused.
        s, _, p, _ = self.req("GET", "/api/v1/reports")
        self.assertEqual(s, 401, p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Run one report now (job), then poll the aggregate.
        s, _, p, _ = self.req("POST", "/api/v1/reports/schedule/run",
                              {}, cookie=cookie, csrf=csrf)
        self.assertEqual(s, 202, p)
        self.assertEqual(self.app.jobs.process_due(), 1)
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        sched = p["data"]["schedule"]
        self.assertTrue(sched["history"], sched)
        for key in ("enabled", "cadence", "daily_at", "weekday",
                    "retention", "deliver_outbox", "next_run",
                    "last_fired", "latest", "history",
                    "recent_failures"):
            self.assertIn(key, sched)
        row = sched["history"][0]
        for key in ("cadence", "size_bytes", "created_at"):
            self.assertIn(key, row)
        latest = sched["latest"]
        self.assertIsNotNone(latest)
        for key in ("generated_at", "period_hours", "tables_skipped",
                    "totals", "users", "files", "jobs", "backup"):
            self.assertIn(key, latest)
        for key in ("tables", "rows", "new_rows", "updated_rows"):
            self.assertIn(key, latest["totals"])
        for key in ("total", "active", "new_in_period"):
            self.assertIn(key, latest["users"])
        for key in ("total", "total_bytes", "new_in_period"):
            self.assertIn(key, latest["files"])
        for key in ("queued", "running", "done", "dead"):
            self.assertIn(key, latest["jobs"])
        for key in ("schedule_enabled", "scheduled_count",
                    "last_backup_age_hours"):
            self.assertIn(key, latest["backup"])

        # Member session: reports aggregate refused (admin only).
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/reports",
                              cookie=member_cookie)
        self.assertEqual(s, 403, p)


if __name__ == "__main__":
    unittest.main()
