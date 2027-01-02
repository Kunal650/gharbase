#!/usr/bin/env python3
"""Task 708: Hindi jobs-queue overview milestone (admin, counts-only).

Dashboard #/jobs-queue-overview over the existing aggregates:
jobs aggregate (GET /api/v1/jobs, latest 50), admin health detail
(GET /health) and latest report job totals (GET /api/v1/reports).
Distinct from Task 576 (#/jobs-overview state counts) and
Task 644 (#/jobs-health-overview success rate): due-now backlog,
wait age, finish pace, duration shape, retry burden, kind
concentration and schedule cadence ahead.
Payloads are reduced to counts at load; job/schedule names and
error text are never stored in state or rendered. Static
view/nav/trilingual/textContent-only/clear-on-non-admin checks,
plus live (fake data, temp dir): unauthenticated sources refuse
or stay bare, admin sources answer with the counted shapes,
member session gets no admin detail (jobs/reports refused, bare
health).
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
EMAIL = "jqov-admin@example.com"
MEMBER = "jqov-member@example.com"
PASSWORD = "lambi-" + "chabi-708x"
MEMBER_PW = "dusri-" + "lambi-chabi-708x"


class StaticJqOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-jobs-queue-overview"',
                       'data-nav="jobs-queue-overview"',
                       'href="#/jobs-queue-overview"',
                       'id="jqov-list"', 'id="jqov-gate"',
                       'id="jqov-main"', 'id="jqov-verdict"',
                       'id="jqov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"jobs-queue-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "jobs-queue-overview") loadJqOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadJqOv()", 1)[1] \
            .split('el("jqov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/jobs")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/reports")'):
            self.assertIn(src, block)
        self.assertIn('t("jqov_need_admin")', JS)
        self.assertIn('t("jqov_need_login")', JS)
        self.assertIn('t("jqov_unknown")', JS)
        self.assertIn("clearJqOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.jhOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderJqOv()", 1)[1] \
            .split("function loadJqOv()", 1)[0]
        # Counts only: no names or error text rendered.
        for forbidden in (".name", ".last_error", ".job_name",
                          ".payload", ".result"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_jqov", "jqov_title", "jqov_note",
                    "jqov_unknown", "jqov_due_now", "jqov_wait_max",
                    "jqov_throughput", "jqov_duration_avg",
                    "jqov_near_limit", "jqov_top_kind_share",
                    "jqov_sched_next_24h", "jqov_rep_jobs",
                    "jqov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveJqOvTest(unittest.TestCase):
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

    def test_jobs_queue_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task708-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-jobs-queue-overview"', body.decode())

        # Unauthenticated: admin sources refuse; health is bare.
        for path in ("/api/v1/jobs", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("jobs", p["data"])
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

        # Enqueue one harmless registered job, then read aggregates.
        s, _, p, _ = self.req("POST", "/api/v1/jobs/sessions.cleanup",
                              {"admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201, 202), p)

        s, _, p, _ = self.req("GET", "/api/v1/jobs", cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        for key in ("jobs", "counts", "registered", "schedules",
                    "zombie_count", "recovered"):
            self.assertIn(key, data)
        for status in ("queued", "running", "done", "dead"):
            self.assertIn(status, data["counts"])
        self.assertIn("sessions.cleanup", data["registered"])
        self.assertIsInstance(data["schedules"], list)
        for job in data["jobs"]:
            self.assertNotIn("payload", job)
            self.assertNotIn("result", job)
            for field in ("name", "status", "attempts", "created_at",
                          "run_at", "finished_at", "max_retries",
                          "timeout_seconds"):
                self.assertIn(field, job)
        for sched in data["schedules"]:
            for field in ("enabled", "next_run", "invalid",
                          "interval_seconds", "daily_at"):
                self.assertIn(field, sched)
            self.assertNotIn("payload", sched)

        # Admin health detail + reports aggregate.
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("version", p["data"])
        self.assertIn("hooks_registered", p["data"])
        self.assertIn("uptime_seconds", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: no admin detail anywhere.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        for path in ("/api/v1/jobs", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("jobs", p["data"])
        self.assertNotIn("version", p["data"])


if __name__ == "__main__":
    unittest.main()
