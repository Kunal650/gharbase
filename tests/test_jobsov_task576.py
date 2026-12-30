#!/usr/bin/env python3
"""Task 576: Hindi jobs overview milestone (admin, counts-only).

Dashboard #/jobs-overview over the existing admin jobs list
(status counts, registered-type count, schedules, zombie and
startup-recovery counts, error/retry counts over recent jobs).
Static view/nav/trilingual/textContent-only/clear-on-non-admin
checks, plus live (fake data, temp dir): unauthenticated jobs
refused, admin enqueues a harmless cleanup job and reads the
aggregate payload, member refused.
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
EMAIL = "jobsov-admin@example.com"
MEMBER = "jobsov-member@example.com"
PASSWORD = "lambi-" + "chabi-576x"
MEMBER_PW = "dusri-" + "lambi-chabi-576x"


class StaticJobsOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-jobs-overview"',
                       'data-nav="jobs-overview"',
                       'href="#/jobs-overview"',
                       'id="jobsov-list"', 'id="jobsov-gate"',
                       'id="jobsov-main"', 'id="jobsov-verdict"',
                       'id="jobsov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"jobs-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "jobs-overview") loadJobsOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/jobs")', JS)
        self.assertIn('t("jobsov_need_admin")', JS)
        self.assertIn('t("jobsov_need_login")', JS)
        self.assertIn('t("jobsov_unknown")', JS)
        self.assertIn("clearJobsOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.jobsOvSeq", JS)
        block = JS.split("function renderJobsOv()", 1)[1] \
            .split("function loadJobsOv()", 1)[0]
        # Counts only: payload/result/error text never rendered.
        self.assertNotIn("job.payload", block)
        self.assertNotIn("job.result", block)
        self.assertNotIn("appendChild(make(\"span\", row[2] ? "
                         "\"settings-warn\" : null, job", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_jobsov", "jobsov_title", "jobsov_note",
                    "jobsov_unknown", "jobsov_total", "jobsov_dead",
                    "jobsov_warn_dead", "jobsov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveJobsOvTest(unittest.TestCase):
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

    def test_jobs_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task576-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-jobs-overview"', body.decode())

        # Unauthenticated: admin jobs aggregate refused.
        s, _, p, _ = self.req("GET", "/api/v1/jobs")
        self.assertEqual(s, 401, p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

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

        # Member session: jobs aggregate refused (admin only).
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/jobs",
                              cookie=member_cookie)
        self.assertEqual(s, 403, p)


if __name__ == "__main__":
    unittest.main()
