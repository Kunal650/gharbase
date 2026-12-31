#!/usr/bin/env python3
"""Task 624: Hindi people overview milestone (admin, counts-only).

Dashboard #/users-overview over the existing admin users list
(GET /api/v1/auth/users) + own API keys (GET /api/v1/api-keys) +
latest-50 audit events (GET /api/v1/audit?limit=50) + latest
report user totals (GET /api/v1/reports). Distinct from Task 560
(#/users totals): account-age buckets, inactive split by role,
API-key posture, recent login/user activity. Payloads are reduced
to counts at load; names/emails/actors never stored or rendered.
Static view/nav/trilingual/textContent-only/clear-on-non-admin
checks, plus live (fake data, temp dir): unauthenticated sources
refuse, admin sources answer with the counted shapes, member
session is refused the admin sources.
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
EMAIL = "usov-admin@example.com"
MEMBER = "usov-member@example.com"
PASSWORD = "lambi-" + "chabi-624x"
MEMBER_PW = "dusri-" + "lambi-chabi-624x"


class StaticUsOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-users-overview"',
                       'data-nav="users-overview"',
                       'href="#/users-overview"',
                       'id="usov-list"', 'id="usov-gate"',
                       'id="usov-main"', 'id="usov-verdict"',
                       'id="usov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"users-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "users-overview") loadUsOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadUsOv()", 1)[1] \
            .split('el("usov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/auth/users")',
                    'api("GET", "/api/v1/api-keys")',
                    'api("GET", "/api/v1/audit?limit=50")',
                    'api("GET", "/api/v1/reports")'):
            self.assertIn(src, block)
        self.assertIn('t("usov_need_admin")', JS)
        self.assertIn('t("usov_need_login")', JS)
        self.assertIn('t("usov_unknown")', JS)
        self.assertIn("clearUsOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.usOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderUsOv()", 1)[1] \
            .split("function loadUsOv()", 1)[0]
        # Counts only: no names/emails/actors rendered.
        for forbidden in (".email", ".name", ".actor", ".prefix"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_usov", "usov_title", "usov_note",
                    "usov_unknown", "usov_total", "usov_admins",
                    "usov_keys_never_expire", "usov_act_auth",
                    "usov_report_users", "usov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveUsOvTest(unittest.TestCase):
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

    def test_people_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task624-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-users-overview"', body.decode())

        # Unauthenticated: every overview source refuses.
        for path in ("/api/v1/auth/users", "/api/v1/api-keys",
                     "/api/v1/audit?limit=50", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))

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

        # Users list the overview counts from: shape, no hash.
        s, _, p, _ = self.req("GET", "/api/v1/auth/users", cookie=cookie)
        self.assertEqual(s, 200, p)
        users = p["data"]["users"]
        self.assertEqual(len(users), 2)
        self.assertEqual(
            sorted((u["role"], u["is_active"]) for u in users),
            [("admin", True), ("user", True)])
        for user in users:
            self.assertNotIn("password_hash", user)
            self.assertGreater(user["created_at"], 0)

        # Own API keys, audit window and reports answer for admin.
        s, _, p, _ = self.req("GET", "/api/v1/api-keys", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("api_keys", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("events", p["data"])
        self.assertIn("total", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: server refuses the admin sources.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        for path in ("/api/v1/auth/users", "/api/v1/audit?limit=50",
                     "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
