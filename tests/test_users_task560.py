#!/usr/bin/env python3
"""Task 560: Hindi users overview (dashboard #/users, admin).

Counts-only summary over the existing admin users list:
total/active/inactive, admins and members (active/total),
new in 30 days, newest user date, plain-language warnings
(single active admin, inactive users, no members). Emails
from the payload are never rendered on this page; managing
users stays on the Account page. Non-admins get an honest
note and no fetch; state/DOM clear on logout/non-admin and
a sequence guard drops pre-logout responses.

Live (fake data, temp dir): unauthenticated users list is
refused, admin setup + member create, admin list carries
role/is_active/created_at and no password hash, member
list request is refused.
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
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "users-admin@example.com"
PASSWORD = "lambi-" + "chabi-560x"
MEMBER = "users-member@example.com"
MEMBER_PW = "dusri-" + "lambi-chabi-560x"


class StaticUsersOverviewTest(unittest.TestCase):
    def test_view_nav_route(self):
        for marker in ('id="view-users"', 'data-nav="users"',
                       'href="#/users"', 'id="uov-list"',
                       'id="uov-gate"', 'id="uov-main"',
                       'id="uov-verdict"', 'id="uov-warnings"',
                       'id="uov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"users"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "users") loadUsersOverview()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/auth/users")', JS)
        self.assertIn('t("uov_need_admin")', JS)
        self.assertIn('t("uov_need_login")', JS)
        self.assertIn("clearUsersOverview()", JS)
        self.assertIn("state.usersSeq", JS)
        self.assertNotIn("inner" + "HTML", JS)
        # The overview render never touches email.
        block = JS.split("function renderUsersOverview()", 1)[1] \
                  .split("function loadUsersOverview()", 1)[0]
        self.assertNotIn("email", block)

    def test_trilingual(self):
        for key in ("nav_uov", "uov_title", "uov_note", "uov_total",
                    "uov_admins", "uov_warn_one_admin", "uov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)


class LiveUsersOverviewTest(unittest.TestCase):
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

    def test_users_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task560-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-users"', body.decode())

        # Unauthenticated: the overview source is refused.
        s, _, p, _ = self.req("GET", "/api/v1/auth/users")
        self.assertEqual(s, 401, p)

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

        # Admin list the overview counts from: shape, no hash.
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

        # Member session: server refuses the overview source.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/auth/users",
                              cookie=member_cookie)
        self.assertEqual(s, 403, p)


if __name__ == "__main__":
    unittest.main()
