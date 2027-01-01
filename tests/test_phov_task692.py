#!/usr/bin/env python3
"""Task 692: Hindi people-health overview (admin, counts-only).

Dashboard #/people-health-overview over existing aggregates:
admin users list, own API keys, the latest 50 audit events and
reports aggregate. Distinct from Task 624 #/users-overview
(totals): this page is rates and health -- active/admin/member
shares, account-age shape, login success rate, actor
concentration, key-hygiene shares, report freshness. Static
view/nav/trilingual/textContent-only/clear-on-non-admin
checks, plus live (fake data, temp dir): unauthenticated
aggregates refuse, admin sources answer with the counted
fields, member aggregates refuse.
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
EMAIL = "phov-admin@example.com"
MEMBER = "phov-member@example.com"
PASSWORD = "lambi-" + "chabi-692x"
MEMBER_PW = "dusri-" + "lambi-chabi-692x"


class StaticPhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-people-health-overview"',
                       'data-nav="people-health-overview"',
                       'href="#/people-health-overview"',
                       'id="phov-list"', 'id="phov-gate"',
                       'id="phov-main"', 'id="phov-verdict"',
                       'id="phov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"people-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "people-health-overview") loadPhOv()', JS)

    def test_permission_safe_counts_only(self):
        for call in ('api("GET", "/api/v1/auth/users")',
                     'api("GET", "/api/v1/api-keys")',
                     'api("GET", "/api/v1/audit?limit=50")',
                     'api("GET", "/api/v1/reports")'):
            self.assertIn(call, JS)
        self.assertIn('t("phov_need_admin")', JS)
        self.assertIn('t("phov_need_login")', JS)
        self.assertIn('t("phov_unknown")', JS)
        self.assertIn("clearPhOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.phOvSeq", JS)
        block = JS.split("function renderPhOv()", 1)[1] \
            .split("function loadPhOv()", 1)[0]
        # Counts/rates only: no names/emails/actors rendered.
        for forbidden in (".email", ".name", ".actor", "byActor"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_phov", "phov_title", "phov_note",
                    "phov_unknown", "phov_active_share",
                    "phov_login_success_rate",
                    "phov_keys_never_expire_share",
                    "phov_refresh", "phov_warn_partial"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LivePhOvTest(unittest.TestCase):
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

    def test_people_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task692-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-people-health-overview"',
                      body.decode())

        # Unauthenticated: admin aggregates refuse.
        for path in ("/api/v1/auth/users", "/api/v1/api-keys",
                     "/api/v1/audit?limit=50", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertIn(s, (401, 403), (path, p))

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Users: role/is_active/created_at counted, emails not.
        s, _, p, _ = self.req("GET", "/api/v1/auth/users",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        users = p["data"] if isinstance(p["data"], list) \
            else p["data"]["users"]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["role"], "admin")
        self.assertTrue(users[0]["is_active"])
        self.assertIn("created_at", users[0])

        # Own API keys: list shape the hygiene shares read.
        s, _, p, _ = self.req("GET", "/api/v1/api-keys",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        keys = p["data"] if isinstance(p["data"], list) \
            else p["data"]["api_keys"]
        self.assertIsInstance(keys, list)

        # Audit window: action/result/actor counted transiently.
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("events", p["data"])
        self.assertIn("total", p["data"])
        for event in p["data"]["events"]:
            self.assertIn("action", event)
            self.assertIn("result", event)

        # Reports aggregate: latest may be absent honestly.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])
        self.assertIn("latest", p["data"]["schedule"])

        # Member session: aggregates refuse.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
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
