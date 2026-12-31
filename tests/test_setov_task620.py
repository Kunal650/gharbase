#!/usr/bin/env python3
"""Task 620: Hindi security-settings overview (admin, counts-only).

Dashboard #/settings-overview over existing aggregates: admin
health detail (GET /health), admin users list, table list +
describe (first 50), webhooks list, backup aggregate and report
schedule. Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
unauthenticated health is bare liveness and admin aggregates
refuse, admin sources answer with the counted fields, member
health stays bare and aggregates refuse.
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
EMAIL = "setov-admin@example.com"
MEMBER = "setov-member@example.com"
PASSWORD = "lambi-" + "chabi-620x"
MEMBER_PW = "dusri-" + "lambi-chabi-620x"


class StaticSetOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-settings-overview"',
                       'data-nav="settings-overview"',
                       'href="#/settings-overview"',
                       'id="setov-list"', 'id="setov-gate"',
                       'id="setov-main"', 'id="setov-verdict"',
                       'id="setov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"settings-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "settings-overview") loadSetOv()', JS)

    def test_permission_safe_counts_only(self):
        for call in ('api("GET", "/health")',
                     'api("GET", "/api/v1/auth/users")',
                     'api("GET", "/api/v1/tables")',
                     'api("GET", "/api/v1/webhooks")',
                     'api("GET", "/api/v1/backup")',
                     'api("GET", "/api/v1/reports")'):
            self.assertIn(call, JS)
        self.assertIn('t("setov_need_admin")', JS)
        self.assertIn('t("setov_need_login")', JS)
        self.assertIn('t("setov_unknown")', JS)
        self.assertIn("clearSetOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.setOvSeq", JS)
        block = JS.split("function renderSetOv()", 1)[1] \
            .split("function loadSetOv()", 1)[0]
        # Counts only: no names/emails/addresses rendered.
        for forbidden in (".email", ".name", ".url", ".host",
                          "hook.tables", "hook.fields"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_setov", "setov_title", "setov_note",
                    "setov_unknown", "setov_bind", "setov_admins",
                    "setov_public_write", "setov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSetOvTest(unittest.TestCase):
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

    def test_settings_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task620-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-settings-overview"', body.decode())

        # Unauthenticated: bare liveness, admin aggregates refuse.
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("version", p["data"])
        self.assertNotIn("bind", p["data"])
        for path in ("/api/v1/auth/users", "/api/v1/webhooks",
                     "/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertIn(s, (401, 403), (path, p))

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "saaman", "columns": [
                {"name": "naam", "type": "text", "required": True},
                {"name": "daam_paise", "type": "int"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Admin health detail the overview counts from.
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        health = p["data"]
        for key in ("version", "bind", "trusted_proxy",
                    "needs_setup"):
            self.assertIn(key, health)
        self.assertEqual(health["bind"], "loopback")
        self.assertFalse(health["needs_setup"])

        # Users list: role/is_active counted, emails never rendered.
        s, _, p, _ = self.req("GET", "/api/v1/auth/users",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        users = p["data"] if isinstance(p["data"], list) \
            else p["data"]["users"]
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]["role"], "admin")
        self.assertTrue(users[0]["is_active"])

        # Table list + describe rules the overview counts.
        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=cookie)
        self.assertEqual(s, 200, p)
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertIn("saaman", names)
        s, _, p, _ = self.req("GET", "/api/v1/tables/saaman",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        desc = p["data"].get("table") or p["data"]
        for key in ("read_rule", "write_rule", "owner_only",
                    "columns"):
            self.assertIn(key, desc)
        self.assertNotEqual(desc["write_rule"], "public")

        # Webhooks + backup + reports aggregates.
        s, _, p, _ = self.req("GET", "/api/v1/webhooks",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["webhooks"], [])
        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        for key in ("backups", "encrypted_backups", "schedule",
                    "encryption_available"):
            self.assertIn(key, p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("enabled", p["data"]["schedule"])

        # Member session: health bare, aggregates refuse.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("version", p["data"])
        for path in ("/api/v1/auth/users", "/api/v1/webhooks",
                     "/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
