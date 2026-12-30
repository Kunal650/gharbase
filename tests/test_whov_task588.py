#!/usr/bin/env python3
"""Task 588: Hindi webhooks overview milestone (admin, counts-only).

Dashboard #/webhooks-overview over the existing admin webhooks
list (enabled/disabled, delivery status counts, table/field
scope counts, event coverage, dead streaks, outbox size/budget,
attempt threads). Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, fake transport,
temp dir): unauthenticated refused, admin creates one webhook
and reads the aggregate payload, member refused. No external
network call is made.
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
from gharbase.webhooks import WebhookResponse  # noqa: E402

DASH = HERE.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "whov-admin@example.com"
MEMBER = "whov-member@example.com"
PASSWORD = "Neela-" + "Baadal-588-Khargosh"
MEMBER_PW = "dusri-" + "lambi-chabi-588x"
PUBLIC_IP = "93.184.216.34"


class FakeTransport:
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return WebhookResponse(200, {})


class StaticWhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-webhooks-overview"',
                       'data-nav="webhooks-overview"',
                       'href="#/webhooks-overview"',
                       'id="whov-list"', 'id="whov-gate"',
                       'id="whov-main"', 'id="whov-verdict"',
                       'id="whov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"webhooks-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "webhooks-overview") loadWhOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/webhooks")', JS)
        self.assertIn('t("whov_need_admin")', JS)
        self.assertIn('t("whov_need_login")', JS)
        self.assertIn('t("whov_unknown")', JS)
        self.assertIn("clearWhOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.whOvSeq", JS)
        block = JS.split("function renderWhOv()", 1)[1] \
            .split("function loadWhOv()", 1)[0]
        # Counts only: name/address/host/secret never rendered.
        for forbidden in ("hook.name", "hook.url", "hook.host",
                          "hook.secret", "hook.created_by"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_whov", "whov_title", "whov_note",
                    "whov_unknown", "whov_total", "whov_dead",
                    "whov_warn_dead", "whov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveWhOvTest(unittest.TestCase):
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

    def test_webhooks_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task588-")
        self.addCleanup(tmp.cleanup)
        transport = FakeTransport()
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3,
                               webhook_transport=transport,
                               webhook_resolver=lambda host: [PUBLIC_IP])
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-webhooks-overview"', body.decode())

        # Unauthenticated: admin webhooks aggregate refused.
        s, _, p, _ = self.req("GET", "/api/v1/webhooks")
        self.assertEqual(s, 401, p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Create one webhook exactly as the form sends.
        s, _, p, _ = self.req(
            "POST", "/api/v1/webhooks",
            {"name": "dukaan-suchna",
             "url": "https://hooks.example.com/gb",
             "events": ["row.created", "row.updated"],
             "tables": ["grahak"], "fields": ["naam"],
             "enabled": True, "admin_password": PASSWORD},
            cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        self.assertEqual(transport.requests, [])

        s, _, p, _ = self.req("GET", "/api/v1/webhooks", cookie=cookie)
        self.assertEqual(s, 200, p)
        data = p["data"]
        self.assertIn("webhooks", data)
        counts = data["counts"]
        for key in ("enabled", "endpoints", "deliveries",
                    "outbox_bytes", "outbox_byte_budget",
                    "attempt_threads"):
            self.assertIn(key, counts)
        self.assertEqual(counts["endpoints"], 1)
        for key in ("active", "abandoned_total", "rejected_total",
                    "limit"):
            self.assertIn(key, counts["attempt_threads"])
        hook = data["webhooks"][0]
        for key in ("enabled", "events", "tables", "fields",
                    "consecutive_dead", "created_at"):
            self.assertIn(key, hook)
        self.assertNotIn("secret", json.dumps(data))

        # Member session: webhooks aggregate refused (admin only).
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/webhooks",
                              cookie=member_cookie)
        self.assertEqual(s, 403, p)


if __name__ == "__main__":
    unittest.main()
