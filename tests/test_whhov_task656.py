#!/usr/bin/env python3
"""Task 656: Hindi webhook-health overview milestone (admin,
counts-only).

Dashboard #/webhook-health-overview over the existing aggregates:
webhook aggregate (GET /api/v1/webhooks), admin health disk state
(GET /health) and latest-50 audit webhook events
(GET /api/v1/audit?limit=50). Distinct from Task 588
(#/webhooks-overview totals): delivery success rate, pending
share, outbox fill, thread saturation, auto-disable risk,
wide-scope share, audit posture. Payloads reduced to
counts/sizes/times at load; names/hosts/error text never stored
or rendered (hosts/actors counted transiently, discarded).
Static + live (fake data/transport, temp dir, no external call):
unauthenticated refuse/bare, admin creates one webhook and reads
counted shapes, member gets no admin detail.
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
EMAIL = "whhov-admin@example.com"
MEMBER = "whhov-member@example.com"
PASSWORD = "lambi-" + "chabi-656x"
MEMBER_PW = "dusri-" + "lambi-chabi-656x"
PUBLIC_IP = "93.184.216.34"


class FakeTransport:
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return WebhookResponse(200, {})


class StaticWhhOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-webhook-health-overview"',
                       'data-nav="webhook-health-overview"',
                       'href="#/webhook-health-overview"',
                       'id="whhov-list"', 'id="whhov-gate"',
                       'id="whhov-main"', 'id="whhov-verdict"',
                       'id="whhov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"webhook-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "webhook-health-overview") loadWhhOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadWhhOv()", 1)[1] \
            .split('el("whhov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/webhooks")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/audit?limit=50")'):
            self.assertIn(src, block)
        self.assertIn('t("whhov_need_admin")', JS)
        self.assertIn('t("whhov_need_login")', JS)
        self.assertIn('t("whhov_unknown")', JS)
        self.assertIn("clearWhhOv()", JS)
        self.assertIn("state.whhOvSeq", JS)
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderWhhOv()", 1)[1] \
            .split("function loadWhhOv()", 1)[0]
        for forbidden in ("hook.name", "hook.url", "hook.host", ".secret",
                          ".created_by", ".last_error", ".actor"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("hook.name", block)
        self.assertNotIn("hook.url", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_whhov", "whhov_title", "whhov_note",
                    "whhov_unknown", "whhov_success_rate",
                    "whhov_outbox_fill", "whhov_thread_sat",
                    "whhov_at_risk", "whhov_audit_webhook",
                    "whhov_warn_dead", "whhov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveWhhOvTest(unittest.TestCase):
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
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task656-")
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
        self.assertIn('id="view-webhook-health-overview"', body.decode())

        # Unauthenticated: admin webhooks aggregate refused.
        for path in ("/api/v1/webhooks", "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])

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
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("disk_low", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        events = p["data"]["events"]
        self.assertTrue(any(
            "webhook" in str(e.get("action", ""))
            for e in events), events)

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
        for path in ("/api/v1/webhooks", "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])


if __name__ == "__main__":
    unittest.main()
