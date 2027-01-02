#!/usr/bin/env python3
"""Task 720: Hindi webhook delivery-reach overview milestone.

Dashboard #/webhook-delivery-overview over the existing admin
webhooks aggregate + table list + latest-50 audit webhook
events + admin health disk state (table coverage, event mix,
field scope, per-enabled delivery load, outbox/thread
headroom, hook age shape). Static view/nav/trilingual/
textContent-only/clear-on-non-admin checks, plus live (fake
data, fake transport, temp dir): unauthenticated refused/bare,
admin creates tables + one scoped webhook and reads the
aggregate payloads, member refused/bare. No external network
call is made.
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
EMAIL = "whdov-admin@example.com"
MEMBER = "whdov-member@example.com"
PASSWORD = "lambi-" + "chabi-720x"
MEMBER_PW = "dusri-" + "lambi-chabi-720x"
PUBLIC_IP = "93.184.216.34"


class FakeTransport:
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return WebhookResponse(200, {})


class StaticWhdOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-webhook-delivery-overview"',
                       'data-nav="webhook-delivery-overview"',
                       'href="#/webhook-delivery-overview"',
                       'id="whdov-list"', 'id="whdov-gate"',
                       'id="whdov-main"', 'id="whdov-verdict"',
                       'id="whdov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"webhook-delivery-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn(
            'page === "webhook-delivery-overview") loadWhdOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/webhooks")', JS)
        self.assertIn('api("GET", "/api/v1/tables")', JS)
        self.assertIn('api("GET", "/api/v1/audit?limit=50")', JS)
        self.assertIn('t("whdov_need_admin")', JS)
        self.assertIn('t("whdov_need_login")', JS)
        self.assertIn('t("whdov_unknown")', JS)
        self.assertIn("clearWhdOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.whdOvSeq", JS)
        block = JS.split("function renderWhdOv()", 1)[1] \
            .split("function loadWhdOv()", 1)[0]
        # Counts only: name/address/host/secret never rendered.
        for forbidden in ("hook.name", "hook.url", "hook.host",
                          "hook.secret", "hook.created_by",
                          "scopedNames", "fieldNames"):
            self.assertNotIn(forbidden, block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_whdov", "whdov_title", "whdov_note",
                    "whdov_unknown", "whdov_coverage_share",
                    "whdov_warn_uncovered", "whdov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveWhdOvTest(unittest.TestCase):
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

    def test_delivery_reach_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task720-")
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
        self.assertIn('id="view-webhook-delivery-overview"',
                      body.decode())

        # Unauthenticated: aggregates refused, health bare.
        for path in ("/api/v1/webhooks", "/api/v1/tables",
                     "/api/v1/audit?limit=50"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", json.dumps(p))
        self.assertNotIn("version", json.dumps(p))

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Two tables; the webhook below covers only one of them.
        for name in ("grahak", "order_book"):
            s, _, p, _ = self.req(
                "POST", "/api/v1/tables",
                {"name": name,
                 "columns": [{"name": "naam", "type": "text"}]},
                cookie=cookie, csrf=csrf)
            self.assertIn(s, (200, 201), p)

        # Create one scoped webhook exactly as the form sends.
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
        counts = data["counts"]
        for key in ("enabled", "endpoints", "deliveries",
                    "outbox_bytes", "outbox_byte_budget",
                    "attempt_threads"):
            self.assertIn(key, counts)
        self.assertEqual(counts["endpoints"], 1)
        hook = data["webhooks"][0]
        for key in ("enabled", "events", "tables", "fields",
                    "consecutive_dead", "created_at"):
            self.assertIn(key, hook)
        self.assertEqual(hook["tables"], ["grahak"])
        self.assertNotIn("secret", json.dumps(data))

        # Table list the coverage count is computed from.
        s, _, p, _ = self.req("GET", "/api/v1/tables", cookie=cookie)
        self.assertEqual(s, 200, p)
        rows = p["data"].get("tables", p["data"]) \
            if isinstance(p["data"], dict) else p["data"]
        names = [t if isinstance(t, str) else t["name"] for t in rows]
        self.assertIn("grahak", names)
        self.assertIn("order_book", names)

        # Audit window + admin health detail shapes.
        s, _, p, _ = self.req("GET", "/api/v1/audit?limit=50",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("version", json.dumps(p))

        # Member session: webhooks/audit refused, health bare,
        # private tables invisible.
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
            self.assertEqual(s, 403, (path, p))
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", json.dumps(p))
        s, _, p, _ = self.req("GET", "/api/v1/tables",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        rows = p["data"].get("tables", p["data"]) \
            if isinstance(p["data"], dict) else p["data"]
        names = [t if isinstance(t, str) else t["name"] for t in rows]
        self.assertNotIn("grahak", names)
        self.assertNotIn("order_book", names)


if __name__ == "__main__":
    unittest.main()
