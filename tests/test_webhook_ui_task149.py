"""Task 149: dashboard webhook admin UI (Hindi-first).

Static checks pin the page/nav/i18n/wiring; the live walk boots the
real app with a fake transport + fake resolver (no external call,
ever) and drives exactly the requests app.js sends: SSRF refusal in
Hindi, create with secret shown once, masked-query edit that omits
the address, disable -> test refused, enable -> test delivered and
signed, rotate, deliveries without payload/secret, member refused,
delete.
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.webhooks import WebhookResponse, verify_signature  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PUBLIC_IP = "93.184.216.34"
DASH = ROOT / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")


class TestWebhookUiStatic(unittest.TestCase):
    def test_view_nav_and_form_present(self):
        for marker in ('id="view-webhooks"', 'data-nav="webhooks"',
                       'id="webhooks-title"', 'id="webhook-form"',
                       'id="webhook-name"', 'id="webhook-url"',
                       'id="webhook-event-created"',
                       'id="webhook-event-updated"',
                       'id="webhook-event-deleted"',
                       'id="webhook-tables"', 'id="webhook-fields"',
                       'id="webhook-enabled"', 'id="webhook-submit"',
                       'id="webhook-cancel-edit"',
                       'id="webhook-secret-reveal"',
                       'id="webhook-secret-raw"',
                       'id="webhooks-list"', 'id="webhooks-empty"',
                       'id="webhooks-counts"'):
            self.assertIn(marker, HTML)
        # Hindi-first default text, warning before the secret field.
        self.assertIn("सिर्फ़ एक बार दिखेगा", HTML)
        self.assertLess(HTML.index('id="webhook-secret-warning"'),
                        HTML.index('id="webhook-secret-raw"'))
        self.assertIn("private/local", HTML)

    def test_wiring_and_secret_handling(self):
        for marker in ('"/api/v1/webhooks"', '"/test"',
                       '"/rotate-secret"', "loadWebhooks",
                       "renderWebhooks", "revealWebhookSecret",
                       "webhook_confirm_rotate",
                       "webhook_confirm_delete",
                       "webhook_confirm_disable"):
            self.assertIn(marker, JS)
        # Secret lives only in the reveal input: cleared on hide,
        # never assigned into state.
        self.assertIn('el("webhook-secret-raw").value = "";', JS)
        self.assertNotIn("state.webhookSecret", JS)
        self.assertNotIn("signing_secret:", JS)
        # Masked-query edit omits the address instead of overwriting
        # the stored URL with the masked display value.
        self.assertIn("if (url) payload.url = url;", JS)
        self.assertIn("webhook_address_keep_note", JS)
        # Admin-only nav + routing.
        self.assertIn("webhooksNav.hidden", JS)
        self.assertIn('"webhooks"', JS)
        self.assertIn('page === "webhooks"', JS)

    def test_i18n_keys_in_all_languages(self):
        for key in ("nav_webhooks", "webhooks_title", "webhooks_note",
                    "webhook_secret_warning", "webhook_create_btn",
                    "webhook_save_btn", "webhook_test",
                    "webhook_rotate", "webhook_delete",
                    "webhooks_empty", "webhook_address_keep_note"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)


class FakeTransport:
    def __init__(self):
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        return WebhookResponse(200, {})


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        headers, data = {}, None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            headers["Cookie"] = self.cookie
        if use_csrf and self.csrf and method != "GET":
            headers["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = json.loads(payload.decode("utf-8")) if payload else None
        return resp.status, rh, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class TestWebhookUiLive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.transport = FakeTransport()
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3,
            webhook_transport=self.transport,
            webhook_resolver=lambda host: [PUBLIC_IP])
        self.app.start()
        self.addCleanup(self._shutdown)
        self.admin = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "Neela-" + "Baadal-77-Khargosh",
             "setup_token": token},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def test_dashboard_flow(self):
        c = self.admin
        # SSRF / shape refusals carry Hindi, before any network use.
        for url, code in (
                ("https://127.0.0.1/hook", "webhook_blocked_address"),
                ("https://localhost/hook", "webhook_invalid_url"),
                ("http://hooks.example.com/hook",
                 "webhook_invalid_url")):
            status, _, parsed = c.request(
                "POST", "/api/v1/webhooks",
                {"name": "bad", "url": url, "events": ["row.created"],
                 "tables": [], "fields": [], "enabled": True,
                 "admin_password": "Neela-" + "Baadal-77-Khargosh"})
            self.assertEqual(status, 400, (url, parsed))
            self.assertEqual(parsed["error"]["code"], code)
            self.assertTrue(parsed["error"]["message_hi"])
        self.assertEqual(self.transport.requests, [])

        # Create exactly as the form sends (query token in address).
        status, _, parsed = c.request(
            "POST", "/api/v1/webhooks",
            {"name": "dukaan-suchna",
             "url": "https://hooks.example.com/gb?token=gupt-hissa",
             "events": ["row.created", "row.updated"],
             "tables": ["grahak"], "fields": ["naam"],
             "enabled": True, "admin_password": "Neela-" + "Baadal-77-Khargosh"})
        self.assertEqual(status, 201, parsed)
        secret = parsed["data"]["signing_secret"]
        self.assertTrue(secret.startswith("whsec_"))
        self.assertIn("एक बार", parsed["data"]["warning_hi"])
        wid = parsed["data"]["webhook"]["id"]
        # List: masked address, secret never again.
        status, _, parsed = c.request("GET", "/api/v1/webhooks")
        self.assertEqual(status, 200)
        hook = parsed["data"]["webhooks"][0]
        self.assertEqual(hook["url"], "https://hooks.example.com/gb?…")
        self.assertNotIn(secret, json.dumps(parsed))
        self.assertNotIn("gupt-hissa", json.dumps(parsed))
        self.assertEqual(parsed["data"]["counts"]["endpoints"], 1)

        # Edit with the address omitted (masked-query rule): stored
        # address, query token included, must survive untouched.
        status, _, parsed = c.request(
            "PATCH", f"/api/v1/webhooks/{wid}",
            {"name": "dukaan-suchna-2",
             "events": ["row.created"],
             "tables": [], "fields": ["naam", "kul"],
             "enabled": True, "admin_password": "Neela-" + "Baadal-77-Khargosh"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["webhook"]["name"],
                         "dukaan-suchna-2")
        self.assertEqual(parsed["data"]["webhook"]["url"],
                         "https://hooks.example.com/gb?…")

        # Disable, then test: refused in Hindi, nothing sent.
        status, _, _ = c.request(
            "PATCH", f"/api/v1/webhooks/{wid}", {"enabled": False})
        self.assertEqual(status, 200)
        status, _, parsed = c.request(
            "POST", f"/api/v1/webhooks/{wid}/test",
            {"admin_password": "Neela-" + "Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "webhook_disabled")
        self.assertTrue(parsed["error"]["message_hi"])
        self.assertEqual(self.transport.requests, [])

        # Enable, then test: delivered via fake transport, signed
        # with the once-shown secret, original query preserved.
        status, _, _ = c.request(
            "PATCH", f"/api/v1/webhooks/{wid}",
            {"enabled": True, "admin_password": "Neela-" + "Baadal-77-Khargosh"})
        self.assertEqual(status, 200)
        status, _, parsed = c.request(
            "POST", f"/api/v1/webhooks/{wid}/test",
            {"admin_password": "Neela-" + "Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 202, parsed)
        delivery = parsed["data"]["delivery"]
        self.assertEqual(delivery["status"], "delivered")
        self.assertEqual(delivery["status_code"], 200)
        req = self.transport.requests[-1]
        self.assertEqual(req.path_query, "/gb?token=gupt-hissa")
        self.assertTrue(verify_signature(
            secret, req.body, req.headers["X-GharBase-Signature"]))

        # Deliveries panel data: metadata only, no payload/secret.
        status, _, parsed = c.request("GET", f"/api/v1/webhooks/{wid}")
        self.assertEqual(status, 200)
        self.assertTrue(parsed["data"]["deliveries"])
        blob = json.dumps(parsed)
        self.assertNotIn(secret, blob)
        self.assertNotIn("payload", blob)
        self.assertNotIn("gupt-hissa", blob)

        # Rotate: new secret once, old one dead for new deliveries.
        status, _, parsed = c.request(
            "POST", f"/api/v1/webhooks/{wid}/rotate-secret",
            {"admin_password": "Neela-" + "Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 200, parsed)
        new_secret = parsed["data"]["signing_secret"]
        self.assertNotEqual(new_secret, secret)
        self.assertIn("एक बार", parsed["data"]["warning_hi"])
        status, _, parsed = c.request(
            "POST", f"/api/v1/webhooks/{wid}/test",
            {"admin_password": "Neela-" + "Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(parsed["data"]["delivery"]["status"],
                         "delivered")
        req = self.transport.requests[-1]
        self.assertTrue(verify_signature(
            new_secret, req.body, req.headers["X-GharBase-Signature"]))
        self.assertFalse(verify_signature(
            secret, req.body, req.headers["X-GharBase-Signature"]))

        # Member is refused everywhere on this page's API.
        status, _, _ = c.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com",
             "password": "Peela-" + "Suraj-42-Billi", "role": "user",
             "admin_password": "Neela-" + "Baadal-77-Khargosh"})
        self.assertIn(status, (200, 201))
        member = Client(self.app)
        status, headers, parsed = member.request(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com",
             "password": "Peela-" + "Suraj-42-Billi"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        member.adopt(headers, parsed)
        for method, path, body in (
                ("GET", "/api/v1/webhooks", None),
                ("POST", "/api/v1/webhooks",
                 {"name": "x", "url": "https://hooks.example.com/"}),
                ("PATCH", f"/api/v1/webhooks/{wid}",
                 {"enabled": False}),
                ("POST", f"/api/v1/webhooks/{wid}/test", {}),
                ("DELETE", f"/api/v1/webhooks/{wid}", None)):
            status, _, _ = member.request(method, path, body)
            self.assertEqual(status, 403, (method, path))

        # Delete: list empty again.
        status, _, _ = c.request(
            "DELETE", f"/api/v1/webhooks/{wid}",
            {"admin_password": "Neela-" + "Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 200)
        status, _, parsed = c.request("GET", "/api/v1/webhooks")
        self.assertEqual(parsed["data"]["webhooks"], [])


if __name__ == "__main__":
    unittest.main()
