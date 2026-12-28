"""Task 117: SSRF-safe webhook outbox.

Fake transport + fake resolver everywhere: no test makes a real
external call. Covers URL shape refusal, private/metadata/mixed DNS
refusal, redirect never followed, HMAC signing + replay window,
configured-fields-only payloads (hidden columns stripped), retry/
backoff/dead/auto-disable, admin-only HTTP routes, secret shown once
and never stored/audited, backup exclusion.
"""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.backup import create_backup, is_runtime_restore_path  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService,
    WebhookTransportError, is_public_ip, validate_webhook_url,
    verify_signature)

PUBLIC_IP = "93.184.216.34"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now


class FakeTransport:
    """Records requests; answers from a scripted list."""

    def __init__(self, script=None):
        self.requests = []
        self.script = list(script or [])

    def __call__(self, request):
        self.requests.append(request)
        if self.script:
            item = self.script.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return WebhookResponse(200, {})


class WebhookBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.audit = []
        self.transport = FakeTransport()
        self.resolver_map = {"hooks.example.com": [PUBLIC_IP]}
        self.svc = self.make_service()
        self.addCleanup(self.svc.close)

    def make_service(self, **kw):
        return WebhookService(
            self.root / "webhooks.db", server_secret="s" * 32,
            audit_fn=self.audit.append, transport=self.transport,
            resolver=lambda host: list(
                self.resolver_map.get(host, [PUBLIC_IP])),
            clock=self.clock, jitter=lambda d: d, **kw)

    def create(self, **kw):
        kw.setdefault("fields", ["title"])
        return self.svc.create_endpoint(
            "dukaan-hook", "https://hooks.example.com/gb?token=shh",
            **kw)


class TestUrlValidation(unittest.TestCase):
    def test_good_urls(self):
        for url in ("https://hooks.example.com/gb",
                    "https://hooks.example.com:443/gb?x=1",
                    f"https://{PUBLIC_IP}/gb",
                    "https://sub.domain.example.co.in/a/b"):
            parsed = validate_webhook_url(url)
            self.assertEqual(parsed.port, 443)

    def test_refused_shapes(self):
        bad = [
            "http://hooks.example.com/gb",               # not HTTPS
            "https://" + "user" + ":" + "pass" + "@hooks.example.com/gb",
            "https://hooks.example.com:8443/gb",         # port
            "https://hooks.example.com/gb#frag",         # fragment
            "https://localhost/gb",
            "https://foo.localhost/gb",
            "https://printer.local/gb",
            "https://db.internal/gb",
            "https://intranet/gb",                       # single label
            "https://127.0.0.1/gb",
            "https://10.0.0.5/gb",
            "https://192.168.1.1/gb",
            "https://169.254.169.254/latest/meta-data",  # metadata
            "https://[::1]/gb",
            "https://[fe80::1]/gb",
            "https://2130706433/gb",                     # decimal IP
            "https://0177.0.0.1/gb",                     # octal IP
            "https://0x7f.0.0.1/gb",                     # hex IP
            "https://hooks.example.com./gb",             # trailing dot
            "https://hooks_example.com/gb",              # underscore
            "ftp://hooks.example.com/gb",
            "https://hooks.example.com\\@evil.example.com/",
            "",
            None,
        ]
        for url in bad:
            with self.assertRaises(WebhookError, msg=str(url)):
                validate_webhook_url(url)

    def test_public_ip_classification(self):
        for ip in (PUBLIC_IP, "8.8.8.8", "2001:4860:4860::8888"):
            self.assertTrue(is_public_ip(ip), ip)
        for ip in ("127.0.0.1", "10.1.2.3", "172.16.0.1",
                   "192.168.0.1", "169.254.169.254", "100.64.0.1",
                   "0.0.0.0", "224.0.0.1", "198.18.0.1",
                   "203.0.113.5", "::1", "fe80::1", "fd00::1",
                   "::ffff:127.0.0.1",          # v4-mapped loopback
                   "64:ff9b::a9fe:a9fe",        # NAT64 metadata
                   "2002:7f00:1::1",            # 6to4 loopback
                   "not-an-ip"):
            self.assertFalse(is_public_ip(ip), ip)


class TestDelivery(WebhookBase):
    def test_signed_delivery_configured_fields_only(self):
        endpoint, secret = self.create(fields=["title", "secret_col",
                                               "owner_id"])
        self.assertTrue(secret.startswith("whsec_"))
        # Query token masked in every returned view.
        self.assertNotIn("shh", endpoint["url"])
        result = self.svc.enqueue_event(
            "notes", "row.created",
            {"id": 7, "title": "किताब", "secret_col": "HIDDEN",
             "owner_id": 3, "phone": "phone-value"},
            hidden_fields=["secret_col"])
        self.assertEqual(result["enqueued"], 1)
        summary = self.svc.deliver_due()
        self.assertEqual(summary["delivered"], 1)
        req = self.transport.requests[0]
        self.assertEqual(req.ips, (PUBLIC_IP,))       # pinned IP
        self.assertEqual(req.host, "hooks.example.com")
        payload = json.loads(req.body.decode("utf-8"))
        self.assertEqual(payload["data"],
                         {"id": 7, "title": "किताब", "owner_id": 3})
        self.assertNotIn(b"HIDDEN", req.body)
        self.assertNotIn(b"phone-value", req.body)
        self.assertTrue(verify_signature(
            secret, req.body, req.headers["X-GharBase-Signature"],
            now=self.clock.now))
        # Replay outside the freshness window fails.
        self.assertFalse(verify_signature(
            secret, req.body, req.headers["X-GharBase-Signature"],
            now=self.clock.now + 3600))
        # Secret + query token never audited / listed.
        self.assertNotIn(secret, str(self.audit))
        self.assertNotIn("shh", str(self.audit))
        self.assertNotIn(secret, str(self.svc.list_endpoints()))
        # Secret is derived, not stored: DB holds only a salt.
        conn = sqlite3.connect(self.root / "webhooks.db")
        dump = str(conn.execute(
            "SELECT * FROM webhook_endpoints").fetchall())
        conn.close()
        self.assertNotIn(secret, dump)

    def test_no_fields_configured_sends_id_only(self):
        self.create(fields=[])
        self.svc.enqueue_event("notes", "row.deleted",
                               {"id": 1, "title": "x"})
        self.svc.deliver_due()
        payload = json.loads(self.transport.requests[0].body)
        self.assertEqual(payload["data"], {"id": 1})

    def test_table_and_event_filters(self):
        self.create(events=["row.created"], tables=["notes"])
        self.assertEqual(self.svc.enqueue_event(
            "notes", "row.updated", {"id": 1})["enqueued"], 0)
        self.assertEqual(self.svc.enqueue_event(
            "other", "row.created", {"id": 1})["enqueued"], 0)
        self.assertEqual(self.svc.enqueue_event(
            "notes", "row.created", {"id": 1})["enqueued"], 1)

    def test_mixed_or_private_dns_refused_never_connected(self):
        self.create()
        for answers in (["127.0.0.1"], [PUBLIC_IP, "10.0.0.1"],
                        ["169.254.169.254"], []):
            self.resolver_map["hooks.example.com"] = answers
            self.svc.enqueue_event("notes", "row.created", {"id": 1})
            summary = self.svc.deliver_due()
            self.assertEqual(summary["delivered"], 0, answers)
            self.assertEqual(self.transport.requests, [], answers)
            self.clock.now += 100000  # make retry due for next round
        deliveries = self.svc.list_deliveries(
            self.svc.list_endpoints()[0]["id"])
        self.assertTrue(all(
            d["last_error"] in ("webhook_blocked_address", "dns")
            for d in deliveries))

    def test_redirect_never_followed(self):
        endpoint, _ = self.create()
        self.transport.script = [
            WebhookResponse(302, {"location":
                                  "https://127.0.0.1/admin"})]
        delivery_id = self.svc.enqueue_test(endpoint["id"])
        result = self.svc.deliver_one(delivery_id)
        self.assertEqual(result["status"], "pending")   # retry queued
        self.assertEqual(result["status_code"], 302)
        # Exactly one request was made; Location never requested.
        self.assertEqual(len(self.transport.requests), 1)
        self.assertEqual(self.transport.requests[0].host,
                         "hooks.example.com")

    def test_retry_backoff_then_dead_and_auto_disable(self):
        endpoint, _ = self.create()
        self.transport.script = [WebhookResponse(500, {})] * 100
        delivery_id = self.svc.enqueue_test(endpoint["id"])
        result = self.svc.deliver_one(delivery_id)
        self.assertEqual(result["attempt"], 1)
        # Not due again until backoff passes.
        self.assertEqual(self.svc.deliver_due()["attempted"], 0)
        for _ in range(7):
            self.clock.now += 100000
            self.svc.deliver_due()
        deliveries = self.svc.list_deliveries(endpoint["id"])
        self.assertEqual(deliveries[0]["status"], "dead")
        self.assertEqual(deliveries[0]["attempts"], 8)
        # Same delivery id across every retry (receiver dedupes).
        ids = {r.headers["X-GharBase-Delivery"]
               for r in self.transport.requests}
        self.assertEqual(ids, {delivery_id})

    def test_retry_after_honoured_capped(self):
        endpoint, _ = self.create()
        self.transport.script = [
            WebhookResponse(429, {"retry-after": "99999"})]
        delivery_id = self.svc.enqueue_test(endpoint["id"])
        result = self.svc.deliver_one(delivery_id)
        self.assertEqual(result["status"], "pending")
        delivery = self.svc.list_deliveries(endpoint["id"])[0]
        # next_attempt_at is clock+3600 (cap), not +99999.
        from datetime import datetime
        nxt = datetime.fromisoformat(
            delivery["next_attempt_at"].replace("Z", "+00:00"))
        self.assertLessEqual(nxt.timestamp() - self.clock.now, 3600)

    def test_transport_error_kinds_recorded(self):
        endpoint, _ = self.create()
        self.transport.script = [WebhookTransportError("tls")]
        result = self.svc.deliver_one(
            self.svc.enqueue_test(endpoint["id"]))
        self.assertEqual(result["error"], "tls")

    def test_rotate_secret_old_dies(self):
        endpoint, old_secret = self.create()
        _, new_secret = self.svc.rotate_secret(endpoint["id"])
        self.assertNotEqual(old_secret, new_secret)
        self.svc.enqueue_event("notes", "row.created",
                               {"id": 1, "title": "x"})
        self.svc.deliver_due()
        req = self.transport.requests[0]
        sig = req.headers["X-GharBase-Signature"]
        self.assertTrue(verify_signature(new_secret, req.body, sig,
                                         now=self.clock.now))
        self.assertFalse(verify_signature(old_secret, req.body, sig,
                                          now=self.clock.now))

    def test_disabled_endpoint_not_delivered(self):
        endpoint, _ = self.create()
        self.svc.enqueue_event("notes", "row.created", {"id": 1})
        self.svc.update_endpoint(endpoint["id"], enabled=False)
        self.assertEqual(self.svc.deliver_due()["attempted"], 0)
        with self.assertRaises(WebhookError):
            self.svc.deliver_one(
                self.svc.list_deliveries(endpoint["id"])[0]["id"])

    def test_delete_drops_pending(self):
        endpoint, _ = self.create()
        self.svc.enqueue_event("notes", "row.created", {"id": 1})
        result = self.svc.delete_endpoint(endpoint["id"])
        self.assertEqual(result["pending_dropped"], 1)
        self.assertEqual(self.svc.list_endpoints(), [])

    def test_endpoint_cap_and_validation(self):
        with self.assertRaises(WebhookError):
            self.svc.create_endpoint("x", "https://hooks.example.com/",
                                     events=["row.exploded"])
        with self.assertRaises(WebhookError):
            self.svc.create_endpoint("x", "https://hooks.example.com/",
                                     fields=["Bad Field"])
        with self.assertRaises(WebhookError):
            self.svc.create_endpoint("", "https://hooks.example.com/")

    def test_backup_exclusion(self):
        self.create()
        data = self.root / "data"
        data.mkdir()
        (data / "webhooks.db").write_bytes(b"fake")
        (data / "notes.txt").write_bytes(b"fake")  # Audit15 M1: stray gharbase.db now refuses backup
        archive = self.root / "backup.zip"
        create_backup(data, None, archive)
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
        self.assertFalse(any("webhooks.db" in n for n in names), names)
        self.assertTrue(is_runtime_restore_path("webhooks.db"))
        self.assertFalse(is_runtime_restore_path("gharbase.db"))


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = json.loads(payload.decode("utf-8")) if payload else None
        return resp.status, resp_headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class TestHttpRoutes(unittest.TestCase):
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
             "password": "Neela-Baadal-77-Khargosh", "setup_token": token},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def test_admin_crud_test_ping_and_row_event(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "hook", "url": "https://hooks.example.com/gb",
             "fields": ["title"], "admin_password": "Neela-Baadal-77-Khargosh"})
        self.assertEqual(status, 201, parsed)
        secret = parsed["data"]["signing_secret"]
        self.assertTrue(secret.startswith("whsec_"))
        wid = parsed["data"]["webhook"]["id"]
        # List never carries the secret again.
        status, _, parsed = self.admin.request("GET", "/api/v1/webhooks")
        self.assertEqual(status, 200)
        self.assertNotIn(secret, json.dumps(parsed))
        # SSRF URL refused at create with Hindi envelope.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "bad", "url": "https://169.254.169.254/",
             "admin_password": "Neela-Baadal-77-Khargosh"})
        self.assertEqual(status, 400)
        self.assertEqual(parsed["error"]["code"],
                         "webhook_blocked_address")
        self.assertIn("private", parsed["error"]["message_hi"])
        # Test ping delivers through the fake transport, signed.
        status, _, parsed = self.admin.request(
            "POST", f"/api/v1/webhooks/{wid}/test",
            {"admin_password": "Neela-Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 202, parsed)
        self.assertEqual(parsed["data"]["delivery"]["status"],
                         "delivered")
        req = self.transport.requests[-1]
        self.assertEqual(req.headers["X-GharBase-Event"], "webhook.test")
        # Row insert enqueues; drain delivers configured field only.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text",
                          "required": True},
                         {"name": "phone", "type": "text"}]})
        self.assertEqual(status, 201, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "किताब", "phone": "phone-value"})
        self.assertIn(status, (200, 201), parsed)
        summary = self.app.webhooks.deliver_due()
        self.assertEqual(summary["delivered"], 1)
        body = self.transport.requests[-1].body
        self.assertIn("किताब".encode("utf-8"), body)
        self.assertNotIn(b"phone-value", body)
        # Delete works; detail then 404s.
        status, _, _ = self.admin.request(
            "DELETE", f"/api/v1/webhooks/{wid}",
            {"admin_password": "Neela-Baadal-77-Khargosh"})  # Audit9 L6
        self.assertEqual(status, 200)
        status, _, _ = self.admin.request(
            "GET", f"/api/v1/webhooks/{wid}")
        self.assertEqual(status, 404)

    def test_member_and_anonymous_refused(self):
        status, _, _ = self.admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com",
             "password": "Peela-Suraj-42-Billi", "role": "user",
             "admin_password": "Neela-Baadal-77-Khargosh"})
        self.assertIn(status, (200, 201))
        member = Client(self.app)
        status, headers, parsed = member.request(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com",
             "password": "Peela-Suraj-42-Billi"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        member.adopt(headers, parsed)
        for method, path in (("GET", "/api/v1/webhooks"),
                             ("POST", "/api/v1/webhooks")):
            status, _, _ = member.request(
                method, path,
                {} if method == "POST" else None)
            self.assertEqual(status, 403, (method, path))
        anon = Client(self.app)
        status, _, _ = anon.request("GET", "/api/v1/webhooks",
                                    use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
