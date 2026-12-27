"""Task 142: every webhook delivery outcome reaches the audit log.

Regression: retry deliveries audited result="retry", which the audit
log rejected (not in RESULTS), so retry entries were silently lost.
Fake transport + fake resolver only; no external call.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.audit_log import RESULTS, AuditLog  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookTransportError)

PUBLIC_IP = "93.184.216.34"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


class FakeTransport:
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


class WebhookAuditBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.transport = FakeTransport()
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3,
            webhook_transport=self.transport,
            webhook_resolver=lambda host: [PUBLIC_IP])
        self.addCleanup(self.app.close)
        self.endpoint, _secret = self.app.webhooks.create_endpoint(
            "dukaan-hook", "https://hooks.example.com/gb",
            fields=["title"], actor="admin")

    def delivery_events(self):
        page = self.app.audit.query(
            caller_role="admin", action="webhook.delivery", limit=100)
        return list(reversed(page["events"]))  # chronological

    def enqueue(self):
        return self.app.webhooks.enqueue_test(self.endpoint["id"])


class TestRetryAuditResult(unittest.TestCase):
    def test_retry_is_a_valid_audit_result(self):
        self.assertIn("retry", RESULTS)
        with AuditLog(":memory:") as log:
            event = log.append(actor="system:webhooks",
                               action="webhook.delivery",
                               result="retry", target="ep1",
                               details={"attempt": 1, "error": "http_500"})
            self.assertEqual(event["result"], "retry")
            page = log.query(caller_role="admin", result="retry")
            self.assertEqual(len(page["events"]), 1)
            self.assertTrue(log.verify_chain().ok)


class TestAllDeliveryOutcomesAudited(WebhookAuditBase):
    def test_retry_then_delivered_both_audited(self):
        self.transport.script = [WebhookResponse(500, {}),
                                 WebhookResponse(200, {})]
        delivery_id = self.enqueue()
        first = self.app.webhooks.deliver_one(delivery_id)
        self.assertEqual(first["status"], "pending")
        # Force due again without waiting out the backoff.
        with self.app.webhooks._lock:
            self.app.webhooks._conn.execute(
                "UPDATE webhook_deliveries SET next_attempt_at=0 "
                "WHERE id=?", (delivery_id,))
            self.app.webhooks._conn.commit()
        second = self.app.webhooks.deliver_one(delivery_id)
        self.assertEqual(second["status"], "delivered")

        events = self.delivery_events()
        self.assertEqual([e["result"] for e in events],
                         ["retry", "success"])
        self.assertEqual(events[0]["details"]["attempt"], 1)
        self.assertEqual(events[0]["details"]["error"], "http_500")
        self.assertEqual(events[0]["details"]["status_code"], 500)
        self.assertEqual(events[0]["details"]["outcome"], "retry")
        self.assertIn("next_attempt_at", events[0]["details"])
        self.assertEqual(events[1]["details"]["attempt"], 2)
        self.assertEqual(events[1]["details"]["outcome"], "delivered")
        self.assertTrue(self.app.audit.verify_chain().ok)

    def test_transport_error_retry_audited(self):
        self.transport.script = [WebhookTransportError("tls")]
        result = self.app.webhooks.deliver_one(self.enqueue())
        self.assertEqual(result["status"], "pending")
        events = self.delivery_events()
        self.assertEqual([e["result"] for e in events], ["retry"])
        self.assertEqual(events[0]["details"]["error"], "tls")
        self.assertIsNone(events[0]["details"]["status_code"])

    def test_dead_after_max_attempts_audited_as_failure(self):
        self.transport.script = [WebhookResponse(500, {})] * 20
        delivery_id = self.enqueue()
        for _ in range(8):
            with self.app.webhooks._lock:
                self.app.webhooks._conn.execute(
                    "UPDATE webhook_deliveries SET next_attempt_at=0 "
                    "WHERE id=?", (delivery_id,))
                self.app.webhooks._conn.commit()
            result = self.app.webhooks.deliver_one(delivery_id)
        self.assertEqual(result["status"], "dead")
        events = self.delivery_events()
        self.assertEqual([e["result"] for e in events],
                         ["retry"] * 7 + ["failure"])
        self.assertEqual(events[-1]["details"]["outcome"], "dead")
        self.assertEqual(events[-1]["details"]["attempt"], 8)

    def test_disabled_endpoint_refusal_audited(self):
        delivery_id = self.enqueue()
        self.app.webhooks.update_endpoint(
            self.endpoint["id"], enabled=False, actor="admin")
        with self.assertRaises(WebhookError):
            self.app.webhooks.deliver_one(delivery_id)
        self.assertEqual(self.transport.requests, [])
        events = self.delivery_events()
        self.assertEqual([e["result"] for e in events], ["denied"])
        self.assertEqual(events[0]["details"]["outcome"], "disabled")
        self.assertEqual(events[0]["details"]["reason"],
                         "endpoint_disabled")


if __name__ == "__main__":
    unittest.main()
