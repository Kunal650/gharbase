"""Task 212 slice A: Audit5 platform Lows L1-L5.

L1 bounded webhook attempt threads, L2 poisoned webhook rows +
non-ASCII path/query, L3 signature/secret validation, L4 hooks
unregister/generator/aliasing, L5 realtime queued events after
close. Fake transport/resolver only; no external calls.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.hooks import HookError, HookRegistry  # noqa: E402
from gharbase.realtime import EventBus, RealtimeError  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    MAX_ATTEMPT_THREADS, WebhookError, WebhookResponse,
    WebhookService, WebhookTransportError, sign_payload,
    validate_webhook_url, verify_signature)

PUBLIC_IP = "93.184.216.34"


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now


class WebhookBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.audit = []
        self.requests = []

        def transport(request):
            self.requests.append(request)
            return WebhookResponse(200, {})

        self.svc = WebhookService(
            self.root / "webhooks.db", server_secret="test-secret",
            audit_fn=self.audit.append, transport=transport,
            resolver=lambda host: [PUBLIC_IP], clock=self.clock,
            jitter=lambda d: d, attempt_deadline_seconds=2.0)
        self.addCleanup(self.svc.close)

    def create(self, name="hook", host="hooks.example.com", **kw):
        kw.setdefault("fields", ["title"])
        return self.svc.create_endpoint(
            name, f"https://{host}/gb", **kw)

    def poison(self, sql, params=()):
        conn = sqlite3.connect(self.root / "webhooks.db")
        conn.execute(sql, params)
        conn.commit()
        conn.close()


class TestL1BoundedAttemptThreads(WebhookBase):
    def test_abandoned_threads_bounded_and_counted(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def hang():
            release.wait(10)
            return ["x"]

        for _ in range(MAX_ATTEMPT_THREADS):
            with self.assertRaises(WebhookTransportError):
                self.svc._call_with_deadline(
                    hang, time.monotonic() + 0.05)
        stats = self.svc.attempt_thread_stats()
        self.assertEqual(stats["active"], MAX_ATTEMPT_THREADS)
        self.assertEqual(stats["abandoned_total"], MAX_ATTEMPT_THREADS)
        self.assertEqual(stats["limit"], MAX_ATTEMPT_THREADS)
        named = [t for t in threading.enumerate()
                 if t.name == "webhook-attempt" and t.is_alive()]
        self.assertEqual(len(named), MAX_ATTEMPT_THREADS)
        # Pool full: fails as timeout, spawns nothing new.
        with self.assertRaises(WebhookTransportError):
            self.svc._call_with_deadline(
                hang, time.monotonic() + 0.2)
        stats = self.svc.counts()["attempt_threads"]
        self.assertEqual(stats["rejected_total"], 1)
        self.assertEqual(stats["active"], MAX_ATTEMPT_THREADS)
        # Slots return when abandoned threads actually exit.
        release.set()
        deadline = time.monotonic() + 5
        while self.svc.attempt_thread_stats()["active"] \
                and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.svc.attempt_thread_stats()["active"], 0)
        self.assertEqual(
            self.svc._call_with_deadline(
                lambda: 42, time.monotonic() + 2), 42)


class TestL2PoisonedRowsAndUnicodeUrl(WebhookBase):
    def test_non_ascii_path_query_rejected_percent_encoded_ok(self):
        for url in ("https://hooks.example.com/हिंदी",
                    "https://hooks.example.com/gb?x=क",
                    "https://hooks.example.com/café"):
            with self.assertRaises(WebhookError, msg=url):
                validate_webhook_url(url)
        parsed = validate_webhook_url(
            "https://hooks.example.com/%E0%A4%B9?x=%E0%A4%95")
        self.assertIn("%E0%A4%B9", parsed.path_query)

    def test_poisoned_endpoints_isolated_at_enqueue(self):
        good, _ = self.create("good", "good.example.com")
        bad1, _ = self.create("bad1", "bad1.example.com")
        bad2, _ = self.create("bad2", "bad2.example.com")
        self.poison(
            "UPDATE webhook_endpoints SET events_json='not json' "
            "WHERE id=?", (bad1["id"],))
        self.poison(
            "UPDATE webhook_endpoints SET tables_json='{\"x\":1}' "
            "WHERE id=?", (bad2["id"],))
        result = self.svc.enqueue_event(
            "notes", "row.created", {"id": 1, "title": "t"})
        self.assertEqual(result["enqueued"], 1)
        self.assertEqual(result["dropped"], 2)
        reasons = [a["reason"] for a in self.audit
                   if a["event"] == "webhook.enqueue_dropped"]
        self.assertEqual(reasons, ["poisoned_config"] * 2)
        self.assertEqual(self.svc.deliver_due()["delivered"], 1)
        self.assertEqual(len(self.requests), 1)
        # List does not crash on the poisoned rows.
        listed = {e["name"]: e for e in self.svc.list_endpoints()}
        self.assertEqual(listed["bad1"]["events"], [])
        self.assertIn("row.created", listed["good"]["events"])

    def test_poisoned_payloads_dropped_others_delivered(self):
        self.create()
        for i in range(3):
            self.svc.enqueue_event(
                "notes", "row.created", {"id": i, "title": "t"})
        conn = sqlite3.connect(self.root / "webhooks.db")
        ids = [r[0] for r in conn.execute(
            "SELECT id FROM webhook_deliveries ORDER BY created_at, "
            "rowid")]
        conn.execute(
            "UPDATE webhook_deliveries SET payload_json='[1,2]' "
            "WHERE id=?", (ids[0],))
        conn.execute(
            "UPDATE webhook_deliveries SET payload_json=? WHERE id=?",
            (json.dumps({"data": "not-a-dict"}), ids[1]))
        conn.commit()
        conn.close()
        summary = self.svc.deliver_due()
        self.assertEqual(summary["attempted"], 3)
        self.assertEqual(summary["dropped"], 2)
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(summary["error"], 0)
        self.assertEqual(len(self.requests), 1)

    def test_poisoned_endpoint_config_dropped_at_deliver(self):
        ep, _ = self.create()
        self.svc.enqueue_event(
            "notes", "row.created", {"id": 1, "title": "t"})
        self.poison(
            "UPDATE webhook_endpoints SET events_json='\"row.created\"' "
            "WHERE id=?", (ep["id"],))
        summary = self.svc.deliver_due()
        self.assertEqual(summary["dropped"], 1)
        self.assertEqual(self.requests, [])

    def test_update_repairs_poisoned_config_and_drops_pending(self):
        ep, _ = self.create()
        self.svc.enqueue_event(
            "notes", "row.created", {"id": 1, "title": "t"})
        self.poison(
            "UPDATE webhook_endpoints SET fields_json='oops' "
            "WHERE id=?", (ep["id"],))
        with self.assertRaises(WebhookError):
            self.svc.update_endpoint(ep["id"], name="renamed")
        fixed = self.svc.update_endpoint(ep["id"], fields=["title"])
        self.assertEqual(fixed["fields"], ["title"])
        self.assertEqual(fixed["pending_dropped"], 1)

    def test_enqueue_bad_row_data_never_raises(self):
        self.create()
        self.assertEqual(
            self.svc.enqueue_event("notes", "row.created", "nope"),
            {"enqueued": 0, "dropped": 0})
        result = self.svc.enqueue_event(
            "notes", "row.created", {"id": 1, "title": object()})
        self.assertEqual(result["enqueued"], 0)
        self.assertEqual(result["dropped"], 1)


class TestL3SignatureValidation(unittest.TestCase):
    def secret(self, raw=b"0123456789abcdef"):
        return "whsec_" + base64.urlsafe_b64encode(raw) \
            .decode("ascii").rstrip("=")

    def test_empty_and_short_secrets_refused(self):
        for bad in ("whsec_", "whsec_YQ", "whsec_!!!!",
                    "whsec_" + "A" * 10, "", None, 42):
            with self.assertRaises(WebhookError, msg=repr(bad)):
                sign_payload(bad, b"{}", 1000)
            self.assertFalse(
                verify_signature(bad, b"{}", "t=1000,v1=" + "0" * 64,
                                 now=1000), repr(bad))

    def test_sixteen_byte_secret_round_trip(self):
        secret = self.secret()
        header = sign_payload(secret, b'{"a":1}', 1000)
        self.assertTrue(verify_signature(
            secret, b'{"a":1}', header, now=1000))
        self.assertFalse(verify_signature(
            secret, b'{"a":2}', header, now=1000))

    def test_malformed_header_never_raises(self):
        secret = self.secret()
        good = sign_payload(secret, b"{}", 1000)
        v1 = good.split("v1=")[1]
        for header in (f"t=1000,v1={'é' * 64}",
                       f"t=1000,v1={v1.upper()}",
                       "t=1000,v1=abcd",
                       f"t=١٠٠٠,v1={v1}",
                       f"t=1_000,v1={v1}",
                       f"t=+1000,v1={v1}",
                       "garbage", "", None):
            self.assertFalse(
                verify_signature(secret, b"{}", header, now=1000),
                repr(header))
        self.assertFalse(verify_signature(
            secret, "{}", good, now=1000))  # body must be bytes
        with self.assertRaises(WebhookError):
            sign_payload(secret, "{}", 1000)


class TestL4Hooks(unittest.TestCase):
    def test_generator_events_and_tables_materialised(self):
        seen = []
        reg = HookRegistry()
        reg.register(
            "gen", lambda e: seen.append(e["row"]["id"]),
            events=(e for e in ["row.created"]),
            tables=(t for t in ["notes"]))
        self.assertEqual(reg.describe()[0]["tables"], ["notes"])
        self.assertEqual(reg.describe()[0]["events"], ["row.created"])
        reg.dispatch("notes", "row.created", {"id": 1})
        reg.dispatch("other", "row.created", {"id": 2})
        self.assertTrue(reg.flush())
        self.assertEqual(seen, [1])
        with self.assertRaises(HookError):
            reg.register("empty", lambda e: None,
                         tables=(t for t in []))
        with self.assertRaises(HookError):
            reg.register("inf", lambda e: None,
                         tables=iter(lambda: "notes", None))

    def test_unregister_cancels_queued_not_running(self):
        started = threading.Event()
        release = threading.Event()
        calls = []

        def hook(event):
            calls.append(event["row"]["id"])
            if event["row"]["id"] == 1:
                started.set()
                release.wait(10)

        reg = HookRegistry()
        reg.register("h", hook)
        reg.dispatch("notes", "row.created", {"id": 1})
        self.assertTrue(started.wait(5))
        reg.dispatch("notes", "row.created", {"id": 2})  # queued
        self.assertTrue(reg.unregister("h"))
        release.set()
        self.assertTrue(reg.flush())
        self.assertEqual(calls, [1])
        self.assertEqual(
            reg.stats()["counts"]["skipped_unregistered"], 1)

    def test_replaced_registration_does_not_run_queued_old(self):
        started = threading.Event()
        release = threading.Event()
        old_calls, new_calls = [], []

        def old(event):
            old_calls.append(event["row"]["id"])
            if event["row"]["id"] == 1:
                started.set()
                release.wait(10)

        reg = HookRegistry()
        reg.register("h", old)
        reg.dispatch("notes", "row.created", {"id": 1})
        self.assertTrue(started.wait(5))
        reg.dispatch("notes", "row.created", {"id": 2})
        reg.unregister("h")
        reg.register(
            "h", lambda e: new_calls.append(e["row"]["id"]))
        release.set()
        self.assertTrue(reg.flush())
        self.assertEqual(old_calls, [1])
        self.assertEqual(new_calls, [])
        reg.dispatch("notes", "row.created", {"id": 3})
        self.assertTrue(reg.flush())
        self.assertEqual(new_calls, [3])

    def test_row_snapshot_not_aliased_to_caller(self):
        started = threading.Event()
        release = threading.Event()
        captured = []

        def hook(event):
            if event["row"]["id"] == 1:
                started.set()
                release.wait(10)
            else:
                captured.append(event["row"])

        reg = HookRegistry()
        reg.register("h", hook)
        reg.dispatch("notes", "row.created", {"id": 1})
        self.assertTrue(started.wait(5))
        row = {"id": 2, "title": "orig", "nested": {"x": 1}}
        reg.dispatch("notes", "row.created", row)
        row["title"] = "mutated"
        row["nested"]["x"] = 99
        release.set()
        self.assertTrue(reg.flush())
        self.assertEqual(captured, [{"id": 2, "title": "orig",
                                     "nested": {"x": 1}}])


class TestL5RealtimeClose(unittest.TestCase):
    def test_queued_events_not_drainable_after_close(self):
        bus = EventBus()
        sub = bus.subscribe("table.notes")
        bus.publish("table.notes", {"id": 1}, "row.created")
        bus.publish("table.notes", {"id": 2}, "row.created")
        sub.close()
        self.assertEqual(sub._queue.qsize(), 0)
        with self.assertRaises(RealtimeError):
            sub.get(timeout=0.1)
        self.assertEqual(list(sub.stream(heartbeat_seconds=0.05)), [])

    def test_close_topic_prefix_and_slow_consumer_discard(self):
        bus = EventBus(max_queue=1)
        sub = bus.subscribe("table.notes")
        bus.publish("table.notes", {"id": 1}, "row.created")
        self.assertEqual(bus.close_topic_prefix("table.notes"), 1)
        with self.assertRaises(RealtimeError):
            sub.get(timeout=0.1)
        slow = bus.subscribe("table.other")
        bus.publish("table.other", {"id": 1}, "row.created")
        result = bus.publish("table.other", {"id": 2}, "row.created")
        self.assertEqual(result.dropped_slow_consumers, 1)
        self.assertTrue(slow.closed)
        with self.assertRaises(RealtimeError):
            slow.get(timeout=0.1)

    def test_normal_delivery_before_close_unchanged(self):
        bus = EventBus()
        sub = bus.subscribe("table.notes")
        bus.publish("table.notes", {"id": 1}, "row.created")
        self.assertEqual(sub.get(timeout=1).data, {"id": 1})
        sub.close()
        with self.assertRaises(RealtimeError):
            sub.get(timeout=0.1)


if __name__ == "__main__":
    unittest.main()
