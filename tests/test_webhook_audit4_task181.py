"""Task 181: Audit4 webhook Mediums M1-M4 regression tests.

M1 total delivery deadline + deliver_due budget + stale-claim
finish; M2 delete amplification bounded (exact counts, capped
effects, aggregated dropped audit); M3 outbox byte budget; M4
pending payloads revoked/re-filtered on narrowing.
Fake transport/resolver only; no external call.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.table_api import Actor, TableAPI  # noqa: E402
from gharbase.webhooks import WebhookResponse, WebhookService  # noqa: E402

PUBLIC_IP = "93.184.216.34"
ADMIN = Actor("1", "admin")


class SvcBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.audit = []
        self.requests = []
        self.hidden = set()

    def make(self, transport=None, resolver=None, **kw):
        def default_transport(request):
            self.requests.append(request)
            return WebhookResponse(200, {})
        svc = WebhookService(
            self.root / "webhooks.db", server_secret="test-se" + "cret-181",
            audit_fn=self.audit.append,
            transport=transport or default_transport,
            resolver=resolver or (lambda host: [PUBLIC_IP]),
            jitter=lambda d: d,
            hidden_fields_fn=lambda table: set(self.hidden), **kw)
        self.addCleanup(svc.close)
        return svc

    def create(self, svc, **kw):
        kw.setdefault("fields", ["title", "phone"])
        endpoint, _ = svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", **kw)
        return endpoint


class TestM1Deadline(SvcBase):
    def test_trickling_transport_cut_at_deadline(self):
        def slow(request):
            self.requests.append(request)
            time.sleep(2.0)
            return WebhookResponse(200, {})
        svc = self.make(transport=slow, attempt_deadline_seconds=0.1)
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "x"})
        started = time.monotonic()
        summary = svc.deliver_due()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0)
        self.assertEqual(summary["retry"], 1)
        delivery = svc.list_deliveries(ep["id"])[0]
        self.assertEqual(delivery["last_error"], "timeout")
        self.assertEqual(delivery["status"], "pending")

    def test_hanging_resolver_cut_at_deadline(self):
        def resolver(host):
            time.sleep(2.0)
            return [PUBLIC_IP]
        svc = self.make(resolver=resolver, attempt_deadline_seconds=0.1)
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created", {"id": 1})
        started = time.monotonic()
        svc.deliver_due()
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(
            svc.list_deliveries(ep["id"])[0]["last_error"], "timeout")
        self.assertEqual(self.requests, [])

    def test_deliver_due_time_budget(self):
        def slow(request):
            time.sleep(0.3)
            return WebhookResponse(200, {})
        svc = self.make(transport=slow, attempt_deadline_seconds=0.05,
                        deliver_budget_seconds=0.12)
        self.create(svc)
        for i in range(5):
            svc.enqueue_event("notes", "row.created", {"id": i})
        started = time.monotonic()
        summary = svc.deliver_due(limit=20)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertLessEqual(summary["attempted"], 3)
        self.assertGreaterEqual(summary["attempted"], 1)

    def test_stale_claim_finish_does_not_overwrite(self):
        svc = self.make()
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created", {"id": 1})
        first = svc._claim(None, time.time())
        # Reclaim: backdate the claim, claim again (new stamp).
        with svc._lock:
            svc._conn.execute(
                "UPDATE webhook_deliveries SET claimed_at=? WHERE id=?",
                (time.time() - 10000, first["id"]))
            svc._conn.commit()
        second = svc._claim(None, time.time())
        self.assertIsNotNone(second)
        self.assertNotEqual(first["claimed_at"], second["claimed_at"])
        finished = svc._finish(
            first, status="delivered", status_code=200, error="",
            next_attempt_at=None, now=time.time())
        self.assertFalse(finished)
        delivery = svc.list_deliveries(ep["id"])[0]
        self.assertEqual(delivery["status"], "sending")
        self.assertEqual(delivery["attempts"], 0)


class TestM3ByteBudget(SvcBase):
    def test_outbox_byte_cap_drops_and_aggregates(self):
        svc = self.make(outbox_byte_budget=20000)
        ep = self.create(svc)
        big = "x" * 8000
        results = [svc.enqueue_event(
            "notes", "row.created", {"id": i, "title": big})
            for i in range(6)]
        enqueued = sum(r["enqueued"] for r in results)
        dropped = sum(r["dropped"] for r in results)
        self.assertGreaterEqual(enqueued, 1)
        self.assertGreater(dropped, 0)
        counts = svc.counts()
        self.assertLessEqual(counts["outbox_bytes"], 20000)
        dropped_audits = [a for a in self.audit
                          if a["event"] == "webhook.enqueue_dropped"]
        # One aggregated audit per enqueue_event call that dropped.
        self.assertEqual(len(dropped_audits), dropped)
        self.assertTrue(all(a["dropped"] == 1
                            for a in dropped_audits))
        self.assertEqual(
            svc.list_deliveries(ep["id"], limit=100)[0]["status"],
            "pending")

    def test_history_pruned_to_make_room(self):
        svc = self.make(outbox_byte_budget=20000)
        self.create(svc)
        big = "y" * 8000
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": big})
        svc.enqueue_event("notes", "row.created",
                          {"id": 2, "title": big})
        self.assertEqual(svc.deliver_due()["delivered"], 2)
        # History now fills the budget; new enqueues prune it
        # instead of dropping.
        result = svc.enqueue_event("notes", "row.created",
                                   {"id": 3, "title": big})
        self.assertEqual(result["enqueued"], 1)
        self.assertLessEqual(svc.counts()["outbox_bytes"], 20000)


class TestM4Narrowing(SvcBase):
    def test_narrowing_drops_pending_old_payload(self):
        svc = self.make()
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "t", "phone": "PHONE-SECRET"})
        updated = svc.update_endpoint(
            ep["id"], fields=[],
            url="https://other.example.com/new")
        self.assertEqual(updated["pending_dropped"], 1)
        summary = svc.deliver_due()
        self.assertEqual(summary["attempted"], 0)
        self.assertEqual(self.requests, [])
        self.assertEqual(svc.list_deliveries(ep["id"]), [])

    def test_url_change_alone_drops_pending(self):
        svc = self.make()
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created", {"id": 1})
        updated = svc.update_endpoint(
            ep["id"], url="https://hooks.example.com/other")
        self.assertEqual(updated["pending_dropped"], 1)

    def test_widening_keeps_pending(self):
        svc = self.make()
        ep = self.create(svc, fields=["title"])
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "t", "phone": "p"})
        updated = svc.update_endpoint(ep["id"],
                                      fields=["title", "phone"])
        self.assertEqual(updated["pending_dropped"], 0)
        self.assertEqual(svc.deliver_due()["delivered"], 1)
        body = json.loads(self.requests[-1].body)
        # Payload was frozen without phone; widening does not add it.
        self.assertNotIn("phone", body["data"])

    def test_hidden_column_stripped_at_delivery(self):
        svc = self.make()
        self.create(svc)
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "t", "phone": "PHONE-SECRET"})
        self.hidden.add("phone")  # column hidden after enqueue
        self.assertEqual(svc.deliver_due()["delivered"], 1)
        self.assertNotIn(b"PHONE-SECRET", self.requests[-1].body)
        self.assertIn(b'"title":"t"', self.requests[-1].body)


class TestM2DeleteAmplification(unittest.TestCase):
    def test_many_children_bounded_effects_exact_count(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        api.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], ADMIN)
        api.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "on_delete": "set_null"},
            {"name": "text", "type": "text"}], ADMIN)
        parent = api.insert("grahak", {"naam": "A"}, ADMIN)
        for i in range(300):
            api.insert("note", {"grahak_id": parent["id"],
                                "text": str(i)}, ADMIN)
        effects = []
        self.assertTrue(api.delete("grahak", parent["id"], ADMIN,
                                   effects_out=effects))
        # Bounded entries: sample + one summary, exact total.
        self.assertLessEqual(len(effects), 21)
        self.assertEqual(sum(e["count"] for e in effects), 300)
        self.assertTrue(any(e.get("truncated") for e in effects))
        rows = api.list_rows("note", ADMIN, limit=5)
        self.assertTrue(all(r["grahak_id"] is None
                            for r in rows["rows"]))


if __name__ == "__main__":
    unittest.main()
