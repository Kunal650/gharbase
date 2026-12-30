"""Task 205 slice C: Audit5 webhook Mediums M4-M6 regression tests.

M4 header-trickle deadline (watchdog shutdown before close);
M5 stale 'sending' delivery dropped on narrowing/URL change;
M6 NAT64 local-use 64:ff9b:1::/48 refused whole.
Fake transport/resolver and loopback sockets only; no external
webhook call is ever made.
"""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import webhooks as wh  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookRequest, WebhookResponse, WebhookService,
    WebhookTransportError, default_transport, is_public_ip,
    validate_webhook_url)

PUBLIC_IP = "93.184.216.34"


class SvcBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.audit = []
        self.requests = []

    def make(self):
        def transport(request):
            self.requests.append(request)
            return WebhookResponse(200, {})
        svc = WebhookService(
            self.root / "webhooks.db", server_secret="test-se" + "cret-205",
            audit_fn=self.audit.append, transport=transport,
            resolver=lambda host: [PUBLIC_IP], jitter=lambda d: d)
        self.addCleanup(svc.close)
        return svc

    def create(self, svc, **kw):
        kw.setdefault("fields", ["title", "phone"])
        endpoint, _ = svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", **kw)
        return endpoint

    @staticmethod
    def backdate_claim(svc, delivery_id):
        """Make a claimed ('sending') row stale/reclaimable."""
        with svc._lock:
            svc._conn.execute(
                "UPDATE webhook_deliveries SET claimed_at=? WHERE id=?",
                (time.time() - 10000, delivery_id))
            svc._conn.commit()


class TestM6Nat64LocalUse(unittest.TestCase):
    def test_local_use_prefix_refused_whole(self):
        # RFC 6052 /48 embedding: IPv4 at bits 48-63 + 72-87, so
        # these embed the IPv4 named in the comment -- the old code
        # read the last 32 bits instead and judged by the suffix.
        blocked = [
            # Audit5 example: embeds 169.254.169.254, public suffix.
            "64:ff9b:1:a9fe:a9:fe00:5db8:d822",
            "64:ff9b:1:a9fe:a9:fe00::",      # 169.254.169.254
            "64:ff9b:1:7f00:0:100::",        # 127.0.0.1
            "64:ff9b:1:7f00:0:100:5db8:d822",  # 127.0.0.1, public suffix
            "64:ff9b:1:a00:0:100::",         # 10.0.0.1
            # Whole prefix refused: even a genuinely public embedded
            # IPv4 (93.184.216.34) is not a public webhook target.
            "64:ff9b:1:5db8:d8:2200::",
        ]
        for ip in blocked:
            self.assertFalse(is_public_ip(ip), ip)

    def test_local_use_url_literal_refused(self):
        with self.assertRaises(WebhookError):
            validate_webhook_url(
                "https://[64:ff9b:1:a9fe:a9:fe00:5db8:d822]/gb")

    def test_well_known_nat64_still_unwrapped(self):
        # 64:ff9b::/96 keeps working: embedded IPv4 is judged.
        self.assertTrue(is_public_ip("64:ff9b::5db8:d822"))  # public
        self.assertFalse(is_public_ip("64:ff9b::a9fe:a9fe"))  # metadata
        self.assertFalse(is_public_ip("64:ff9b::7f00:1"))     # 127.0.0.1
        self.assertFalse(is_public_ip("64:ff9b::a00:1"))      # 10.0.0.1


class TestM5StaleSendingDropped(SvcBase):
    def test_stale_sending_dropped_on_url_change(self):
        svc = self.make()
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "t", "phone": "PHONE"})
        claim = svc._claim(None, time.time())
        self.assertIsNotNone(claim)
        self.backdate_claim(svc, claim["id"])  # stale, reclaimable
        updated = svc.update_endpoint(
            ep["id"], url="https://other.example.com/new")
        self.assertEqual(updated["pending_dropped"], 1)
        self.assertEqual(updated["sending_dropped"], 1)
        # Revoked, not reclaimable onto the new host.
        self.assertEqual(svc.list_deliveries(ep["id"]), [])
        summary = svc.deliver_due()
        self.assertEqual(summary["attempted"], 0)
        self.assertEqual(self.requests, [])
        # An in-flight attempt finishing late writes nothing.
        self.assertFalse(svc._finish(
            claim, status="delivered", status_code=200, error="",
            next_attempt_at=None, now=time.time()))

    def test_pending_and_sending_both_counted_on_narrowing(self):
        svc = self.make()
        ep = self.create(svc)
        svc.enqueue_event("notes", "row.created", {"id": 1})
        svc.enqueue_event("notes", "row.created", {"id": 2})
        claim = svc._claim(None, time.time())
        self.assertIsNotNone(claim)
        updated = svc.update_endpoint(ep["id"], fields=[])
        self.assertEqual(updated["pending_dropped"], 2)
        self.assertEqual(updated["sending_dropped"], 1)
        self.assertEqual(svc.deliver_due()["attempted"], 0)
        self.assertEqual(self.requests, [])

    def test_widening_keeps_sending(self):
        svc = self.make()
        ep = self.create(svc, fields=["title"])
        svc.enqueue_event("notes", "row.created", {"id": 1})
        claim = svc._claim(None, time.time())
        self.assertIsNotNone(claim)
        self.backdate_claim(svc, claim["id"])
        updated = svc.update_endpoint(ep["id"],
                                      fields=["title", "phone"])
        self.assertEqual(updated["pending_dropped"], 0)
        self.assertEqual(updated["sending_dropped"], 0)
        self.assertEqual(svc.deliver_due()["delivered"], 1)
        self.assertEqual(self.requests[-1].host, "hooks.example.com")


class _PlainContext:
    """Stand-in TLS context: loopback test exercises the real
    default_transport socket/watchdog/getresponse path, with only
    the TLS wrap replaced by identity (no cert, no external call)."""
    minimum_version = None

    def wrap_socket(self, sock, server_hostname=None):
        return sock


class TestM4HeaderTrickleDeadline(unittest.TestCase):
    def _run_trickle(self, first_chunk: bytes, trickle: bytes):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(5.0)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                    conn.sendall(first_chunk)
                    # Trickle 1 byte per 50ms for up to ~4s: each
                    # byte resets the per-recv socket timeout, so
                    # only the watchdog can cut this off. Bounded
                    # so a regression fails the time assert instead
                    # of hanging the suite.
                    end = time.monotonic() + 4.0
                    while time.monotonic() < end:
                        conn.sendall(trickle)
                        time.sleep(0.05)
            except OSError:
                pass
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        deadline = time.monotonic() + 0.5
        request = WebhookRequest(
            url="https://hooks.example.com/gb",
            host="hooks.example.com", port=port, path_query="/gb",
            ips=("127.0.0.1",),
            headers={"Host": "hooks.example.com",
                     "Content-Type": "application/json"},
            body=b"{}", timeout=0.5, deadline_monotonic=deadline)
        started = time.monotonic()
        try:
            with mock.patch.object(wh.ssl, "create_default_context",
                                   return_value=_PlainContext()):
                with self.assertRaises(WebhookTransportError) as ctx:
                    default_transport(request)
        finally:
            elapsed = time.monotonic() - started
            listener.close()
            thread.join(timeout=5.0)
        self.assertEqual(ctx.exception.kind, "timeout")
        # Exits near the 0.5s deadline, far inside the 4s trickle
        # (generous bound for loaded CI).
        self.assertGreaterEqual(elapsed, 0.35)
        self.assertLess(elapsed, 2.5)

    def test_trickled_headers_cut_at_deadline(self):
        # Complete status line, then a header line that never ends.
        self._run_trickle(b"HTTP/1.1 200 OK\r\nX-Trickle: ", b"x")

    def test_trickled_status_line_cut_at_deadline(self):
        # Status line itself never completes: watchdog shutdown
        # surfaces inside getresponse() header/status parsing.
        self._run_trickle(b"HTTP/1.1 20", b"0")


if __name__ == "__main__":
    unittest.main()
