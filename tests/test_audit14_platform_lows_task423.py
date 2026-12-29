"""Audit14 platform Lows L1-L5 (Task 423, Wave 55, slice-platform).

L1 realtime/SSE NaN knobs. L2 webhook test-ping to a disabled
endpoint + Retry-After HTTP-date. L3 ledger/board attempt+date
regression. L4 proxy/config loopback normaliser + XFF zone id.
L5 scanner/board provider key shapes.

Fake token shapes are CONSTRUCTED at runtime (prefix split,
body repeated) so this file itself stays scanner-clean.
No network: webhook resolver/transport are faked, clock pinned.
"""
import hashlib
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import ledger  # noqa: E402
import scanner  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.config import (  # noqa: E402
    is_loopback_host, normalise_loopback_host)
from gharbase.proxy import (  # noqa: E402
    host_allowed, resolve_client_ip, validate_proxy_settings)
from gharbase.realtime import (  # noqa: E402
    EventBus, RealtimeError, Subscription)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService,
    _parse_retry_after)

NAN = float("nan")
INF = float("inf")


def patterns(text):
    return {f.pattern for f in scanner.scan_text(
        text, allow_exemptions=False)}


def board_blocked(text):
    try:
        board_mod._scan_entry_text(
            {"brief": text}, "ledger.jsonl", "entry 1")
    except Exception:
        return True
    return False


class L1RealtimeKnobsTest(unittest.TestCase):
    def test_event_bus_caps_refuse_non_int_and_non_finite(self):
        for cap in ("max_queue", "max_subscribers",
                    "max_subscribers_per_user", "max_topics",
                    "max_payload_bytes"):
            for bad in (NAN, INF, -INF, 2.5, 100.0, True, "10",
                        0, -1, None):
                with self.subTest(cap=cap, bad=repr(bad)):
                    with self.assertRaises(RealtimeError):
                        EventBus(**{cap: bad})

    def test_defaults_and_sane_caps_unchanged(self):
        bus = EventBus()
        sub = bus.subscribe("orders")
        self.assertEqual(bus.publish("orders", {"id": 1}).delivered, 1)
        self.assertEqual(sub.get(timeout=1).data, {"id": 1})
        sub.close()
        small = EventBus(max_payload_bytes=8)
        with self.assertRaises(RealtimeError):
            small.publish("orders", {"payload": "x" * 64})

    def test_subscription_direct_max_queue_validated(self):
        bus = EventBus()
        for bad in (NAN, INF, 1.5, True, 0):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(RealtimeError):
                    Subscription(bus, "orders", bad)

    def test_stream_timing_refuses_nan_inf(self):
        bus = EventBus()
        sub = bus.subscribe("orders")
        for bad in (NAN, INF, 0, -1, True, "15"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(RealtimeError):
                    sub.stream(heartbeat_seconds=bad)
                with self.assertRaises(RealtimeError):
                    sub.stream(reauthorize=lambda: True,
                               reauthorize_seconds=bad)
        frames = sub.stream(heartbeat_seconds=0.01)
        self.assertEqual(next(frames), ": heartbeat\n\n")
        sub.close()

    def test_app_sse_knobs_refuse_before_touching_disk(self):
        with tempfile.TemporaryDirectory() as td:
            for kw in ({"sse_reauthorize_seconds": NAN},
                       {"sse_reauthorize_seconds": INF},
                       {"sse_reauthorize_seconds": 0},
                       {"heartbeat_seconds": NAN},
                       {"heartbeat_seconds": INF},
                       {"sse_max_subscribers_per_user": NAN},
                       {"sse_max_subscribers_per_user": 2.5},
                       {"sse_max_subscribers_per_user": True}):
                data = Path(td) / "data"
                with self.subTest(kw=kw):
                    with self.assertRaises(ValueError):
                        GharBaseApp(data, port=0, **kw)
                    self.assertFalse(data.exists())

    def test_app_defaults_construct(self):
        with tempfile.TemporaryDirectory() as td:
            app = GharBaseApp(Path(td) / "data", port=0)
            try:
                self.assertEqual(app.sse_reauthorize_seconds, 30.0)
                self.assertEqual(app.heartbeat_seconds, 15.0)
            finally:
                app.server.server_close()
                app.close()


class L2WebhookTest(unittest.TestCase):
    NOW = 1_800_000_000.0  # fixed clock, 2027-01-15 UTC-ish

    def _service(self, td, transport, name="wh.db"):
        return WebhookService(
            str(Path(td) / name), server_secret="s" * 40,
            resolver=lambda host: ["8.8.8.8"],
            transport=transport, clock=lambda: self.NOW,
            jitter=lambda delay: delay)

    def test_enqueue_test_disabled_refuses_typed_no_queue(self):
        with tempfile.TemporaryDirectory() as td:
            svc = self._service(
                td, lambda req: WebhookResponse(200, {}))
            ep, _secret = svc.create_endpoint(
                "t", "https://hooks.example.com/x", enabled=False)
            with self.assertRaises(WebhookError) as ctx:
                svc.enqueue_test(ep["id"])
            self.assertEqual(ctx.exception.code, "webhook_disabled")
            self.assertEqual(svc.list_deliveries(ep["id"]), [])
            # Re-enable: the same call queues and delivers.
            svc.update_endpoint(ep["id"], enabled=True)
            delivery_id = svc.enqueue_test(ep["id"])
            result = svc.deliver_one(delivery_id)
            self.assertEqual(result["status"], "delivered")
            svc.close()

    def _retry_delay(self, td, name, retry_after):
        svc = self._service(
            td, lambda req: WebhookResponse(
                503, {"retry-after": retry_after}), name=name)
        ep, _secret = svc.create_endpoint(
            "t", "https://hooks.example.com/x")
        result = svc.deliver_one(svc.enqueue_test(ep["id"]))
        svc.close()
        self.assertEqual(result["status"], "pending")
        when = datetime.fromisoformat(
            result["next_attempt_at"].replace("Z", "+00:00"))
        return when.timestamp() - self.NOW

    def test_retry_after_http_date_honoured_and_clamped(self):
        with tempfile.TemporaryDirectory() as td:
            future = format_datetime(
                datetime.fromtimestamp(self.NOW, timezone.utc)
                + timedelta(seconds=600), usegmt=True)
            self.assertAlmostEqual(
                self._retry_delay(td, "a.db", future), 600, delta=2)
            far = format_datetime(
                datetime.fromtimestamp(self.NOW, timezone.utc)
                + timedelta(days=30), usegmt=True)
            self.assertAlmostEqual(
                self._retry_delay(td, "b.db", far), 3600, delta=2)
            past = format_datetime(
                datetime.fromtimestamp(self.NOW, timezone.utc)
                - timedelta(days=1), usegmt=True)
            # Past date: backoff floor (30s first attempt), not 0.
            self.assertAlmostEqual(
                self._retry_delay(td, "c.db", past), 30, delta=2)
            # Numeric form unchanged.
            self.assertAlmostEqual(
                self._retry_delay(td, "d.db", "900"), 900, delta=2)

    def test_parse_retry_after_garbage(self):
        for raw in (None, "", "soon", "nan", "inf", NAN, INF,
                    True, "x" * 500, ["60"]):
            with self.subTest(raw=repr(raw)[:30]):
                self.assertIsNone(_parse_retry_after(raw, self.NOW))
        self.assertEqual(_parse_retry_after("-5", self.NOW), 0.0)
        self.assertEqual(_parse_retry_after(10 ** 9, self.NOW), 3600.0)


def ledger_entry(seq, task_id, event, **over):
    entry = {"seq": seq, "entry_id": f"L-{seq:06d}",
             "task_id": task_id, "event": event,
             "date_ist": "2026-12-28", "wave": 55, "attempt": 1,
             "boss": "Muse", "role": "Tester",
             "brief": "checkable thing",
             "category": "Tests, fuzzing, security audits",
             "artifact": "wave55/example.md",
             "reason": "specific falsifiable reason"}
    entry.update(over)
    return entry


def seal(rows):
    out, prev = [], "0" * 64
    for row in rows:
        entry = dict(row)
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode()).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


class L3LedgerRegressionTest(unittest.TestCase):
    def test_attempt_regression_refused_tools_fold(self):
        rows = [ledger_entry(1, 9001, "ASSIGNED", attempt=5),
                ledger_entry(2, 9001, "DELIVERED", attempt=5),
                ledger_entry(3, 9001, "PASS", attempt=1)]
        with self.assertRaisesRegex(ledger.LedgerError,
                                    "attempt .* goes backwards"):
            ledger.fold(rows)

    def test_date_regression_refused_tools_and_board(self):
        rows = [ledger_entry(1, 9001, "ASSIGNED"),
                ledger_entry(2, 9001, "PASS", date_ist="2020-01-01")]
        with self.assertRaisesRegex(ledger.LedgerError,
                                    "date_ist .* goes backwards"):
            ledger.fold(rows)
        with self.assertRaises(Exception):
            board_mod._fold_ledger(seal(rows))
        # Cross-task date regression is refused too (global rule,
        # same as tools/decisions.py).
        rows = [ledger_entry(1, 9001, "ASSIGNED"),
                ledger_entry(2, 9002, "ASSIGNED",
                             date_ist="2026-12-27")]
        with self.assertRaises(ledger.LedgerError):
            ledger.fold(rows)
        with self.assertRaises(Exception):
            board_mod._fold_ledger(seal(rows))

    def test_attempt_regression_refused_board(self):
        rows = [ledger_entry(1, 9001, "ASSIGNED", attempt=2),
                ledger_entry(2, 9001, "PASS", attempt=1)]
        with self.assertRaises(Exception):
            board_mod._fold_ledger(seal(rows))

    def test_monotonic_history_folds_and_rate_honest(self):
        rows = [ledger_entry(1, 9001, "ASSIGNED"),
                ledger_entry(2, 9001, "REWORK"),
                ledger_entry(3, 9001, "ASSIGNED", attempt=2),
                ledger_entry(4, 9001, "PASS", attempt=2,
                             date_ist="2026-12-29")]
        tasks = ledger.fold(rows)
        self.assertEqual(ledger.counts(tasks)["passed"], 1)
        self.assertEqual(
            ledger.counts(tasks)["first_attempt_pass_rate"], 0.0)
        board = board_mod._fold_ledger(seal(rows))
        self.assertEqual(board["passed"], 1)
        self.assertEqual(board["first_attempt_pass_rate"], 0.0)

    def test_shipped_ledger_still_folds(self):
        entries = ledger.read_entries(
            str(ROOT / "public" / "ledger.jsonl"))
        tasks = ledger.validate_ledger(entries)
        self.assertGreaterEqual(len(entries), 652)
        self.assertEqual(ledger.counts(tasks)["passed"],
                         board_mod._fold_ledger(entries)["passed"])


class _Headers:
    def __init__(self, value):
        self.value = value

    def get_all(self, name):
        return [self.value] if self.value else []

    def get(self, name):
        return self.value


class L4LoopbackXffTest(unittest.TestCase):
    def test_shared_normaliser_spellings(self):
        cases = {"localhost": "localhost",
                 "localhost.": "localhost",
                 "LOCALHOST.": "localhost",
                 "127.0.0.1": "127.0.0.1",
                 "127.0.0.2": "127.0.0.2",
                 "::1": "::1",
                 "0:0:0:0:0:0:0:1": "::1",
                 "[0:0:0:0:0:0:0:1]": "::1",
                 "[::1]": "::1"}
        for raw, want in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalise_loopback_host(raw), want)
                self.assertTrue(is_loopback_host(raw))
        # Task 507: IPv4-embedding IPv6 forms stay non-loopback on
        # every Python version (is_loopback flipped for the mapped
        # form between 3.12.3 and 3.12.16; the normaliser now uses
        # an explicit 127/8 + ::1 allowlist, never is_loopback).
        for raw in ("example.com", "localhost..", "localhost.evil.com",
                    "::1%lo", "::ffff:127.0.0.1", "::ffff:7f00:1",
                    "[::ffff:127.0.0.1]", "::127.0.0.1",
                    "::ffff:0:127.0.0.1", "64:ff9b::127.0.0.1",
                    "2002:7f00:1::", "192.168.1.1",
                    "", None, 123, "0.0.0.0"):
            with self.subTest(raw=repr(raw)):
                self.assertIsNone(normalise_loopback_host(raw))
                self.assertFalse(is_loopback_host(raw))

    def test_host_allowed_agrees_with_bind_gate(self):
        for host in ("localhost.", "localhost.:8765",
                     "[0:0:0:0:0:0:0:1]", "[::1]:8765",
                     "127.0.0.1", "127.0.0.2"):
            with self.subTest(host=host):
                self.assertTrue(host_allowed(host, ()))
        for host in ("evil.example.com", "[::ffff:127.0.0.1]",
                     "[::ffff:7f00:1]:8765", "192.168.1.1"):
            with self.subTest(host=host):
                self.assertFalse(host_allowed(host, ()))
        # Trusted-proxy bind gate accepts the same spellings.
        for bind in ("localhost.", "[0:0:0:0:0:0:0:1]", "127.0.0.2"):
            with self.subTest(bind=bind):
                self.assertEqual(validate_proxy_settings(
                    trusted_proxy=True,
                    allowed_hosts=["dukaan.example.com"],
                    tls_cert=None, host=bind),
                    ("dukaan.example.com",))

    def test_xff_zone_id_distrusted(self):
        for xff in ("fe80::1%eth0", "203.0.113.9, fe80::1%eth0",
                    "fe80::1%eth0, 203.0.113.9", "::1%lo"):
            with self.subTest(xff=xff):
                self.assertEqual(
                    resolve_client_ip("127.0.0.1", _Headers(xff),
                                      trusted_proxy=True),
                    "127.0.0.1")
        # Plain entries still work; untrusted mode unchanged.
        self.assertEqual(
            resolve_client_ip("127.0.0.1", _Headers("203.0.113.9"),
                              trusted_proxy=True), "203.0.113.9")
        self.assertEqual(
            resolve_client_ip("192.168.1.50",
                              _Headers("fe80::1%eth0"),
                              trusted_proxy=True), "192.168.1.50")


class L5ProviderShapesTest(unittest.TestCase):
    # Prefix split + repeated body: never a literal token here.
    SHAPES = [
        ("huggingface-token", "h" + "f_", "A1b2C3d4" * 5),
        ("digitalocean-token", "dop" + "_v1_", "a1b2c3d4" * 8),
        ("shopify-token", "sh" + "pat_", "a1b2c3d4" * 4),
        ("groq-key", "g" + "sk_", "A1b2C3d4" * 7),
        ("xai-key", "x" + "ai-", "A1b2C3d4" * 6),
        ("supabase-token", "s" + "bp_", "a1b2c3d4" * 5),
    ]

    def test_bare_tokens_caught_scanner_and_board(self):
        for name, prefix, body in self.SHAPES:
            token = prefix + body
            with self.subTest(name=name):
                self.assertIn(name, patterns(f"leaked {token} here"))
                self.assertTrue(board_blocked(f"leaked {token} here"))

    def test_short_lookalikes_clean(self):
        for _name, prefix, _body in self.SHAPES:
            for text in (prefix + "abc123",
                         prefix + "short_name_here",
                         "the " + prefix + "setting is documented"):
                with self.subTest(text=text):
                    self.assertEqual(patterns(text), set())
                    self.assertFalse(board_blocked(text))
        # Ordinary identifiers/prose mentioning the providers.
        for text in ("huggingface hub model download",
                     "shopify storefront theme settings",
                     "groq inference endpoint config"):
            self.assertEqual(patterns(text), set(), text)
            self.assertFalse(board_blocked(text), text)


if __name__ == "__main__":
    unittest.main()
