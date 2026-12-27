"""Fuzzing round 4 (Wave 37, Task 294) regression tests.

Round 4 extended tools/fuzz_harness.py with six targets for
surfaces not yet fuzzed (proxy Host/forwarded headers, API-key
parse/scopes, scheduler specs, SSE bus/frame, audit redaction,
identity canonicalisation). Two finding classes, both fixed:

F1 proxy port parsing used str.isdigit(): a malformed Host
   header like "127.0.0.1:²" (superscript two is a latin-1
   header byte) passed isdigit() and crashed int(), reaching
   HTTP 500 live; Arabic/fullwidth digits parsed as a port no
   proxy sent; a 5000-digit port crashed int() on the digit
   conversion limit. Ports are now ASCII-only and bounded.
F2 typed-error leaks on absurd/non-string inputs: scheduler
   name/daily_at, realtime event_type, API-key has_scope
   action/table raised raw TypeError; format_sse let a newline
   in a directly-built Event type inject SSE fields; audit
   redact() and canonical_owner_id() crashed str() on
   >4300-digit ints. All now refuse with their typed error
   (or redact) cleanly.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

ROUND4_TARGETS = [
    "proxy_headers", "api_key_parse", "scheduler_spec",
    "sse_bus", "audit_redact", "identity_canon",
]


class FuzzRound4Tests(unittest.TestCase):
    def test_round4_targets_no_crashes(self):
        import fuzz_harness
        report = fuzz_harness.run(
            seed=294, iterations=40, deadline_seconds=180,
            target_names=ROUND4_TARGETS)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        self.assertEqual(report["total_runs"],
                         40 * len(ROUND4_TARGETS))

    def test_proxy_port_ascii_bounded(self):
        from gharbase.proxy import host_allowed, split_host_port
        for bad in ("example.com:²", "example.com:٤٤٣",
                    "example.com:４４３",
                    "example.com:" + "9" * 5000,
                    "[::1]:" + "9" * 5000,
                    "example.com:0", "example.com:65536",
                    "example.com:", "example.com:-1"):
            self.assertEqual(split_host_port(bad), (None, None), bad)
            self.assertFalse(host_allowed(bad, ("example.com",)), bad)
        self.assertEqual(split_host_port("example.com:000443"),
                         ("example.com", 443))
        self.assertEqual(split_host_port("[::1]:8000"), ("::1", 8000))
        self.assertEqual(split_host_port("example.com"),
                         ("example.com", None))

    def test_typed_refusals_for_absurd_inputs(self):
        from gharbase.api_keys import ValidationError, has_scope
        from gharbase.audit_log import REDACTED, redact
        from gharbase.identity import canonical_owner_id
        from gharbase.jobs import PersistentJobQueue
        from gharbase.realtime import (Event, EventBus, RealtimeError,
                                       format_sse)
        from gharbase.scheduler import (PersistentScheduler,
                                        SchedulerError)

        queue = PersistentJobQueue(":memory:")
        self.addCleanup(queue.close)
        queue.register("noop", lambda payload: None)
        scheduler = PersistentScheduler(queue)
        with self.assertRaises(SchedulerError):
            scheduler.add_daily("x", "noop", 123)
        with self.assertRaises(SchedulerError):
            scheduler.add_interval(123, "noop", 60)

        bus = EventBus()
        with self.assertRaises(RealtimeError):
            bus.publish("notes", {}, event_type=123)
        with self.assertRaises(RealtimeError):
            format_sse(Event(1, "t", "x\ndata: injected", {}, 0.0))
        frame = format_sse(Event(1, "t", "row.inserted",
                                 {"a": 1}, 0.0))
        self.assertEqual(
            frame, 'id: 1\nevent: row.inserted\ndata: {"a":1}\n\n')

        with self.assertRaises(ValidationError):
            has_scope(["read:*"], ["read"])
        with self.assertRaises(ValidationError):
            has_scope(["read:*"], "read", 123)
        self.assertTrue(has_scope(["admin:*"], "read", "notes"))

        self.assertEqual(redact({"n": 10 ** 5000, "m": 42}),
                         {"n": REDACTED, "m": 42})
        with self.assertRaises(ValueError):
            canonical_owner_id(10 ** 400)
        self.assertEqual(canonical_owner_id(7), "7")


if __name__ == "__main__":
    unittest.main()
