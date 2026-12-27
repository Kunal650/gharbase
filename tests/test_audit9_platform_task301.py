"""Audit9 platform Mediums (Task 301): M1 jobs claim shape,
M2 board-fold agreement, M3 JSONL append newline guard.
(M4 JS SSE reconnect is covered in sdk/js/test/gharbase.test.js.)
"""

import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import chain  # noqa: E402
import ledger  # noqa: E402
import task_ledger  # noqa: E402
from gharbase import board as runtime_board  # noqa: E402
from gharbase.jobs import PersistentJobQueue  # noqa: E402


def fields(task_id=1, event="ASSIGNED", **over):
    base = {"task_id": task_id, "event": event, "date_ist": "2026-12-28",
            "wave": 38, "attempt": 1, "boss": "Muse"}
    if event == "ASSIGNED":
        base.update(role="Tester", brief="Do a checkable thing",
                    category="Tests, fuzzing, security audits")
    if event in ("DELIVERED", "PASS"):
        base["artifact"] = "wave38/example.md"
    if event in ("REWORK", "REJECT", "BLOCKED", "CORRECTION"):
        base["reason"] = "specific falsifiable reason"
    base.update(over)
    return base


class TestJobsClaimShape(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "jobs.db")
        self.q = PersistentJobQueue(self.db, clock=lambda: 1_000_000.0)

    def tearDown(self):
        self.q.close()
        self.tmp.cleanup()

    def test_claim_selects_id_only_with_limit_and_name_filter(self):
        ran = []
        self.q.register("noop", lambda payload: ran.append(1))
        big = {"blob": "x" * 60_000}
        for _ in range(30):
            self.q.enqueue("noop", big)
        statements = []
        self.q._conn.set_trace_callback(statements.append)
        try:
            self.assertEqual(self.q.process_due(), 30)
        finally:
            self.q._conn.set_trace_callback(None)
        self.assertEqual(len(ran), 30)
        claim_selects = [s for s in statements
                         if "FROM jobs" in s and "queued" in s]
        self.assertTrue(claim_selects)
        for sql in claim_selects:
            # Audit9 M1: never SELECT * over the due queue (that
            # materialised every payload on every claim).
            self.assertNotIn("SELECT *", sql)
            self.assertIn("LIMIT 1", sql)
            self.assertIn("name IN", sql)

    def test_unregistered_due_jobs_do_not_block_or_run(self):
        self.q.register("old.name", lambda payload: None)
        old_id = self.q.enqueue("old.name", {"blob": "y" * 60_000})
        self.q.close()
        # Restart: old.name no longer registered.
        self.q = PersistentJobQueue(self.db, clock=lambda: 1_000_000.0)
        ran = []
        self.q.register("new.name", lambda payload: ran.append(payload))
        self.q.enqueue("new.name", {"ok": True})
        self.assertEqual(self.q.process_due(), 1)
        self.assertEqual(ran, [{"ok": True}])
        self.assertEqual(self.q.get(old_id)["status"], "queued")
        # Polling again claims nothing (and stays cheap: id-only).
        self.assertEqual(self.q.process_due(), 0)

    def test_list_and_dead_letter_omit_payload_columns(self):
        self.q.register("noop", lambda payload: {"r": 1})
        job_id = self.q.enqueue("noop", {"blob": "z" * 1000})
        statements = []
        self.q._conn.set_trace_callback(statements.append)
        try:
            listed = self.q.list_jobs()
            dead = self.q.dead_letter()
            got = self.q.get(job_id)
        finally:
            self.q._conn.set_trace_callback(None)
        self.assertEqual(len(listed), 1)
        self.assertEqual(dead, [])
        self.assertIsNone(got["payload"])
        for sql in statements:
            self.assertNotIn("payload_json", sql)
            self.assertNotIn("result_json", sql)
        # Explicit include_payload still returns it.
        self.assertEqual(
            self.q.get(job_id, include_payload=True)["payload"],
            {"blob": "z" * 1000})


class TestBoardFoldAgreement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ledger.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, **kw):
        return ledger.append_entry(self.path, fields(**kw))

    def test_superseded_correction_agrees_everywhere(self):
        # Audit9 M2 probe chain: PASS -> corrected to REWORK ->
        # re-assigned -> PASS again -> correction of the FIRST pass
        # to REJECT must not flip the standing PASS anywhere.
        self.append(event="ASSIGNED")
        first_pass = self.append(event="PASS")
        self.append(event="CORRECTION", corrects=first_pass["entry_id"],
                    revised_verdict="REWORK")
        self.append(event="ASSIGNED", attempt=2)
        self.append(event="PASS", attempt=2)
        self.append(event="CORRECTION", attempt=2,
                    corrects=first_pass["entry_id"],
                    revised_verdict="REJECT")
        entries = ledger.read_entries(self.path)
        tools_counts = ledger.counts(ledger.fold(entries))
        task_counts = task_ledger.counts(task_ledger.fold(entries))
        runtime = runtime_board._fold_ledger(entries)
        for counts in (tools_counts, task_counts, runtime):
            self.assertEqual(counts["passed"], 1)
            self.assertEqual(counts["rejected"], 0)

    def test_standing_correction_still_moves_count_down(self):
        self.append(event="ASSIGNED")
        passed = self.append(event="PASS")
        self.append(event="CORRECTION", corrects=passed["entry_id"],
                    revised_verdict="REJECT")
        entries = ledger.read_entries(self.path)
        for counts in (ledger.counts(ledger.fold(entries)),
                       task_ledger.counts(task_ledger.fold(entries)),
                       runtime_board._fold_ledger(entries)):
            self.assertEqual(counts["passed"], 0)
            self.assertEqual(counts["rejected"], 1)

    def test_task_ledger_refuses_correction_created_pass(self):
        entries = [
            {"entry_id": "L-000001", "task_id": 1, "event": "ASSIGNED",
             "attempt": 1},
            {"entry_id": "L-000002", "task_id": 1, "event": "REWORK",
             "attempt": 1},
            {"entry_id": "L-000003", "task_id": 1, "event": "CORRECTION",
             "attempt": 1, "corrects": "L-000002",
             "revised_verdict": "PASS"},
        ]
        with self.assertRaises(task_ledger.TaskLedgerError):
            task_ledger.fold(entries)


class TestJsonlAppendNewline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ledger.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_onto_missing_trailing_newline(self):
        first = ledger.append_entry(self.path, fields(event="ASSIGNED"))
        # Simulate a hand-edited file: strip the trailing newline.
        with open(self.path, "rb") as fh:
            data = fh.read()
        self.assertTrue(data.endswith(b"\n"))
        with open(self.path, "wb") as fh:
            fh.write(data.rstrip(b"\n"))
        # Reads fine, and the next append must not merge lines.
        second = ledger.append_entry(self.path, fields(event="PASS"))
        entries = ledger.read_entries(self.path)
        self.assertEqual([e["entry_id"] for e in entries],
                         [first["entry_id"], second["entry_id"]])
        ledger.verify_chain(entries)  # no raise
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(len(fh.read().splitlines()), 2)

    def test_chain_append_line_onto_missing_newline(self):
        e1 = chain.seal([], "L", {"task_id": 1, "event": "ASSIGNED"})
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(chain.canonical(e1))  # no trailing newline
        e2 = chain.seal([e1], "L", {"task_id": 1, "event": "PASS"})
        chain.append_line(self.path, e2)
        entries = chain.read_entries(self.path)
        self.assertEqual(len(entries), 2)
        chain.verify_chain(entries, "L")  # no raise


if __name__ == "__main__":
    unittest.main()
