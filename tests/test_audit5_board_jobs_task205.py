#!/usr/bin/env python3
"""Task 205 slice B: Audit5 M2 (public docs) + M3 (jobs) regressions.

M2: public docs were verified by marker substrings only — BOARD.md
edited to 9999 + a fake secret line still served. Now
gharbase.board.verified_public_doc byte-compares the file against a
fresh regeneration from the verified ledger/open-books and refuses
(None -> the HTTP layer's existing 503) on any mismatch.

M3: stored job rows were never revalidated — a NOT-JSON payload
crashed process_due, stuck the row 'running' and blocked healthy
jobs; stored timeout 86400 / retries 999999 overrode the registered
caps. Now claimed rows are revalidated, poison dead-letters with a
reason, and stored caps are clamped to the registered ones.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.board import regenerate_public_docs, verified_public_doc  # noqa: E402
from gharbase.jobs import JobError, PersistentJobQueue  # noqa: E402

GENESIS = "0" * 64
DOCS = ("BOARD.md", "LEDGER.md", "OPEN-BOOKS.md")


def seal_all(prefix, rows):
    out, prev = [], GENESIS
    for i, row in enumerate(rows, start=1):
        entry = dict(row)
        entry["seq"] = i
        entry["entry_id"] = f"{prefix}-{i:06d}"
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def write_jsonl(path, entries):
    path.write_text("".join(
        json.dumps(e, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False) + "\n" for e in entries),
        encoding="utf-8")


class TestPublicDocsByteCompare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pub = Path(self.tmp) / "public"
        shutil.copytree(ROOT / "public", self.pub,
                        ignore=shutil.ignore_patterns("reports"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_shipped_docs_pass_byte_compare(self):
        # The genuine shipped docs (board 168) regenerate exactly.
        for name in DOCS:
            shipped = (ROOT / "public" / name).read_bytes()
            self.assertEqual(verified_public_doc(ROOT / "public", name),
                             shipped, name)
            self.assertEqual(verified_public_doc(self.pub, name),
                             shipped, name)

    def test_tampered_board_9999_plus_fake_secret_refused(self):
        genuine = (self.pub / "BOARD.md").read_text(encoding="utf-8")
        self.assertIsNotNone(verified_public_doc(self.pub, "BOARD.md"))
        # Audit5 M2 repro: keep every entry/head marker, change the
        # count to 9999 and append a fake secret line. The old
        # substring check served this; byte-compare must refuse.
        tampered = genuine.replace("168 / 10,000", "9,999 / 10,000")
        if tampered == genuine:  # count moved on: tamper generically
            tampered = genuine.replace("/ 10,000 tasks passed",
                                       "/ 10,000 tasks passed (9999)")
        tampered += "\nFAKE-SECRET-LINE ghp_" + "A" * 40 + "\n"
        (self.pub / "BOARD.md").write_text(tampered, encoding="utf-8")
        self.assertIsNone(verified_public_doc(self.pub, "BOARD.md"))
        # Restoring the genuine bytes serves again.
        (self.pub / "BOARD.md").write_text(genuine, encoding="utf-8")
        self.assertEqual(verified_public_doc(self.pub, "BOARD.md"),
                         genuine.encode("utf-8"))

    def test_tampered_ledger_and_books_refused(self):
        for name in ("LEDGER.md", "OPEN-BOOKS.md"):
            genuine = (self.pub / name).read_bytes()
            self.assertEqual(verified_public_doc(self.pub, name), genuine)
            (self.pub / name).write_bytes(
                genuine + b"\n9999 users, revenue fake\n")
            self.assertIsNone(verified_public_doc(self.pub, name), name)
            (self.pub / name).write_bytes(genuine)
            self.assertEqual(verified_public_doc(self.pub, name), genuine)

    def test_trailing_newline_and_single_byte_refused(self):
        genuine = (self.pub / "BOARD.md").read_bytes()
        self.assertTrue(genuine.endswith(b"\n"))
        (self.pub / "BOARD.md").write_bytes(genuine.rstrip(b"\n"))
        self.assertIsNone(verified_public_doc(self.pub, "BOARD.md"))
        flipped = bytearray(genuine)
        flipped[10] ^= 1
        (self.pub / "BOARD.md").write_bytes(bytes(flipped))
        self.assertIsNone(verified_public_doc(self.pub, "BOARD.md"))

    def test_symlink_missing_and_non_allowlist_refused(self):
        secret = Path(self.tmp) / "secret.txt"
        secret.write_text("FAKE-SECRET", encoding="utf-8")
        (self.pub / "LEDGER.md").unlink()
        os.symlink(secret, self.pub / "LEDGER.md")
        self.assertIsNone(verified_public_doc(self.pub, "LEDGER.md"))
        (self.pub / "BOARD.md").unlink()
        self.assertIsNone(verified_public_doc(self.pub, "BOARD.md"))
        for name in ("DECISIONS.md", "ledger.jsonl", "../BOARD.md",
                     "/etc/passwd", ""):
            self.assertIsNone(verified_public_doc(self.pub, name), name)

    def test_corrupt_source_refuses_all_docs(self):
        with open(self.pub / "ledger.jsonl", "a", encoding="utf-8") as fh:
            fh.write("{}\n")
        for name in DOCS:
            self.assertIsNone(verified_public_doc(self.pub, name), name)

    def test_regeneration_matches_real_generator_on_synthetic(self):
        # Cross-check the board.py renderers against an actual
        # tools/generate_public.py run on synthetic data exercising
        # history, correction, escaping and non-zero books — if the
        # generator wording drifts, this fails instead of the
        # endpoint silently refusing genuine docs.
        pub = Path(self.tmp) / "synthetic"
        pub.mkdir()
        base = {"date_ist": "2026-12-27", "wave": 26, "attempt": 1,
                "boss": "Muse", "category": "Auth & security"}
        ledger = [
            dict(base, task_id=1, event="ASSIGNED", role="Fixer & co",
                 brief="fix (thing) | pipe: colon", artifact=None,
                 reason=None),
            dict(base, task_id=1, event="REWORK", role=None, brief=None,
                 artifact="x/", reason="not done yet"),
            dict(base, task_id=1, event="ASSIGNED", attempt=2,
                 role="Fixer & co", brief="fix again", artifact=None,
                 reason=None),
            dict(base, task_id=1, event="PASS", attempt=2, role=None,
                 brief=None, artifact="x/final/", reason=None),
            dict(base, task_id=2, event="ASSIGNED", role="Checker",
                 brief="check it", artifact=None, reason=None),
            dict(base, task_id=2, event="PASS", role=None, brief=None,
                 artifact="y/", reason=None),
            dict(base, task_id=2, event="CORRECTION", role=None,
                 brief=None, artifact=None, reason="pass was wrong",
                 corrects="L-000006", revised_verdict="REJECT"),
        ]
        books = [
            {"date": "2026-12-27", "type": "opening", "amount_paise": 0,
             "category": "opening", "counterparty": "none",
             "note": "Opening balance: revenue zero.",
             "corrects": None, "approved_by": None},
            {"date": "2026-12-27", "type": "revenue",
             "amount_paise": 299900, "category": "setup-service",
             "counterparty": "Customer #1",
             "note": "Setup sprint paid.",
             "corrects": None, "approved_by": None},
            {"date": "2026-12-27", "type": "user", "amount_paise": 0,
             "category": "users", "counterparty": "User #1",
             "note": "First evidenced user.",
             "corrects": None, "approved_by": None},
        ]
        write_jsonl(pub / "ledger.jsonl", seal_all("L", ledger))
        write_jsonl(pub / "open-books.jsonl", seal_all("B", books))
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "generate_public.py"),
             "--public-dir", str(pub)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        regenerated = regenerate_public_docs(pub)
        for name in DOCS:
            on_disk = (pub / name).read_bytes()
            self.assertEqual(regenerated[name], on_disk, name)
            self.assertEqual(verified_public_doc(pub, name), on_disk, name)
        # And a tamper on the synthetic doc is refused.
        board = (pub / "BOARD.md").read_text(encoding="utf-8")
        (pub / "BOARD.md").write_text(
            board.replace("1 / 10,000", "9,999 / 10,000"),
            encoding="utf-8")
        self.assertIsNone(verified_public_doc(pub, "BOARD.md"))


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class JobsCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "jobs.db")
        self.clock = FakeClock()
        self.q = PersistentJobQueue(
            self.db, clock=self.clock, backoff_base_seconds=10,
            backoff_cap_seconds=100)

    def tearDown(self):
        self.q.close()
        self.tmp.cleanup()

    def poison_row(self, *, name="ok.job", payload_json="{}",
                   attempts=0, max_retries=3, timeout_seconds=60.0,
                   status="queued", run_at=None):
        """Insert a row directly, bypassing enqueue validation —
        exactly the stored-row trust Audit5 M3 is about."""
        conn = sqlite3.connect(self.db, timeout=5.0)
        try:
            cur = conn.execute(
                "INSERT INTO jobs (name, payload_json, status, attempts,"
                " max_retries, timeout_seconds, run_at, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, payload_json, status, attempts, max_retries,
                 timeout_seconds,
                 self.clock.now if run_at is None else run_at,
                 self.clock.now))
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()


class TestJobsStoredRowRevalidation(JobsCase):
    def test_poison_payload_dead_letters_and_healthy_job_runs(self):
        ran = []
        self.q.register("ok.job", lambda p: ran.append(p) or {"ok": True})
        poison_id = self.poison_row(payload_json="NOT-JSON{{{")
        healthy_id = self.q.enqueue("ok.job", {"n": 1})
        # Must not raise; poison (earlier id) must not block healthy.
        self.assertEqual(self.q.process_due(), 2)
        self.assertEqual(ran, [{"n": 1}])
        poison = self.q.get(poison_id)
        self.assertEqual(poison["status"], "dead")
        self.assertIn("PoisonedJobRow", poison["last_error"])
        self.assertIn("not valid JSON", poison["last_error"])
        self.assertEqual(self.q.get(healthy_id)["status"], "done")
        # Dead stays dead; a second sweep is a no-op, not a crash.
        self.assertEqual(self.q.process_due(), 0)
        self.assertEqual(self.q.counts(),
                         {"queued": 0, "running": 0, "done": 1, "dead": 1})

    def test_poison_payload_shapes_all_dead_letter(self):
        ran = []
        self.q.register("ok.job", lambda p: ran.append(p))
        cases = [
            "[1, 2, 3]",                       # JSON but not an object
            '"just a string"',
            '{"a": 1, "a": 2}',                # duplicate keys
            '{"a": NaN}',                      # non-standard number
            '{"big": "' + "x" * (64 * 1024) + '"}',  # over size cap
        ]
        ids = [self.poison_row(payload_json=c) for c in cases]
        healthy_id = self.q.enqueue("ok.job", {"n": 2})
        self.assertEqual(self.q.process_due(), len(cases) + 1)
        self.assertEqual(ran, [{"n": 2}])
        for job_id in ids:
            row = self.q.get(job_id)
            self.assertEqual(row["status"], "dead", row)
            self.assertIn("PoisonedJobRow", row["last_error"])
        self.assertEqual(self.q.get(healthy_id)["status"], "done")

    def test_poison_attempts_and_caps_dead_letter(self):
        self.q.register("ok.job", lambda p: None, max_retries=3)
        cases = [
            dict(attempts=-5),                 # negative attempts
            dict(attempts=999),                # absurd attempts
            dict(attempts="x"),                # text attempts
            dict(max_retries=-1),
            dict(max_retries="many"),
            dict(timeout_seconds=-1),
            dict(timeout_seconds=0),
            dict(timeout_seconds="forever"),
            dict(timeout_seconds=float("inf")),
        ]
        ids = [self.poison_row(**c) for c in cases]
        healthy_id = self.q.enqueue("ok.job", {})
        self.assertEqual(self.q.process_due(), len(cases) + 1)
        for job_id in ids:
            row = self.q.get(job_id)
            self.assertEqual(row["status"], "dead", row)
            self.assertIn("PoisonedJobRow", row["last_error"])
        self.assertEqual(self.q.get(healthy_id)["status"], "done")

    def test_stored_huge_retries_clamped_to_registered(self):
        calls = []

        def always_fails(payload):
            calls.append(1)
            raise RuntimeError("no")

        self.q.register("fail.job", always_fails, max_retries=1)
        job_id = self.poison_row(name="fail.job", payload_json="{}",
                                 max_retries=999999,
                                 timeout_seconds=86400)
        self.assertEqual(self.q.process_due(), 1)   # attempt 1 fails
        self.assertEqual(self.q.get(job_id)["status"], "queued")
        self.clock.advance(1000)                    # past backoff
        self.assertEqual(self.q.process_due(), 1)   # attempt 2 > 1 retry
        row = self.q.get(job_id)
        self.assertEqual(row["status"], "dead")
        self.assertEqual(row["attempts"], 2)
        self.assertEqual(len(calls), 2)             # not 1,000,000

    def test_stored_huge_timeout_clamped_to_registered(self):
        def slow(payload):
            time.sleep(2.0)
            return {"late": True}

        self.q.register("slow.job", slow, timeout_seconds=0.2,
                        max_retries=0)
        job_id = self.poison_row(name="slow.job", payload_json="{}",
                                 timeout_seconds=86400, max_retries=999999)
        start = time.time()
        self.assertEqual(self.q.process_due(), 1)
        elapsed = time.time() - start
        # Registered 0.2s cap honoured, not the stored 86400s.
        self.assertLess(elapsed, 1.5)
        row = self.q.get(job_id)
        self.assertEqual(row["status"], "dead")  # retries clamped to 0
        self.assertIn("JobTimeoutError", row["last_error"])
        self.assertIn("0.2", row["last_error"])

    def test_enqueue_override_cannot_raise_registered_retries(self):
        self.q.register("ok.job", lambda p: None, max_retries=2)
        with self.assertRaises(JobError):
            self.q.enqueue("ok.job", {}, max_retries=999999)
        with self.assertRaises(JobError):
            self.q.enqueue("ok.job", {}, max_retries=3)
        job_id = self.q.enqueue("ok.job", {}, max_retries=1)  # lower ok
        self.assertEqual(self.q.get(job_id)["max_retries"], 1)
        self.assertEqual(self.q.process_due(), 1)
        self.assertEqual(self.q.get(job_id)["status"], "done")

    def test_poisoned_snapshot_does_not_crash_inspection(self):
        self.q.register("ok.job", lambda p: None)
        job_id = self.poison_row(payload_json="NOT-JSON{{{")
        self.q.process_due()
        snap = self.q.get(job_id, include_payload=True)
        self.assertEqual(snap["status"], "dead")
        self.assertIsNone(snap["payload"])
        self.assertTrue(snap["payload_invalid"])
        dead = self.q.dead_letter(include_payload=True)
        self.assertEqual([d["id"] for d in dead], [job_id])

    def test_poisoned_running_row_dead_letters_on_reopen(self):
        self.q.register("ok.job", lambda p: None)
        self.q.close()
        poison_id = self.poison_row(payload_json="{}", status="running",
                                    attempts="x", max_retries="many")
        # Reopen = restart: recovery must not crash on text attempts.
        self.q = PersistentJobQueue(
            self.db, clock=self.clock, backoff_base_seconds=10,
            backoff_cap_seconds=100)
        self.assertEqual(self.q.recovery_report(),
                         {"requeued": 0, "dead_lettered": 1})
        row = self.q.get(poison_id)
        self.assertEqual(row["status"], "dead")
        self.assertIn("PoisonedJobRow", row["last_error"])
        ran = []
        self.q.register("ok.job", lambda p: ran.append(p))
        healthy_id = self.q.enqueue("ok.job", {"n": 3})
        self.assertEqual(self.q.process_due(), 1)
        self.assertEqual(self.q.get(healthy_id)["status"], "done")


if __name__ == "__main__":
    unittest.main()
