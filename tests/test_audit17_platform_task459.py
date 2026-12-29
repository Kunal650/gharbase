"""Audit17 platform Mediums (Task 459): M1 audit-log redaction
residual + M2 jobs close/reopen concurrent duplicate.

M1: passphrase / verification_code / reset_code / string code /
mnemonic / connection-string passwords (database_url, dsn keys and
free-text URI userinfo) / Authorization: Basic were stored verbatim
in details_json. Legit lookalikes (author, monkey, key_id,
auth_method, status/country/error code, password-free URLs, Basic
prose) must stay visible.

M2: graceful close() proceeds after the bounded worker join while
an attempt is still executing; reopen crash-recovered the row and
re-executed it concurrently. Both shapes (direct process_due() in
a thread, and worker stop/close + reopen/start_worker -- the
backup-restore path) must adopt the in-flight attempt: no recovery,
no claim until it finishes, outcome recorded exactly once, no
wedge afterwards. Secret-like values are built at runtime so the
scanner sees no credential literals.
"""

from __future__ import annotations

import base64
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.jobs import PersistentJobQueue  # noqa: E402

REDACTED = "[REDACTED]"
# Runtime-built placeholders (scanner-clean source).
PW = "hunter" + "2" + "pass"
CODE_A = "731" + "905"
CODE_B = "482" + "916"
PHRASE = " ".join(["legal", "winner", "thank", "year", "wave",
                   "sausage"])
PASS_PHRASE = "-".join(["correct", "horse", CODE_A])
BASIC_B64 = base64.b64encode(
    ("user:" + PW).encode()).decode()
DB_URI = "postgres://svc:" + PW + "@dbhost/app"
DSN_URI = "mysql://svc:" + PW + "@dbhost/app"


class M1RedactionKeysTest(unittest.TestCase):
    def test_audit17_credential_keys_redacted_whole(self):
        keys = ["passphrase", "user_passphrase", "passPhrase",
                "verification_code", "verificationCode",
                "verification-code", "reset_code", "resetCode",
                "code", "mnemonic", "seed_mnemonic",
                "database_url", "databaseUrl", "dsn",
                "database_dsn", "dsn_url", "connection_string",
                "totp_code", "totpCode", "otp_code", "mfa",
                "confirmation_code", "backup_code", "passcode"]
        details = {k: f"sentinel-{i}" for i, k in enumerate(keys)}
        details["nested"] = {"code": CODE_A,
                             "list": [{"reset_code": CODE_B}]}
        out = redact(details)
        for k in keys:
            self.assertEqual(out[k], REDACTED, k)
        self.assertEqual(out["nested"]["code"], REDACTED)
        self.assertEqual(out["nested"]["list"][0]["reset_code"],
                         REDACTED)

    def test_string_code_redacted_like_numeric(self):
        self.assertEqual(redact({"code": CODE_A})["code"], REDACTED)
        self.assertEqual(redact({"code": 731905})["code"], REDACTED)
        self.assertEqual(
            redact({"verification_code": CODE_A})
            ["verification_code"], REDACTED)

    def test_legit_keys_stay_visible(self):
        details = {"author": "kunal", "authority": "owner",
                   "monkey": "bandar", "keyboard": "hindi",
                   "key_id": "k-1", "key_name": "dukaan",
                   "auth_method": "otp", "auth_error": "bad_code",
                   "status_code": "200", "country_code": "IN",
                   "error_code": "E42", "keys_revoked": 3,
                   "page": 2, "method": "password"}
        self.assertEqual(redact(details), details)


class M1RedactionFreeTextTest(unittest.TestCase):
    def test_basic_auth_scrubbed_prose_kept(self):
        out = redact({"n": "Authorization: Basic " + BASIC_B64
                      + " done"})["n"]
        self.assertNotIn(BASIC_B64, out)
        self.assertIn("Authorization: Basic " + REDACTED, out)
        self.assertIn("done", out)
        standalone = redact({"n": "sent Basic " + BASIC_B64})["n"]
        self.assertNotIn(BASIC_B64, standalone)
        prose = "Basic english aur Basic mathematics padho"
        self.assertEqual(redact({"n": prose})["n"], prose)

    def test_uri_userinfo_password_scrubbed_only(self):
        out = redact({"n": "connect " + DB_URI + " now"})["n"]
        self.assertNotIn(PW, out)
        self.assertIn("postgres://svc:" + REDACTED + "@dbhost/app",
                      out)
        self.assertIn("now", out)
        # Raw @ inside the password must not leave its tail.
        tricky = "postgres://svc:" + PW + "@" + "tail" + "@dbhost/app"
        out = redact({"n": tricky})["n"]
        self.assertNotIn(PW, out)
        self.assertNotIn("tail", out)
        # Empty-user form (redis-style).
        out = redact({"n": "redis://:" + PW + "@dbhost/0"})["n"]
        self.assertNotIn(PW, out)

    def test_password_free_urls_untouched(self):
        for url in ("https://example.com/path/page",
                    "https://example.com:8080/@user",
                    "https://svc@dbhost/app"):
            self.assertEqual(redact({"n": "see " + url + " ok"})["n"],
                             "see " + url + " ok", url)

    def test_phrase_and_code_assignments_scrubbed(self):
        out = redact({"n": "mnemo" + "nic: " + PHRASE + "; page=2"})["n"]
        for word in PHRASE.split():
            self.assertNotIn(word, out)
        self.assertIn("page=2", out)
        out = redact({"n": "passphrase: correct horse battery"
                      "; page=2"})["n"]
        self.assertNotIn("correct", out)
        self.assertNotIn("battery", out)
        self.assertIn("page=2", out)
        for text in ("verification_" + "code=" + CODE_A + " page=2",
                     "reset_" + "code: " + CODE_B + " page=2",
                     "totp_code=" + CODE_A,
                     "database_url=" + DB_URI + " page=2",
                     "dsn=" + DSN_URI):
            out = redact({"n": text})["n"]
            self.assertNotIn(CODE_A, out, text)
            self.assertNotIn(CODE_B, out, text)
            self.assertNotIn(PW, out, text)
        out = redact({"n": "code: " + CODE_A
                      + " status code: 200 error code: 4040"
                      + " sort code: name"})["n"]
        self.assertNotIn(CODE_A, out)
        self.assertIn("status code: 200", out)
        self.assertIn("error code: 4040", out)
        self.assertIn("sort code: name", out)

    def test_quoted_jsonish_assignments_scrubbed(self):
        blob = ('{"verification_code": "' + CODE_A + '", '
                '"mnemonic": "' + PHRASE + '", '
                '"database_url": "' + DB_URI + '", '
                '"author": "kunal"}')
        out = redact({"n": blob})["n"]
        self.assertNotIn(CODE_A, out)
        self.assertNotIn("legal", out)
        self.assertNotIn(PW, out)
        self.assertIn("kunal", out)

    def test_stored_details_json_has_no_secret_tokens(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin", action="admin.login",
                result="success",
                details={
                    "passphrase": PASS_PHRASE,
                    "verification_code": CODE_A,
                    "reset_code": CODE_B,
                    "code": CODE_A,
                    "mnemonic": PHRASE,
                    "database_url": DB_URI,
                    "dsn": DSN_URI,
                    "note_basic": "Authorization: Basic "
                                  + BASIC_B64,
                    "note_conn": "connect " + DB_URI + " now",
                    "author": "kunal",
                    "status_code": "200",
                })
            log.close()
            conn = sqlite3.connect(db)
            stored = conn.execute(
                "SELECT details_json FROM audit_events"
            ).fetchone()[0]
            conn.close()
        for token in (PASS_PHRASE, CODE_A, CODE_B, "legal winner",
                      PW, BASIC_B64):
            self.assertNotIn(token, stored)
        self.assertIn("kunal", stored)
        self.assertIn('"status_code": "200"', stored)


class _BlockingJob:
    """Handler that blocks until released; tracks concurrency."""

    def __init__(self, fail_first=False):
        self.started = threading.Event()
        self.release = threading.Event()
        self.lock = threading.Lock()
        self.calls = 0
        self.active = 0
        self.peak = 0
        self.fail_first = fail_first

    def __call__(self, payload):
        with self.lock:
            self.calls += 1
            call = self.calls
            self.active += 1
            self.peak = max(self.peak, self.active)
        self.started.set()
        self.release.wait(15)
        with self.lock:
            self.active -= 1
        if self.fail_first and call == 1:
            raise RuntimeError("first attempt fails after close")
        return {"ok": call}


class M2CloseReopenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "jobs.db")
        self.queues = []

    def tearDown(self):
        for q in self.queues:
            try:
                q.close()
            except Exception:
                pass
        self.tmp.cleanup()

    def open_queue(self, handler, **kw):
        q = PersistentJobQueue(self.db, backoff_base_seconds=0,
                               **kw)
        q.register("slow.job", handler, timeout_seconds=30,
                   max_retries=3)
        self.queues.append(q)
        return q

    def test_direct_process_due_close_reopen_no_duplicate(self):
        handler = _BlockingJob()
        q = self.open_queue(handler)
        job_id = q.enqueue("slow.job", {})
        runner = threading.Thread(target=q.process_due)
        runner.start()
        self.assertTrue(handler.started.wait(5))
        q.close()  # direct attempt not joined; still executing

        q2 = self.open_queue(handler)
        # Adopted, not crash-recovered; claim refused while live.
        self.assertEqual(q2.recovery_report(),
                         {"requeued": 0, "dead_lettered": 0})
        snap = q2.get(job_id)
        self.assertEqual(snap["status"], "running")
        self.assertTrue(snap["in_flight_running"])
        self.assertEqual(q2.in_flight_count(), 1)
        self.assertEqual(q2.process_due(), 0)
        self.assertEqual(handler.calls, 1)

        handler.release.set()
        runner.join(10)
        self.assertFalse(runner.is_alive())
        # Original outcome recorded exactly once; nothing reruns.
        snap = q2.get(job_id, include_payload=True)
        self.assertEqual(snap["status"], "done")
        self.assertEqual(snap["attempts"], 1)
        self.assertEqual(snap["result"], {"ok": 1})
        self.assertFalse(snap["in_flight_running"])
        self.assertEqual(q2.in_flight_count(), 0)
        self.assertEqual(q2.process_due(), 0)
        self.assertEqual(handler.calls, 1)
        self.assertEqual(handler.peak, 1)

    def test_worker_close_reopen_start_no_duplicate(self):
        # Backup-restore shape: stop_worker join expires while the
        # job runs, close proceeds, reopen + start_worker. A short
        # stop timeout simulates the 5s expiry deterministically.
        handler = _BlockingJob()
        q = self.open_queue(handler)
        job_id = q.enqueue("slow.job", {})
        q.start_worker(poll_seconds=0.05)
        self.assertTrue(handler.started.wait(5))
        q.stop_worker(timeout=0.2)
        q.close()

        q2 = self.open_queue(handler)
        q2.start_worker(poll_seconds=0.05)
        time.sleep(0.4)  # several worker polls while blocked
        self.assertEqual(handler.calls, 1)
        self.assertEqual(handler.peak, 1)
        self.assertEqual(q2.get(job_id)["status"], "running")

        handler.release.set()
        deadline = time.time() + 10
        while time.time() < deadline:
            if q2.get(job_id)["status"] == "done":
                break
            time.sleep(0.02)
        snap = q2.get(job_id)
        self.assertEqual(snap["status"], "done")
        self.assertEqual(snap["attempts"], 1)
        self.assertEqual(handler.calls, 1)
        self.assertEqual(handler.peak, 1)
        self.assertEqual(q2.in_flight_count(), 0)

    def test_failure_after_close_recorded_retry_runs_once(self):
        handler = _BlockingJob(fail_first=True)
        q = self.open_queue(handler)
        job_id = q.enqueue("slow.job", {})
        runner = threading.Thread(target=q.process_due)
        runner.start()
        self.assertTrue(handler.started.wait(5))
        q.close()
        q2 = self.open_queue(handler)
        self.assertEqual(q2.process_due(), 0)
        handler.release.set()
        runner.join(10)
        # Failure outcome recorded through the closed queue
        # (same file): queued for retry, not lost, not duplicated.
        snap = q2.get(job_id)
        self.assertEqual(snap["status"], "queued")
        self.assertIn("first attempt fails", snap["last_error"])
        self.assertEqual(q2.process_due(), 1)
        snap = q2.get(job_id)
        self.assertEqual((snap["status"], snap["attempts"]),
                         ("done", 2))
        self.assertEqual(handler.calls, 2)
        self.assertEqual(handler.peak, 1)
        self.assertEqual(q2.in_flight_count(), 0)

    def test_restore_swapped_file_adopted_row_recovers_once(self):
        # Restored tree carries a 'running' row with the same id;
        # the pre-restore attempt must not write its outcome into
        # it, and deferred recovery must make it run exactly once
        # after the original finishes (no wedge, no overlap).
        handler = _BlockingJob()
        q = self.open_queue(handler)
        job_id = q.enqueue("slow.job", {})
        runner = threading.Thread(target=q.process_due)
        runner.start()
        self.assertTrue(handler.started.wait(5))
        q.close()

        # Build the "restored" jobs.db elsewhere, then swap it in.
        restored = os.path.join(self.tmp.name, "restored.db")
        rq = PersistentJobQueue(restored, backoff_base_seconds=0)
        rq.register("slow.job", handler, timeout_seconds=30,
                    max_retries=3)
        restored_id = rq.enqueue("slow.job", {})
        rq.close()
        self.assertEqual(restored_id, job_id)
        conn = sqlite3.connect(restored)
        conn.execute("UPDATE jobs SET status='running', attempts=1")
        conn.commit()
        conn.close()
        for suffix in ("-wal", "-shm"):
            side = self.db + suffix
            if os.path.exists(side):
                os.remove(side)
        os.replace(restored, self.db)

        q2 = self.open_queue(handler)
        self.assertEqual(q2.recovery_report(),
                         {"requeued": 0, "dead_lettered": 0})
        self.assertEqual(q2.process_due(), 0)  # adopted, live
        self.assertEqual(handler.calls, 1)
        handler.release.set()
        runner.join(10)
        # Outcome NOT written into the restored file: still
        # running until deferred recovery on the next pass.
        self.assertEqual(q2.get(job_id)["status"], "running")
        self.assertEqual(q2.process_due(), 1)
        snap = q2.get(job_id)
        self.assertEqual((snap["status"], snap["attempts"]),
                         ("done", 2))
        self.assertEqual(handler.calls, 2)
        self.assertEqual(handler.peak, 1)
        self.assertEqual(q2.in_flight_count(), 0)

    def test_inflight_registry_cleaned_on_handler_exception(self):
        calls = []

        def flaky(payload):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("boom")
            return {"ok": True}

        q = PersistentJobQueue(self.db, backoff_base_seconds=60)
        self.queues.append(q)
        q.register("flaky.job", flaky, max_retries=3)
        job_id = q.enqueue("flaky.job", {})
        self.assertEqual(q.process_due(), 1)
        self.assertEqual(q.in_flight_count(), 0)
        self.assertEqual(q.get(job_id)["status"], "queued")
        self.assertEqual(q.process_due(now=time.time() + 120), 1)
        self.assertEqual(q.get(job_id)["status"], "done")
        self.assertEqual(q.in_flight_count(), 0)

    def test_real_crash_recovery_unchanged_without_inflight(self):
        handler = _BlockingJob()
        handler.release.set()
        q = self.open_queue(handler)
        job_id = q.enqueue("slow.job", {})
        q.close()
        conn = sqlite3.connect(self.db)
        conn.execute(
            "UPDATE jobs SET status='running', attempts=1 "
            "WHERE id=?", (job_id,))
        conn.commit()
        conn.close()
        q2 = self.open_queue(handler)
        self.assertEqual(q2.recovery_report(),
                         {"requeued": 1, "dead_lettered": 0})
        self.assertEqual(q2.process_due(), 1)
        self.assertEqual(q2.get(job_id)["status"], "done")


if __name__ == "__main__":
    unittest.main()
