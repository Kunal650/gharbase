"""Task 29 tests: SQLite-persistent jobs/cron. Stdlib unittest only.

Run from the task29-jobs-persistence directory:
    python3 -m unittest discover -s tests -v

"Restart" = close the queue and open a new one on the same database
file (plus one real subprocess-kill crash test).
"""

import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta

TASK_DIR = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, TASK_DIR)

from gharbase.jobs import JobError, PersistentJobQueue
from gharbase.scheduler import PersistentScheduler, SchedulerError


class FakeClock:
    def __init__(self, start=1_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class PersistenceTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self._tmp.name, "jobs.db")
        self.clock = FakeClock()
        self._open = []

    def tearDown(self):
        for q in self._open:
            q.close()
        self._tmp.cleanup()

    def open_queue(self, **kwargs):
        kwargs.setdefault("clock", self.clock)
        kwargs.setdefault("backoff_base_seconds", 10)
        kwargs.setdefault("backoff_cap_seconds", 100)
        q = PersistentJobQueue(self.db, **kwargs)
        self._open.append(q)
        return q

    def restart(self, q, **kwargs):
        """Close and reopen on the same file = process restart.
        Registrations do not survive (admin re-registers in code)."""
        q.close()
        self._open.remove(q)
        return self.open_queue(**kwargs)


class TestQueuePersistence(PersistenceTestCase):
    def test_enqueue_restart_executes(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: {"saved": payload["reason"]})
        job_id = q.enqueue("backup.run", {"reason": "nightly"})
        self.assertEqual(q.counts()["queued"], 1)

        q = self.restart(q)
        self.assertEqual(q.recovery_report(),
                         {"requeued": 0, "dead_lettered": 0})
        ran = []
        q.register("backup.run",
                   lambda payload: ran.append(payload) or {"saved": "nightly"})
        self.assertEqual(q.process_due(), 1)
        self.assertEqual(ran, [{"reason": "nightly"}])
        job = q.get(job_id, include_payload=True)  # M4 explicit
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["attempts"], 1)
        self.assertEqual(job["result"], {"saved": "nightly"})
        # Done state and id sequence survive another restart.
        q = self.restart(q)
        q.register("backup.run", lambda payload: None)
        self.assertEqual(q.get(job_id)["status"], "done")
        self.assertEqual(q.enqueue("backup.run", {}), job_id + 1)

    def test_retry_backoff_persisted_across_restart(self):
        q = self.open_queue()
        calls = []

        def flaky(payload):
            calls.append(1)
            if len(calls) < 2:
                raise RuntimeError("temporary failure")
            return "ok"

        q.register("report.build", flaky, max_retries=3)
        job_id = q.enqueue("report.build", {})
        self.assertEqual(q.process_due(), 1)   # attempt 1 fails
        job = q.get(job_id)
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["run_at"], self.clock.now + 10)  # backoff
        self.assertIn("RuntimeError", job["last_error"])

        q = self.restart(q)                    # restart during backoff
        q.register("report.build", flaky, max_retries=3)
        job = q.get(job_id)
        self.assertEqual(job["attempts"], 1)   # attempt not forgotten
        self.assertEqual(job["run_at"], self.clock.now + 10)
        self.assertEqual(q.process_due(), 0)   # backoff not elapsed
        self.clock.advance(10)
        self.assertEqual(q.process_due(), 1)   # attempt 2 succeeds
        job = q.get(job_id)
        self.assertEqual((job["status"], job["attempts"]), ("done", 2))
        self.assertIsNone(job["last_error"])

    def test_dead_letter_survives_restart_and_never_reruns(self):
        q = self.open_queue()

        def always_fails(payload):
            raise ValueError("permanent problem")

        q.register("report.build", always_fails, max_retries=1)
        job_id = q.enqueue("report.build", {"x": 1})
        q.process_due()
        self.clock.advance(10)
        q.process_due()                        # attempt 2 -> dead
        self.assertEqual(q.get(job_id)["status"], "dead")

        q = self.restart(q)
        ran = []
        q.register("report.build", lambda payload: ran.append(1))
        dead = q.dead_letter()
        self.assertEqual(len(dead), 1)
        self.assertEqual(dead[0]["id"], job_id)
        self.assertIsNone(dead[0]["payload"])  # M4 redacted by default
        self.assertEqual(
            q.dead_letter(include_payload=True)[0]["payload"], {"x": 1})
        self.assertIn("ValueError: permanent problem", dead[0]["last_error"])
        self.clock.advance(100_000)
        self.assertEqual(q.process_due(), 0)   # dead never reruns
        self.assertEqual(ran, [])

    def test_unregistered_after_restart_kept_queued_until_registered(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        job_id = q.enqueue("backup.run", {})
        q = self.restart(q)
        # Admin forgot to re-register: job is kept, visible, not run,
        # not dropped, and does not block other registered jobs.
        q.register("other.job", lambda payload: "ok")
        other_id = q.enqueue("other.job", {})
        self.assertEqual(q.process_due(), 1)
        self.assertEqual(q.get(other_id)["status"], "done")
        self.assertEqual(q.get(job_id)["status"], "queued")
        q.register("backup.run", lambda payload: "ok")
        self.assertEqual(q.process_due(), 1)
        self.assertEqual(q.get(job_id)["status"], "done")

    def test_unregistered_and_shell_like_names_rejected(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        for bad in ["rm -rf /", "os.system", "backup.run; rm -rf /",
                    "unknown.job"]:
            with self.assertRaises(JobError, msg=bad):
                q.enqueue(bad, {})
        with self.assertRaises(JobError):
            q.enqueue("backup.run", payload="not-a-dict")
        self.assertEqual(q.counts(),
                         {"queued": 0, "running": 0, "done": 0, "dead": 0})

    def test_timeout_counts_as_failure_and_persists(self):
        q = self.open_queue()

        def slow(payload):
            time.sleep(0.6)
            return "late"

        q.register("slow.job", slow, timeout_seconds=0.1, max_retries=0)
        job_id = q.enqueue("slow.job", {})
        q.process_due()
        q = self.restart(q)
        job = q.get(job_id)
        self.assertEqual(job["status"], "dead")
        self.assertIn("JobTimeoutError", job["last_error"])

    def test_queue_cap_and_prune_done_persist(self):
        q = self.open_queue(max_queue=2)
        q.register("a.job", lambda payload: None, max_retries=0)
        q.register("b.job", lambda payload: (_ for _ in ()).throw(
            RuntimeError("no")), max_retries=0)
        q.enqueue("a.job", {})
        q.enqueue("a.job", {})
        with self.assertRaises(JobError):
            q.enqueue("a.job", {})
        q = self.restart(q, max_queue=2)       # cap sees persisted rows
        q.register("a.job", lambda payload: None, max_retries=0)
        q.register("b.job", lambda payload: (_ for _ in ()).throw(
            RuntimeError("no")), max_retries=0)
        with self.assertRaises(JobError):
            q.enqueue("a.job", {})
        self.assertEqual(q.process_due(), 2)   # both done
        dead_id = q.enqueue("b.job", {})
        q.process_due()                        # -> dead
        self.assertEqual(q.prune_done(self.clock.now + 1), 2)
        self.assertEqual(q.counts()["done"], 0)
        self.assertEqual([d["id"] for d in q.dead_letter()], [dead_id])

    def test_second_live_owner_rejected_reopen_after_close_ok(self):
        q = self.open_queue()
        with self.assertRaises(JobError):
            PersistentJobQueue(self.db, clock=self.clock)
        q = self.restart(q)                    # close released the lock
        self.assertEqual(q.counts()["queued"], 0)


class TestCrashRecovery(PersistenceTestCase):
    def _force_running(self, job_id, attempts):
        """Simulate a crash after claim: row left 'running' with the
        attempt already counted (exactly what process_due commits
        before running the function)."""
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE jobs SET status='running', attempts=? "
                     "WHERE id=?", (attempts, job_id))
        conn.commit()
        conn.close()

    def test_running_job_at_crash_requeued_attempt_counted(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None, max_retries=3)
        job_id = q.enqueue("backup.run", {"n": 1})
        q.close()
        self._open.remove(q)
        self._force_running(job_id, attempts=1)

        q = self.open_queue()
        self.assertEqual(q.recovery_report(),
                         {"requeued": 1, "dead_lettered": 0})
        job = q.get(job_id)
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["attempts"], 1)   # crashed attempt counted
        self.assertIn("CrashRecovery", job["last_error"])
        ran = []
        q.register("backup.run", lambda payload: ran.append(payload),
                   max_retries=3)
        self.assertEqual(q.process_due(), 1)   # due immediately
        self.assertEqual(ran, [{"n": 1}])
        job = q.get(job_id)
        self.assertEqual((job["status"], job["attempts"]), ("done", 2))

    def test_crash_on_final_attempt_dead_letters(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None, max_retries=1)
        job_id = q.enqueue("backup.run", {})
        q.close()
        self._open.remove(q)
        self._force_running(job_id, attempts=2)  # 1 try + 1 retry used

        q = self.open_queue()
        self.assertEqual(q.recovery_report(),
                         {"requeued": 0, "dead_lettered": 1})
        self.assertEqual(q.get(job_id)["status"], "dead")
        ran = []
        q.register("backup.run", lambda payload: ran.append(1),
                   max_retries=1)
        self.clock.advance(100_000)
        self.assertEqual(q.process_due(), 0)
        self.assertEqual(ran, [])

    def test_real_process_kill_mid_job_recovers(self):
        marker = os.path.join(self._tmp.name, "started")
        child_code = (
            "import os, sys, time\n"
            f"sys.path.insert(0, {os.path.abspath(TASK_DIR)!r})\n"
            "from gharbase.jobs import PersistentJobQueue\n"
            f"q = PersistentJobQueue({self.db!r})\n"
            "def slow(payload):\n"
            f"    open({marker!r}, 'w').write('started')\n"
            "    time.sleep(60)\n"
            "q.register('slow.job', slow, timeout_seconds=120, "
            "max_retries=3)\n"
            "q.enqueue('slow.job', {'n': 7})\n"
            "q.process_due()\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", child_code])
        try:
            deadline = time.time() + 15
            while not os.path.exists(marker):
                if proc.poll() is not None:
                    self.fail(f"child exited early rc={proc.returncode}")
                if time.time() > deadline:
                    self.fail("child job did not start in 15s")
                time.sleep(0.05)
            proc.kill()                        # hard crash mid-job
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)

        q = self.open_queue()                  # real clock: due at once
        self.assertEqual(q.recovery_report(),
                         {"requeued": 1, "dead_lettered": 0})
        job = q.get(1)
        self.assertEqual((job["status"], job["attempts"]), ("queued", 1))
        ran = []
        q.register("slow.job", lambda payload: ran.append(payload),
                   max_retries=3)
        self.assertEqual(q.process_due(now=time.time() + 1), 1)
        self.assertEqual(ran, [{"n": 7}])
        job = q.get(1)
        self.assertEqual((job["status"], job["attempts"]), ("done", 2))


class TestSchedulerPersistence(PersistenceTestCase):
    def test_scheduler_persistence_with_fake_clock(self):
        t0 = datetime(2026, 12, 27, 2, 0, 0)
        self.clock.now = t0.timestamp()
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        sched.add_interval("hourly-backup", "backup.run", 3600,
                           {"kind": "interval"}, start_at=t0)
        self.assertEqual(sched.tick(t0 + timedelta(minutes=30)), [])

        q = self.restart(q)                    # restart before due
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        # Startup re-declaration keeps persisted state, no duplicate.
        self.assertFalse(sched.ensure_interval(
            "hourly-backup", "backup.run", 3600, {"kind": "interval"},
            start_at=t0 + timedelta(days=30)))
        rows = sched.list_schedules()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["next_run"],
                         (t0 + timedelta(hours=1)).isoformat())
        self.assertIsNone(rows[0]["last_fired"])

        self.clock.now = (t0 + timedelta(hours=1)).timestamp()
        fired = sched.tick(t0 + timedelta(hours=1))
        self.assertEqual(len(fired), 1)
        self.assertEqual(q.process_due(), 1)
        self.assertEqual(q.get(fired[0], include_payload=True)["payload"],
                         {"kind": "interval"})
        rows = sched.list_schedules()
        self.assertEqual(rows[0]["last_fired"],
                         (t0 + timedelta(hours=1)).isoformat())
        self.assertEqual(rows[0]["next_run"],
                         (t0 + timedelta(hours=2)).isoformat())

    def test_missed_interval_runs_fire_once_no_burst_after_restart(self):
        t0 = datetime(2026, 12, 27, 2, 0, 0)
        self.clock.now = t0.timestamp()
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        sched.add_interval("hourly-backup", "backup.run", 3600,
                           start_at=t0)
        q = self.restart(q)                    # laptop off for 3 days
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        back = t0 + timedelta(days=3)
        self.clock.now = back.timestamp()
        fired = sched.tick(back)
        self.assertEqual(len(fired), 1)        # once, not 72 times
        self.assertEqual(sched.tick(back + timedelta(minutes=1)), [])
        rows = sched.list_schedules()
        self.assertEqual(rows[0]["next_run"],
                         (back + timedelta(hours=1)).isoformat())

    def test_daily_schedule_persisted_missed_day_fires_once(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        sched.add_daily("raat-backup", "backup.run", "02:30")
        # First tick arms only (Task 14 semantics), arming persists.
        self.assertEqual(sched.tick(datetime(2026, 12, 27, 1, 0)), [])
        q = self.restart(q)
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        self.assertEqual(sched.list_schedules()[0]["next_run"],
                         datetime(2026, 12, 27, 2, 30).isoformat())
        self.assertEqual(sched.tick(datetime(2026, 12, 27, 2, 29)), [])
        # Off for days: one fire on return, next is tomorrow 02:30.
        fired = sched.tick(datetime(2026, 12, 30, 9, 0))
        self.assertEqual(len(fired), 1)
        self.assertEqual(sched.tick(datetime(2026, 12, 30, 10, 0)), [])
        self.assertEqual(sched.list_schedules()[0]["next_run"],
                         datetime(2026, 12, 31, 2, 30).isoformat())

    def test_due_schedule_unregistered_job_stays_due_then_fires(self):
        t0 = datetime(2026, 12, 27, 2, 0, 0)
        self.clock.now = t0.timestamp()
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        PersistentScheduler(q).add_interval(
            "hourly-backup", "backup.run", 3600, start_at=t0)
        q = self.restart(q)
        sched = PersistentScheduler(q)         # job NOT re-registered
        due = t0 + timedelta(hours=5)
        self.assertEqual(sched.tick(due), [])  # delayed, not dropped
        self.assertEqual(sched.list_schedules()[0]["next_run"],
                         (t0 + timedelta(hours=1)).isoformat())
        q.register("backup.run", lambda payload: None)
        self.clock.now = due.timestamp()
        fired = sched.tick(due)
        self.assertEqual(len(fired), 1)        # fires once when able
        self.assertEqual(sched.tick(due), [])

    def test_disabled_and_removed_schedules_persist(self):
        t0 = datetime(2026, 12, 27, 2, 0, 0)
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        sched.add_interval("a-sched", "backup.run", 3600, start_at=t0)
        sched.add_interval("b-sched", "backup.run", 3600, start_at=t0)
        sched.set_enabled("a-sched", False)
        sched.remove_schedule("b-sched")
        q = self.restart(q)
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        rows = sched.list_schedules()
        self.assertEqual([r["name"] for r in rows], ["a-sched"])
        self.assertFalse(rows[0]["enabled"])
        self.assertEqual(sched.tick(t0 + timedelta(days=1)), [])

    def test_scheduler_validation_and_ensure_conflict(self):
        q = self.open_queue()
        q.register("backup.run", lambda payload: None)
        sched = PersistentScheduler(q)
        with self.assertRaises(SchedulerError):
            sched.add_interval("x", "shell.command", 60)
        with self.assertRaises(SchedulerError):
            sched.add_daily("y", "backup.run", "25:99")
        with self.assertRaises(SchedulerError):
            sched.add_interval("z", "backup.run", 1)  # below minimum
        sched.add_interval("hourly", "backup.run", 3600)
        with self.assertRaises(SchedulerError):
            sched.add_interval("hourly", "backup.run", 3600)
        with self.assertRaises(SchedulerError):
            sched.ensure_interval("hourly", "backup.run", 7200)
        self.assertFalse(sched.ensure_interval("hourly", "backup.run", 3600))


if __name__ == "__main__":
    unittest.main()
