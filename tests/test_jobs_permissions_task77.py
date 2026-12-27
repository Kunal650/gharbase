"""Task 77 regression tests: Audit2 M5 + M6 + M7.

M5 write-without-read combo contained; M6 zombie survives close/reopen
in-process; M7 poisoned schedule rows isolated/disabled, zero-interval
refused.
"""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.jobs import PersistentJobQueue
from gharbase.scheduler import PersistentScheduler
from gharbase.table_api import Actor, NotFound, PermissionDenied, TableAPI

ADMIN = Actor(user_id="admin-1", role="admin")
ALICE = Actor(user_id="alice", role="member")
BOB = Actor(user_id="bob", role="member")
ANON = Actor()


class TestM5WriteWithoutRead(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table(
            "dropbox", [{"name": "note", "type": "text", "required": True}],
            ADMIN)
        # The dangerous combo from the audit.
        self.api.set_permissions("dropbox", ADMIN, read_rule="admin",
                                 write_rule="member", owner_only=False)
        self.alice_row = self.api.insert(
            "dropbox", {"note": "alice secret"}, ADMIN)
        # Re-own the seed row to alice via a second insert as alice.
        self.own = self.api.insert("dropbox", {"note": "alice own"}, ALICE)

    def tearDown(self):
        self.api.close()

    def test_insert_returns_minimal_receipt_not_contents(self):
        self.assertEqual(set(self.own), {"id", "owner_id"})
        self.assertNotIn("alice own", str(self.own))

    def test_cross_owner_update_and_delete_refused(self):
        victim = self.api.insert("dropbox", {"note": "bob secret"}, BOB)
        with self.assertRaises(NotFound):
            self.api.update("dropbox", victim["id"],
                            {"note": "pwned"}, ALICE)
        with self.assertRaises(NotFound):
            self.api.delete("dropbox", victim["id"], ALICE)
        # Victim row untouched (admin can read it back).
        row = self.api.get("dropbox", victim["id"], ADMIN)
        self.assertEqual(row["note"], "bob secret")

    def test_own_update_allowed_but_minimal_receipt(self):
        out = self.api.update("dropbox", self.own["id"],
                              {"note": "edited"}, ALICE)
        self.assertEqual(set(out), {"id", "owner_id"})
        self.assertEqual(
            self.api.get("dropbox", self.own["id"], ADMIN)["note"],
            "edited")
        self.assertTrue(self.api.delete("dropbox", self.own["id"], ALICE))

    def test_read_still_denied_and_warning_surfaced(self):
        with self.assertRaises(PermissionDenied):
            self.api.get("dropbox", self.own["id"], ALICE)
        with self.assertRaises(PermissionDenied):
            self.api.list_rows("dropbox", ALICE)
        warnings = self.api.describe_table("dropbox", ADMIN)["warnings"]
        self.assertTrue(any("drop-box" in w for w in warnings), warnings)

    def test_shared_readable_table_still_shared(self):
        # read=member + write=member + owner_only=False is the
        # intentional shared table: cross-owner edit still works and
        # returns contents the actor may read.
        self.api.create_table(
            "shared", [{"name": "note", "type": "text", "required": True}],
            ADMIN)
        self.api.set_permissions("shared", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=False)
        row = self.api.insert("shared", {"note": "bob"}, BOB)
        out = self.api.update("shared", row["id"], {"note": "alice edit"},
                              ALICE)
        self.assertEqual(out["note"], "alice edit")

    def test_anonymous_dropbox_insert_minimal(self):
        self.api.create_table(
            "contact", [{"name": "note", "type": "text", "required": True}],
            ADMIN)
        self.api.set_permissions("contact", ADMIN, read_rule="admin",
                                 write_rule="public", owner_only=False)
        out = self.api.insert("contact", {"note": "hello"}, ANON)
        self.assertEqual(set(out), {"id", "owner_id"})


class TestM6ZombieReopen(unittest.TestCase):
    def test_retry_not_concurrent_with_zombie_across_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "jobs.db")
            lock = threading.Lock()
            state = {"active": 0, "peak": 0, "calls": 0}
            release = threading.Event()

            def slow(payload):
                with lock:
                    state["active"] += 1
                    state["calls"] += 1
                    state["peak"] = max(state["peak"], state["active"])
                release.wait(10)
                with lock:
                    state["active"] -= 1
                return "late"

            q = PersistentJobQueue(db, backoff_base_seconds=0)
            q.register("slow.job", slow, timeout_seconds=0.1,
                       max_retries=3)
            job_id = q.enqueue("slow.job", {})
            q.process_due()  # times out -> zombie, retry queued
            self.assertEqual(q.zombie_count(), 1)
            q.close()  # releases flock while zombie still runs

            q2 = PersistentJobQueue(db, backoff_base_seconds=0)
            try:
                q2.register("slow.job", slow, timeout_seconds=0.1,
                            max_retries=3)
                # Adopted zombie: visible, and retry must not run.
                self.assertEqual(q2.zombie_count(), 1)
                self.assertTrue(q2.get(job_id)["zombie_running"])
                self.assertEqual(q2.process_due(), 0)
                self.assertEqual(state["calls"], 1)
                self.assertEqual(state["peak"], 1)
                # Once the zombie exits, the retry may run.
                release.set()
                deadline = time.time() + 30  # Task 163: loaded-CI drain room
                while q2.zombie_count() and time.time() < deadline:
                    time.sleep(0.02)
                self.assertEqual(q2.zombie_count(), 0)
                self.assertEqual(q2.process_due(), 1)
                self.assertEqual(state["peak"], 1)  # never concurrent
            finally:
                release.set()
                q2.close()


class TestM7PoisonedSchedules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "jobs.db")
        self.q = PersistentJobQueue(self.db)
        self.q.register("good.job", lambda p: "ok")
        self.sched = PersistentScheduler(self.q)
        self.now = datetime(2026, 12, 27, 12, 0)

    def tearDown(self):
        self.q.close()
        self.tmp.cleanup()

    def _poison(self, name, *, interval=None, daily=None,
                payload="{}", next_run=None, job="good.job"):
        conn = sqlite3.connect(self.db)
        conn.execute(
            "INSERT INTO schedules (name, job_name, payload_json, "
            "interval_seconds, daily_at, enabled, next_run, last_fired, "
            "created_at) VALUES (?, ?, ?, ?, ?, 1, ?, NULL, 0)",
            (name, job, payload, interval, daily,
             next_run if next_run is not None
             else (self.now - timedelta(hours=1)).isoformat()))
        conn.commit()
        conn.close()

    def _enabled(self, name):
        return {s["name"]: s for s in self.sched.list_schedules()}[name]

    def test_poisoned_daily_does_not_block_good_schedule(self):
        # Name order: poison sorts BEFORE the good schedule.
        self._poison("aaa-poison", daily="99:99")
        self.sched.add_interval("zzz-good", "good.job", 3600,
                                start_at=self.now - timedelta(hours=2))
        fired = self.sched.tick(self.now)  # must not raise
        self.assertEqual(len(fired), 1)
        self.assertFalse(self._enabled("aaa-poison")["enabled"])
        self.assertTrue(self._enabled("aaa-poison")["invalid"])
        # Second tick: still fine, poison stays disabled.
        self.assertEqual(self.sched.tick(self.now), [])

    def test_zero_interval_never_fires(self):
        self._poison("zero", interval=0)
        self.assertEqual(self.sched.tick(self.now), [])
        self.assertEqual(self.sched.tick(self.now), [])
        self.assertFalse(self._enabled("zero")["enabled"])
        self.assertEqual(self.q.counts()["queued"], 0)

    def test_bad_payload_and_next_run_isolated(self):
        self._poison("bad-payload", interval=3600, payload="{not json")
        self._poison("bad-next", interval=3600, next_run="not-a-date")
        self._poison("both-set", interval=3600, daily="02:30")
        self.sched.add_interval("good", "good.job", 3600,
                                start_at=self.now - timedelta(hours=2))
        fired = self.sched.tick(self.now)
        self.assertEqual(len(fired), 1)
        for name in ("bad-payload", "bad-next", "both-set"):
            self.assertFalse(self._enabled(name)["enabled"], name)
        # Listing survives poisoned payloads.
        names = [s["name"] for s in self.sched.list_schedules()]
        self.assertIn("bad-payload", names)


if __name__ == "__main__":
    unittest.main()
