#!/usr/bin/env python3
"""Task 62: jobs list snapshots + zombie visibility (unit, fake data)."""
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.jobs import PersistentJobQueue  # noqa: E402


class JobsListTask62(unittest.TestCase):
    def setUp(self):
        self.q = PersistentJobQueue(":memory:")
        self.q.register("noop", lambda payload: {"ok": True})

    def tearDown(self):
        self.q.close()

    def test_list_jobs_newest_first_payload_omitted(self):
        ids = [self.q.enqueue("noop", {"secret-ish": i}) for i in range(3)]
        self.q.process_due()
        listed = self.q.list_jobs()
        self.assertEqual([j["id"] for j in listed], list(reversed(ids)))
        for job in listed:
            self.assertNotIn("payload", job)
            self.assertNotIn("result", job)
            self.assertEqual(job["status"], "done")
        # get-by-id: payload redacted by default (audit M4, Task 54);
        # explicit include_payload returns the full snapshot.
        self.assertIsNone(self.q.get(ids[0])["payload"])
        self.assertEqual(
            self.q.get(ids[0], include_payload=True)["payload"],
            {"secret-ish": 0})

    def test_list_jobs_limit_clamped_and_status_filter(self):
        for _ in range(5):
            self.q.enqueue("noop", {})
        self.assertEqual(len(self.q.list_jobs(limit=2)), 2)
        self.assertEqual(len(self.q.list_jobs(limit=10 ** 9)), 5)
        self.assertEqual(len(self.q.list_jobs(status="queued")), 5)
        self.assertEqual(self.q.list_jobs(status="dead"), [])

    def test_zombie_count_tracks_timed_out_thread(self):
        release = threading.Event()

        def slow(payload):
            release.wait(timeout=30)
            return None

        self.q.register("slow", slow, timeout_seconds=0.2, max_retries=0)
        self.q.enqueue("slow", {})
        self.assertEqual(self.q.zombie_count(), 0)
        self.q.process_due()  # attempt times out; thread keeps running
        self.assertEqual(self.q.zombie_count(), 1)
        release.set()
        deadline = time.time() + 30  # Task 163: loaded-CI drain room
        while self.q.zombie_count() and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.q.zombie_count(), 0)


if __name__ == "__main__":
    unittest.main()
