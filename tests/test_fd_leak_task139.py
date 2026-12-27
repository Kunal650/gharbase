"""Task 139: fresh-connection fd leak (Wave 17 Task 136 Finding 1).

The HTTP server makes a thread per connection; TableAPI used to retain
one WAL reader connection per thread forever, leaking ~2 fds per fresh
client connection (200 fresh reads: +398 fds) until reads failed with
"unable to open database file". Readers now come from a bounded pool:
checked out for one snapshot, returned afterwards, queued beyond the
cap. These tests prove fd count and reader count stay bounded over
many fresh threads, that excess readers queue instead of opening new
connections, that close() wakes queued readers with a refusal, and
that a nested snapshot reuses the outer reader. Fake data only.
"""
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gharbase.table_api import (MAX_READER_CONNECTIONS, Actor, Column,
                                GharBaseError, TableAPI)

ADMIN = Actor(user_id="admin-1", role="admin")


def fd_count():
    return len(os.listdir("/proc/self/fd"))


class ReaderPoolTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.api = TableAPI(str(Path(self._tmp.name) / "gharbase.db"))
        self.api.create_table(
            "notes", [Column("title", "text", required=True)], ADMIN)
        self.api.insert("notes", {"title": "seed"}, ADMIN)

    def tearDown(self):
        self.api.close()
        self._tmp.cleanup()

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"),
                         "fd counting needs /proc")
    def test_fd_count_stable_over_many_fresh_threads(self):
        # Warm the pool so the baseline already holds its reader.
        self.api.list_rows("notes", ADMIN)
        before = fd_count()
        errors = []

        def read_once():
            try:
                page = self.api.list_rows("notes", ADMIN)
                assert page["total"] == 1
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        # One new thread per read, like one HTTP connection per request.
        for _ in range(300):
            t = threading.Thread(target=read_once)
            t.start()
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        # Pre-fix this was +600 fds / 301 retained readers.
        self.assertLessEqual(fd_count() - before, 4)
        self.assertLessEqual(len(self.api._readers), MAX_READER_CONNECTIONS)

    def test_pool_bounded_and_excess_readers_queue(self):
        total = MAX_READER_CONNECTIONS + 8
        release = threading.Event()
        entered = []
        errors = []

        def hold_snapshot():
            try:
                with self.api._read_snapshot() as conn:
                    conn.execute('SELECT COUNT(*) FROM "notes"').fetchone()
                    entered.append(1)
                    release.wait(timeout=30)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=hold_snapshot)
                   for _ in range(total)]
        for t in threads:
            t.start()
        try:
            # Wait until the pool is full and the rest are queued.
            deadline = time.time() + 30
            while time.time() < deadline:
                with self.api._gate:
                    if (self.api._reader_count == MAX_READER_CONNECTIONS
                            and len(self.api._readers) == MAX_READER_CONNECTIONS
                            and self.api._active_reads == total
                            # Task 163: entered.append can lag the
                            # pool counters; wait for it too instead
                            # of asserting a racy length below.
                            and len(entered) == MAX_READER_CONNECTIONS):
                        break
                time.sleep(0.01)
            with self.api._gate:
                self.assertEqual(self.api._reader_count,
                                 MAX_READER_CONNECTIONS)
                self.assertEqual(len(self.api._readers),
                                 MAX_READER_CONNECTIONS)
                self.assertEqual(self.api._active_reads, total)
            # Only cap-many snapshots are inside; the rest are queued,
            # not holding extra connections.
            self.assertEqual(len(entered), MAX_READER_CONNECTIONS)
        finally:
            release.set()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(entered), total)
        # Every reader came back to the pool.
        with self.api._gate:
            self.assertEqual(len(self.api._reader_idle),
                             MAX_READER_CONNECTIONS)

    def test_close_wakes_queued_readers_with_refusal(self):
        release = threading.Event()
        entered = []
        refused = []
        errors = []

        def hold_snapshot():
            try:
                with self.api._read_snapshot():
                    entered.append(1)
                    release.wait(timeout=30)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def queued_read():
            try:
                self.api.list_rows("notes", ADMIN)
            except GharBaseError as exc:
                refused.append(str(exc))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        holders = [threading.Thread(target=hold_snapshot)
                   for _ in range(MAX_READER_CONNECTIONS)]
        for t in holders:
            t.start()
        # Task 208: _reader_count == cap only proves the slots were
        # reserved -- _checkout_reader connects OUTSIDE the gate, so
        # on loaded CI a holder can still be connecting when close()
        # runs and then correctly refuse with "table API is closed",
        # landing in errors (the Wave 25 clean-clone flake: two such
        # errors, single-test re-runs green). Wait until every
        # holder is provably INSIDE its snapshot (entered) with its
        # reader registered, like the sibling queue test, before
        # queueing waiters or closing. Poll with an asserted
        # outcome; never guess with a fixed sleep.
        deadline = time.time() + 30
        holders_in = False
        while time.time() < deadline:
            with self.api._gate:
                if (self.api._reader_count == MAX_READER_CONNECTIONS
                        and len(self.api._readers)
                        == MAX_READER_CONNECTIONS
                        and self.api._active_reads
                        == MAX_READER_CONNECTIONS
                        and len(entered) == MAX_READER_CONNECTIONS):
                    holders_in = True
                    break
            time.sleep(0.01)
        self.assertTrue(holders_in, "holders never filled the pool")
        waiters = [threading.Thread(target=queued_read) for _ in range(4)]
        for t in waiters:
            t.start()
        deadline = time.time() + 30
        queued = False
        while time.time() < deadline:
            with self.api._gate:
                if self.api._active_reads == MAX_READER_CONNECTIONS + 4:
                    queued = True
                    break
            time.sleep(0.01)
        self.assertTrue(queued, "waiters never queued on the pool")

        closer = threading.Thread(target=self.api.close)
        closer.start()
        # Queued readers refuse promptly; close still waits for holders.
        for t in waiters:
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
        self.assertEqual(refused, ["table API is closed"] * 4)
        self.assertTrue(closer.is_alive())
        release.set()
        for t in holders:
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
        closer.join(timeout=30)
        self.assertFalse(closer.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(self.api._readers), 0)

    def test_nested_snapshot_reuses_outer_reader(self):
        with self.api._read_snapshot() as outer:
            page = self.api.list_rows("notes", ADMIN)
            self.assertEqual(page["total"], 1)
            with self.api._read_snapshot() as inner:
                self.assertIs(inner, outer)
        self.assertEqual(len(self.api._readers), 1)

    def test_concurrent_fresh_threads_all_succeed(self):
        errors = []
        barrier = threading.Barrier(48)

        def read_once():
            try:
                barrier.wait(timeout=30)
                for _ in range(10):
                    page = self.api.list_rows("notes", ADMIN)
                    assert page["total"] == 1
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=read_once) for _ in range(48)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        self.assertLessEqual(len(self.api._readers), MAX_READER_CONNECTIONS)


if __name__ == "__main__":
    unittest.main()
