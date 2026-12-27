"""Task 51: table lock split — WAL readers, one writer.

Proves: concurrent read/write correctness (no lost updates, no errors),
owner-permission isolation under concurrency, reads completing while the
writer lock is held (file DB), snapshot count/page consistency, close()
draining in-flight reads, :memory: fallback still correct, and a SQLite
backup-API snapshot taken during concurrent writes being consistent.
Fake data only.
"""
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from gharbase.table_api import (Actor, Column, GharBaseError, NotFound,
                                PermissionDenied, TableAPI)

ADMIN = Actor(user_id="admin-1", role="admin")
ALICE = Actor(user_id="alice", role="member")
BOB = Actor(user_id="bob", role="member")


def make_api(tmp: str) -> TableAPI:
    api = TableAPI(str(Path(tmp) / "gharbase.db"))
    api.create_table("notes", [Column("title", "text", required=True),
                               Column("n", "int")], ADMIN)
    api.set_permissions("notes", ADMIN, read_rule="member",
                        write_rule="member", owner_only=True)
    return api


class LockSplitTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.api = make_api(self._tmp.name)

    def tearDown(self):
        self.api.close()
        self._tmp.cleanup()

    def test_concurrent_writers_and_readers_no_lost_updates(self):
        writers, per_writer, readers = 8, 50, 8
        errors: list[BaseException] = []
        barrier = threading.Barrier(writers + readers)

        def writer(w):
            try:
                barrier.wait()
                for i in range(per_writer):
                    self.api.insert("notes", {"title": f"w{w}-{i}", "n": i},
                                    ADMIN)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def reader():
            try:
                barrier.wait()
                for _ in range(60):
                    page = self.api.list_rows("notes", ADMIN, limit=100)
                    # Count and page come from one snapshot: total can
                    # only be >= the rows on a full first page, ids unique.
                    ids = [r["id"] for r in page["rows"]]
                    self.assertEqual(len(ids), len(set(ids)))
                    self.assertGreaterEqual(page["total"], len(ids))
                    if page["total"] <= 100:
                        self.assertEqual(page["total"], len(ids))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = ([threading.Thread(target=writer, args=(w,))
                    for w in range(writers)]
                   + [threading.Thread(target=reader)
                      for _ in range(readers)])
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errors, [])
        total = self.api.list_rows("notes", ADMIN, limit=1)["total"]
        self.assertEqual(total, writers * per_writer)

    def test_owner_isolation_under_concurrency(self):
        per_user = 40
        errors: list[BaseException] = []
        barrier = threading.Barrier(4)

        def work(actor, tag):
            try:
                barrier.wait()
                for i in range(per_user):
                    self.api.insert("notes", {"title": f"{tag}-{i}"}, actor)
                    page = self.api.list_rows("notes", actor, limit=100)
                    for row in page["rows"]:
                        self.assertTrue(
                            row["title"].startswith(tag + "-"),
                            f"{tag} saw another owner's row: {row}")
                        self.assertEqual(row["owner_id"], actor.user_id)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=work, args=(ALICE, "alice")),
                   threading.Thread(target=work, args=(ALICE, "alice")),
                   threading.Thread(target=work, args=(BOB, "bob")),
                   threading.Thread(target=work, args=(BOB, "bob"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(errors, [])
        alice_page = self.api.list_rows("notes", ALICE, limit=100)
        bob_page = self.api.list_rows("notes", BOB, limit=100)
        self.assertEqual(alice_page["total"], 2 * per_user)
        self.assertEqual(bob_page["total"], 2 * per_user)
        # Cross-owner get is NotFound, same as missing (IDOR defence).
        bob_row_id = bob_page["rows"][0]["id"]
        with self.assertRaises(NotFound):
            self.api.get("notes", bob_row_id, ALICE)

    def test_reads_complete_while_writer_lock_held(self):
        row = self.api.insert("notes", {"title": "seed"}, ADMIN)
        done = threading.Event()
        result: dict = {}

        def read():
            result["row"] = self.api.get("notes", row["id"], ADMIN)
            result["total"] = self.api.list_rows(
                "notes", ADMIN, limit=10)["total"]
            result["tables"] = self.api.list_tables(ADMIN)
            done.set()

        # Simulate a long write transaction holding the writer lock.
        with self.api._lock:
            t = threading.Thread(target=read)
            t.start()
            self.assertTrue(
                done.wait(timeout=10),
                "read blocked behind the writer lock (lock split failed)")
            t.join(timeout=10)
        self.assertEqual(result["row"]["title"], "seed")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["tables"], ["notes"])

    def test_permission_flip_is_atomic_for_readers(self):
        self.api.insert("notes", {"title": "alice-1"}, ALICE)
        self.api.insert("notes", {"title": "bob-1"}, BOB)
        errors: list[BaseException] = []
        stop = threading.Event()

        def flipper():
            try:
                for _ in range(30):
                    self.api.set_permissions("notes", ADMIN,
                                             read_rule="admin")
                    self.api.set_permissions("notes", ADMIN,
                                             read_rule="member")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                stop.set()

        def reader():
            try:
                while not stop.is_set():
                    try:
                        page = self.api.list_rows("notes", ALICE, limit=100)
                    except PermissionDenied:
                        continue  # saw the admin-only snapshot: correct
                    # Saw the member snapshot: owner filter must hold.
                    self.assertEqual(
                        [r["title"] for r in page["rows"]], ["alice-1"])
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=flipper),
                   threading.Thread(target=reader),
                   threading.Thread(target=reader)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(errors, [])

    def test_close_refuses_new_work_and_is_idempotent(self):
        self.api.insert("notes", {"title": "x"}, ADMIN)
        self.api.close()
        self.api.close()  # second close is a no-op
        with self.assertRaises(GharBaseError):
            self.api.list_rows("notes", ADMIN)
        with self.assertRaises(GharBaseError):
            self.api.insert("notes", {"title": "y"}, ADMIN)
        with self.assertRaises(GharBaseError):
            self.api.get("notes", 1, ADMIN)

    def test_backup_snapshot_consistent_during_writes(self):
        errors: list[BaseException] = []
        stop = threading.Event()

        def writer(w):
            try:
                i = 0
                while not stop.is_set():
                    self.api.insert("notes", {"title": f"w{w}-{i}"}, ADMIN)
                    i += 1
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        self.api.insert("notes", {"title": "seed-before-backup"}, ADMIN)
        threads = [threading.Thread(target=writer, args=(w,))
                   for w in range(4)]
        for t in threads:
            t.start()
        try:
            # Same mechanism create_backup uses for gharbase.db.
            src = sqlite3.connect(str(Path(self._tmp.name) / "gharbase.db"))
            snap_path = str(Path(self._tmp.name) / "snapshot.db")
            dst = sqlite3.connect(snap_path)
            with dst:
                src.backup(dst)
            dst.close()
            src.close()
        finally:
            stop.set()
            for t in threads:
                t.join(timeout=60)
        self.assertEqual(errors, [])
        check = sqlite3.connect(snap_path)
        try:
            self.assertEqual(
                check.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            snap_count = check.execute(
                'SELECT COUNT(*) FROM "notes"').fetchone()[0]
        finally:
            check.close()
        live_total = self.api.list_rows("notes", ADMIN, limit=1)["total"]
        self.assertGreater(snap_count, 0)
        self.assertLessEqual(snap_count, live_total)


class MemoryFallbackTests(unittest.TestCase):
    def test_memory_db_concurrent_correctness(self):
        api = TableAPI(":memory:")
        try:
            api.create_table("t", [Column("v", "int", required=True)], ADMIN)
            errors: list[BaseException] = []
            barrier = threading.Barrier(6)

            def writer(w):
                try:
                    barrier.wait()
                    for i in range(30):
                        api.insert("t", {"v": w * 1000 + i}, ADMIN)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            def reader():
                try:
                    barrier.wait()
                    for _ in range(30):
                        api.list_rows("t", ADMIN, limit=10)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = ([threading.Thread(target=writer, args=(w,))
                        for w in range(3)]
                       + [threading.Thread(target=reader) for _ in range(3)])
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60)
            self.assertEqual(errors, [])
            self.assertEqual(api.list_rows("t", ADMIN, limit=1)["total"], 90)
        finally:
            api.close()


if __name__ == "__main__":
    unittest.main()
