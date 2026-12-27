"""Task 54 regression tests: audit M4/M9/M10(app side)/L1-L5 closure.

Each test names the Wave 3 Task 24 finding it proves fixed (or, for L1,
documented+warned with the residual oracle stated honestly).
"""

from __future__ import annotations

import io
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor as KeyActor, ApiKeyService
from gharbase.audit_log import AuditLog
from gharbase.auth import AuthConfig, AuthService
from gharbase.backup import create_backup, restore_backup
from gharbase.identity import canonical_owner_id
from gharbase.jobs import JobQueue
from gharbase.rate_limit import RateLimiter
from gharbase.storage import UploadJail, ValidationError as StorageValidation
from gharbase.table_api import (Actor, Column, ConflictError, TableAPI,
                                ValidationError)

ADMIN = Actor(user_id="admin-1", role="admin")
MEMBER1 = Actor(user_id=1, role="member")
MEMBER2 = Actor(user_id="02", role="member")


def mode(path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


class TestM4Jobs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "jobs.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_retry_not_concurrent_with_zombie(self):
        q = JobQueue(self.db, backoff_base_seconds=0)
        calls = []
        release = threading.Event()

        def slow(payload):
            calls.append(time.time())
            release.wait(30)
            return "late"

        q.register("slow.job", slow, timeout_seconds=0.1, max_retries=3)
        job_id = q.enqueue("slow.job", {"secret-ish": "payload"})
        self.assertEqual(q.process_due(), 1)  # attempt 1 times out
        self.assertEqual(q.zombie_count(), 1)
        snap = q.get(job_id)
        self.assertTrue(snap["zombie_running"])
        self.assertIsNone(snap["payload"])  # redacted by default
        # Due again immediately (backoff 0) but zombie alive: no retry.
        self.assertEqual(q.process_due(), 0)
        self.assertEqual(len(calls), 1)
        release.set()
        deadline = time.time() + 30  # Task 163: loaded-CI drain room
        while q.zombie_count() and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(q.zombie_count(), 0)
        self.assertEqual(q.process_due(), 1)  # now the retry may run
        self.assertEqual(len(calls), 2)
        self.assertEqual(q.get(job_id)["status"], "done")
        q.close()

    def test_zombie_cap_stops_new_work(self):
        q = JobQueue(self.db, backoff_base_seconds=0, max_zombie_threads=1)
        release = threading.Event()
        q.register("slow.job", lambda p: release.wait(30),
                   timeout_seconds=0.1, max_retries=0)
        q.register("fast.job", lambda p: "ok", max_retries=0)
        q.enqueue("slow.job", {})
        fast_id = q.enqueue("fast.job", {})
        q.process_due()
        self.assertEqual(q.zombie_count(), 1)
        self.assertEqual(q.process_due(), 0)  # cap: nothing new starts
        self.assertEqual(q.get(fast_id)["status"], "queued")
        release.set()
        deadline = time.time() + 30  # Task 163: loaded-CI drain room
        while q.zombie_count() and time.time() < deadline:
            time.sleep(0.02)
        q.process_due()
        self.assertEqual(q.get(fast_id)["status"], "done")
        q.close()

    def test_done_retention_and_explicit_dead_prune(self):
        q = JobQueue(self.db, max_done_rows=3)
        q.register("ok.job", lambda p: None, max_retries=0)
        q.register("bad.job",
                   lambda p: (_ for _ in ()).throw(RuntimeError("no")),
                   max_retries=0)
        for _ in range(5):
            q.enqueue("ok.job", {})
        dead_id = q.enqueue("bad.job", {})
        q.process_due()
        self.assertEqual(q.counts()["done"], 3)  # bounded, newest kept
        self.assertEqual(q.counts()["dead"], 1)  # never auto-pruned
        self.assertEqual(q.prune_dead(time.time() + 10), 1)
        self.assertEqual(q.counts()["dead"], 0)
        self.assertIsNone(q.get(dead_id))
        q.close()


class TestM9Permissions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_umask = os.umask(0o022)

    def tearDown(self):
        os.umask(self.old_umask)
        self.tmp.cleanup()

    def assert_private_db(self, db_path):
        for suffix in ("", "-wal", "-shm"):
            candidate = str(db_path) + suffix
            if os.path.exists(candidate):
                self.assertEqual(mode(candidate), 0o600,
                                 f"{candidate} must be 0600")

    def test_all_sqlite_dbs_and_sidecars_private(self):
        auth = AuthService(str(self.root / "auth.db"),
                           AuthConfig(scrypt_n=2 ** 12,
                                      allow_test_scrypt_params=True))
        self.assert_private_db(self.root / "auth.db")
        auth.close()

        tables = TableAPI(str(self.root / "tables.db"))
        self.assert_private_db(self.root / "tables.db")
        tables.close()

        audit = AuditLog(str(self.root / "audit.db"))
        audit.append(actor="admin", action="test", result="success")
        self.assert_private_db(self.root / "audit.db")
        audit.close()

        keys = ApiKeyService(str(self.root / "keys.db"))
        self.assert_private_db(self.root / "keys.db")
        keys.close()

        limiter = RateLimiter(str(self.root / "rate.db"))
        self.assert_private_db(self.root / "rate.db")
        limiter.close()

        jobs = JobQueue(str(self.root / "jobs.db"))
        self.assert_private_db(self.root / "jobs.db")
        jobs.close()

        jail = UploadJail(self.root / "jail")
        self.assert_private_db(self.root / "jail" / "metadata.sqlite3")
        jail.close()

    def test_preexisting_loose_db_tightened(self):
        db = self.root / "loose.db"
        db.write_bytes(b"")
        os.chmod(db, 0o644)
        tables = TableAPI(str(db))
        self.assert_private_db(db)
        tables.close()

    def test_restored_tree_private(self):
        data = self.root / "data"
        (data / "files" / "deep").mkdir(parents=True)
        (data / "files" / "deep" / "note.txt").write_text("namaste")
        (data / "config.json").write_text("{}")
        tables = TableAPI(str(data / "gharbase.db"))
        tables.create_table("notes", [Column("title", "text")], ADMIN)
        tables.close()
        archive = self.root / "backup.zip"
        create_backup(data, data / "gharbase.db", archive)
        dest = self.root / "restored"
        restore_backup(archive, dest)
        self.assertEqual(mode(dest), 0o700)
        for path in dest.rglob("*"):
            expected = 0o700 if path.is_dir() else 0o600
            self.assertEqual(mode(path), expected, str(path))


class TestLows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_l1_unique_oracle_warned_not_hidden(self):
        tables = TableAPI()
        tables.create_table(
            "people",
            [Column("phone", "text", unique=True),
             Column("name", "text")], ADMIN)
        tables.set_permissions("people", ADMIN, read_rule="member",
                               write_rule="member", owner_only=True)
        desc = tables.describe_table("people", ADMIN)
        self.assertTrue(any("phone" in w and "oracle" in w
                            for w in desc["warnings"]))
        # Residual, stated honestly: global uniqueness still conflicts
        # across owners — that is the documented trade-off.
        tables.insert("people", {"phone": "9000000001", "name": "A"},
                      MEMBER1)
        with self.assertRaises(ConflictError):
            tables.insert("people", {"phone": "9000000001", "name": "B"},
                          MEMBER2)
        tables.close()

    def test_l2_filter_and_param_caps(self):
        tables = TableAPI()
        tables.create_table("t", [Column("name", "text")], ADMIN)
        with self.assertRaises(ValidationError):
            tables.list_rows("t", ADMIN,
                             filters=[("name", "eq", "x")] * 21)
        with self.assertRaises(ValidationError):
            # 6 filters x 100 in-values = 600 bound params > 500 cap.
            tables.list_rows(
                "t", ADMIN,
                filters=[("name", "in", [str(i) for i in range(100)])] * 6)
        tables.close()

    def test_l3_platform_table_names_reserved(self):
        tables = TableAPI()
        for name in ("users", "sessions", "api_keys", "api_key_rate_events",
                     "files", "extracts", "audit_events", "jobs",
                     "schedules", "rate_events", "setup_tokens",
                     "login_throttle", "audit_meta", "audit_checkpoints"):
            with self.assertRaises(ValidationError, msg=name):
                tables.create_table(name, [Column("x", "text")], ADMIN)
        tables.close()

    def test_l4_csv_formula_rejected_numbers_allowed(self):
        jail = UploadJail(self.root / "jail")
        for bad in (b"name,amount\nx,=2+5\n",
                    b"name,amount\nx,@SUM(A1:A9)\n",
                    b"name,amount\nx,-2+3+cmd|'calc'\n",
                    b"name;amount\nx;=2+5\n",
                    b"name,amount\nx,\t=2+5\n"):
            with self.assertRaises(StorageValidation, msg=bad):
                jail.store("owner-a", "data.csv", bad)
        record = jail.store("owner-a", "ok.csv",
                            b"name,amount\nx,-5\ny,+3.14\n")
        self.assertTrue(record.id)
        jail.close()

    def test_l4_zip_windows_hostile_and_duplicate_names(self):
        jail = UploadJail(self.root / "jail")

        def make_zip(entries):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for name, data in entries:
                    zf.writestr(name, data)
            return buf.getvalue()

        for entries in (
                [("CON.txt", b"x")],
                [("dir/NUL", b"x")],
                [("a.txt ", b"x")],
                [("a.txt.", b"x")],
                [("a.txt:hidden", b"x")],
                [("A.txt", b"x"), ("a.txt", b"y")],
                [("cafe\u0301.txt", b"x"), ("caf\u00e9.txt", b"y")],
                [("data.csv", b"x,=2+5\n")],
        ):
            with self.assertRaises(StorageValidation, msg=str(entries)):
                jail.store("owner-a", "pack.zip", make_zip(entries))
        record = jail.store("owner-a", "ok.zip",
                            make_zip([("dir/notes.txt", b"namaste")]))
        self.assertTrue(record.id)
        jail.close()

    def test_l5_one_canonical_owner_everywhere(self):
        self.assertEqual(canonical_owner_id(1), "1")
        self.assertEqual(canonical_owner_id("01"), "1")
        self.assertEqual(Actor(user_id=1, role="member").user_id, "1")
        self.assertEqual(Actor(user_id="01", role="member").user_id, "1")
        self.assertEqual(KeyActor(1).user_id, "1")
        self.assertEqual(KeyActor("01").user_id, "1")
        for bad in (True, 0, -1, "", "  ", "a b", "__anonymous__", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                canonical_owner_id(bad)
        # Same user across tables + storage: int in, "01" reads it back.
        tables = TableAPI()
        tables.create_table("notes", [Column("title", "text")], ADMIN)
        tables.set_permissions("notes", ADMIN, read_rule="member",
                               write_rule="member", owner_only=True)
        row = tables.insert("notes", {"title": "mera note"}, MEMBER1)
        self.assertEqual(
            tables.get("notes", row["id"],
                       Actor(user_id="01", role="member"))["title"],
            "mera note")
        tables.close()

        jail = UploadJail(self.root / "jail")
        record = jail.store(1, "notes.txt", b"namaste")
        self.assertEqual(record.owner_id, "1")
        self.assertEqual(jail.get("01", record.id).owner_id, "1")
        jail.close()


if __name__ == "__main__":
    unittest.main()
