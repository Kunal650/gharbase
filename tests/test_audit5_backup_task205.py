"""Audit5 platform Mediums M1/M7/M8 regression tests (Task 205 slice A).

M1: ``./config.json`` / ``./email.db`` / ``./outbox/...`` style
restore_paths must not bypass runtime/preserved checks.
M7: manifest database.restore_path must match the database file
entry's restore_path, and that entry must be kind=database.
M8: create_backup only archives regular files (FIFO must not hang),
a file changed mid-backup fails loudly instead of writing a silently
invalid archive, and --out must not overwrite the live DB/config or
land in the data payload area.

Fake data only, offline.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import backup as backup_mod
from gharbase.app import ApiError, GharBaseApp
from gharbase.backup import (BackupError, TamperedBackupError,
                             UnsafePathError, create_backup,
                             is_runtime_restore_path, restore_backup,
                             verify_backup)


@contextmanager
def no_hang(seconds=15):
    """Fail (not hang the suite) if the code under test blocks."""
    def _raise(signum, frame):
        raise TimeoutError("backup hung (FIFO open?)")
    old = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def make_data(root: Path) -> Path:
    data = root / "data"
    (data / "storage").mkdir(parents=True)
    (data / "outbox").mkdir()
    conn = sqlite3.connect(str(data / "gharbase.db"))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'demo@example.in')")
    conn.commit()
    conn.close()
    (data / "config.json").write_text('{"secret": "demo-secret"}')
    (data / "email.db").write_bytes(b"otp-hashes")
    (data / "webhooks.db").write_bytes(b"webhook-salts")
    (data / "outbox" / "live.eml").write_text("code 123456")
    (data / "storage" / "note.txt").write_text("namaste")
    return data


class Audit5BackupTask205Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t205-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = make_data(self.root)
        self.db = self.data / "gharbase.db"

    def _fresh(self) -> Path:
        fresh = self.root / "fresh.zip"
        create_backup(self.data, self.db, fresh)
        return fresh

    def _crafted(self, mutate, extra_payload=None) -> Path:
        """Rebuild a valid backup with a mutated manifest/payload."""
        fresh = self._fresh()
        with zipfile.ZipFile(fresh) as zf:
            manifest = json.loads(zf.read("manifest.json"))
            payload = {n: zf.read(n) for n in zf.namelist()
                       if n != "manifest.json"}
        mutate(manifest)
        if extra_payload:
            payload.update(extra_payload)
        manifest["file_count"] = len(manifest["files"])
        manifest["total_bytes"] = sum(e["size"] for e in manifest["files"])
        crafted = self.root / "crafted.zip"
        with zipfile.ZipFile(crafted, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            for name, blob in payload.items():
                zf.writestr(name, blob)
        return crafted

    def _add_entry(self, arcname, restore_path, blob=b"evil"):
        def mutate(manifest):
            manifest["files"].append({
                "path": arcname, "restore_path": restore_path,
                "kind": "file", "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest()})
        return self._crafted(mutate, {arcname: blob})

    # -- M1 ---------------------------------------------------------------

    def test_m1_is_runtime_restore_path_canonicalises_dot_prefix(self):
        for path in ("./email.db", "./webhooks.db", "./rate.db",
                     "./outbox/evil.eml", "outbox//evil.eml",
                     "./outbox/./evil.eml", "a/./b.lock",
                     "./jobs.db.lock", "./gharbase.db-wal",
                     # Audit20 L2: nested runtime names too.
                     "./sub/email.db", "sub/outbox/x.eml"):
            self.assertTrue(is_runtime_restore_path(path), path)
        for path in ("./gharbase.db", "./storage/note.txt",
                     "config.json"):
            self.assertFalse(is_runtime_restore_path(path), path)

    def test_m1_dot_prefixed_restore_paths_refused(self):
        for restore_path in ("./config.json", "./email.db",
                             "./webhooks.db", "./outbox/evil.eml",
                             "./backups/evil.zip", "./rate.db",
                             "storage//note2.txt", "storage/./note2.txt",
                             "./storage/note2.txt", "storage/note2.txt/"):
            with self.subTest(restore_path=restore_path):
                crafted = self._add_entry("data/evil.bin", restore_path)
                with self.assertRaises(UnsafePathError):
                    verify_backup(crafted)
                dest = self.root / "restored"
                with self.assertRaises(UnsafePathError):
                    restore_backup(crafted, dest)
                self.assertFalse(dest.exists())

    def test_m1_dot_prefixed_arcname_and_directory_refused(self):
        crafted = self._add_entry("./data/evil.bin", "evil.bin")
        with self.assertRaises(UnsafePathError):
            verify_backup(crafted)

        def mutate(manifest):
            manifest["directories"] = list(
                manifest.get("directories", [])) + ["./backups"]
        with self.assertRaises(UnsafePathError):
            verify_backup(self._crafted(mutate))

    def test_m1_app_check_restorable_canonicalises(self):
        app = GharBaseApp.__new__(GharBaseApp)  # uses no instance state

        def manifest_for(rel):
            return {"database": {"restore_path": "gharbase.db",
                                 "row_counts": {"users": 1}},
                    "files": [{"restore_path": rel}]}

        for rel in ("./config.json", "./backups/evil.zip",
                    "backups//evil.zip", "../config.json",
                    "config.json"):
            with self.subTest(rel=rel):
                with self.assertRaises(ApiError):
                    app._check_restorable(manifest_for(rel))
        # Runtime state is ignored by restore, dot prefix or not.
        for rel in ("./email.db", "./outbox/evil.eml", "gharbase.db",
                    "storage/note.txt"):
            with self.subTest(rel=rel):
                app._check_restorable(manifest_for(rel))  # no raise

    # -- M7 ---------------------------------------------------------------

    def test_m7_database_restore_path_mismatch_refused(self):
        def mutate(manifest):
            manifest["database"]["restore_path"] = "other.db"
        crafted = self._crafted(mutate)
        with self.assertRaises(TamperedBackupError):
            verify_backup(crafted)
        with self.assertRaises(TamperedBackupError):
            restore_backup(crafted, self.root / "restored")
        self.assertFalse((self.root / "restored").exists())

    def test_m7_entry_restore_path_mismatch_refused(self):
        def mutate(manifest):
            for entry in manifest["files"]:
                if entry["kind"] == "database":
                    entry["restore_path"] = "other.db"
        with self.assertRaises(TamperedBackupError):
            verify_backup(self._crafted(mutate))

    def test_m7_database_entry_kind_must_be_database(self):
        def mutate(manifest):
            for entry in manifest["files"]:
                if entry["kind"] == "database":
                    entry["kind"] = "file"
        with self.assertRaises(TamperedBackupError):
            verify_backup(self._crafted(mutate))

    def test_m7_database_kind_without_database_block_refused(self):
        def mutate(manifest):
            manifest["database"] = None
        with self.assertRaises(TamperedBackupError):
            verify_backup(self._crafted(mutate))

    def test_m7_valid_backup_still_verifies_and_restores(self):
        fresh = self._fresh()
        manifest = verify_backup(fresh)
        self.assertEqual(manifest["database"]["restore_path"],
                         "gharbase.db")
        report = restore_backup(fresh, self.root / "restored")
        self.assertTrue((self.root / "restored" / "gharbase.db").is_file())
        self.assertEqual(report["row_counts"], {"users": 1})

    # -- M8: non-regular files ---------------------------------------------

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_m8_fifo_skipped_recorded_and_does_not_hang(self):
        os.mkfifo(self.data / "storage" / "pipe")
        out = self.root / "backup.zip"
        with no_hang():
            manifest = create_backup(self.data, self.db, out)
        self.assertEqual(manifest["skipped_non_regular"],
                         ["storage/pipe"])
        listed = {e["restore_path"] for e in manifest["files"]}
        self.assertNotIn("storage/pipe", listed)
        verify_backup(out)
        with no_hang():
            restore_backup(out, self.root / "restored")
        self.assertFalse((self.root / "restored" / "storage"
                          / "pipe").exists())
        self.assertEqual(
            (self.root / "restored" / "storage" / "note.txt").read_text(),
            "namaste")

    # -- M8: output location ------------------------------------------------

    def test_m8_out_equal_live_db_refused_and_db_untouched(self):
        before = self.db.read_bytes()
        with self.assertRaises(BackupError):
            create_backup(self.data, self.db, self.db)
        self.assertEqual(self.db.read_bytes(), before)

    def test_m8_out_equal_config_refused_and_config_untouched(self):
        config = self.data / "config.json"
        before = config.read_bytes()
        with self.assertRaises(BackupError):
            create_backup(self.data, self.db, config)
        self.assertEqual(config.read_bytes(), before)

    def test_m8_out_inside_payload_area_refused(self):
        note = self.data / "storage" / "note.txt"
        for out in (note, self.data / "new-backup.zip",
                    self.data / "email.db",
                    self.data / "outbox" / "evil.zip",
                    self.data / "storage" / "new.zip"):
            with self.subTest(out=str(out)):
                with self.assertRaises(BackupError):
                    create_backup(self.data, self.db, out)
        self.assertEqual(note.read_text(), "namaste")
        self.assertFalse((self.data / "new-backup.zip").exists())
        self.assertEqual((self.data / "email.db").read_bytes(),
                         b"otp-hashes")

    def test_m8_out_symlink_to_db_refused(self):
        link = self.root / "link.zip"
        link.symlink_to(self.db)
        before = self.db.read_bytes()
        with self.assertRaises(BackupError):
            create_backup(self.data, self.db, link)
        self.assertEqual(self.db.read_bytes(), before)

    def test_m8_out_in_data_backups_dir_allowed(self):
        # The app's sanctioned in-data location must keep working.
        out = self.data / "backups" / "gharbase-backup-test.zip"
        manifest = create_backup(self.data, self.db, out)
        self.assertTrue(out.is_file())
        verify_backup(out)
        self.assertNotIn("backups/gharbase-backup-test.zip",
                         {e["restore_path"] for e in manifest["files"]})

    # -- M8: changed file mid-backup ----------------------------------------

    def test_m8_file_changed_during_backup_fails_loudly(self):
        out = self.root / "backup.zip"
        out.write_bytes(b"previous-good-backup")
        real_sha256 = backup_mod._sha256_file
        note = self.data / "storage" / "note.txt"

        def hash_then_change(path):
            result = real_sha256(path)
            if Path(path) == note:
                note.write_text("changed after hashing, longer text")
            return result

        with mock.patch.object(backup_mod, "_sha256_file",
                               hash_then_change):
            with self.assertRaises(BackupError):
                create_backup(self.data, self.db, out)
        # Previous output untouched; no silently invalid archive,
        # no tmp litter beside it.
        self.assertEqual(out.read_bytes(), b"previous-good-backup")
        self.assertEqual(
            [p.name for p in self.root.iterdir()
             if p.name.startswith("backup.zip.")], [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_m8_file_swapped_to_fifo_during_backup_fails_not_hangs(self):
        out = self.root / "backup.zip"
        out.write_bytes(b"previous-good-backup")
        real_sha256 = backup_mod._sha256_file
        note = self.data / "storage" / "note.txt"

        def hash_then_fifo(path):
            result = real_sha256(path)
            if Path(path) == note:
                note.unlink()
                os.mkfifo(note)
            return result

        with mock.patch.object(backup_mod, "_sha256_file",
                               hash_then_fifo):
            with no_hang():
                with self.assertRaises(BackupError):
                    create_backup(self.data, self.db, out)
        self.assertEqual(out.read_bytes(), b"previous-good-backup")


if __name__ == "__main__":
    unittest.main()
