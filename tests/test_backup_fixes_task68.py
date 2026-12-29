"""Task 68 regression tests (rehearsal G3/G4).

G3: CLI backup must exclude rate.db + *.lock (and sidecars) like the
app path; old archives containing them verify but restore ignores
them. G4: manifest module_version is the app __version__ (one source).

Fake data only, offline.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import __version__
from gharbase.backup import (MODULE_VERSION, TamperedBackupError,
                             create_backup, is_runtime_restore_path,
                             restore_backup, verify_backup)


def make_data(root: Path) -> Path:
    data = root / "data"
    (data / "storage" / "files").mkdir(parents=True)
    conn = sqlite3.connect(str(data / "gharbase.db"))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'demo@example.in')")
    conn.commit()
    conn.close()
    # Process state + secrets that must never enter a backup.
    (data / "rate.db").write_bytes(b"hashed-buckets")
    (data / "rate.db-wal").write_bytes(b"wal")
    (data / "jobs.db.lock").write_bytes(b"12345")
    (data / "storage" / "files" / "x.lock").write_bytes(b"lock")
    (data / "config.json").write_text('{"secret": "demo-secret"}')
    # Real data that must be backed up.
    (data / "storage" / "files" / "note.txt").write_text("namaste")
    (data / "audit.db").write_bytes(b"audit-bytes")
    return data


class BackupFixesTask68Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t68-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = make_data(self.root)

    def test_cli_backup_excludes_rate_db_locks_sidecars(self):
        out = self.root / "backup.zip"
        manifest = create_backup(self.data, self.data / "gharbase.db", out)
        with zipfile.ZipFile(out) as zf:
            names = set(zf.namelist())
        for banned in ("data/rate.db", "data/rate.db-wal",
                       "data/jobs.db.lock", "data/storage/files/x.lock",
                       "data/config.json"):
            self.assertNotIn(banned, names)
        self.assertIn("data/gharbase.db", names)
        self.assertIn("data/storage/files/note.txt", names)
        self.assertIn("data/audit.db", names)
        listed = {e["restore_path"] for e in manifest["files"]}
        self.assertNotIn("rate.db", listed)
        self.assertFalse(any(p.endswith(".lock") for p in listed))

    def test_include_secrets_still_excludes_runtime_state(self):
        out = self.root / "secrets.zip"
        create_backup(self.data, self.data / "gharbase.db", out,
                      include_secrets=True)
        with zipfile.ZipFile(out) as zf:
            names = set(zf.namelist())
        self.assertIn("data/config.json", names)  # explicit opt-in
        self.assertNotIn("data/rate.db", names)   # process state: never
        self.assertNotIn("data/jobs.db.lock", names)

    def test_module_version_is_app_version(self):
        self.assertEqual(MODULE_VERSION, __version__)
        out = self.root / "v.zip"
        manifest = create_backup(self.data, self.data / "gharbase.db", out)
        self.assertEqual(manifest["module_version"], __version__)

    def _old_archive_with_runtime_files(self, tamper=False):
        """Rebuild a fresh backup the way pre-Task-68 CLI wrote it."""
        fresh = self.root / "fresh.zip"
        create_backup(self.data, self.data / "gharbase.db", fresh)
        old = self.root / "old.zip"
        extras = {
            "data/rate.db": b"old-hashed-buckets",
            "data/jobs.db.lock": b"999",
            "data/gharbase.db-wal": b"stale-wal",
        }
        with zipfile.ZipFile(fresh) as zf:
            manifest = json.loads(zf.read("manifest.json"))
            payload = {n: zf.read(n) for n in zf.namelist()
                       if n != "manifest.json"}
        for arcname, blob in extras.items():
            payload[arcname] = blob
            manifest["files"].append({
                "path": arcname,
                "restore_path": arcname.removeprefix("data/"),
                "kind": "file",
                "size": len(blob),
                "sha256": hashlib.sha256(
                    b"tampered" if tamper else blob).hexdigest(),
            })
        manifest["file_count"] = len(manifest["files"])
        manifest["total_bytes"] = sum(e["size"] for e in manifest["files"])
        with zipfile.ZipFile(old, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            for name, blob in payload.items():
                zf.writestr(name, blob)
        return old

    def test_old_archive_restores_ignoring_runtime_files(self):
        old = self._old_archive_with_runtime_files()
        verify_backup(old)  # hashes still checked, archive is valid
        dest = self.root / "restored"
        report = restore_backup(old, dest)
        self.assertFalse((dest / "rate.db").exists())
        self.assertFalse((dest / "jobs.db.lock").exists())
        self.assertFalse((dest / "gharbase.db-wal").exists())
        self.assertTrue((dest / "gharbase.db").is_file())
        self.assertEqual(
            (dest / "storage" / "files" / "note.txt").read_text(),
            "namaste")
        self.assertEqual(report["ignored_files"],
                         ["gharbase.db-wal", "jobs.db.lock", "rate.db"])
        with zipfile.ZipFile(old) as zf:
            manifest = json.loads(zf.read("manifest.json"))
        self.assertEqual(report["files_restored"],
                         manifest["file_count"] - 3)

    def test_tampered_ignored_entry_still_refused(self):
        old = self._old_archive_with_runtime_files(tamper=True)
        with self.assertRaises(TamperedBackupError):
            verify_backup(old)
        with self.assertRaises(TamperedBackupError):
            restore_backup(old, self.root / "restored2")
        self.assertFalse((self.root / "restored2").exists())

    def test_is_runtime_restore_path(self):
        self.assertTrue(is_runtime_restore_path("rate.db"))
        self.assertTrue(is_runtime_restore_path("jobs.db.lock"))
        self.assertTrue(is_runtime_restore_path("a/b.lock"))
        self.assertTrue(is_runtime_restore_path("gharbase.db-wal"))
        self.assertFalse(is_runtime_restore_path("gharbase.db"))
        self.assertFalse(is_runtime_restore_path("audit.db"))
        # Audit20 L2: nested runtime names are runtime too.
        self.assertTrue(is_runtime_restore_path("sub/rate.db"))
        self.assertFalse(is_runtime_restore_path("storage/files/note.txt"))


if __name__ == "__main__":
    unittest.main()
