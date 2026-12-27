"""Task 119: backup dusri copy — hash verify, retention, symlink care."""

import os
import tempfile
import time
import unittest
from pathlib import Path

from gharbase.backup_copy import BackupCopyError, copy_backup


class BackupCopyTask119(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.src_dir = self.root / "data" / "backups"
        self.src_dir.mkdir(parents=True)
        self.dest = self.root / "usb"

    def tearDown(self):
        self.tmp.cleanup()

    def _src(self, name="gharbase-backup-20261227T100000Z.zip",
             data=b"backup-bytes"):
        p = self.src_dir / name
        p.write_bytes(data)
        return p

    def test_copy_hash_verified_source_kept(self):
        src = self._src()
        report = copy_backup(src, self.dest)
        copied = Path(report["destination"])
        self.assertEqual(copied.read_bytes(), b"backup-bytes")
        self.assertTrue(src.exists())  # source kabhi nahi mita
        self.assertFalse(report["already_present"])
        self.assertEqual(oct(copied.stat().st_mode)[-3:], "600")

    def test_already_present_same_hash(self):
        src = self._src()
        copy_backup(src, self.dest)
        report = copy_backup(src, self.dest)
        self.assertTrue(report["already_present"])

    def test_refuses_overwrite_different_file(self):
        src = self._src()
        self.dest.mkdir()
        (self.dest / src.name).write_bytes(b"alag data")
        with self.assertRaises(BackupCopyError) as ctx:
            copy_backup(src, self.dest)
        self.assertIn("अलग file", ctx.exception.message_hi)
        self.assertEqual((self.dest / src.name).read_bytes(),
                         b"alag data")
        self.assertTrue(src.exists())

    def test_retention_keeps_newest_only_backup_names(self):
        self.dest.mkdir()
        old = []
        for i in range(5):
            p = self.dest / f"gharbase-backup-2026122{i}T100000Z.zip"
            p.write_bytes(b"old")
            os.utime(p, (1000 + i, 1000 + i))
            old.append(p)
        keep_me = self.dest / "meri-file.txt"
        keep_me.write_bytes(b"haath mat lagao")
        src = self._src()
        report = copy_backup(src, self.dest, keep=2)
        remaining = sorted(p.name for p in self.dest.iterdir())
        self.assertIn(keep_me.name, remaining)
        self.assertIn(src.name, remaining)
        self.assertEqual(len(report["pruned"]), 4)
        self.assertTrue(src.exists())

    def test_symlink_source_refused(self):
        real = self._src()
        link = self.src_dir / "link.zip"
        link.symlink_to(real)
        with self.assertRaises(BackupCopyError):
            copy_backup(link, self.dest)

    def test_symlink_dest_dir_refused(self):
        src = self._src()
        real_dest = self.root / "asli"
        real_dest.mkdir()
        link_dest = self.root / "link-dest"
        link_dest.symlink_to(real_dest, target_is_directory=True)
        with self.assertRaises(BackupCopyError):
            copy_backup(src, link_dest)
        self.assertEqual(list(real_dest.iterdir()), [])

    def test_symlink_dest_file_refused(self):
        src = self._src()
        self.dest.mkdir()
        elsewhere = self.root / "kahin-aur.zip"
        elsewhere.write_bytes(b"x")
        (self.dest / src.name).symlink_to(elsewhere)
        with self.assertRaises(BackupCopyError):
            copy_backup(src, self.dest)
        self.assertEqual(elsewhere.read_bytes(), b"x")

    def test_same_folder_refused_missing_hindi(self):
        src = self._src()
        with self.assertRaises(BackupCopyError):
            copy_backup(src, self.src_dir)
        with self.assertRaises(BackupCopyError) as ctx:
            copy_backup(self.src_dir / "nahi-hai.zip", self.dest)
        self.assertIn("नहीं मिली", ctx.exception.message_hi)

    def test_keep_bounds_and_bad_suffix(self):
        src = self._src()
        for bad in (0, 101):
            with self.assertRaises(BackupCopyError):
                copy_backup(src, self.dest, keep=bad)
        txt = self.src_dir / "note.txt"
        txt.write_bytes(b"x")
        with self.assertRaises(BackupCopyError):
            copy_backup(txt, self.dest)


if __name__ == "__main__":
    unittest.main()
