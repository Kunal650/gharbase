"""Task 61: opt-in encrypted backup (libsodium secretstream AEAD)."""
import os
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from gharbase import encrypted_backup as eb
from gharbase.backup import create_backup

PW = "sahi-password-123"


@unittest.skipUnless(eb.libsodium_status()["available"],
                     "libsodium not present on this machine")
class EncryptedBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        (self.data / "files").mkdir(parents=True)
        (self.data / "files" / "note.txt").write_text(
            "Namaste dukaan\n" * 9000, encoding="utf-8")  # >64KiB chunk
        self.db = self.data / "gharbase.db"
        conn = sqlite3.connect(self.db)
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        conn.executemany("INSERT INTO items VALUES (?,?)",
                         [(i, f"item-{i}") for i in range(50)])
        conn.commit(); conn.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_create_verify_restore(self):
        enc = self.root / "backup.gbenc"
        info = eb.create_encrypted_backup(self.data, self.db, enc, PW)
        self.assertTrue(info["encrypted"])
        raw = enc.read_bytes()
        self.assertTrue(raw.startswith(eb.MAGIC))
        self.assertNotIn(b"Namaste dukaan", raw)
        self.assertNotIn(PW.encode(), raw)
        manifest = eb.verify_encrypted_backup(enc, PW)
        self.assertEqual(manifest["file_count"], info["manifest_file_count"])
        dest = self.root / "restored"
        report = eb.restore_encrypted_backup(enc, dest, PW)
        self.assertGreater(report["files_restored"], 0)
        self.assertIn("Namaste dukaan",
                      (dest / "files" / "note.txt").read_text("utf-8"))
        conn = sqlite3.connect(dest / "gharbase.db")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM items").fetchone()[0], 50)
        conn.close()
        # plain temp zip must not linger beside the encrypted file
        self.assertEqual([p.name for p in self.root.glob(".gb-plain-*")], [])

    def test_wrong_password_hindi_refusal_no_output(self):
        enc = self.root / "b.gbenc"
        eb.create_encrypted_backup(self.data, self.db, enc, PW)
        out = self.root / "out.zip"
        with self.assertRaises(eb.WrongPasswordError) as ctx:
            eb.decrypt_backup_file(enc, out, "galat-password-123")
        self.assertIn("Password galat hai", str(ctx.exception))
        self.assertFalse(out.exists())

    def test_tamper_truncate_trailing_all_refused(self):
        enc = self.root / "b.gbenc"
        eb.create_encrypted_backup(self.data, self.db, enc, PW)
        raw = bytearray(enc.read_bytes())
        for name, mutated in [
            ("ciphertext", bytes(raw[:-5]) + bytes([raw[-5] ^ 1]) + bytes(raw[-4:])),
            ("header-salt", bytes(raw).replace(b'"n": 32768', b'"n": 16384')),
            ("truncated", bytes(raw[: len(raw) // 2])),
            ("trailing", bytes(raw) + b"garbage"),
        ]:
            bad = self.root / f"{name}.gbenc"
            bad.write_bytes(mutated)
            out = self.root / f"{name}.zip"
            with self.assertRaises(eb.EncryptedBackupError, msg=name):
                eb.decrypt_backup_file(bad, out, PW)
            self.assertFalse(out.exists(), name)

    def test_weak_password_refused_before_writing(self):
        enc = self.root / "b.gbenc"
        with self.assertRaises(eb.EncryptedBackupError) as ctx:
            eb.create_encrypted_backup(self.data, self.db, enc, "chhota")
        self.assertIn("kam se kam", str(ctx.exception))
        self.assertFalse(enc.exists())

    def test_plain_path_unchanged_and_labelled(self):
        plain = self.root / "plain.zip"
        manifest = create_backup(self.data, self.db, plain)
        self.assertFalse(manifest["encrypted"])
        self.assertIn("NOT encrypted", manifest["encryption_note"])
        with zipfile.ZipFile(plain) as zf:
            self.assertIn("manifest.json", zf.namelist())

    def test_unavailable_library_refuses_no_plaintext_fallback(self):
        enc = self.root / "b.gbenc"
        with mock.patch.object(eb, "_lib", None), \
                mock.patch.object(eb, "_lib_tried", True):
            with self.assertRaises(eb.EncryptedBackupUnavailable) as ctx:
                eb.create_encrypted_backup(self.data, self.db, enc, PW)
        self.assertIn("NAHI banaya gaya", str(ctx.exception))
        self.assertFalse(enc.exists())
        self.assertEqual(list(self.root.glob("*.zip")), [])

    def test_encrypt_existing_plain_zip_roundtrip_bytes(self):
        plain = self.root / "plain.zip"
        create_backup(self.data, self.db, plain)
        enc, back = self.root / "b.gbenc", self.root / "back.zip"
        eb.encrypt_backup_file(plain, enc, PW)
        eb.decrypt_backup_file(enc, back, PW)
        self.assertEqual(plain.read_bytes(), back.read_bytes())
        self.assertEqual(oct(os.stat(enc).st_mode)[-3:], "600")


if __name__ == "__main__":
    unittest.main()
