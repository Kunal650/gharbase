"""Audit14 platform Mediums M1-M3 (Task 419).

M1: resurrect-trigger / credential-view tables evaded backup scrub
AND restore revocation (table-only lookup, DELETE/UPDATE trusted).
M2: auxiliary DBs (jobs.db/audit.db/metadata) plain-file copy lost
WAL rows silently; verify passed.
M3: scanner + board missed quoted-key credential assignments
(JSON/dict/XML/:=/=>).

Fake values are CONSTRUCTED at runtime so this file itself stays
clean when the scanner runs over the repo.
"""
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, TamperedBackupError, _assert_no_live_rows,
    create_backup, restore_backup,
    revoke_restored_credentials_detailed, verify_backup)
from gharbase.board import (  # noqa: E402
    BoardSourceError, _SECRET_SHAPES, _scan_entry_text)

VAL = "abcd" + "1234" + "efgh"


def make_db(path, statements):
    conn = sqlite3.connect(str(path))
    try:
        for stmt in statements:
            conn.execute(stmt)
        conn.commit()
    finally:
        conn.close()


def count_rows(path, table, where=""):
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute(
            f"SELECT COUNT(*) FROM {table}{where}").fetchone()[0]
    finally:
        conn.close()


class TestM1TriggerView(unittest.TestCase):
    def _data_with_db(self, root, statements):
        data = root / "data"
        data.mkdir()
        make_db(data / "gharbase.db", statements)
        return data

    def test_resurrect_trigger_refused_scrub_and_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = self._data_with_db(root, [
                "CREATE TABLE sessions (token_hash TEXT)",
                "INSERT INTO sessions VALUES ('live')",
                "CREATE TRIGGER resurrect AFTER DELETE ON sessions "
                "BEGIN INSERT INTO sessions VALUES ('back'); END",
            ])
            archive = root / "backup.zip"
            with self.assertRaises(BackupError):
                create_backup(data, data / "gharbase.db", archive)
            self.assertFalse(archive.exists())
            with self.assertRaises(BackupError):
                revoke_restored_credentials_detailed(
                    data / "gharbase.db")

    def test_trigger_on_other_table_writing_credentials_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = self._data_with_db(root, [
                "CREATE TABLE sessions (token_hash TEXT)",
                "CREATE TABLE api_keys (id INTEGER, revoked_at REAL)",
                "INSERT INTO api_keys VALUES (1, 123.0)",
                "CREATE TABLE notes (body TEXT)",
                "CREATE TRIGGER plant AFTER DELETE ON notes BEGIN "
                "INSERT INTO sessions VALUES ('planted'); "
                "UPDATE api_keys SET revoked_at = NULL; END",
            ])
            with self.assertRaises(BackupError):
                create_backup(data, data / "gharbase.db",
                              root / "backup.zip")
            with self.assertRaises(BackupError):
                revoke_restored_credentials_detailed(
                    data / "gharbase.db")

    def test_credential_view_refused_scrub_and_revoke(self):
        for view in ("sessions", "Api_Keys"):
            with self.subTest(view=view), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                data = self._data_with_db(root, [
                    "CREATE TABLE stash (token_hash TEXT, "
                    "revoked_at REAL)",
                    "INSERT INTO stash VALUES ('live', NULL)",
                    f"CREATE VIEW {view} AS SELECT * FROM stash",
                ])
                archive = root / "backup.zip"
                with self.assertRaises(BackupError):
                    create_backup(data, data / "gharbase.db", archive)
                self.assertFalse(archive.exists())
                with self.assertRaises(BackupError):
                    revoke_restored_credentials_detailed(
                        data / "gharbase.db")

    def test_ordinary_trigger_and_view_still_pass(self):
        # FTS-style sync trigger + ordinary view must not block
        # backup or revocation (false-positive guard).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = self._data_with_db(root, [
                "CREATE TABLE sessions (token_hash TEXT)",
                "INSERT INTO sessions VALUES ('live')",
                "CREATE TABLE api_keys (id INTEGER, revoked_at REAL)",
                "INSERT INTO api_keys VALUES (1, NULL)",
                "CREATE TABLE notes (body TEXT)",
                "INSERT INTO notes VALUES ('dukaan note')",
                "CREATE TABLE notes_fts (body TEXT)",
                "CREATE TRIGGER notes_ai AFTER INSERT ON notes BEGIN "
                "INSERT INTO notes_fts VALUES (NEW.body); END",
                "CREATE VIEW notes_view AS SELECT body FROM notes",
            ])
            archive = root / "backup.zip"
            manifest = create_backup(data, data / "gharbase.db", archive)
            self.assertEqual(
                manifest["database"]["row_counts"]["sessions"], 0)
            dest = root / "restored"
            restore_backup(archive, dest)
            revoke_restored_credentials_detailed(dest / "gharbase.db")
            self.assertEqual(count_rows(dest / "gharbase.db",
                                        "sessions"), 0)
            self.assertEqual(
                count_rows(dest / "gharbase.db", "api_keys",
                           " WHERE revoked_at IS NULL"), 0)
            self.assertEqual(count_rows(dest / "gharbase.db",
                                        "notes"), 1)

    def test_verify_zero_live_rows_typed_and_totp_null_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gharbase.db"
            make_db(db, [
                "CREATE TABLE sessions (token_hash TEXT)",
                "INSERT INTO sessions VALUES ('live')",
                "CREATE TABLE mfa_totp (status TEXT, "
                "last_counter INTEGER)",
                "INSERT INTO mfa_totp VALUES ('active', 1)",
                "INSERT INTO mfa_totp VALUES (NULL, 1)",
                "INSERT INTO mfa_totp VALUES ('pending', 1)",
            ])
            conn = sqlite3.connect(str(db))
            try:
                with self.assertRaises(BackupError):
                    _assert_no_live_rows(conn, "sessions")
            finally:
                conn.close()
            counts = revoke_restored_credentials_detailed(db)
            self.assertEqual(counts["mfa_enrolments_restored"], 1)
            self.assertEqual(count_rows(db, "sessions"), 0)
            self.assertEqual(
                count_rows(db, "mfa_totp",
                           " WHERE status IS NULL"
                           " OR status != 'active'"), 0)


class TestM2AuxiliaryDatabases(unittest.TestCase):
    def _wal_db(self, path, table, rows):
        conn = sqlite3.connect(str(path))
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(f"CREATE TABLE {table} (body TEXT)")
        for row in rows:
            conn.execute(f"INSERT INTO {table} VALUES (?)", (row,))
        conn.commit()
        return conn  # kept open: WAL stays uncheckpointed

    def test_wal_aux_dbs_snapshotted_and_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            (data / "storage").mkdir(parents=True)
            make_db(data / "gharbase.db", [
                "CREATE TABLE notes (body TEXT)",
                "INSERT INTO notes VALUES ('main')",
                "CREATE TABLE sessions (token_hash TEXT)",
                "INSERT INTO sessions VALUES ('live')",
            ])
            # Audit23 auth M3: a canonical metadata entry must be
            # a readable metadata DB (files id+extension), and
            # Audit22 auth M2 cross-checks row vs bytes -- so the
            # WAL fixture uses the real schema and ships the
            # matching file bytes.
            file_id = "ab" * 16
            blob = b"file-1-bytes"
            blob_dir = data / "storage" / "files" / file_id[:2]
            blob_dir.mkdir(parents=True)
            (blob_dir / (file_id + ".txt")).write_bytes(blob)
            meta_conn = sqlite3.connect(
                str(data / "storage" / "metadata.sqlite3"))
            meta_conn.execute("PRAGMA journal_mode=WAL")
            meta_conn.execute(
                "CREATE TABLE files (id TEXT, extension TEXT,"
                " size INTEGER, sha256 TEXT)")
            meta_conn.execute(
                "INSERT INTO files VALUES (?, '.txt', ?, ?)",
                (file_id, len(blob),
                 hashlib.sha256(blob).hexdigest()))
            meta_conn.commit()
            conns = [
                self._wal_db(data / "jobs.db", "jobs",
                             ["job-1", "job-2"]),
                self._wal_db(data / "audit.db", "events", ["evt-1"]),
                meta_conn,
            ]
            try:
                for name in ("jobs.db", "audit.db"):
                    wal = Path(str(data / name) + "-wal")
                    self.assertTrue(wal.is_file()
                                    and wal.stat().st_size > 0, name)
                archive = root / "backup.zip"
                manifest = create_backup(
                    data, data / "gharbase.db", archive)
            finally:
                for conn in conns:
                    conn.close()
            aux = {e["restore_path"]: e
                   for e in manifest["auxiliary_databases"]}
            self.assertEqual(
                sorted(aux),
                ["audit.db", "jobs.db", "storage/metadata.sqlite3"])
            self.assertEqual(aux["jobs.db"]["row_counts"],
                             {"jobs": 2})
            self.assertEqual(aux["audit.db"]["total_rows"], 1)
            verify_backup(archive)
            dest = root / "restored"
            report = restore_backup(archive, dest)
            self.assertEqual(
                report["auxiliary_databases"],
                ["audit.db", "jobs.db", "storage/metadata.sqlite3"])
            # WAL-only rows survived.
            self.assertEqual(count_rows(dest / "jobs.db", "jobs"), 2)
            self.assertEqual(count_rows(dest / "audit.db", "events"), 1)
            self.assertEqual(
                count_rows(dest / "storage" / "metadata.sqlite3",
                           "files"), 1)
            self.assertEqual(count_rows(dest / "gharbase.db",
                                        "sessions"), 0)

    def test_non_sqlite_db_file_still_plain_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            make_db(data / "gharbase.db",
                    ["CREATE TABLE notes (body TEXT)"])
            (data / "audit.db").write_bytes(b"audit-bytes")
            archive = root / "backup.zip"
            manifest = create_backup(data, data / "gharbase.db", archive)
            self.assertEqual(manifest["auxiliary_databases"], [])
            dest = root / "restored"
            restore_backup(archive, dest)
            self.assertEqual((dest / "audit.db").read_bytes(),
                             b"audit-bytes")

    def _archive_with_aux(self, root):
        data = root / "data"
        data.mkdir()
        make_db(data / "gharbase.db",
                ["CREATE TABLE notes (body TEXT)"])
        make_db(data / "jobs.db", [
            "CREATE TABLE jobs (body TEXT)",
            "INSERT INTO jobs VALUES ('job-1')",
        ])
        archive = root / "backup.zip"
        create_backup(data, data / "gharbase.db", archive)
        return archive

    def _rewrite(self, archive, out, manifest_mutate=None,
                 payload_mutate=None):
        with zipfile.ZipFile(archive) as zf:
            payload = {name: zf.read(name) for name in zf.namelist()}
        manifest = json.loads(payload.pop("manifest.json"))
        if payload_mutate is not None:
            payload_mutate(payload)
            for entry in manifest["files"]:
                blob = payload[entry["path"]]
                entry["size"] = len(blob)
                entry["sha256"] = hashlib.sha256(blob).hexdigest()
            manifest["total_bytes"] = sum(
                e["size"] for e in manifest["files"])
        if manifest_mutate is not None:
            manifest_mutate(manifest)
        with zipfile.ZipFile(out, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            for name, blob in payload.items():
                zf.writestr(name, blob)
        return out

    def test_verify_catches_aux_count_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self._archive_with_aux(root)
            crafted = self._rewrite(
                archive, root / "crafted.zip",
                manifest_mutate=lambda m: m["auxiliary_databases"][0]
                .update(row_counts={"jobs": 99}, total_rows=99))
            with self.assertRaises(TamperedBackupError):
                verify_backup(crafted)

    def test_verify_catches_corrupt_aux_even_unlisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self._archive_with_aux(root)
            garbage = b"SQLite format 3\x00" + b"\xff" * 200

            def corrupt(payload):
                payload["data/jobs.db"] = garbage
            listed = self._rewrite(archive, root / "listed.zip",
                                   payload_mutate=corrupt)
            with self.assertRaises(TamperedBackupError):
                verify_backup(listed)
            # Dropping the manifest block cannot smuggle it past.
            unlisted = self._rewrite(
                archive, root / "unlisted.zip",
                manifest_mutate=lambda m: m.pop(
                    "auxiliary_databases", None),
                payload_mutate=corrupt)
            with self.assertRaises(TamperedBackupError):
                verify_backup(unlisted)
            # Unlisted but valid (old archive shape) still verifies.
            old_shape = self._rewrite(
                archive, root / "old.zip",
                manifest_mutate=lambda m: m.pop(
                    "auxiliary_databases", None))
            verify_backup(old_shape)

    def test_verify_catches_aux_manifest_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = self._archive_with_aux(root)
            crafted = self._rewrite(
                archive, root / "crafted.zip",
                manifest_mutate=lambda m: m["auxiliary_databases"][0]
                .update(restore_path="other.db"))
            with self.assertRaises(TamperedBackupError):
                verify_backup(crafted)


def scanner_flags(text):
    return "credential-assignment" in {
        f.pattern for f in scanner.scan_text(
            text, allow_exemptions=False)}


def board_flags(text):
    try:
        _scan_entry_text({"brief": text}, "ledger.jsonl", "entry 1")
    except BoardSourceError:
        return True
    return False


class TestM3QuotedKeyScannerBoard(unittest.TestCase):
    POSITIVES = [
        '{{"password": "{v}"}}',
        "{{'api_key': '{v}'}}",
        '{{"MY_PASSWORD": "{v}"}}',
        '{{"client_secret": "{v}"}}',
        '{{"apiKey": "{v}"}}',
        '{{"accessToken": "{v}"}}',
        '{{"secretKey": "{v}"}}',
        "<password>{v}</password>",
        "<api-key>{v}</api-key>",
        "<ns:client-secret>{v}</ns:client-secret>",
        '<password value="{v}"/>',
        'password := "{v}"',
        "apiKey := '{v}'",
        "'password' => '{v}'",
        '"token" => "{v}"',
        '`password`: "{v}"',
    ]
    NEGATIVES = [
        'ADMIN_PASSWORD = "fake-admin-pass"',
        "password: string",
        "accessToken: string",
        "token => token.length",
        "<password>your password here</password>",
        '{"password": "string"}',
        '{"token_type": "Bearer"}',
        '{"passwords": "abcd1234efgh"}',
        '{"tokenizer": "abcd1234efgh"}',
        "<password/>",
        "password = lost-backup",
        'secret := os.Getenv("X")',
        "const token = generateToken123()",
        # Recorded trade-offs (see scanner): lowercase prefixed
        # quoted keys (i18n/fixture FP) and quoted-key with a
        # bare-identifier value (code reference) stay clean.
        '{{"my_password": "{v}"}}',
        '{{"password": secret_b32}}',
    ]

    def test_scanner_board_pattern_identical(self):
        pattern = dict(scanner._PATTERNS)[
            "credential-assignment"].pattern
        self.assertIn(pattern,
                      [shape.pattern for shape in _SECRET_SHAPES])

    def test_quoted_key_positives_parity(self):
        for template in self.POSITIVES:
            text = template.format(v=VAL)
            with self.subTest(text=text):
                self.assertTrue(scanner_flags(text), text)
                self.assertTrue(board_flags(text), text)

    def test_false_positive_negatives_parity(self):
        for template in self.NEGATIVES:
            text = template.replace("{v}", VAL)
            with self.subTest(text=text):
                self.assertFalse(scanner_flags(text), text)
                self.assertFalse(board_flags(text), text)


if __name__ == "__main__":
    unittest.main()
