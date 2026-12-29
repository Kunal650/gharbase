"""Audit15 platform Mediums M1+M2 (Task 435).

M1: an auxiliary/plain entry restoring to the canonical
gharbase.db (decoy database block at other.db, or none) evaded
restore revocation -- CLI/encrypted restore reported sessions
revoked while the restored gharbase.db kept live sessions/keys.
Verify now refuses any non-database entry restoring to
gharbase.db (folded), so CLI, encrypted and app paths all
refuse before anything lands and no report claims otherwise.

M2: credential-write trigger detection was evaded by SQL
comments (INSERT/**/INTO sessions) and OR-clause forms
(UPDATE OR IGNORE sessions). Trigger SQL is comment-normalised
before matching and OR <conflict-clause> is allowed for
INSERT/UPDATE (single-quoted table names too); such triggers
refuse at backup scrub and restore revocation instead of
surviving unfired and resurrecting a session after restore.

Fake values only; nothing here is a real credential.
"""
import hashlib
import io
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase import encrypted_backup as eb  # noqa: E402
from gharbase.backup import (  # noqa: E402
    FORMAT_NAME, FORMAT_VERSION, MANIFEST_NAME, MODULE_VERSION,
    BackupError, TamperedBackupError, _main as backup_main,
    _normalise_trigger_sql, create_backup, restore_backup,
    revoke_restored_credentials_detailed, verify_backup)


def make_db(path, live):
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(
            "CREATE TABLE users (id INTEGER, email TEXT);"
            "CREATE TABLE sessions (id TEXT);"
            "CREATE TABLE api_keys (id TEXT, revoked_at REAL);")
        conn.execute("INSERT INTO users VALUES (1, 'a@example.invalid')")
        if live:
            conn.execute("INSERT INTO sessions VALUES ('live-session')")
            conn.execute("INSERT INTO api_keys VALUES ('live-key', NULL)")
        conn.commit()
    finally:
        conn.close()


def row_counts(path):
    conn = sqlite3.connect(str(path))
    try:
        return {t: conn.execute(
            f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("users", "sessions", "api_keys")}
    finally:
        conn.close()


def crafted_archive(root, *, canonical="gharbase.db", aux_block=True,
                    database_block=True):
    """Decoy database at other.db (no credentials) + a live
    credential DB restoring to the canonical path as a plain /
    auxiliary entry -- the Audit15 M1 probe shape."""
    main, aux = root / "main.db", root / "aux.db"
    make_db(main, live=False)
    make_db(aux, live=True)
    entries = []
    if database_block:
        entries.append((main, "data/other.db", "other.db", "database"))
    entries.append((aux, f"data/{canonical}", canonical, "file"))
    files, payload = [], {}
    for src, arc, rel, kind in entries:
        blob = src.read_bytes()
        payload[arc] = blob
        files.append({"path": arc, "restore_path": rel, "kind": kind,
                      "size": len(blob),
                      "sha256": hashlib.sha256(blob).hexdigest()})
    manifest = {
        "format": FORMAT_NAME, "version": FORMAT_VERSION,
        "module_version": MODULE_VERSION,
        "created_at": "2026-12-28T00:00:00Z", "encrypted": False,
        "file_count": len(files),
        "total_bytes": sum(f["size"] for f in files),
        "directories": [], "files": files,
        "database": ({
            "arcname": "data/other.db", "restore_path": "other.db",
            "row_counts": row_counts(main),
            "total_rows": sum(row_counts(main).values())}
            if database_block else None),
        "auxiliary_databases": ([{
            "arcname": f"data/{canonical}", "restore_path": canonical,
            "row_counts": row_counts(aux),
            "total_rows": sum(row_counts(aux).values())}]
            if aux_block else []),
    }
    archive = root / "crafted.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(MANIFEST_NAME, json.dumps(manifest))
        for arc, blob in payload.items():
            zf.writestr(arc, blob)
    return archive


class TestM1CanonicalEntryRefused(unittest.TestCase):
    def test_aux_at_canonical_refused_verify_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root)
            with self.assertRaises(TamperedBackupError):
                verify_backup(archive)
            dest = root / "restored"
            with self.assertRaises(TamperedBackupError):
                restore_backup(archive, dest)
            # Nothing landed: no gharbase.db with live credentials.
            self.assertFalse(dest.exists())

    def test_plain_entry_at_canonical_refused(self):
        # No auxiliary block: a plain file entry is the same shape.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root, aux_block=False)
            with self.assertRaises(TamperedBackupError):
                verify_backup(archive)
            with self.assertRaises(TamperedBackupError):
                restore_backup(archive, root / "restored")
            self.assertFalse((root / "restored").exists())

    def test_no_database_block_at_canonical_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root, database_block=False)
            with self.assertRaises(TamperedBackupError):
                verify_backup(archive)
            with self.assertRaises(TamperedBackupError):
                restore_backup(archive, root / "restored")
            self.assertFalse((root / "restored").exists())

    def test_folded_canonical_spelling_refused(self):
        # GHARBASE.DB is the canonical file on case-insensitive
        # filesystems; the folded comparison must catch it.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root, canonical="GHARBASE.DB")
            with self.assertRaises(TamperedBackupError):
                verify_backup(archive)
            with self.assertRaises(TamperedBackupError):
                restore_backup(archive, root / "restored")
            self.assertFalse((root / "restored").exists())

    def test_cli_restore_refuses_and_claims_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root)
            dest = root / "restored-cli"
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = backup_main(
                    ["restore", str(archive), "--dest", str(dest)])
            self.assertEqual(rc, 1)
            # Honest report: no sessions_revoked claim at all.
            self.assertNotIn("sessions_revoked", out.getvalue())
            self.assertIn("gharbase.db", err.getvalue())
            self.assertFalse(dest.exists())
            # CLI verify refuses the same archive.
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(
                    backup_main(["verify", str(archive)]), 1)

    def test_encrypted_restore_and_verify_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root)

            def fake_decrypt(enc, plain, password, **kw):
                shutil.copyfile(archive, plain)

            dest = root / "restored-enc"
            # Fuzz round 31: verify/restore validate the enc path
            # (incl. existence) before decrypting, so the fixture
            # file must exist for the fake decrypt to run.
            (root / "x.gbenc").write_bytes(b"fake-enc")
            with mock.patch.object(eb, "decrypt_backup_file",
                                   fake_decrypt):
                with self.assertRaises(TamperedBackupError):
                    eb.verify_encrypted_backup(
                        root / "x.gbenc", "x" * 12)
                with self.assertRaises(TamperedBackupError):
                    eb.restore_encrypted_backup(
                        root / "x.gbenc", dest, "x" * 12)
            self.assertFalse(dest.exists())

    def test_app_restore_path_refuses(self):
        # restore_with_session_revoke is the app upload/by-name
        # restore entry; it must refuse via verify, leaving no
        # destination and making no revocation claim.
        from gharbase.app import restore_with_session_revoke
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = crafted_archive(root)
            dest = root / "restored-app"
            with self.assertRaises(TamperedBackupError):
                restore_with_session_revoke(archive, dest)
            self.assertFalse(dest.exists())

    def test_normal_canonical_database_still_restores_revoked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            make_db(data / "gharbase.db", live=True)
            archive = root / "backup.zip"
            create_backup(data, data / "gharbase.db", archive)
            verify_backup(archive)
            dest = root / "restored"
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                rc = backup_main(
                    ["restore", str(archive), "--dest", str(dest)])
            self.assertEqual(rc, 0)
            report = json.loads(out.getvalue())
            self.assertTrue(report["sessions_revoked"])
            self.assertEqual(report["api_keys_revoked"], 1)
            counts = row_counts(dest / "gharbase.db")
            self.assertEqual(counts["sessions"], 0)
            conn = sqlite3.connect(str(dest / "gharbase.db"))
            try:
                self.assertIsNotNone(conn.execute(
                    "SELECT revoked_at FROM api_keys").fetchone()[0])
            finally:
                conn.close()

    def test_custom_database_and_nested_canonical_name_pass(self):
        # A database entry at a custom name (revocation follows
        # database_path) plus a nested sub/gharbase.db plain file
        # (not the canonical root file) must not be refused.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            (data / "sub").mkdir(parents=True)
            make_db(data / "other.db", live=True)
            (data / "sub" / "gharbase.db").write_bytes(b"not a db")
            archive = root / "backup.zip"
            create_backup(data, data / "other.db", archive)
            verify_backup(archive)
            dest = root / "restored"
            report = restore_backup(archive, dest)
            self.assertTrue(
                report["database_path"].endswith("other.db"))
            self.assertEqual(
                (dest / "sub" / "gharbase.db").read_bytes(),
                b"not a db")


EVASION_BODIES = [
    "INSERT/**/INTO sessions VALUES ('live')",
    "REPLACE/**/INTO api_keys VALUES ('k', NULL)",
    "DELETE/**/FROM sessions",
    "INSERT OR/**/IGNORE INTO sessions VALUES ('live')",
    "INSERT/**/OR/**/REPLACE/**/INTO/**/api_keys VALUES ('k', NULL)",
    "UPDATE OR IGNORE sessions SET id = 'live'",
    "UPDATE/**/OR/**/ABORT/**/sessions SET id = 'live'",
    "UPDATE OR REPLACE api_keys SET revoked_at = NULL",
    "INSERT INTO 'sessions' VALUES ('live')",
    "DELETE -- planted\nFROM sessions",
    "INSERT /*x*/ INTO /*y*/ sessions VALUES ('live')",
]


class TestM2CredentialTriggerEvasion(unittest.TestCase):
    def _db_with_trigger(self, root, body):
        data = root / "data"
        data.mkdir()
        db = data / "gharbase.db"
        conn = sqlite3.connect(str(db))
        try:
            conn.executescript(
                "CREATE TABLE sessions (id TEXT);"
                "CREATE TABLE api_keys (id TEXT, revoked_at REAL);"
                "CREATE TABLE notes (id INTEGER);"
                "INSERT INTO notes VALUES (1);")
            conn.execute(
                "CREATE TRIGGER plant AFTER DELETE ON notes "
                f"BEGIN {body}; END")
            conn.commit()
        finally:
            conn.close()
        return data, db

    def test_comment_and_or_forms_refused_scrub_and_revoke(self):
        for body in EVASION_BODIES:
            with self.subTest(body=body), \
                    tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                data, db = self._db_with_trigger(root, body)
                archive = root / "backup.zip"
                with self.assertRaises(BackupError):
                    create_backup(data, db, archive)
                self.assertFalse(archive.exists())
                with self.assertRaises(BackupError):
                    revoke_restored_credentials_detailed(db)
                # Refusal is before any DELETE: the trigger has
                # not fired and nothing was half-revoked.
                conn = sqlite3.connect(str(db))
                try:
                    self.assertEqual(conn.execute(
                        "SELECT COUNT(*) FROM notes").fetchone()[0], 1)
                    self.assertEqual(conn.execute(
                        "SELECT COUNT(*) FROM sessions"
                    ).fetchone()[0], 0)
                finally:
                    conn.close()

    def test_ordinary_triggers_still_pass(self):
        # False-positive guard: FTS-style sync (comment form
        # included), a comment marker inside a string literal,
        # an OR-clause write to an ordinary table, and a
        # read-only mention of a credential table all pass.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            db = data / "gharbase.db"
            conn = sqlite3.connect(str(db))
            try:
                conn.executescript(
                    "CREATE TABLE sessions (id TEXT);"
                    "INSERT INTO sessions VALUES ('live');"
                    "CREATE TABLE api_keys (id TEXT, revoked_at REAL);"
                    "INSERT INTO api_keys VALUES ('k', NULL);"
                    "CREATE TABLE notes (id INTEGER, body TEXT);"
                    "INSERT INTO notes VALUES (1, 'dukaan');"
                    "CREATE TABLE notes_fts (body TEXT);"
                    "CREATE TRIGGER notes_ai AFTER INSERT ON notes "
                    "BEGIN INSERT/**/INTO notes_fts "
                    "VALUES (NEW.body); END;"
                    "CREATE TRIGGER notes_note AFTER UPDATE ON notes "
                    "BEGIN INSERT INTO notes_fts "
                    "VALUES ('/* not a comment */'); "
                    "UPDATE OR IGNORE notes_fts SET body = body; "
                    "INSERT INTO notes_fts SELECT id FROM sessions; "
                    "END;")
                conn.commit()
            finally:
                conn.close()
            archive = root / "backup.zip"
            manifest = create_backup(data, db, archive)
            self.assertEqual(
                manifest["database"]["row_counts"]["sessions"], 0)
            dest = root / "restored"
            restore_backup(archive, dest)
            counts = revoke_restored_credentials_detailed(
                dest / "gharbase.db")
            self.assertEqual(counts["api_keys_revoked"], 1)
            conn = sqlite3.connect(str(dest / "gharbase.db"))
            try:
                self.assertEqual(conn.execute(
                    "SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
                self.assertEqual(conn.execute(
                    "SELECT COUNT(*) FROM notes").fetchone()[0], 1)
            finally:
                conn.close()

    def test_normalise_folds_comments_not_literals(self):
        self.assertEqual(
            _normalise_trigger_sql("INSERT/**/INTO sessions"),
            "INSERT INTO sessions")
        self.assertEqual(
            _normalise_trigger_sql("DELETE -- x\nFROM sessions"),
            "DELETE  \nFROM sessions")
        # Comment markers inside literals / quoted identifiers
        # open no comment and survive verbatim.
        sql = "INSERT INTO notes VALUES ('/* keep */', '-- keep')"
        self.assertEqual(_normalise_trigger_sql(sql), sql)
        sql = 'INSERT INTO "od/*d" VALUES (1) /* drop */'
        self.assertEqual(
            _normalise_trigger_sql(sql),
            'INSERT INTO "od/*d" VALUES (1)  ')
        # Doubled-quote escape inside a literal.
        sql = "INSERT INTO notes VALUES ('it''s /* keep */')"
        self.assertEqual(_normalise_trigger_sql(sql), sql)


if __name__ == "__main__":
    unittest.main()
