"""Fuzz round 25 (Task 460): backup trigger SQL, jobs credential
key, audit hash-eq/ts consistency, scanner decode helpers, reports
aggregate/connect, identity sqlite path."""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase.audit_log import (  # noqa: E402
    AuditLog, _hash_eq, _ts_epoch_consistent)
from gharbase.backup import (  # noqa: E402
    BackupError, _CREDENTIAL_WRITE_RE, _normalise_trigger_sql,
    _refuse_credential_views_triggers)
from gharbase.identity import (  # noqa: E402
    _sqlite_path_text, chmod_sqlite_files, prepare_private_sqlite)
from gharbase.jobs import _is_credential_payload_key  # noqa: E402
from gharbase.reports import _aggregate_int, _connect_ro  # noqa: E402


class BackupTriggerSqlTest(unittest.TestCase):
    def test_credential_writes_detected_clean_ones_not(self):
        for sql in ("INSERT/**/INTO sessions VALUES(1)",
                    "UPDATE OR IGNORE sessions SET x=1",
                    "DELETE/**/FROM api_keys",
                    "REPLACE INTO [sessions] VALUES(1)"):
            self.assertTrue(_CREDENTIAL_WRITE_RE.search(
                _normalise_trigger_sql(sql)), sql)
        for sql in ("INSERT INTO notes VALUES(1)",
                    "/* INSERT INTO sessions */ "
                    "INSERT INTO notes VALUES(1)"):
            self.assertFalse(_CREDENTIAL_WRITE_RE.search(
                _normalise_trigger_sql(sql)), sql)

    def test_absurd_sql_typed_refusal(self):
        for value in (None, 123, True, b"INSERT INTO sessions",
                      object(), ["x"], "\ud800 INSERT INTO sessions",
                      "x" * 200000):
            with self.assertRaises(BackupError):
                _normalise_trigger_sql(value)

    def test_credential_trigger_refused(self):
        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("CREATE TABLE notes (x)")
            conn.execute("CREATE TABLE sessions (x)")
            conn.execute(
                "CREATE TRIGGER trg AFTER INSERT ON notes BEGIN "
                "INSERT/**/INTO sessions VALUES(NEW.x); END")
            with self.assertRaises(BackupError):
                _refuse_credential_views_triggers(conn)
        finally:
            conn.close()


class JobsCredentialKeyTest(unittest.TestCase):
    def test_padded_and_disguised_keys_refused(self):
        for key in ("x" * 300 + "password",
                    "password" + "_value" * 100,
                    "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44",
                    "passw\u043erd",
                    "x" * 5000 + "_api_key",
                    "adminPassword", "clientSecret"):
            self.assertTrue(_is_credential_payload_key(key), key[:40])

    def test_metadata_keys_allowed(self):
        for key in ("token_count", "password_policy", "monkey",
                    "author", "key_id", "x" * 300 + "count", ""):
            self.assertFalse(_is_credential_payload_key(key), key[:40])

    def test_absurd_keys(self):
        for key in (None, 123, True, b"password", object()):
            self.assertFalse(_is_credential_payload_key(key))
        self.assertTrue(
            _is_credential_payload_key("x" * 100000 + "password"))


class AuditHashEqTest(unittest.TestCase):
    def test_hash_eq_fails_closed(self):
        good = "a" * 64
        self.assertTrue(_hash_eq(good, good))
        self.assertFalse(_hash_eq(good, "b" * 64))
        for stored in (None, 123, b"a" * 64, "\u00e9" * 64,
                       "\ud800" * 64, ""):
            self.assertFalse(_hash_eq(stored, good))
        for expected in (None, 123, b"a" * 64):
            self.assertFalse(_hash_eq(good, expected))

    def test_ts_epoch_consistent_poisoned(self):
        ts = "2026-01-01T00:00:00Z"
        self.assertTrue(_ts_epoch_consistent(ts, 1767225600.0))
        for value in (10 ** 400, float("nan"), float("inf"), True,
                      "x", None, -1):
            self.assertFalse(_ts_epoch_consistent(ts, value))

    def test_verify_chain_poisoned_hash_reports_mismatch(self):
        log = AuditLog(":memory:")
        try:
            log.append(actor="admin", action="admin.login",
                       result="success")
            for (name,) in log._conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='trigger'").fetchall():
                log._conn.execute(f'DROP TRIGGER "{name}"')
            log._conn.execute(
                "UPDATE audit_events SET entry_hash=?",
                ("\u00e9" * 64,))
            log._conn.commit()
            self.assertFalse(log.verify_chain().ok)
        finally:
            log.close()


class ScannerDecodeHelpersTest(unittest.TestCase):
    def test_legit_decode(self):
        self.assertEqual(scanner._decode_escapes("\\u0073k"), "sk")
        self.assertEqual(scanner._decode_qp("=73=6B"), "sk")
        self.assertEqual(
            scanner.scan_text("kitab aur chai, sab theek hai"), [])

    def test_absurd_shapes_typed_or_fail_closed(self):
        for value in (None, 123, True, b"x", object()):
            with self.assertRaises(ValueError):
                scanner._decode_escapes(value)
            with self.assertRaises(ValueError):
                scanner._decode_qp(value)
            with self.assertRaises(ValueError):
                scanner._high_entropy_findings(value, "s", 1)
            with self.assertRaises(ValueError):
                scanner.scan_text(value)
        hex_line = "0123456789abcdef" * 2
        self.assertTrue(scanner._inside_hex_token(hex_line, 0, 10))
        for args in ((None, 0, 1), ("abc", -5, 999), ("abc", 2, 1),
                     ("abc", None, 1), ("abc", 0.5, 2),
                     ("abc", True, 2)):
            self.assertFalse(scanner._inside_hex_token(*args))


class ReportsAggregateConnectTest(unittest.TestCase):
    def test_aggregate_int_absurd_cap(self):
        self.assertEqual(_aggregate_int(5), 5)
        for cap in (None, "x", -1, float("nan"), True, 10 ** 400):
            got = _aggregate_int(5, cap)
            self.assertTrue(0 <= got <= 10 ** 12)
        self.assertEqual(_aggregate_int(5, 0), 0)

    def test_connect_ro_absurd_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            for path in (Path(tmp) / "missing.db", Path(tmp),
                         None, 123, b"x.db", object()):
                self.assertIsNone(_connect_ro(path))
            junk = Path(tmp) / "junk.db"
            junk.write_bytes(b"not sqlite at all" * 100)
            conn = _connect_ro(junk)
            if conn is not None:
                conn.close()


class IdentitySqlitePathTest(unittest.TestCase):
    def test_evil_pathlike_noop(self):
        class Evil:
            def __fspath__(self):
                raise RuntimeError("boom")

        class BytesPath:
            def __fspath__(self):
                return b"/tmp/x.db"

        for value in (None, 123, True, b"/tmp/x.db", "",
                      "\ud800.db", Evil(), BytesPath(), object()):
            self.assertIsNone(_sqlite_path_text(value))
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                prepare_private_sqlite(Evil())
                chmod_sqlite_files(Evil())
                self.assertEqual(list(Path(tmp).iterdir()), [])
                legit = Path(tmp) / "ok.db"
                prepare_private_sqlite(legit)
                self.assertTrue(legit.is_file())
                if os.name == "posix":
                    self.assertEqual(
                        os.stat(legit).st_mode & 0o777, 0o600)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
