"""Audit13 platform Mediums M1-M3 (Task 405, Wave 51).

M1: case-variant credential table names (Sessions, Api_Keys, ...)
survived backup scrub AND restore revocation -- SQLite identifiers
are ASCII case-insensitive, both defences gated on exact lowercase
names in sqlite_master.
M2: scanner + board missed env-style prefixed credential
assignments (MY_PASSWORD=, DATABASE_PASSWORD=, APP_API_KEY=,
SECRET_KEY=) because ``_`` is a word character and ``\\b`` anchored
the name.
M3: board normalisation omitted the scanner's HTML-entity decode,
percent-decode and Devanagari-digit translation, so encoded
secrets passed the board fold.

Fake values are CONSTRUCTED at runtime so this file itself stays
clean when the scanner runs over the repo.
"""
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
    create_backup, revoke_restored_credentials_detailed)
from gharbase.board import (  # noqa: E402
    BoardSourceError, _board_normalize, _scan_entry_text)

PW = "hunter" + "2" * 2 + "hunter"
VAL = "abcd" + "1234" + "efgh"
KEY = "sk" + "-" + "A1b2C3d4" * 3


def patterns(text):
    return {f.pattern for f in scanner.scan_text(
        text, allow_exemptions=False)}


def board_blocks(text):
    try:
        _scan_entry_text({"brief": text}, "ledger.jsonl", "entry 1")
    except BoardSourceError:
        return True
    return False


class TestM1CaseVariantTables(unittest.TestCase):
    def _case_variant_db(self, path):
        conn = sqlite3.connect(str(path))
        conn.executescript(
            "CREATE TABLE Sessions (token_hash TEXT);"
            "CREATE TABLE Setup_Tokens (token_hash TEXT);"
            "CREATE TABLE Mfa_Challenges (id INTEGER);"
            "CREATE TABLE Mfa_Recovery_Codes (code_hash TEXT);"
            "CREATE TABLE Api_Keys (id INTEGER, Revoked_At REAL);"
            "CREATE TABLE Api_Key_Rate_Events (id INTEGER);"
            "CREATE TABLE Otp_Codes (code TEXT);"
            "CREATE TABLE Otp_Issues (id INTEGER);"
            "CREATE TABLE Mfa_Totp (Status TEXT, Last_Counter INTEGER);"
            "CREATE TABLE notes (body TEXT);")
        for table in ("Sessions", "Setup_Tokens", "Mfa_Challenges",
                      "Mfa_Recovery_Codes", "Api_Key_Rate_Events",
                      "Otp_Codes", "Otp_Issues"):
            conn.execute(f"INSERT INTO {table} VALUES ('x')")
        conn.execute("INSERT INTO Api_Keys VALUES (1, NULL)")
        conn.execute("INSERT INTO Api_Keys VALUES (2, 123.0)")
        conn.execute("INSERT INTO Mfa_Totp VALUES ('active', 1)")
        conn.execute("INSERT INTO Mfa_Totp VALUES ('pending', 1)")
        conn.execute("INSERT INTO notes VALUES ('dukaan note')")
        conn.commit()
        conn.close()

    def test_restore_revocation_case_variant(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gharbase.db"
            self._case_variant_db(db)
            counts = revoke_restored_credentials_detailed(db)
            self.assertEqual(counts["api_keys_revoked"], 1)
            self.assertEqual(counts["mfa_recovery_codes_revoked"], 1)
            self.assertEqual(counts["mfa_enrolments_restored"], 1)
            conn = sqlite3.connect(str(db))
            try:
                for table in ("Sessions", "Setup_Tokens",
                              "Mfa_Challenges", "Mfa_Recovery_Codes",
                              "Api_Key_Rate_Events", "Otp_Codes",
                              "Otp_Issues"):
                    self.assertEqual(
                        conn.execute(
                            f"SELECT COUNT(*) FROM {table}"
                        ).fetchone()[0], 0, table)
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM Api_Keys"
                        " WHERE Revoked_At IS NULL").fetchone()[0], 0)
                # Active enrolment kept, pending dropped.
                self.assertEqual(
                    conn.execute(
                        "SELECT Status FROM Mfa_Totp").fetchall(),
                    [("active",)])
                # Ordinary data untouched.
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM notes").fetchone()[0], 1)
            finally:
                conn.close()

    def test_backup_scrub_case_variant(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            data.mkdir()
            db = data / "gharbase.db"
            self._case_variant_db(db)
            archive = Path(tmp) / "backup.zip"
            manifest = create_backup(data, db, archive)
            counts = manifest["database"]["row_counts"]
            for table in ("Sessions", "Setup_Tokens",
                          "Mfa_Challenges"):
                self.assertEqual(counts[table], 0, table)
            self.assertEqual(counts["notes"], 1)
            with zipfile.ZipFile(archive) as zf:
                snap = Path(tmp) / "snap.db"
                snap.write_bytes(zf.read(
                    manifest["database"]["arcname"]))
            conn = sqlite3.connect(str(snap))
            try:
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM Sessions"
                    ).fetchone()[0], 0)
            finally:
                conn.close()
            # Live DB untouched by the scrub.
            conn = sqlite3.connect(str(db))
            try:
                self.assertEqual(
                    conn.execute(
                        "SELECT COUNT(*) FROM Sessions"
                    ).fetchone()[0], 1)
            finally:
                conn.close()


class TestM2EnvPrefixedAssignments(unittest.TestCase):
    def test_scanner_env_shapes(self):
        shapes = [
            "MY_" + "PASSWORD" + '="' + PW + '"',
            "DATABASE_" + "PASSWORD" + "='" + PW + "'",
            "APP_" + "API_KEY" + '="' + VAL + '"',
            "MY_" + "SECRET" + '="' + VAL + '"',
            "MY_" + "TOKEN" + "=" + "abc123" + "def456",
            "SECRET" + "_KEY" + '="' + VAL + '"',
            "export MY_" + "PASSWORD" + '="' + PW + '"',
            "MY_" + "API_KEY" + "=" + "ab" * 20,  # labelled hex
        ]
        for shape in shapes:
            self.assertTrue(
                patterns(shape) & {
                    "credential-assignment", "labelled-hex-secret"},
                shape.split("=")[0])

    def test_board_env_shapes(self):
        for shape in (
                "MY_" + "PASSWORD" + '="' + PW + '"',
                "APP_" + "API_KEY" + '="' + VAL + '"',
                "SECRET" + "_KEY" + '="' + VAL + '"'):
            self.assertTrue(board_blocks(shape), shape.split("=")[0])

    def test_controls_stay_clean(self):
        for prose in (
                "secretary" + '="' + VAL + '"',
                "tokenizer" + '="' + VAL + '"',
                "monkey" + '="' + VAL + '"',
                "token_count = 12345678",
                # Audit26 (Task 575) superseded the old env-arm
                # trade-off: spaced ADMIN_... and unspaced
                # my_... assignments with real-shaped values now
                # flag (pinned in merge v90 regression test).
                "password = lost-backup",
                "dukaan ka kaam ho gaya"):
            self.assertEqual(patterns(prose), set(), prose[:20])
            self.assertFalse(board_blocks(prose), prose[:20])


class TestM3BoardNormalizeParity(unittest.TestCase):
    def test_encoded_secrets_blocked_by_board(self):
        shapes = [
            "&#115;" + KEY[1:],               # HTML entity
            KEY.replace("-", "%2D"),          # percent
            KEY.replace("-", "%252D"),        # double percent
            "&#38;#115;" + KEY[1:],           # double entity
        ]
        for shape in shapes:
            self.assertTrue(patterns(shape), shape[:12])
            self.assertTrue(board_blocks(shape), shape[:12])

    def test_board_normalize_translates_devanagari_digits(self):
        # Digit translation is what lets the board fold see the
        # same digit shapes the scanner sees. Assert the
        # translation directly; no phone-shaped literal here,
        # or this file itself trips the scanner.
        devanagari = "".join(chr(0x0966 + i) for i in range(10))
        self.assertEqual(_board_normalize(devanagari), "0123456789")
        self.assertEqual(
            _board_normalize("कुल " + devanagari[:3]), "कुल 012")

    def test_plain_hindi_prose_clean(self):
        self.assertFalse(board_blocks("दुकान का काम १२३ हो गया"))


if __name__ == "__main__":
    unittest.main()
