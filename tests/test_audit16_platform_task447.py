"""Audit16 platform Mediums M1-M3 (Task 447).

M1 encrypted restore must never empty a pre-existing destination
on decrypt/verify failure; M2 audit-log redaction covers the own
whsec_ shape, credential keys and query params without eating
legit fields; M3 scanner + board know the own gb_live_/gb_test_
API-key and whsec_ webhook-secret shapes.

Secret-shaped literals are runtime-constructed so this file itself
stays scanner-clean with no exemptions.
"""
import base64
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase import encrypted_backup as eb  # noqa: E402
from gharbase.audit_log import REDACTED, redact  # noqa: E402
from gharbase.backup import BackupError  # noqa: E402

PW = "sahi-password-123"
LOOKUP = "0123456789abcdef"
SECRET43 = ("A1b2" + "C3d4") * 5 + "A1b"
GB_LIVE = "gb_" + "live_" + LOOKUP + "." + SECRET43
GB_TEST = "gb_" + "test_" + "abcdefabcdefabcd" + "." + "Z9y8X7w6" * 5 + "Z9y"
WHSEC = "whsec_" + "B2c3D4e5" * 5 + "B2c"


@unittest.skipUnless(eb.libsodium_status()["available"],
                     "libsodium not present on this machine")
class M1EncryptedRestoreDestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        data = self.root / "data"
        data.mkdir()
        (data / "note.txt").write_text("Namaste\n", encoding="utf-8")
        db = data / "gharbase.db"
        conn = sqlite3.connect(db)
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        self.enc = self.root / "backup.gbenc"
        eb.create_encrypted_backup(data, db, self.enc, PW)

    def tearDown(self):
        self.tmp.cleanup()

    def _nonempty_dest(self):
        dest = self.root / "dest"
        (dest / "sub").mkdir(parents=True)
        (dest / "keep.txt").write_text("keep-me", encoding="utf-8")
        (dest / "sub" / "k2.txt").write_text("keep-2", encoding="utf-8")
        return dest

    def _assert_kept(self, dest):
        self.assertEqual((dest / "keep.txt").read_text("utf-8"), "keep-me")
        self.assertEqual(
            (dest / "sub" / "k2.txt").read_text("utf-8"), "keep-2")

    def test_wrong_password_keeps_nonempty_dest(self):
        dest = self._nonempty_dest()
        with self.assertRaises(BackupError):
            eb.restore_encrypted_backup(
                self.enc, dest, "galat-password-123")
        self._assert_kept(dest)

    def test_nonempty_dest_refused_before_decrypt(self):
        # Even the right password refuses, and the refusal is the
        # not-empty validation, not a decrypt outcome.
        dest = self._nonempty_dest()
        with self.assertRaisesRegex(BackupError, "not empty"):
            eb.restore_encrypted_backup(self.enc, dest, PW)
        self._assert_kept(dest)

    def test_tampered_file_keeps_nonempty_and_fresh_dest(self):
        raw = bytearray(self.enc.read_bytes())
        raw[-5] ^= 1
        bad = self.root / "bad.gbenc"
        bad.write_bytes(bytes(raw))
        dest = self._nonempty_dest()
        with self.assertRaises(BackupError):
            eb.restore_encrypted_backup(bad, dest, PW)
        self._assert_kept(dest)
        fresh = self.root / "fresh"
        with self.assertRaises(eb.WrongPasswordError):
            eb.restore_encrypted_backup(bad, fresh, PW)
        self.assertFalse(fresh.exists())

    def test_wrong_password_keeps_empty_dest_and_no_fresh_dest(self):
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(eb.WrongPasswordError):
            eb.restore_encrypted_backup(
                self.enc, empty, "galat-password-123")
        self.assertTrue(empty.is_dir())
        self.assertEqual(list(empty.iterdir()), [])
        fresh = self.root / "fresh"
        with self.assertRaises(eb.WrongPasswordError):
            eb.restore_encrypted_backup(
                self.enc, fresh, "galat-password-123")
        self.assertFalse(fresh.exists())

    def test_file_and_symlink_dest_refused_untouched(self):
        dest_file = self.root / "afile"
        dest_file.write_text("keep-me", encoding="utf-8")
        with self.assertRaisesRegex(BackupError, "not a directory"):
            eb.restore_encrypted_backup(self.enc, dest_file, PW)
        self.assertEqual(dest_file.read_text("utf-8"), "keep-me")
        target = self._nonempty_dest()
        link = self.root / "link"
        os.symlink(target, link)
        with self.assertRaisesRegex(BackupError, "symlink"):
            eb.restore_encrypted_backup(self.enc, link, PW)
        self._assert_kept(target)

    def test_post_extraction_failure_still_clears_own_dest(self):
        # Audit10 M1 retained: once this call extracted, a
        # revocation failure removes the tree (fresh dest) or
        # empties it (pre-existing empty dest) -- unrevoked
        # credential material is never left behind.
        boom = BackupError("revocation failed (test)")
        fresh = self.root / "fresh"
        with mock.patch.object(
                eb, "revoke_restored_credentials_detailed",
                side_effect=boom):
            with self.assertRaises(BackupError):
                eb.restore_encrypted_backup(self.enc, fresh, PW)
        self.assertFalse(fresh.exists())
        empty = self.root / "empty"
        empty.mkdir()
        with mock.patch.object(
                eb, "revoke_restored_credentials_detailed",
                side_effect=boom):
            with self.assertRaises(BackupError):
                eb.restore_encrypted_backup(self.enc, empty, PW)
        self.assertTrue(empty.is_dir())
        self.assertEqual(list(empty.iterdir()), [])

    def test_restore_into_preexisting_empty_dest_still_works(self):
        empty = self.root / "empty"
        empty.mkdir()
        report = eb.restore_encrypted_backup(self.enc, empty, PW)
        self.assertGreater(report["files_restored"], 0)
        self.assertEqual(
            (empty / "note.txt").read_text("utf-8"), "Namaste\n")


class M2AuditRedactionTest(unittest.TestCase):
    def test_credential_keys_redacted(self):
        keys = ["whsec", "recovery_code", "mfa_code", "auth", "key",
                "pass_word", "seed_phrase",
                # separator / camelCase variants of the same names
                "recovery-code", "recoveryCode", "mfaCode",
                "seed phrase", "seedPhrase", "passWord", "pass.word",
                "x-auth", "userAuth", "encryption_key",
                "webhook_whsec", "account_key"]
        details = {k: f"sentinel-{i}" for i, k in enumerate(keys)}
        details["nested"] = {"auth": 123456, "key": ["sentinel-list"]}
        out = redact(details)
        for i, k in enumerate(keys):
            self.assertEqual(out[k], REDACTED, k)
        self.assertEqual(out["nested"]["auth"], REDACTED)
        self.assertEqual(out["nested"]["key"], REDACTED)

    def test_legit_keys_stay_visible(self):
        details = {"author": "kunal", "authority": "owner",
                   "monkey": "bandar", "keyboard": "hindi",
                   "keynote": "speech", "key_id": "k-1",
                   "key_name": "dukaan", "auth_error": "bad_password",
                   "auth_method": "otp", "keys_revoked": 3,
                   "method": "password", "page": 2}
        self.assertEqual(redact(details), details)

    def test_own_shapes_scrubbed_from_free_text(self):
        self.assertEqual(len(SECRET43), 43)
        note = redact({"note": f"used {GB_LIVE} then {WHSEC} ok"})["note"]
        self.assertNotIn(SECRET43, note)
        self.assertNotIn(LOOKUP, note)
        self.assertNotIn(WHSEC[len("whsec_"):], note)
        self.assertIn("used", note)
        self.assertIn("ok", note)
        # Short-secret variant: the tail after the dot must not
        # survive either (old generic prefix match left it).
        short = "gb_" + "live_" + LOOKUP + ".shortsecret"
        self.assertNotIn("shortsecret", redact({"n": short})["n"])

    def test_credential_query_params_scrubbed_others_kept(self):
        url = ("https://x.test/cb?key=SECRET1&page=2&auth=SECRET2"
               "&signature=SECRET3&ok=1&monkey=banana&author=kunal")
        out = redact({"url": url})["url"]
        for secret in ("SECRET1", "SECRET2", "SECRET3"):
            self.assertNotIn(secret, out)
        for kept in ("page=2", "ok=1", "monkey=banana", "author=kunal"):
            self.assertIn(kept, out)

    def test_azure_connection_string_accountkey_scrubbed(self):
        conn = ("DefaultEndpointsProtocol=https;AccountName=demo;"
                + "".join(["Account", "Key", "=", "SECRET4==;EndpointSuffix=core.windows.net"]))
        out = redact({"conn": conn})["conn"]
        self.assertNotIn("SECRET4", out)
        self.assertIn("AccountName=demo", out)
        self.assertIn("EndpointSuffix=core.windows.net", out)

    def test_bare_and_quoted_key_auth_scrubbed(self):
        out = redact({"n": "key=SECRET5 " + "auth=SECRET6 done"})["n"]
        self.assertNotIn("SECRET5", out)
        self.assertNotIn("SECRET6", out)
        self.assertIn("done", out)
        blob = '{"key": "SECRET7", "auth": "SECRET8", "author": "kunal"}'
        out = redact({"n": blob})["n"]
        self.assertNotIn("SECRET7", out)
        self.assertNotIn("SECRET8", out)
        self.assertIn("kunal", out)
        # Prose mentioning a sort key is not a credential.
        self.assertEqual(redact({"n": "sort key: name"})["n"],
                         "sort key: name")


class M3ScannerBoardOwnShapesTest(unittest.TestCase):
    SHAPES = {"gharbase-api-key": GB_LIVE,
              "gharbase-webhook-secret": WHSEC}

    def test_scanner_and_board_block_each_shape(self):
        for pattern, text in list(self.SHAPES.items()) + [
                ("gharbase-api-key", GB_TEST)]:
            with self.subTest(pattern=pattern, text=text[:12]):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)]
                self.assertIn(pattern, found)
                with self.assertRaises(Exception):
                    board_mod._scan_entry_text(
                        {"brief": text}, "ledger.jsonl", "entry x")

    def test_base64_of_own_key_blocked(self):
        encoded = base64.b64encode(GB_LIVE.encode()).decode()
        found = [f.pattern for f in scanner.scan_text(
            encoded, allow_exemptions=False)]
        self.assertTrue(any("gharbase-api-key" in p for p in found),
                        found)
        with self.assertRaises(Exception):
            board_mod._scan_entry_text(
                {"brief": encoded}, "ledger.jsonl", "entry x")

    def test_parity_and_prefilter_position(self):
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        board_patterns = [s.pattern for s in board_mod._SECRET_SHAPES]
        for name in self.SHAPES:
            pattern = dict(scanner._PATTERNS)[name].pattern
            self.assertIn(pattern, board_patterns)
            index = board_patterns.index(pattern)
            kind, parts = board_mod._SHAPE_PREFILTERS[index]
            self.assertEqual(kind, "any")
            self.assertTrue(
                any(p in self.SHAPES[name] for p in parts),
                (name, parts))

    def test_lookalikes_stay_clean(self):
        negatives = [
            "gb_" + "live_" + "...",
            "gb_" + "live_" + "short." + SECRET43,
            "gb_" + "live_" + "abcdefabcdefabcd" + ".short",
            # 31-char secret: below the parser's 32+ floor
            "gb_" + "live_" + "abcdefabcdefabcd" + "." + "A1b2C3d4" * 3 + "A1b",
            "whsec_" + "short",
            # 21-char whsec_ tail: blocked since Audit31 (Task 635)
            # widened provider prefixes to shorter tails.
            "the webhook secret starts with whsec_ in docs",
        ]
        for text in negatives:
            with self.subTest(text=text[:24]):
                found = [f.pattern for f in scanner.scan_text(
                    text, allow_exemptions=False)
                    if f.pattern in self.SHAPES]
                self.assertEqual(found, [])
                board_mod._scan_entry_text(
                    {"brief": text}, "ledger.jsonl", "entry x")

    def test_minimum_lengths_blocked(self):
        # 32-char API-key secret and 22-char whsec body (16-byte
        # minimum) are the exact floors.
        gb32 = "gb_" + "test_" + "abcdefabcdefabcd" + "." + "A1b2C3d4" * 4
        wh22 = "whsec_" + "B2c3D4e5" * 2 + "B2c3D4"
        for pattern, text in (("gharbase-api-key", gb32),
                              ("gharbase-webhook-secret", wh22)):
            found = [f.pattern for f in scanner.scan_text(
                text, allow_exemptions=False)]
            self.assertIn(pattern, found)
            with self.assertRaises(Exception):
                board_mod._scan_entry_text(
                    {"brief": text}, "ledger.jsonl", "entry x")


if __name__ == "__main__":
    unittest.main()
