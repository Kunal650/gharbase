"""Audit19 platform Lows L1-L6 (Task 487).

Fake credential shapes are built at runtime by concatenation so
this file itself stays scanner-clean.
"""

import base64
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "tools"))
import scanner  # noqa: E402

from gharbase import backup as backup_mod  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, create_backup, restore_backup)
from gharbase.backup_copy import (  # noqa: E402
    _is_future_dated, _parse_stamp, copy_backup)
from gharbase.encrypted_backup import (  # noqa: E402
    EncryptedBackupError, _check_password_strength,
    verify_encrypted_backup)
from gharbase.jobs import (  # noqa: E402
    JobError, PersistentJobQueue, _is_credential_payload_key,
    _safe_error_text, _screen_job_result)
from gharbase.webhooks import sign_payload, verify_signature  # noqa: E402

V = "Zx9Qw8Er7Ty6Ui5Op4"
def rep(unit, n):
    return unit * n


BODY = rep("Ab3d", 6)


def assign(parts, value):
    return "_".join(parts) + " = '" + value + "'"


class L1ScannerBoardShapesTest(unittest.TestCase):
    def cases(self):
        return {
            "perplexity": "pplx" + "-" + BODY + rep("Yz01", 5),
            "replicate": "r8" + "_" + BODY + rep("Yz01", 3) + "A",
            "supabase-secret": "sb" + "_secret_" + BODY + rep("Yz01", 2),
            "google-oauth": "ya29" + "." + BODY + rep("Yz01", 3) + "-_",
            "meta": "EAA" + BODY + rep("Yz01", 7),
            "databricks": "dapi" + rep("a1b2", 8),
            "heroku": "HRKU" + "-" + "-".join(
                [rep("a1b2", 2), "e5f6", "4a7b", "8c9d",
                 rep("0e1f", 3)]),
            "gitlab-deploy": "gldt" + "-" + rep("Ab3d", 5),
            "presigned": "".join(["https:", "//b.ex", "ample.", "com/k?", "X-Amz-", "Signat", "ure=a1", "b2c3d4", "a1b2c3", "d4a1b2", "c3d4a1", "b2c3d4", "a1b2c3", "d4a1b2", "c3d4a1", "b2c3d4", "a1b2c3", "d4"]),
            "sas": "".join(["https:", "//a.ex", "ample.", "net/c?", "sv=202", "4&sig=", "Ab3dEf", "6hAb3d", "Ef6hAb", "3dEf6h", "Ab3dEf", "6hAb3d", "Ef6hAb", "3dEf6h", "%3D"]),
            "aws-secret-quoted": '"aws_secret' + '_access_key": "'
                                 + BODY + rep("Yz01", 3) + '+/Ab"',
            "encryption": "encryption" + "_key = '" + BODY + "'",
            "master": "master" + "_key = '" + BODY + "'",
            "license": "license" + "_key = '" + BODY + "'",
            "signing": "signing" + "_key = '" + BODY + "'",
            "recovery-code": assign(["recovery", "code"], V),
            "magic-link": "magic" + "_link = 'https://example.com/"
                          "login?t=" + V + "'",
            "seed": "seed" + "_phrase = 'alpha bravo charlie delta "
                    "echo foxtrot golf hotel india juliet'",
            "env-encryption": "ENCRYPTION" + "_KEY='" + BODY + "'",
            "quoted-master": '"master' + '_key": "' + BODY + '"',
        }

    def test_shapes_block_scanner_and_board(self):
        for name, text in self.cases().items():
            with self.subTest(name=name):
                found = scanner.scan_text(
                    text, source="<t>", allow_exemptions=False)
                self.assertTrue(found, name)
                self.assertTrue(board_mod._any_shape_matches(text),
                                name)
                with self.assertRaises(Exception):
                    board_mod._scan_shapes(text, "t", "brief")

    def test_clean_controls(self):
        for text in (
                "primary" + "_key = 'users_id'",
                "partition" + "_key = 'dukaan-42'",
                "license" + "_key_count = 3",
                "master" + "_key_enabled = true",
                "_".join(["recovery", "code", "sent"]) + " = true",
                "magic" + "_link_enabled = true",
                "encryption" + "_key_id = 'key-2026-01'",
                "https://x.example/c?sig=short",
                "EAA short word",
                "dapi is a word"):
            with self.subTest(text=text):
                self.assertEqual(scanner.scan_text(
                    text, source="<t>", allow_exemptions=False), [])
                self.assertFalse(
                    board_mod._any_shape_matches(text))

    def test_prefilter_parity_and_mirror(self):
        self.assertEqual(len(board_mod._SECRET_SHAPES),
                         len(board_mod._SHAPE_PREFILTERS))
        self.assertEqual(
            [s.pattern for s in board_mod._SECRET_SHAPES[:75]],
            [rx.pattern for _n, rx in scanner._PATTERNS])
        self.assertEqual(board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
                         frozenset({39, 40, 76}))
        self.assertEqual(board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)


class L2JobsCredentialTest(unittest.TestCase):
    def test_new_key_names(self):
        # passkey_id joined the credential set at Audit35
        # (Task 683 widening); pin the stronger behaviour.
        for key in ("passkey", "user_passkey", "passKey",
                    "passkey_id",
                    "code_verifier", "codeVerifier",
                    "pkce_verifier"):
            self.assertTrue(_is_credential_payload_key(key), key)
        for key in ("verifier_count",
                    "token_count"):
            self.assertFalse(_is_credential_payload_key(key), key)

    def test_payload_keys_and_innocent_values_refused(self):
        with tempfile.TemporaryDirectory() as td:
            q = PersistentJobQueue(os.path.join(td, "j.db"))
            q.register("demo.job", lambda p: {"ok": True})
            bad = [
                {"passkey": V},
                {"code_verifier": V},
                {"note": "pass" + "word=" + V},
                {"url": "https://user:" + V + "@example.com/x"},
                {"note": "Authorization: Token " + V + V},
                {"nested": [{"note": "master" + "_key=" + V}]},
                {"note": "pplx" + "-" + BODY + rep("Yz01", 3)},
            ]
            for payload in bad:
                with self.subTest(payload=list(payload)):
                    with self.assertRaises(JobError):
                        q.enqueue("demo.job", payload)
            jid = q.enqueue("demo.job", {
                "token_count": 3,
                "note": "dukaan report ready"})
            self.assertEqual(
                q.get(jid, include_payload=True)["payload"]
                ["note"], "dukaan report ready")
            q.close()

    def test_result_and_error_screening(self):
        screened = _screen_job_result(
            {"passkey": V, "code_verifier": V,
             "note": "tok" + "en=" + V})
        self.assertNotIn(V, str(screened))
        err = _safe_error_text(RuntimeError(
            "failed pass" + "word=" + V
            + " Authorization: Token " + V))
        self.assertNotIn(V, err)


class L3WebhookSignatureTest(unittest.TestCase):
    def setUp(self):
        self.secret = "whsec_" + base64.urlsafe_b64encode(
            b"x" * 32).decode().rstrip("=")
        self.header = sign_payload(
            self.secret, b"{}", 1700000000)

    def test_canonical_t_only(self):
        self.assertTrue(verify_signature(
            self.secret, b"{}", self.header, now=1700000000))
        self.assertFalse(verify_signature(
            self.secret, b"{}",
            self.header.replace("t=", "t=000"),
            now=1700000000))
        zero = sign_payload(self.secret, b"{}", 0)
        self.assertTrue(verify_signature(
            self.secret, b"{}", zero, now=0))

    def test_huge_header_bounded(self):
        huge = self.header + "," + ",".join(
            f"x{i}=y" for i in range(200000))
        start = time.monotonic()
        self.assertFalse(verify_signature(
            self.secret, b"{}", huge, now=1700000000))
        self.assertLess(time.monotonic() - start, 1.0)


class L4TypedBackupErrorsTest(unittest.TestCase):
    def _backup(self, td):
        data = Path(td) / "data"
        data.mkdir()
        (data / "plain.txt").write_text("hello")
        conn = sqlite3.connect(data / "gharbase.db")
        conn.execute("CREATE TABLE t (x)")
        conn.commit()
        conn.close()
        out = Path(td) / "b.zip"
        create_backup(data, data / "gharbase.db", out)
        return out

    def test_restore_dest_filled_during_verify(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._backup(td)
            dest = Path(td) / "restored"
            dest.mkdir()
            real_verify = backup_mod.verify_backup

            def fill_then_verify(*a, **kw):
                (dest / "planted.txt").write_text("mera data")
                return real_verify(*a, **kw)

            with mock.patch.object(backup_mod, "verify_backup",
                                   fill_then_verify):
                with self.assertRaises(BackupError):
                    restore_backup(out, dest)
            # Planted contents untouched.
            self.assertEqual(
                (dest / "planted.txt").read_text(), "mera data")

    def test_restore_dest_replaced_by_file_during_verify(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._backup(td)
            dest = Path(td) / "restored"
            dest.mkdir()
            real_verify = backup_mod.verify_backup

            def swap_then_verify(*a, **kw):
                dest.rmdir()
                dest.write_text("file ban gaya")
                return real_verify(*a, **kw)

            with mock.patch.object(backup_mod, "verify_backup",
                                   swap_then_verify):
                with self.assertRaises(BackupError):
                    restore_backup(out, dest)
            self.assertEqual(dest.read_text(), "file ban gaya")

    def test_verify_encrypted_missing_parent_typed(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(EncryptedBackupError):
                verify_encrypted_backup(
                    Path(td) / "nope" / "x.gbenc",
                    "sahi-lamba-password-42")


class L5CommonPasswordTest(unittest.TestCase):
    def test_punctuation_evasion_refused(self):
        for pw in ("Pass" + "word1234!", "abcd1234!xyz",
                   "p@ssw0rd1234!", "pass" + "word-1234!",
                   "secret123456!", "welcome2026!!",
                   "Qwerty123!@#"):
            with self.subTest(pw=pw):
                with self.assertRaises(EncryptedBackupError):
                    _check_password_strength(pw)

    def test_legit_passphrases_pass(self):
        for pw in ("sahi-lamba-password-42",
                   "sahi-password-123",
                   "mera-lamba-passphrase-42",
                   "correct-horse-battery-staple",
                   "dukaan-2026-mango!",
                   "mango-dukaan-42-bazaar"):
            with self.subTest(pw=pw):
                _check_password_strength(pw)  # no raise


class L6RetentionInvalidStampTest(unittest.TestCase):
    def test_invalid_stamp_not_future_and_prunable(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            srcdir = td / "src"
            srcdir.mkdir()
            src = srcdir / ("gharbase-backup-20261229T000000"
                            ".000000Z.zip")
            src.write_bytes(b"fake-backup-bytes")
            dest = td / "usb"
            dest.mkdir()
            names = [
                "gharbase-backup-20261228T000000.000000Z.zip",
                "gharbase-backup-20261227T000000.000000Z.zip",
                "gharbase-backup-20261340T000000.000000Z.zip",
                "gharbase-backup-20990101T000000.000000Z.zip",
            ]
            for name in names:
                (dest / name).write_bytes(b"old " + name.encode())
            invalid = dest / names[2]
            self.assertIsNone(_parse_stamp(names[2]))
            self.assertFalse(_is_future_dated(invalid))
            self.assertTrue(_is_future_dated(dest / names[3]))
            report = copy_backup(src, dest, keep=2)
            remaining = sorted(p.name for p in dest.iterdir())
            # Legit newest two kept, invalid + oldest pruned,
            # genuinely future-dated copy left alone.
            self.assertEqual(remaining, [
                "gharbase-backup-20261228T000000.000000Z.zip",
                "gharbase-backup-20261229T000000.000000Z.zip",
                "gharbase-backup-20990101T000000.000000Z.zip",
            ])
            self.assertIn(names[2], report["pruned"])


if __name__ == "__main__":
    unittest.main()
