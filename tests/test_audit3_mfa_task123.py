"""Task 123 — Audit3 M2/M3: admin MFA reset step-up + restore rollback.

M2: reset-mfa needs the acting admin's password; self-reset also a
valid MFA/recovery code. M3: no recovery code survives a restore,
pending enrolments die, TOTP counter advances past now, and the
verify/restore responses warn in Hindi first.
Fake data only, offline.
Run: python3 -m unittest tests.test_audit3_mfa_task123 -v
"""
from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp, restore_with_session_revoke
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           InvalidMfaCode)
from gharbase.totp import decode_secret_b32, totp_at

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "pehli-lambi-chabi-123x"
MEMBER_PW = "dusri-lambi-chabi-456x"


def enrol(auth, user_id, password):
    begun = auth.begin_mfa_enrolment(user_id, password)
    secret = begun["secret"]
    code = totp_at(decode_secret_b32(secret), time.time())
    confirmed = auth.confirm_mfa_enrolment(user_id, code,
                                           password=password)  # Audit6 L4
    return secret, confirmed["recovery_codes"]


class TestResetStepUp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.auth = AuthService(str(Path(self.tmp.name) / "g.db"),
                                TEST_AUTH)
        self.addCleanup(self.auth.close)
        self.admin = self.auth.create_user("admin@example.com", ADMIN_PW,
                                           role="admin")
        self.member = self.auth.create_user("member@example.com",
                                            MEMBER_PW)
        self.secret, self.codes = enrol(self.auth, self.member["id"],
                                        MEMBER_PW)

    def test_reset_without_or_wrong_admin_password_refused(self):
        for pw in ("", "galat-password-123x", MEMBER_PW):
            with self.assertRaises(InvalidCredentials):
                self.auth.admin_reset_mfa(
                    self.member["id"], admin_id=self.admin["id"],
                    admin_password=pw)
        self.assertTrue(self.auth.mfa_status(self.member["id"])["enabled"])

    def test_reset_other_user_with_step_up_works(self):
        self.assertTrue(self.auth.admin_reset_mfa(
            self.member["id"], admin_id=self.admin["id"],
            admin_password=ADMIN_PW))
        self.assertFalse(
            self.auth.mfa_status(self.member["id"])["enabled"])

    def test_self_reset_needs_code_too(self):
        secret, codes = enrol(self.auth, self.admin["id"], ADMIN_PW)
        with self.assertRaises(InvalidMfaCode):
            self.auth.admin_reset_mfa(
                self.admin["id"], admin_id=self.admin["id"],
                admin_password=ADMIN_PW)
        with self.assertRaises(InvalidMfaCode):
            self.auth.admin_reset_mfa(
                self.admin["id"], admin_id=self.admin["id"],
                admin_password=ADMIN_PW, code="000000")
        self.assertTrue(self.auth.mfa_status(self.admin["id"])["enabled"])
        self.assertTrue(self.auth.admin_reset_mfa(
            self.admin["id"], admin_id=self.admin["id"],
            admin_password=ADMIN_PW, code=codes[0]))
        self.assertFalse(self.auth.mfa_status(self.admin["id"])["enabled"])


class TestRestoreMfaRollback(unittest.TestCase):
    def test_recovery_codes_do_not_survive_restore(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        self.addCleanup(app.close)
        admin = app.auth.create_user("admin@example.com", ADMIN_PW,
                                     role="admin")
        secret, codes = enrol(app.auth, admin["id"], ADMIN_PW)
        info = app.create_backup_file(actor="admin@example.com")
        backup_path = app.backups_dir / info["filename"]

        # Verify summary warns BEFORE restore (Audit3 M3).
        summary = app.verify_backup_file(info["filename"])
        self.assertTrue(
            summary["mfa_recovery_codes_revoked_on_restore"])
        self.assertIn("recovery codes", summary["mfa_warning_hi"])

        # Spend a recovery code after the backup, then restore.
        challenge = app.auth.authenticate(
            "admin@example.com", ADMIN_PW)["challenge_token"]
        app.auth.complete_mfa_login(challenge, codes[0])
        dest = Path(tmp.name) / "restored"
        report = restore_with_session_revoke(backup_path, dest)
        self.assertEqual(report["mfa_enrolments_restored"], 1)
        self.assertEqual(report["mfa_recovery_codes_revoked"], 10)
        self.assertIn("recovery codes", report["mfa_warning_hi"])

        restored = AuthService(str(dest / "gharbase.db"), TEST_AUTH)
        self.addCleanup(restored.close)
        status = restored.mfa_status(admin["id"])
        self.assertTrue(status["enabled"])           # enrolment travels
        self.assertEqual(status["recovery_codes_remaining"], 0)
        # Spent code does not revive; current TOTP cannot replay.
        for bad in (codes[0], codes[1],
                    totp_at(decode_secret_b32(secret), time.time())):
            ch = restored.authenticate(
                "admin@example.com", ADMIN_PW)["challenge_token"]
            with self.assertRaises(InvalidMfaCode):
                restored.complete_mfa_login(ch, bad)


if __name__ == "__main__":
    unittest.main()
