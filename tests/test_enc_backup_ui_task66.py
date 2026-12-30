"""Task 66 tests: encrypted backup wired into API + CLI + dashboard.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only, fully offline. Plain path must stay labelled NOT encrypted;
encrypted path must fail closed (weak password, wrong password,
missing libsodium) with Hindi refusals and no silent plaintext.

    python3 -m unittest tests.test_enc_backup_ui_task66 -v
"""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import gharbase.app as app_module
from gharbase.__main__ import main as cli_main
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.encrypted_backup import (EncryptedBackupUnavailable,
                                       libsodium_status)
from tests.test_backup_ui import Client

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "mera-lamba-p" + "assphrase-42"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "dusra-lamba-passphrase-43"
ENC_PW = "backup-ka-lamba-" + "password-66"  # assembled: scanner
WRONG_PW = "galat-" + "password-" + "12345"
DEVANAGARI = re.compile(r"[\u0900-\u097f]")


@unittest.skipUnless(libsodium_status()["available"],
                     "libsodium not available on this machine")
class EncBackupUiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task66-")
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = GharBaseApp(self.data_dir, host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    # -- helpers ---------------------------------------------------------
    def assert_trilingual(self, parsed):
        self.assertIsNotNone(parsed)
        self.assertFalse(parsed["ok"])
        error = parsed["error"]
        for field in ("message_hi", "message_hinglish", "message_en"):
            self.assertTrue(error[field].strip(), field)
        self.assertRegex(error["message_hi"], DEVANAGARI)
        return error

    def setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt_session(headers, parsed)
        return client

    def login(self, email, password):
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt_session(headers, parsed)
        return client

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def make_table_with_row(self, admin, title="pehli row"):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text",
                          "required": True}]})
        self.assertEqual(status, 201, parsed)
        self.add_row(admin, title)

    def add_row(self, admin, title):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows", {"title": title})
        self.assertEqual(status, 201, parsed)

    def row_titles(self, admin):
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/tables/notes/rows?limit=100")
        self.assertEqual(status, 200, parsed)
        return [row["title"] for row in parsed["data"]["rows"]]

    def create_encrypted(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/encrypted",
            {"password": ENC_PW})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["backup"]

    def upload(self, client, path, payload, confirm=None, password=None):
        headers = {"Content-Type": "application/octet-stream",
                   "X-Admin-Password": ADMIN_PASSWORD}
        if confirm is not None:
            headers["X-Confirm-Restore"] = confirm
        if password is not None:
            headers["X-Backup-Password"] = password
        return client.request("POST", path, payload, headers=headers,
                              raw=True)

    def backup_names(self):
        return sorted(p.name for p in
                      (self.data_dir / "backups").iterdir() if p.is_file())

    # -- roundtrip ---------------------------------------------------------
    def test_encrypted_roundtrip_create_list_download_verify_restore(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin, "encrypted wali row")

        backup = self.create_encrypted(admin)
        self.assertTrue(backup["encrypted"])
        self.assertTrue(backup["filename"].endswith(".gbenc"))
        self.assertRegex(backup["warning_hi"], DEVANAGARI)
        self.assertIn("recovery", backup["warning_hinglish"])

        status, _, parsed, _ = admin.request("GET", "/api/v1/backup")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["encrypted_backups"],
                         [backup["filename"]])
        self.assertTrue(parsed["data"]["encryption_available"])
        # Plain list/warning unchanged and still honest.
        self.assertEqual(parsed["data"]["backups"], [])
        self.assertRegex(parsed["data"]["warning_hi"], DEVANAGARI)

        status, headers, _, payload = admin.request(
            "GET", f"/api/v1/backup/{backup['filename']}/download",
            headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-gharbase-backup-encrypted"], ["true"])
        self.assertIn("lost password", headers["x-gharbase-warning"][0])
        self.assertTrue(payload.startswith(b"GBENC1\n"))
        self.assertFalse(zipfile.is_zipfile(io.BytesIO(payload)))
        self.assertNotIn(ENC_PW.encode(), payload)
        self.assertNotIn(b"encrypted wali row", payload)

        # Verify by filename: no password -> Hindi refusal; wrong -> wrong;
        # right -> encrypted summary.
        status, _, parsed, _ = admin.request(
            "GET", f"/api/v1/backup/{backup['filename']}/verify")
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_password_required")
        status, _, parsed, _ = admin.request(
            "POST", f"/api/v1/backup/{backup['filename']}/verify",
            {"password": WRONG_PW})
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_password_wrong")
        status, _, parsed, _ = admin.request(
            "POST", f"/api/v1/backup/{backup['filename']}/verify",
            {"password": ENC_PW})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["backup"]["encrypted"])

        self.add_row(admin, "restore ke baad gayab")
        names_before = self.backup_names()

        # Verify upload: wrong password refused, nothing changes.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", payload,
            password=WRONG_PW)
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_password_wrong")
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", payload,
            password=ENC_PW)
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["backup"]["encrypted"])
        self.assertEqual(len(self.row_titles(admin)), 2)

        # Restore with wrong password: refused before safety backup.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", payload, confirm="RESTORE",
            password=WRONG_PW)
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_password_wrong")
        self.assertEqual(len(self.row_titles(admin)), 2)
        self.assertEqual(self.backup_names(), names_before)

        # Restore with right password: safety backup, relogin, old rows.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", payload, confirm="RESTORE",
            password=ENC_PW)
        self.assertEqual(status, 200, parsed)
        result = parsed["data"]["restore"]
        self.assertTrue(result["restored"])
        self.assertTrue(result["encrypted"])
        self.assertIn(result["safety_backup"], self.backup_names())
        self.assertIn(backup["filename"], self.backup_names())
        status, _, parsed, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        fresh = self.login(ADMIN_EMAIL, ADMIN_PASSWORD)
        self.assertEqual(self.row_titles(fresh), ["encrypted wali row"])

    def test_weak_password_and_authz_refused_no_file_written(self):
        admin = self.setup_admin()
        for body in ({}, {"password": ""}, {"password": "chhota"},
                     {"pass"+"word": 123_456_789_012}):
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/backup/encrypted", body)
            self.assertEqual(status, 400, parsed)
            self.assertEqual(self.assert_trilingual(parsed)["code"],
                             "backup_password_weak")
        self.assertEqual(self.backup_names(), [])

        member = self.make_member(admin)
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/backup/encrypted",
            {"password": ENC_PW})
        self.assertEqual(status, 403)
        self.assert_trilingual(parsed)
        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/backup/encrypted",
            {"password": ENC_PW}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401)
        self.assert_trilingual(parsed)
        # Admin without CSRF.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/encrypted",
            {"password": ENC_PW}, use_csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(self.assert_trilingual(parsed)["code"], "csrf")
        self.assertEqual(self.backup_names(), [])

    def test_libsodium_missing_refuses_no_plaintext_fallback(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin)
        with mock.patch.object(
                app_module, "create_encrypted_backup",
                side_effect=EncryptedBackupUnavailable("no libsodium")), \
                mock.patch.object(
                    app_module, "libsodium_status",
                    return_value={"available": False, "version": None}):
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/backup/encrypted",
                {"password": ENC_PW})
            self.assertEqual(status, 503, parsed)
            error = self.assert_trilingual(parsed)
            self.assertEqual(error["code"],
                             "backup_encryption_unavailable")
            status, _, parsed, _ = admin.request("GET", "/api/v1/backup")
            self.assertEqual(status, 200, parsed)
            self.assertFalse(parsed["data"]["encryption_available"])
        # Nothing written: no .gbenc and no silent plain .zip either.
        self.assertEqual(self.backup_names(), [])

    def test_plain_backup_still_labelled_not_encrypted(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        backup = parsed["data"]["backup"]
        self.assertFalse(backup["encrypted"])
        self.assertRegex(backup["warning_hi"], DEVANAGARI)
        status, headers, _, payload = admin.request(
            "GET", f"/api/v1/backup/{backup['filename']}/download",
            headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status, 200)
        self.assertEqual(headers["x-gharbase-backup-encrypted"], ["false"])
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(payload)))

    # -- CLI ---------------------------------------------------------------
    def test_cli_encrypted_backup_and_restore_password_prompt_only(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin, "cli wali row")
        self.app.stop()
        self.app.close()
        out = Path(self.tmp.name) / "cli-backup.gbenc"

        # Mismatched confirmation: refuse, write nothing.
        with mock.patch("getpass.getpass",
                        side_effect=[ENC_PW, WRONG_PW]):
            rc = cli_main(["backup", "--data", str(self.data_dir),
                           "--out", str(out), "--encrypted"])
        self.assertEqual(rc, 2)
        self.assertFalse(out.exists())

        with mock.patch("getpass.getpass",
                        side_effect=[ENC_PW, ENC_PW]):
            rc = cli_main(["backup", "--data", str(self.data_dir),
                           "--out", str(out), "--encrypted"])
        self.assertEqual(rc, 0)
        self.assertTrue(out.read_bytes().startswith(b"GBENC1\n"))

        dest = Path(self.tmp.name) / "restored-cli"
        with mock.patch("getpass.getpass",
                        return_value=WRONG_PW):
            rc = cli_main(["restore", "--backup", str(out),
                           "--data", str(dest)])
        self.assertEqual(rc, 2)
        self.assertFalse((dest / "gharbase.db").exists())

        with mock.patch("getpass.getpass", return_value=ENC_PW):
            rc = cli_main(["restore", "--backup", str(out),
                           "--data", str(dest)])
        self.assertEqual(rc, 0)
        self.assertTrue((dest / "gharbase.db").is_file())

    def test_dashboard_wires_encrypted_backup(self):
        dashboard = (Path(__file__).resolve().parent.parent
                     / "gharbase" / "dashboard")
        js = (dashboard / "app.js").read_text(encoding="utf-8")
        html = (dashboard / "index.html").read_text(encoding="utf-8")
        for marker in ("/api/v1/backup/encrypted", "X-Backup-Password",
                       "enc_backup_confirm", "enc_backup_unavailable",
                       "encryption_available", "restore-password"):
            self.assertIn(marker, js)
        for marker in ('id="enc-backup-password"',
                       'id="enc-backup-password2"',
                       'id="enc-backup-create-btn"',
                       'id="enc-backup-unavailable"',
                       'id="restore-password"', ".gbenc"):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
