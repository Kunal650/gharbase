"""Task 38 tests: backup download/restore UI routes + trilingual errors.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake demo
data only, fully offline. Run from the task38-backup-ui directory:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import http.client
import io
import json
import re
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import ERROR_MESSAGES, ApiError, GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.backup import create_backup

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "mera-lamba-p" + "assphrase-42"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "dusra-lamba-passphrase-43"
DEVANAGARI = re.compile(r"[\u0900-\u097f]")


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None, raw=False,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            if raw:
                data = body
            else:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if use_csrf and self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {}
        for name, value in resp.getheaders():
            resp_headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = None
        if payload and "application/json" in (
                resp_headers.get("content-type", [""])[0]):
            parsed = json.loads(payload.decode("utf-8"))
        return resp.status, resp_headers, parsed, payload

    def adopt_session(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class BackupUiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task38-")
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
            self.assertIn(field, error)
            self.assertTrue(error[field].strip(), field)
        self.assertRegex(error["message_hi"], DEVANAGARI)
        self.assertNotEqual(error["message_hi"], error["message_hinglish"])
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

    def create_and_download_backup(self, admin):
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        backup = parsed["data"]["backup"]
        self.assertFalse(backup["encrypted"])
        self.assertRegex(backup["warning_hi"], DEVANAGARI)
        status, headers, _, payload = admin.request(
            "GET", f"/api/v1/backup/{backup['filename']}/download",
            headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status, 200)
        return backup["filename"], headers, payload

    def upload(self, client, path, payload, confirm=None, use_csrf=True):
        headers = {"Content-Type": "application/zip",
                   "X-Admin-Password": ADMIN_PASSWORD}
        if confirm is not None:
            headers["X-Confirm-Restore"] = confirm
        return client.request("POST", path, payload, headers=headers,
                              raw=True, use_csrf=use_csrf)

    # -- download ----------------------------------------------------------
    def test_download_admin_only_with_warning_headers(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin)
        filename, headers, payload = self.create_and_download_backup(admin)
        self.assertEqual(headers["content-type"], ["application/zip"])
        self.assertIn(f'filename="{filename}"',
                      headers["content-disposition"][0])
        self.assertEqual(headers["x-gharbase-backup-encrypted"], ["false"])
        self.assertIn("NOT encrypted", headers["x-gharbase-warning"][0])
        on_disk = (self.data_dir / "backups" / filename).read_bytes()
        self.assertEqual(payload, on_disk)
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(payload)))

        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "GET", f"/api/v1/backup/{filename}/download", use_cookie=False)
        self.assertEqual(status, 401)
        self.assert_trilingual(parsed)

        member = self.make_member(admin)
        status, _, parsed, _ = member.request(
            "GET", f"/api/v1/backup/{filename}/download")
        self.assertEqual(status, 403)
        self.assert_trilingual(parsed)

    def test_download_traversal_and_symlink_escape_denied(self):
        admin = self.setup_admin()
        filename, _, _ = self.create_and_download_backup(admin)
        secret = json.loads(
            (self.data_dir / "config.json").read_text())["secret"]
        attempts = [
            "/api/v1/backup/..%2Fconfig.json/download",
            "/api/v1/backup/%2e%2e%2fconfig.json/download",
            "/api/v1/backup/....//config.json/download",
            "/api/v1/backup/config.json/download",
            f"/api/v1/backup/{filename}%2F..%2Fconfig.json/download",
            "/api/v1/backup/gharbase-backup-20000101T000000.000000Z.zip"
            "/download",  # well-formed name, does not exist
        ]
        for path in attempts:
            status, _, parsed, payload = admin.request(
                "GET", path, headers={"X-Admin-Password": ADMIN_PASSWORD})
            # Audit2 Low 16: %2f / // shapes refused 400 at dispatch.
            expected = 400 if ("%2f" in path.lower()
                               or "//" in path) else 404
            self.assertEqual(status, expected, path)
            self.assert_trilingual(parsed)
            self.assertNotIn(secret.encode(), payload)
        # A symlink with a valid backup name pointing outside backups/.
        link = (self.data_dir / "backups"
                / "gharbase-backup-20000101T000001.000000Z.zip")
        link.symlink_to(self.data_dir / "config.json")
        status, _, parsed, payload = admin.request(
            "GET", f"/api/v1/backup/{link.name}/download", headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status, 404)
        self.assertNotIn(secret.encode(), payload)

    # -- restore -----------------------------------------------------------
    def test_restore_roundtrip_verify_confirm_safety_and_relogin(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin, "backup wali row")
        filename, _, payload = self.create_and_download_backup(admin)
        self.add_row(admin, "restore ke baad gayab")
        config_before = (self.data_dir / "config.json").read_bytes()

        # Verify first: summary, nothing changes.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", payload)
        self.assertEqual(status, 200, parsed)
        summary = parsed["data"]["backup"]
        self.assertTrue(summary["ok"])
        self.assertFalse(summary["encrypted"])
        self.assertRegex(summary["warning_hi"], DEVANAGARI)
        self.assertEqual(summary["database_row_counts"]["notes"], 1)
        self.assertEqual(len(self.row_titles(admin)), 2)

        # No confirmation / wrong confirmation: refused, nothing changes.
        for confirm in (None, "yes", "restore"):
            status, _, parsed, _ = self.upload(
                admin, "/api/v1/backup/restore", payload, confirm=confirm)
            self.assertEqual(status, 409, parsed)
            self.assertEqual(self.assert_trilingual(parsed)["code"],
                             "confirmation_required")
        self.assertEqual(len(self.row_titles(admin)), 2)

        # Confirmed restore.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", payload, confirm="RESTORE")
        self.assertEqual(status, 200, parsed)
        result = parsed["data"]["restore"]
        self.assertTrue(result["restored"])
        self.assertTrue(result["sessions_revoked"])
        self.assertTrue(result["login_required"])
        # Safety backup + pre-restore copy kept; original backup preserved.
        names = {p.name for p in (self.data_dir / "backups").glob("*.zip")}
        self.assertIn(filename, names)
        self.assertIn(result["safety_backup"], names)
        self.assertTrue((self.data_dir / result["pre_restore_copy"]
                         / "gharbase.db").is_file())
        # Server secret untouched.
        self.assertEqual((self.data_dir / "config.json").read_bytes(),
                         config_before)
        # Old session revoked; fresh login sees the restored data.
        status, _, parsed, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        fresh = self.login(ADMIN_EMAIL, ADMIN_PASSWORD)
        self.assertEqual(self.row_titles(fresh), ["backup wali row"])

    def test_tampered_archive_refused_and_live_data_unchanged(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin, "asli row")
        _, _, payload = self.create_and_download_backup(admin)
        # Rebuild the ZIP with one payload byte flipped (hash mismatch).
        tampered = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(payload)) as src, \
                zipfile.ZipFile(tampered, "w") as dst:
            for info in src.infolist():
                data = src.read(info.filename)
                if info.filename == "data/gharbase.db":
                    data = data[:-1] + bytes([data[-1] ^ 0xFF])
                dst.writestr(info.filename, data)
        backups_before = sorted(
            p.name for p in (self.data_dir / "backups").glob("*.zip"))

        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", tampered.getvalue())
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_invalid")

        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", tampered.getvalue(),
            confirm="RESTORE")
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_invalid")
        # Nothing changed, and no safety backup was taken for a refusal.
        self.assertEqual(self.row_titles(admin), ["asli row"])
        self.assertEqual(sorted(p.name for p in
                                (self.data_dir / "backups").glob("*.zip")),
                         backups_before)

    def test_archive_with_config_json_refused(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin)
        crafted = Path(self.tmp.name) / "crafted.zip"
        create_backup(self.data_dir, self.data_dir / "gharbase.db",
                      crafted, include_secrets=True)
        self.assertIn("data/config.json",
                      zipfile.ZipFile(crafted).namelist())
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", crafted.read_bytes())
        self.assertEqual(status, 400, parsed)
        self.assertEqual(self.assert_trilingual(parsed)["code"],
                         "backup_invalid")

    def test_restore_authz_csrf_and_size_cap(self):
        admin = self.setup_admin()
        _, _, payload = self.create_and_download_backup(admin)
        member = self.make_member(admin)
        for client, expected in ((member, 403),):
            status, _, parsed, _ = self.upload(
                client, "/api/v1/backup/restore/verify", payload)
            self.assertEqual(status, expected)
            self.assert_trilingual(parsed)
            status, _, parsed, _ = self.upload(
                client, "/api/v1/backup/restore", payload, confirm="RESTORE")
            self.assertEqual(status, expected)
            self.assert_trilingual(parsed)
        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/backup/restore", payload,
            headers={"Content-Type": "application/zip",
                     "X-Confirm-Restore": "RESTORE"},
            raw=True, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401)
        self.assert_trilingual(parsed)
        # Admin without CSRF token.
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", payload, confirm="RESTORE",
            use_csrf=False)
        self.assertEqual(status, 403)
        self.assertEqual(self.assert_trilingual(parsed)["code"], "csrf")
        # Size cap.
        self.app.max_backup_upload_bytes = 16
        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore/verify", payload)
        self.assertEqual(status, 413)
        self.assert_trilingual(parsed)

    # -- trilingual envelopes ------------------------------------------------
    def test_error_envelope_languages_across_routes(self):
        admin = self.setup_admin()
        member = self.make_member(admin)
        anon = Client(self.app)
        cases = [
            anon.request("GET", "/api/v1/auth/me", use_cookie=False),
            anon.request("GET", "/api/v1/aisi-route-nahi", use_cookie=False),
            anon.request("OPTIONS", "/api/v1/backup", use_cookie=False),
            member.request("GET", "/api/v1/backup"),
            admin.request("POST", "/api/v1/auth/login", b"{not json",
                          headers={"Content-Type": "application/json"},
                          raw=True, use_cookie=False, use_csrf=False),
            admin.request("POST", "/api/v1/auth/login", b"{}",
                          headers={"Content-Type": "text/plain"},
                          raw=True, use_cookie=False, use_csrf=False),
            anon.request("POST", "/api/v1/auth/login",
                         {"email": ADMIN_EMAIL, "password": "galat-pass"},
                         use_cookie=False, use_csrf=False),
        ]
        for status, _, parsed, _ in cases:
            self.assertGreaterEqual(status, 400)
            self.assert_trilingual(parsed)

    def test_error_catalog_hi_is_devanagari_and_fallback_works(self):
        for code, (hi, hinglish) in ERROR_MESSAGES.items():
            self.assertRegex(hi, DEVANAGARI, code)
            self.assertTrue(hinglish.strip(), code)
        unknown = ApiError(500, "koi_naya_code", "Something new broke.")
        self.assertRegex(unknown.message_hi, DEVANAGARI)
        self.assertTrue(unknown.message_hinglish.strip())

    def test_dashboard_wires_download_and_restore(self):
        dashboard = (Path(__file__).resolve().parent.parent
                     / "gharbase" / "dashboard")
        js = (dashboard / "app.js").read_text(encoding="utf-8")
        html = (dashboard / "index.html").read_text(encoding="utf-8")
        for marker in ("/download", "/api/v1/backup/restore/verify",
                       "/api/v1/backup/restore", "X-Confirm-Restore",
                       "backup_download_confirm", "restore_verified"):
            self.assertIn(marker, js)
        for marker in ('id="restore-file"', 'id="restore-confirm"',
                       'id="restore-verify-btn"', 'id="restore-btn"'):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
