"""Task 24 audit-blocker regression tests (H1, H2, H4 + integration list).

Fake demo data only, offline, real HTTP on 127.0.0.1.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import socket
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.backup import (TamperedBackupError, restore_backup,
                             verify_backup)
from gharbase.config import PublicBindRefused, load_or_create_config, validate_bind
from test_integration import (ADMIN_EMAIL, ADMIN_PASSWORD, TEST_AUTH, Client)


class AuditBlockerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-audit-")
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

    # H1: no secret / session material anywhere in the archive bytes.
    def test_h1_backup_archive_contains_no_secrets(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        zip_path = (self.data_dir / "backups"
                    / parsed["data"]["backup"]["filename"])
        config = json.loads((self.data_dir / "config.json").read_text())
        secret = config["secret"]
        session_token = admin.cookie.split("=", 1)[1]
        session_hash = hashlib.sha256(
            session_token.encode("utf-8")).hexdigest()
        with zipfile.ZipFile(zip_path) as zf:
            names = zf.namelist()
            blob = b"".join(zf.read(name) for name in names
                            if not name.endswith("/"))
        self.assertNotIn("data/config.json", names)
        self.assertNotIn(secret.encode(), blob)
        self.assertNotIn(session_token.encode(), blob)
        self.assertNotIn(session_hash.encode(), blob)

    # H2: forged config password/flag cannot open the public-bind gate;
    # only a real strong-password auth admin can.
    def test_h2_public_bind_gate_reads_auth_store_not_config(self):
        forged = Path(self.tmp.name) / "forged"
        forged.mkdir()
        (forged / "config.json").write_text(json.dumps({
            "host": "0.0.0.0", "port": 0, "secret": "x" * 43,
            "admin_password_hash": "scrypt$" + "fake",
            "admin_password_strong": True, "debug": False,
        }))
        with self.assertRaises(PublicBindRefused):
            GharBaseApp(forged, host="0.0.0.0", port=0,
                        auth_config=TEST_AUTH)
        # Unit level: gate opens only with has_strong_admin from auth.
        cfg = load_or_create_config(Path(self.tmp.name) / "unit",
                                    host="0.0.0.0", port=0)
        with self.assertRaises(PublicBindRefused):
            validate_bind(cfg)
        validate_bind(cfg, has_strong_admin=True)  # must not raise
        # Weak-ish first-admin password (passes 10-char policy, fails
        # strong policy) is refused at setup.
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, _, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": "abcdefghij1",
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 400, parsed)
        # After a real strong admin exists, public bind is allowed.
        self.setup_admin()
        self.assertTrue(self.app.auth.has_strong_admin())
        self.app.stop()
        self.app.close()
        public_app = GharBaseApp(self.data_dir, host="0.0.0.0", port=0,
                                 auth_config=TEST_AUTH)
        public_app.server.server_close()
        public_app.close()

    # H4: crafted archive (small claimed size, large actual) aborts while
    # streaming in both verify and restore; nothing is left behind.
    def test_h4_streaming_caps_reject_crafted_archive(self):
        manifest = {
            "format": "gharbase-backup", "version": 1,
            "module_version": "test", "created_at": "2026-12-27T00:00:00Z",
            "encrypted": False, "file_count": 1, "total_bytes": 10,
            "directories": [],
            "files": [{"path": "data/x.txt", "restore_path": "x.txt",
                       "kind": "file", "size": 10,
                       "sha256": "0" * 64}],
            "database": None,
        }
        zip_path = Path(self.tmp.name) / "crafted.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            zf.writestr("data/x.txt", b"\0" * (2 * 1024 * 1024))
        with self.assertRaises(TamperedBackupError):
            verify_backup(zip_path, max_total_bytes=100_000)
        dest = Path(self.tmp.name) / "restore-dest"
        with self.assertRaises(TamperedBackupError):
            restore_backup(zip_path, dest, max_total_bytes=100_000)
        self.assertFalse(dest.exists())
        leftovers = [p.name for p in Path(self.tmp.name).iterdir()
                     if ".restore-" in p.name]
        self.assertEqual(leftovers, [])

    def test_h4_manifest_read_is_capped(self):
        zip_path = Path(self.tmp.name) / "big-manifest.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", " " * (17 * 1024 * 1024))
        with self.assertRaises(TamperedBackupError):
            verify_backup(zip_path)

    # Integration blockers: Host check, CORS deny, drain-or-close,
    # reserved platform table names, realtime per-topic authorization.
    def test_host_cors_and_reserved_names(self):
        admin = self.setup_admin()
        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "GET", "/api/v1/health", headers={"Host": "evil.example.com"},
            use_cookie=False)
        self.assertEqual(status, 403, parsed)
        status, headers, parsed, _ = anon.request(
            "OPTIONS", "/api/v1/tables", use_cookie=False, use_csrf=False)
        self.assertEqual(status, 405, parsed)
        self.assertNotIn("access-control-allow-origin", headers)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "users",
             "columns": [{"name": "a", "type": "text"}]})
        self.assertEqual(status, 400, parsed)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "sessions",
             "columns": [{"name": "a", "type": "text"}]})
        self.assertEqual(status, 400, parsed)

    def test_get_with_body_closes_connection(self):
        sock = socket.create_connection((self.app.host, self.app.port),
                                        timeout=5)
        try:
            sock.sendall(
                b"GET /api/v1/health HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\nContent-Length: 4\r\n\r\nJUNK"
                b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            # Exactly one response; the smuggled second request is not
            # parsed on a reused connection.
            self.assertEqual(data.count(b"HTTP/1.1 200"), 1, data[:200])
        finally:
            sock.close()

    def test_realtime_topic_requires_table_permission(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "private_notes",
             "columns": [{"name": "title", "type": "text"}]})
        self.assertEqual(status, 201, parsed)
        # Default table is admin-only; a member may not subscribe.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com",
             "password": "dusra-lamba-passphrase-43",
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        member = Client(self.app)
        status, headers, parsed, _ = member.request(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com",
             "password": "dusra-lamba-passphrase-43",
             "admin_password": ADMIN_PASSWORD},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        member.adopt_session(headers, parsed)
        status, _, parsed, _ = member.request(
            "GET", "/api/v1/events?table=private_notes")
        self.assertEqual(status, 403, parsed)
        status, _, parsed, _ = member.request(
            "GET", "/api/v1/events?table=nahi_hai")
        self.assertEqual(status, 404, parsed)


if __name__ == "__main__":
    unittest.main()
