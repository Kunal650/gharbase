"""Audit6 platform Mediums M1-M3 regression tests (Task 229).

M1: restore revocation follows report["database_path"], not a
hardcoded gharbase.db (custom-DB CLI + encrypted paths).
M2: crafted backup cannot land its database at runtime/secret
paths; plain secret-path file entries are ignored on restore.
M3: webhook delivery rebuilds payload from an allowlist; extra
stored keys and poisoned webhook.test payloads never leave.
Fake data, fake transport/resolver only.
"""
from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import encrypted_backup as eb
from gharbase.backup import (TamperedBackupError, _main as backup_main,
                             create_backup, is_secret_restore_path,
                             restore_backup, verify_backup)
from gharbase.webhooks import WebhookResponse, WebhookService

PUBLIC_IP = "93.184.216.34"


def make_custom_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'demo@example.in')")
    conn.execute("CREATE TABLE sessions (id TEXT)")
    conn.execute("INSERT INTO sessions VALUES ('old-session')")
    conn.execute("CREATE TABLE api_keys (id TEXT, revoked_at REAL)")
    conn.execute("INSERT INTO api_keys VALUES ('k1', NULL)")
    conn.execute("CREATE TABLE api_key_rate_events (id INTEGER)")
    conn.commit()
    conn.close()


class Audit6PlatformTask229Test(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t229-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        (self.data / "storage").mkdir(parents=True)
        (self.data / "storage" / "note.txt").write_text("namaste")
        self.custom_db = self.root / "elsewhere" / "custom.db"
        make_custom_db(self.custom_db)
        self.archive = self.root / "backup.zip"
        create_backup(self.data, self.custom_db, self.archive)

    def _assert_revoked(self, db_file: Path):
        conn = sqlite3.connect(str(db_file))
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
            self.assertIsNotNone(conn.execute(
                "SELECT revoked_at FROM api_keys WHERE id='k1'"
            ).fetchone()[0])
        finally:
            conn.close()

    # -- M1 ---------------------------------------------------------------
    def test_m1_cli_restore_revokes_custom_db(self):
        dest = self.root / "restored-cli"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = backup_main(["restore", str(self.archive),
                              "--dest", str(dest)])
        self.assertEqual(rc, 0)
        report = json.loads(out.getvalue())
        self.assertTrue(report["sessions_revoked"])
        self.assertEqual(report["api_keys_revoked"], 1)
        self._assert_revoked(dest / "database" / "custom.db")

    def test_m1_encrypted_restore_revokes_custom_db(self):
        dest = self.root / "restored-enc"

        def fake_decrypt(enc, plain, password, **kw):
            Path(plain).write_bytes(self.archive.read_bytes())
            return {}

        with mock.patch.object(eb, "decrypt_backup_file", fake_decrypt):
            report = eb.restore_encrypted_backup(
                self.root / "x.gbenc", dest, "demo-password-123")
        self.assertTrue(report["sessions_revoked"])
        self.assertEqual(report["api_keys_revoked"], 1)
        self._assert_revoked(dest / "database" / "custom.db")

    # -- M2 ---------------------------------------------------------------
    def _crafted(self, mutate, extra=None):
        with zipfile.ZipFile(self.archive) as zf:
            manifest = json.loads(zf.read("manifest.json"))
            payload = {n: zf.read(n) for n in zf.namelist()
                       if n != "manifest.json"}
        mutate(manifest)
        if extra:
            payload.update(extra)
        manifest["file_count"] = len(manifest["files"])
        manifest["total_bytes"] = sum(e["size"] for e in manifest["files"])
        crafted = self.root / "crafted.zip"
        with zipfile.ZipFile(crafted, "w") as zf:
            zf.writestr("manifest.json", json.dumps(manifest))
            for name, blob in payload.items():
                zf.writestr(name, blob)
        return crafted

    def test_m2_database_at_runtime_or_secret_path_refused(self):
        for target in ("email.db", "config.json", "webhooks.db",
                       "outbox/x.db", "rate.db", "backups/x.db",
                       "reports/x.db", "storage/tmp/x.db"):
            with self.subTest(target=target):
                def mutate(manifest, target=target):
                    manifest["database"]["restore_path"] = target
                    for entry in manifest["files"]:
                        if entry["kind"] == "database":
                            entry["restore_path"] = target
                crafted = self._crafted(mutate)
                with self.assertRaises(TamperedBackupError):
                    verify_backup(crafted)
                dest = self.root / "restored-crafted"
                with self.assertRaises(TamperedBackupError):
                    restore_backup(crafted, dest)
                self.assertFalse(dest.exists())

    def test_m2_plain_secret_file_entry_ignored_on_restore(self):
        blob = b'{"secret": "crafted"}'

        def mutate(manifest):
            manifest["files"].append({
                "path": "data/config.json", "restore_path": "config.json",
                "kind": "file", "size": len(blob),
                "sha256": hashlib.sha256(blob).hexdigest()})
            manifest["directories"] = list(
                manifest.get("directories", [])) + ["outbox", "backups"]

        crafted = self._crafted(mutate, {"data/config.json": blob})
        dest = self.root / "restored-plain"
        report = restore_backup(crafted, dest)
        self.assertIn("config.json", report["ignored_files"])
        self.assertFalse((dest / "config.json").exists())
        self.assertFalse((dest / "outbox").exists())
        self.assertFalse((dest / "backups").exists())
        self.assertTrue(is_secret_restore_path("config.json"))
        self.assertFalse(is_secret_restore_path("gharbase.db"))

    # -- M3 ---------------------------------------------------------------
    def test_m3_webhook_rebuild_allowlist(self):
        requests = []

        def transport(request):
            requests.append(request)
            return WebhookResponse(200, {})

        svc = WebhookService(
            self.root / "webhooks.db", server_secret="demo-se" + "cret-229",
            transport=transport,
            resolver=lambda host: [PUBLIC_IP])
        self.addCleanup(svc.close)
        ep, _secret = svc.create_endpoint(
            "hook", "https://hooks.example.com/gb", fields=["name"])
        svc.enqueue_event("grahak", "row.created",
                          {"id": 7, "name": "Ram", "phone": "9000000001"})
        # Poison the stored payload: extra top-level + data keys.
        conn = sqlite3.connect(str(self.root / "webhooks.db"))
        row = conn.execute(
            "SELECT id, payload_json FROM webhook_deliveries").fetchone()
        payload = json.loads(row[1])
        payload["extra_secret"] = "FAKE-EXTRA"
        payload["data"]["phone"] = "9000000001"
        payload["event"] = "row.deleted"
        conn.execute("UPDATE webhook_deliveries SET payload_json=? "
                     "WHERE id=?", (json.dumps(payload), row[0]))
        conn.commit()
        conn.close()
        result = svc.deliver_one(row[0])
        self.assertEqual(result["status"], "delivered")
        sent = json.loads(requests[-1].body)
        self.assertNotIn("extra_secret", sent)
        self.assertEqual(sent["event"], "row.created")
        self.assertEqual(sent["data"], {"id": 7, "name": "Ram"})

        # Poisoned webhook.test payload sends only the fixed ping.
        delivery_id = svc.enqueue_test(ep["id"])
        conn = sqlite3.connect(str(self.root / "webhooks.db"))
        conn.execute(
            "UPDATE webhook_deliveries SET payload_json=? WHERE id=?",
            (json.dumps({"data": {"secret": "FAKE-TEST-EXTRA"},
                         "extra": 1}), delivery_id))
        conn.commit()
        conn.close()
        result = svc.deliver_one(delivery_id)
        self.assertEqual(result["status"], "delivered")
        sent = json.loads(requests[-1].body)
        self.assertNotIn("extra", sent)
        self.assertEqual(set(sent["data"]), {"message"})
        self.assertNotIn("FAKE-TEST-EXTRA", requests[-1].body.decode())


if __name__ == "__main__":
    unittest.main()
