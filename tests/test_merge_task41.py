"""Task 41 merge regression: restore-from-upload (Task 38) on the wired
app (Task 33) must close/reopen ALL services around the swap.

Before the merge, Task 38's _close/_open_services only handled
auth/tables/storage; audit.db, jobs.db, rate.db and the API-key store
would have kept writing to the pre-restore tree under backups/. This
test proves the merged behaviour end to end over real HTTP:

- a key created before the backup is revoked by the restore
  (Audit2 M17: no API key survives a restore) and a fresh key minted
  after restore works, proving the store reopened on the restored DB;
- a key created after the backup is gone after restore (401);
- the restored audit log records backup.restore and its chain verifies;
- jobs enqueue/process and the rate limiter work on the reopened tree.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from test_backup_ui import (ADMIN_EMAIL, ADMIN_PASSWORD, TEST_AUTH, Client)
from gharbase.app import GharBaseApp

import tempfile


class MergeRestoreWiringTest(unittest.TestCase):
    """Standalone harness (helpers mirrored from test_backup_ui so the
    Task 38 suite is not double-counted by inheritance)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task41-")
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

    def login(self, email, password):
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt_session(headers, parsed)
        return client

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

    def make_key(self, admin, name):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": name, "scopes": ["read:notes"]})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["raw_key"]

    def key_status(self, raw_key):
        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows",
            headers={"Authorization": f"Bearer {raw_key}"},
            use_cookie=False, use_csrf=False)
        return status, parsed

    def test_restore_reopens_wired_services(self):
        admin = self.setup_admin()
        self.make_table_with_row(admin, "backup wali row")
        status, _, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/notes/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": False, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        key_before = self.make_key(admin, "before-backup")
        self.assertEqual(self.key_status(key_before)[0], 200)

        _, _, payload = self.create_and_download_backup(admin)

        key_after = self.make_key(admin, "after-backup")
        self.add_row(admin, "restore se gayab row")
        self.assertEqual(self.key_status(key_after)[0], 200)

        status, _, parsed, _ = self.upload(
            admin, "/api/v1/backup/restore", payload, confirm="RESTORE")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["restore"]["restored"])

        fresh = self.login(ADMIN_EMAIL, ADMIN_PASSWORD)
        self.assertEqual(self.row_titles(fresh), ["backup wali row"])
        # Audit2 M17: restore revokes every restored API key, even one
        # that was live in the backup. A fresh key proves the store
        # reopened on the restored DB.
        self.assertGreaterEqual(
            parsed["data"]["restore"]["api_keys_revoked"], 1)
        self.assertEqual(self.key_status(key_before)[0], 401)
        key_fresh = self.make_key(fresh, "after-restore")
        self.assertEqual(self.key_status(key_fresh)[0], 200)
        status, parsed = self.key_status(key_after)
        self.assertEqual(status, 401, parsed)
        self.assertEqual(parsed["error"]["code"], "invalid_api_key")
        # Audit log reopened on the restored audit.db, restore recorded,
        # hash chain intact.
        status, _, parsed, _ = fresh.request(
            "GET", "/api/v1/audit?action=backup.restore&limit=10")
        self.assertEqual(status, 200, parsed)
        events = parsed["data"]["events"]
        self.assertTrue(any(e["result"] == "success" for e in events),
                        events)
        status, _, parsed, _ = fresh.request("GET", "/api/v1/audit/verify")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["ok"], parsed)
        # Jobs + limiter work on the reopened tree.
        ran = []
        self.app.jobs.register("merge.probe",
                               lambda payload: ran.append(payload) or {})
        self.app.jobs.enqueue("merge.probe", {"n": 41})
        self.assertEqual(self.app.jobs.process_due(), 1)
        self.assertEqual(ran, [{"n": 41}])
        self.app.rate_check("api_user", ip="127.0.0.1", user_id="probe")


if __name__ == "__main__":
    unittest.main()
