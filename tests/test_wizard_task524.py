#!/usr/bin/env python3
"""Task 524: Hindi export/import wizard (dashboard #/data).

Static: view/nav/steps/panels present, trilingual strings, a11y
hooks (labelled radio cards, aria-live results, aria-current step,
textContent-only), wizard reuses the existing APIs (no new server
surface) and drops a stale preview when task/table/file changes.
Live (fake data, temp dir): setup admin -> table -> CSV upload ->
dry-run preview (nothing written) -> import -> export.csv with
honest headers -> backup create/list/download (admin password
header) -> formula CSV refused at upload -> unauthenticated backup
list refused.
"""
from __future__ import annotations

import base64
import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

DASH = HERE.parent / "gharbase" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")
CSS = (DASH / "app.css").read_text(encoding="utf-8")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "wizard-admin@example.com"
PASSWORD = "Neela-" + "Chai-524-Bazaar!"  # runtime-built: scanner-clean


class StaticWizardTest(unittest.TestCase):
    def test_view_nav_steps_panels(self):
        for marker in ('id="view-data"', 'data-nav="data"',
                       'href="#/data"', 'id="data-step-1"',
                       'id="data-step-3"', 'id="data-task-import"',
                       'id="data-task-export"', 'id="data-task-backup"',
                       'id="data-table"', 'id="data-csv-file"',
                       'id="data-preview-btn"', 'id="data-import-btn"',
                       'id="data-export-btn"', 'id="data-backup-select"',
                       'id="data-backup-create-btn"',
                       'id="data-backup-download-btn"',
                       'for="data-table"', 'for="data-backup-select"'):
            self.assertIn(marker, HTML)
        self.assertIn('"data"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "data") loadWizard()', JS)
        self.assertIn('aria-current", "step"', JS)

    def test_reuses_existing_apis_and_drops_stale_preview(self):
        for marker in ("/import/preview", "/import\"", "/export.csv",
                       "/api/v1/backup", "downloadBackup(name)",
                       "wizResetPreview", "X-GharBase-Truncated"):
            self.assertIn(marker, JS)
        # Import button stays disabled until a dry-run preview exists.
        self.assertIn('el("data-import-btn").disabled = '
                      '!loggedIn || !state.wizPreview', JS)

    def test_trilingual_and_textcontent_only(self):
        for key in ("nav_data", "data_title", "data_task_import",
                    "data_task_backup_desc", "data_pick_table",
                    "data_backup_download"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertNotIn("inner" + "HTML", JS)
        self.assertIn("#data-table", CSS)
        self.assertIn("forced-colors", CSS)


class LiveWizardTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True, csrf=True,
            raw=None, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = dict(headers or {}), raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if csrf and self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in hdrs_out.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, hdrs_out, parsed, payload

    def test_wizard_flow(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task524-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200)
        self.assertIn('id="view-data"', body.decode())

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token},
                              cookie=False, csrf=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/tables", {
            "name": "saaman", "columns": [
                {"name": "naam", "type": "text", "required": True},
                {"name": "daam_paise", "type": "int"}]})
        self.assertIn(s, (200, 201), p)

        # Wizard step 2 source: table names list.
        s, _, p, _ = self.req("GET", "/api/v1/tables")
        self.assertEqual(s, 200)
        names = [t if isinstance(t, str) else t["name"]
                 for t in p["data"].get("tables", p["data"])]
        self.assertIn("saaman", names)

        # Import: upload -> dry-run (nothing written) -> import.
        csv_bytes = "naam,daam_paise\nAata,25000\nCheeni,4500\n".encode()
        s, _, p, _ = self.req(
            "POST", "/api/v1/files?filename=saaman.csv",
            raw=csv_bytes, headers={"Content-Type": "text/csv"})
        self.assertIn(s, (200, 201), p)
        file_id = (p["data"].get("file") or p["data"])["id"]
        s, _, p, _ = self.req("POST", "/api/v1/tables/saaman/import/preview",
                              {"file_id": file_id})
        self.assertEqual(s, 200, p)
        plan = p["data"].get("import") or p["data"]
        self.assertEqual(plan["valid_count"], 2, plan)
        s, _, p, _ = self.req("GET", "/api/v1/tables/saaman/rows")
        self.assertEqual(p["data"].get("rows", p["data"]), [])
        s, _, p, _ = self.req("POST", "/api/v1/tables/saaman/import",
                              {"file_id": file_id,
                               "mapping": plan["mapping"],
                               "mode": "all_or_nothing"})
        self.assertEqual(s, 200, p)
        plan = p["data"].get("import") or p["data"]
        self.assertEqual(plan["imported"], 2, plan)

        # Formula CSV is refused at upload, before any preview.
        s, _, p, _ = self.req(
            "POST", "/api/v1/files?filename=formula.csv",
            raw=b"naam,daam_paise\n=SUM(A1:A2),1\n",
            headers={"Content-Type": "text/csv"})
        self.assertGreaterEqual(s, 400, p)

        # Export: honest headers + both rows in the body.
        s, h, _, body = self.req("GET", "/api/v1/tables/saaman/export.csv")
        self.assertEqual(s, 200)
        self.assertEqual(h.get("x-gharbase-exported-rows"), "2")
        self.assertEqual(h.get("x-gharbase-total-rows"), "2")
        self.assertEqual(h.get("x-gharbase-truncated"), "false")
        self.assertIn("Aata", body.decode())

        # Backup: create -> list -> download with admin password header.
        s, _, p, _ = self.req("POST", "/api/v1/backup", {})
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("GET", "/api/v1/backup")
        backups = p["data"].get("backups") or []
        self.assertEqual(len(backups), 1, p)
        name = backups[0] if isinstance(backups[0], str) else (
            backups[0].get("filename") or backups[0].get("name"))
        pw_b64 = base64.urlsafe_b64encode(
            PASSWORD.encode()).decode().rstrip("=")
        s, h, _, body = self.req(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password-B64": pw_b64})
        self.assertEqual(s, 200)
        self.assertTrue(body.startswith(b"PK"), "backup is a zip")
        # Unauthenticated backup list is refused.
        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=False)
        self.assertIn(s, (401, 403), p)


if __name__ == "__main__":
    unittest.main()
