#!/usr/bin/env python3
"""Task 704: Hindi storage-health overview (admin, counts/rates).

Dashboard #/storage-health-overview over existing aggregates:
table-data quota (GET /api/v1/quota), own file list (first 100,
GET /api/v1/files?limit=100), backup aggregate
(GET /api/v1/backup), admin health disk state (GET /health) and
latest report file totals (GET /api/v1/reports). Distinct from
Task 636 (#/storage-health-overview totals/posture): cap-fill rates,
largest-table concentration, empty-table share, file size/age
shape rates, backup safety shares, report freshness. Payloads are reduced to
counts/sizes at load; table/file/backup names never stored or
rendered. Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
unauthenticated sources refuse or stay bare, admin sources
answer with the counted shapes, member session gets no admin
detail (no quota totals, bare health, backup/reports refused,
own file list empty).
"""
from __future__ import annotations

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
EMAIL = "sthov-admin@example.com"
MEMBER = "sthov-member@example.com"
PASSWORD = "lambi-" + "chabi-704x"
MEMBER_PW = "dusri-" + "lambi-chabi-704x"


class StaticSthOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-storage-health-overview"',
                       'data-nav="storage-health-overview"',
                       'href="#/storage-health-overview"',
                       'id="sthov-list"', 'id="sthov-gate"',
                       'id="sthov-main"', 'id="sthov-verdict"',
                       'id="sthov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"storage-health-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "storage-health-overview") loadSthOv()', JS)

    def test_permission_safe_counts_only(self):
        block = JS.split("function loadSthOv()", 1)[1] \
            .split('el("sthov-refresh-btn")', 1)[0]
        for src in ('api("GET", "/api/v1/quota")',
                    'api("GET", "/api/v1/files?limit=100")',
                    'api("GET", "/api/v1/backup")',
                    'api("GET", "/health")',
                    'api("GET", "/api/v1/reports")'):
            self.assertIn(src, block)
        self.assertIn('t("sthov_need_admin")', JS)
        self.assertIn('t("sthov_need_login")', JS)
        self.assertIn('t("sthov_unknown")', JS)
        self.assertIn("clearSthOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.sthOvSeq", JS)
        # Session death is handed to handleErr, never swallowed
        # as unknown (Audit30 auth Low shape, not repeated here).
        self.assertIn("e.status === 401", block)
        render = JS.split("function renderSthOv()", 1)[1] \
            .split("function loadSthOv()", 1)[0]
        # Counts/sizes only: no names rendered.
        for forbidden in (".name", ".original_name", ".extension",
                          ".sha256", ".email", ".url"):
            self.assertNotIn(forbidden, render)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_sthov", "sthov_title", "sthov_note",
                    "sthov_unknown", "sthov_disk", "sthov_own_rows_cap",
                    "sthov_own_bytes_cap", "sthov_largest_share",
                    "sthov_files_large_share", "sthov_backup_total",
                    "sthov_backup_enc_share", "sthov_rep_age",
                    "sthov_warn_partial", "sthov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveSthOvTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=None, csrf=None,
            raw=None, ctype=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if raw is not None:
            data = raw
            if ctype:
                hdrs["Content-Type"] = ctype
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf and method != "GET":
            hdrs["X-CSRF-Token"] = csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in hdrs_out.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, hdrs_out, parsed, payload

    def test_storage_health_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task704-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-storage-health-overview"', body.decode())

        # Unauthenticated: admin/own sources refuse; health is bare.
        for path in ("/api/v1/quota", "/api/v1/files?limit=100",
                     "/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path)
            self.assertEqual(s, 401, (path, p))
        s, _, p, _ = self.req("GET", "/health")
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        self.assertNotIn("version", p["data"])

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)

        # One fake table + row so quota has accounted usage, and
        # one fake file so the file shape has a size/age.
        s, _, p, _ = self.req(
            "POST", "/api/v1/tables",
            {"name": "sthov_items",
             "columns": [{"name": "title", "type": "text"}]},
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req(
            "POST", "/api/v1/tables/sthov_items/rows",
            {"title": "namaste"}, cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req(
            "POST", "/api/v1/files?filename=note.txt",
            raw=b"namaste duniya\n", ctype="text/plain",
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Quota the overview counts from: own/caps/all/totals.
        s, _, p, _ = self.req("GET", "/api/v1/quota", cookie=cookie)
        self.assertEqual(s, 200, p)
        quota = p["data"]["quota"]
        self.assertGreaterEqual(quota["own"]["rows"], 1)
        self.assertGreater(quota["own"]["bytes"], 0)
        for cap in ("max_owner_rows", "max_owner_bytes",
                    "max_table_rows", "max_table_bytes", "max_tables"):
            self.assertIn(cap, quota["caps"])
        self.assertGreaterEqual(quota["all"]["rows"], 1)
        self.assertTrue(any(r["bytes"] > 0
                            for r in quota["table_totals"]))

        # Own files, backup aggregate, health detail, reports.
        s, _, p, _ = self.req("GET", "/api/v1/files?limit=100",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        files = p["data"].get("files", p["data"])
        self.assertEqual(len(files), 1)
        self.assertGreater(files[0]["size"], 0)
        self.assertTrue(files[0]["created_at"])
        s, _, p, _ = self.req("POST", "/api/v1/backup", {},
                              cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("GET", "/api/v1/backup", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertGreaterEqual(len(p["data"]["backups"]), 1)
        self.assertIn("encrypted_backups", p["data"])
        self.assertIn("encryption_available", p["data"])
        self.assertIn("schedule", p["data"])
        s, _, p, _ = self.req("GET", "/health", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("disk_low", p["data"])
        self.assertIn("version", p["data"])
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: no admin detail anywhere.
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/quota",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("table_totals", p["data"]["quota"])
        self.assertNotIn("all", p["data"]["quota"])
        s, _, p, _ = self.req("GET", "/api/v1/files?limit=100",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"].get("files", p["data"]), [])
        s, _, p, _ = self.req("GET", "/health", cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertNotIn("disk_low", p["data"])
        for path in ("/api/v1/backup", "/api/v1/reports"):
            s, _, p, _ = self.req("GET", path, cookie=member_cookie)
            self.assertIn(s, (401, 403), (path, p))


if __name__ == "__main__":
    unittest.main()
