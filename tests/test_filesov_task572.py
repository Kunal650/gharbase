#!/usr/bin/env python3
"""Task 572: Hindi files overview milestone (admin, counts-only).

Dashboard #/files-overview over the admin's own file list (first
100, names/hashes never rendered) + latest report file aggregates
(all users). Static view/nav/trilingual/textContent-only/
clear-on-non-admin checks, plus live (fake data, temp dir):
unauthenticated file list refused, admin uploads a text file and
the list carries size/extension/created_at, member's own list
does not contain the admin's file, reports aggregate answers.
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
EMAIL = "filesov-admin@example.com"
MEMBER = "filesov-member@example.com"
PASSWORD = "lambi-" + "chabi-572x"
MEMBER_PW = "dusri-" + "lambi-chabi-572x"


class StaticFilesOvTest(unittest.TestCase):
    def test_view_nav(self):
        for marker in ('id="view-files-overview"',
                       'data-nav="files-overview"',
                       'href="#/files-overview"',
                       'id="filesov-list"', 'id="filesov-gate"',
                       'id="filesov-main"', 'id="filesov-verdict"',
                       'id="filesov-refresh-btn"'):
            self.assertIn(marker, HTML)
        self.assertIn('"files-overview"',
                      JS.split("var VIEWS = [", 1)[1].split("];", 1)[0])
        self.assertIn('page === "files-overview") loadFilesOv()', JS)

    def test_permission_safe_counts_only(self):
        self.assertIn('api("GET", "/api/v1/files?limit=100")', JS)
        self.assertIn('api("GET", "/api/v1/reports")', JS)
        self.assertIn('t("filesov_need_admin")', JS)
        self.assertIn('t("filesov_need_login")', JS)
        self.assertIn('t("filesov_unknown")', JS)
        self.assertIn("clearFilesOv()", JS)
        # Sequence guard: a pre-logout response cannot repopulate.
        self.assertIn("state.filesOvSeq", JS)
        block = JS.split("function renderFilesOv()", 1)[1] \
            .split("function loadFilesOv()", 1)[0]
        # Counts only: no file name / hash is ever rendered.
        self.assertNotIn("original_name", block)
        self.assertNotIn("sha256", block)
        self.assertNotIn("inner" + "HTML", JS)

    def test_trilingual(self):
        for key in ("nav_filesov", "filesov_title", "filesov_note",
                    "filesov_unknown", "filesov_own_count",
                    "filesov_report_total", "filesov_refresh"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn(".settings-item", CSS)
        self.assertIn("forced-colors", CSS)


class LiveFilesOvTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=None, csrf=None,
            raw=None, ctype=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if ctype:
            hdrs["Content-Type"] = ctype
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

    def test_files_overview_sources(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task572-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)

        s, _, _, body = self.req("GET", "/")
        self.assertEqual(s, 200)
        self.assertIn('id="view-files-overview"', body.decode())

        # Unauthenticated: file list refused.
        s, _, p, _ = self.req("GET", "/api/v1/files?limit=100")
        self.assertEqual(s, 401, p)

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token})
        self.assertIn(s, (200, 201), p)
        cookie = h["set-cookie"].split(";")[0]
        csrf = p["data"]["csrf_token"]

        # Admin uploads one fake text file.
        s, _, p, _ = self.req(
            "POST", "/api/v1/files?filename=note.txt",
            raw=b"namaste duniya\n", ctype="text/plain",
            cookie=cookie, csrf=csrf)
        self.assertIn(s, (200, 201), p)

        # Own list the overview counts from.
        s, _, p, _ = self.req("GET", "/api/v1/files?limit=100",
                              cookie=cookie)
        self.assertEqual(s, 200, p)
        files = p["data"].get("files", p["data"])
        self.assertEqual(len(files), 1)
        self.assertGreater(files[0]["size"], 0)
        self.assertIn("txt", files[0]["extension"])
        self.assertTrue(files[0]["created_at"])

        # Reports aggregate the overview reads totals from.
        s, _, p, _ = self.req("GET", "/api/v1/reports", cookie=cookie)
        self.assertEqual(s, 200, p)
        self.assertIn("schedule", p["data"])

        # Member session: own list is empty, admin's file invisible.
        s, _, p, _ = self.req("POST", "/api/v1/auth/users",
                              {"email": MEMBER, "password": MEMBER_PW,
                               "admin_password": PASSWORD},
                              cookie=cookie, csrf=csrf)
        self.assertEqual(s, 201, p)
        s, h, p, _ = self.req("POST", "/api/v1/auth/login",
                              {"email": MEMBER, "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        member_cookie = h["set-cookie"].split(";")[0]
        s, _, p, _ = self.req("GET", "/api/v1/files?limit=100",
                              cookie=member_cookie)
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"].get("files", p["data"]), [])


if __name__ == "__main__":
    unittest.main()
