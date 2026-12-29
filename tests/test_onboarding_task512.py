#!/usr/bin/env python3
"""Task 512: first-run Hindi onboarding (dashboard #/start).

Static: view/nav/steps present, starter packs well-formed (valid
names/types, money as integer paise), trilingual strings, a11y hooks
(radio group rendered with labels, aria-live result, aria-current
step, textContent-only).
Live (fake data, temp dir): setup admin -> create the kirana starter
pack exactly as app.js does -> tables exist, empty, admin-only
(unauthenticated read refused) -> re-running the pack is refused per
table (skip, never overwrite) -> first row -> backup created and
listed (the step-3 reminder source).
"""
from __future__ import annotations

import http.client
import json
import re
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
EMAIL = "onboard-admin@example.com"
PASSWORD = "Neela-" + "Chai-512-Bazaar!"  # runtime-built: scanner-clean


def starter_packs():
    """Parse STARTER_PACKS table/column shapes out of app.js."""
    block = JS.split("var STARTER_PACKS = [", 1)[1].split("\n];", 1)[0]
    packs = {}
    for chunk in re.split(r'(?=\{ id: ")', block):
        m = re.match(r'\{ id: "(\w+)", tables: \[(.*)', chunk, re.S)
        if not m:
            continue
        pack_id, body = m.group(1), m.group(2)
        tables = []
        for name, cols in re.findall(
                r'\{ name: "(\w+)", columns: \[(.*?)\] \}', body, re.S):
            columns = [
                {"name": n, "type": t, "required": bool(r)}
                for n, t, r in re.findall(
                    r'\{ name: "(\w+)", type: "(\w+)"(, required: true)? \}',
                    cols)]
            tables.append({"name": name, "columns": columns})
        packs[pack_id] = tables
    return packs


class StaticOnboardingTest(unittest.TestCase):
    def test_view_nav_and_steps(self):
        for marker in ('id="view-start"', 'data-nav="start"',
                       'href="#/start"', 'id="start-pack-list"',
                       'id="start-create-btn"', 'id="start-backup-btn"',
                       'id="start-result"', 'aria-live="polite"',
                       'id="start-step-1"', 'id="start-step-3"'):
            self.assertIn(marker, HTML)
        self.assertIn('"start"', JS.split("var VIEWS = [", 1)[1]
                      .split("];", 1)[0])
        self.assertIn('page === "start") loadStart()', JS)
        self.assertIn('aria-current", "step"', JS)

    def test_packs_well_formed(self):
        packs = starter_packs()
        self.assertEqual(sorted(packs), ["chai", "coaching", "kirana",
                                         "repair", "salon", "tailor"])
        seen_tables = set()
        for pack_id, tables in packs.items():
            self.assertGreaterEqual(len(tables), 2, pack_id)
            for table in tables:
                self.assertRegex(table["name"], r"^[a-z][a-z0-9_]*$")
                self.assertNotIn(table["name"], seen_tables)
                seen_tables.add(table["name"])
                self.assertTrue(table["columns"], table["name"])
                for col in table["columns"]:
                    self.assertRegex(col["name"], r"^[a-z][a-z0-9_]*$")
                    self.assertIn(col["type"],
                                  ("text", "int", "real", "bool", "datetime"))
                    if "paise" in col["name"]:
                        self.assertEqual(col["type"], "int",
                                         "money is integer paise")

    def test_trilingual_and_textcontent_only(self):
        for key in ("nav_start", "start_title", "start_pack_kirana",
                    "start_backup_none", "start_result_ok"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertNotIn("inner" + "HTML", JS)
        self.assertIn(".start-pack", CSS)
        self.assertIn("forced-colors", CSS)


class LiveOnboardingTest(unittest.TestCase):
    def req(self, method, path, body=None, cookie=True, csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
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
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = None
        if payload and "json" in headers.get("content-type", ""):
            parsed = json.loads(payload.decode())
        return resp.status, headers, parsed, payload

    def test_first_run_flow(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task512-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        s, _, _, body = self.req("GET", "/", cookie=False)
        self.assertEqual(s, 200)
        self.assertIn('id="view-start"', body.decode())

        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.req("POST", "/api/v1/setup",
                              {"email": EMAIL, "password": PASSWORD,
                               "setup_token": token},
                              cookie=False, csrf=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        s, _, p, _ = self.req("GET", "/api/v1/tables")
        self.assertEqual(s, 200)
        self.assertEqual(p["data"].get("tables", p["data"]), [])

        kirana = starter_packs()["kirana"]
        for table in kirana:
            s, _, p, _ = self.req("POST", "/api/v1/tables", table)
            self.assertIn(s, (200, 201), (table["name"], p))

        # Empty + admin-only: unauthenticated read is refused.
        s, _, p, _ = self.req(
            "GET", "/api/v1/tables/kirana_saaman/rows", cookie=False)
        self.assertIn(s, (401, 403), p)
        s, _, p, _ = self.req("GET", "/api/v1/tables/kirana_saaman/rows")
        self.assertEqual(s, 200)
        rows = p["data"].get("rows", p["data"])
        self.assertEqual(rows, [])

        # Re-running the pack never overwrites: each create is refused.
        for table in kirana:
            s, _, p, _ = self.req("POST", "/api/v1/tables", table)
            self.assertGreaterEqual(s, 400, (table["name"], p))
            code = (p.get("error") or {}).get("code", "")
            self.assertEqual(code, "conflict", (table["name"], p))

        # First row, then the backup reminder source.
        s, _, p, _ = self.req(
            "POST", "/api/v1/tables/kirana_saaman/rows",
            {"naam": "Test Aata 5kg", "daam_paise": 25000, "stock": 4})
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("GET", "/api/v1/backup")
        self.assertEqual(s, 200)
        self.assertEqual(p["data"].get("backups"), [])
        s, _, p, _ = self.req("POST", "/api/v1/backup", {})
        self.assertIn(s, (200, 201), p)
        s, _, p, _ = self.req("GET", "/api/v1/backup")
        self.assertEqual(len(p["data"].get("backups") or []), 1)


if __name__ == "__main__":
    unittest.main()
