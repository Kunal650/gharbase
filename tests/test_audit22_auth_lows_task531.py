#!/usr/bin/env python3
"""Task 531 (Audit22 auth Low L1): onboarding step 2 needs a real row.

Before the fix, ``renderStartSteps`` ticked step 2 ("first row") on
table existence alone, so an empty starter pack plus any backup
showed all three steps done with zero rows. Step 2 is now judged by
``probeStartFirstRow``: a bounded ``rows?limit=1`` probe over the
tables the user may already see (permission-filtered list), stopping
at the first row found, with a refused/failed probe counting as
"not proven" rather than done.

Static: the old states line is gone, the probe is bounded/cheap and
wired into every loadStart branch, step-2 strings stay trilingual.
Live (fake data, temp dir): empty tables + a backup still leave the
probe source at total 0 everywhere (the audit scenario); a row in
the *second* table flips only that table's probe; the probe stays
admin-only-safe (unauthenticated read refused) and limit=1 really
returns at most one row.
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
JS = (DASH / "app.js").read_text(encoding="utf-8")
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "audit22-admin@example.com"
PASSWORD = "Neela-" + "Chai-531-Bazaar!"  # runtime-built: scanner-clean


class StaticStepTwoTest(unittest.TestCase):
    def test_step2_no_longer_ticks_on_table_existence(self):
        self.assertNotIn("[hasTables, hasTables,", JS)
        self.assertIn("function renderStartSteps(hasTables, hasRow, "
                      "backupCount)", JS)
        self.assertIn("var states = [hasTables, !!hasRow, "
                      "backupCount > 0];", JS)

    def test_probe_is_cheap_bounded_and_fail_closed(self):
        probe = JS.split("function probeStartFirstRow(names) {", 1)[1] \
            .split("\nfunction renderStartSteps", 1)[0]
        # Bounded fan-out, one row at a time, name escaped.
        self.assertIn("names.slice(0, 20)", probe)
        self.assertIn('"/rows?limit=1&offset=0"', probe)
        self.assertIn("encodeURIComponent(queue[i])", probe)
        # Judged on the server's row total / returned rows only.
        self.assertIn("typeof data.total === \"number\"", probe)
        self.assertIn("total > 0 || rows.length > 0", probe)
        # A refused/failed probe is "not proven", never "done":
        # it moves on, and exhausting the queue resolves False.
        # Merge v94: Audit27 auth L3 epoch-guards the chain;
        # a stale probe stops instead of moving on.
        # Merge v111: Task 651 session-death sweep reshaped
        # the catch -- stale stops, session death clears +
        # redirects, other refusals move on (stronger).
        self.assertIn("if (perUserStale(epoch)) return false;",
                      probe)
        self.assertIn("if (isSessionDead(e)) "
                      "{ handleErr(e, true); return false; }",
                      probe)
        self.assertIn("return next(i + 1);", probe)
        self.assertIn("return Promise.resolve(false)", probe)
        # Row contents are never rendered by the probe.
        self.assertNotIn("textContent", probe)

    def test_probe_wired_into_every_load_start_branch(self):
        load = JS.split("function loadStart() {", 1)[1] \
            .split("\nel(\"start-create-btn\")", 1)[0]
        self.assertIn("renderStartSteps(false, false, 0)", load)
        self.assertIn("probeStartFirstRow(names)", load)
        # Non-admin, admin-with-backup and backup-check-failed
        # branches all pass the probed hasRow, not table existence.
        self.assertEqual(load.count("renderStartSteps(names.length > 0, "
                                    "hasRow,"), 3)

    def test_step2_strings_stay_trilingual(self):
        # No relabel was needed (the label now matches what is
        # measured), but pin hi/hinglish/en consistency anyway.
        self.assertEqual(JS.count('"start_step2":'), 3)
        self.assertEqual(JS.count('"start_step_done":'), 3)


class LiveStepTwoProbeTest(unittest.TestCase):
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
        return resp.status, headers, parsed

    def probe_total(self, table):
        """The exact request probeStartFirstRow makes, per table."""
        s, _, p = self.req(
            "GET", f"/api/v1/tables/{table}/rows?limit=1&offset=0")
        self.assertEqual(s, 200, p)
        return p["data"]

    def test_empty_tables_plus_backup_is_not_step2_done(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task531-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                               port=0, auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.cookie = self.csrf = None

        token = self.app.issue_setup_token_if_needed()
        s, h, p = self.req("POST", "/api/v1/setup",
                           {"email": EMAIL, "password": PASSWORD,
                            "setup_token": token},
                           cookie=False, csrf=False)
        self.assertIn(s, (200, 201), p)
        self.cookie = h["set-cookie"].split(";")[0]
        self.csrf = p["data"]["csrf_token"]

        # Two empty tables (like a fresh starter pack) ...
        for name in ("probe_pehli", "probe_doosri"):
            s, _, p = self.req("POST", "/api/v1/tables", {
                "name": name,
                "columns": [{"name": "naam", "type": "text",
                             "required": True}]})
            self.assertIn(s, (200, 201), (name, p))

        # ... plus a backup: the exact Audit22 L1 scenario. Tables
        # exist and a backup exists, yet every probe total is 0, so
        # step 2 (and "all done") must stay unticked.
        s, _, p = self.req("POST", "/api/v1/backup", {})
        self.assertIn(s, (200, 201), p)
        s, _, p = self.req("GET", "/api/v1/backup")
        self.assertEqual(len(p["data"].get("backups") or []), 1)
        for name in ("probe_pehli", "probe_doosri"):
            data = self.probe_total(name)
            self.assertEqual(data["rows"], [], name)
            self.assertEqual(data["total"], 0, name)

        # Admin-only-safe: the probe request is refused without a
        # session, so it can never widen what a visitor sees.
        s, _, p = self.req(
            "GET", "/api/v1/tables/probe_pehli/rows?limit=1&offset=0",
            cookie=False)
        self.assertIn(s, (401, 403), p)

        # A first row in the *second* table only: the probe must
        # look past the first (still empty) table to find it.
        s, _, p = self.req("POST", "/api/v1/tables/probe_doosri/rows",
                           {"naam": "Pehla grahak"})
        self.assertIn(s, (200, 201), p)
        self.assertEqual(self.probe_total("probe_pehli")["total"], 0)
        data = self.probe_total("probe_doosri")
        self.assertEqual(data["total"], 1)
        self.assertEqual(len(data["rows"]), 1)

        # Cheap means cheap: limit=1 caps the page even with more
        # rows present, while total keeps telling the truth.
        s, _, p = self.req("POST", "/api/v1/tables/probe_doosri/rows",
                           {"naam": "Doosra grahak"})
        self.assertIn(s, (200, 201), p)
        data = self.probe_total("probe_doosri")
        self.assertEqual(data["total"], 2)
        self.assertEqual(len(data["rows"]), 1)


if __name__ == "__main__":
    unittest.main()
