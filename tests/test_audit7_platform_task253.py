"""Audit7 platform Mediums M1-M6 regression tests (Task 253).

M1 CLI restore revocation survives schema-variant DBs (no
api_key_rate_events / no revoked_at / odd mfa_totp columns).
M2 audit-log newline injection cannot forge/hide incident-card lines.
M3 webhook hidden_fields as a string fails closed (id only).
M4 scanner cross-line split secret caught in the default docs scan;
a scan-allow marker still exempts only its own single-line match.
M5 board secret shapes cover Stripe/Slack/UPI/connection-string etc.
M6 backup + jobs-enqueue routes are rate-limited (live HTTP, 429).
Fake data / fake transport only; secret shapes built by concatenation
so this file itself stays scanner-clean.
"""
from __future__ import annotations

import http.client
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.audit_log import AuditLog
from gharbase.auth import AuthConfig
from gharbase.backup import _main as backup_main, create_backup
from gharbase.board import BoardSourceError, _scan_entry_text
from gharbase.rate_limit import PRESETS, Rule
from gharbase.webhooks import WebhookResponse, WebhookService
from tools import scanner

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PUBLIC_IP = "93.184.216.34"


class M1RestoreVariantTest(unittest.TestCase):
    def _restore(self, ddl):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-t253-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        data = root / "data"
        data.mkdir()
        (data / "note.txt").write_text("namaste")
        db = root / "elsewhere" / "custom.db"
        db.parent.mkdir(parents=True)
        conn = sqlite3.connect(str(db))
        for stmt in ddl:
            conn.execute(stmt)
        conn.commit()
        conn.close()
        archive = root / "backup.zip"
        create_backup(data, db, archive)
        dest = root / "restored"
        out = io.StringIO()
        with redirect_stdout(out):
            rc = backup_main(["restore", str(archive), "--dest", str(dest)])
        self.assertEqual(rc, 0, out.getvalue())
        report = json.loads(out.getvalue())
        return Path(report["database_path"]), report

    def test_no_rate_events_table(self):
        db_file, report = self._restore([
            "CREATE TABLE sessions (id TEXT)",
            "INSERT INTO sessions VALUES ('old')",
            "CREATE TABLE api_keys (id TEXT, revoked_at REAL)",
            "INSERT INTO api_keys VALUES ('k1', NULL)",
            # no api_key_rate_events, odd mfa_totp shape
            "CREATE TABLE mfa_totp (user_id INTEGER, secret TEXT)",
            "INSERT INTO mfa_totp VALUES (1, 'x')",
        ])
        conn = sqlite3.connect(str(db_file))
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
        self.assertIsNotNone(conn.execute(
            "SELECT revoked_at FROM api_keys WHERE id='k1'").fetchone()[0])
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM mfa_totp").fetchone()[0], 0)
        conn.close()
        self.assertEqual(report["api_keys_revoked"], 1)

    def test_no_revoked_at_column_keys_deleted(self):
        db_file, report = self._restore([
            "CREATE TABLE sessions (id TEXT)",
            "INSERT INTO sessions VALUES ('old')",
            "CREATE TABLE api_keys (id TEXT, key_hash TEXT)",
            "INSERT INTO api_keys VALUES ('k1', 'h')",
        ])
        conn = sqlite3.connect(str(db_file))
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM api_keys").fetchone()[0], 0)
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
        conn.close()
        self.assertEqual(report["api_keys_revoked"], 1)


class M2AuditNewlineTest(unittest.TestCase):
    def test_forged_lines_and_hidden_action(self):
        log = AuditLog(":memory:")
        self.addCleanup(log.close)
        log.append(actor="evil\n- FORGED security event",
                   action="auth.login", result="failure",
                   target="x\n- FORGED target")
        with self.assertRaises(ValueError):
            log.append(actor="a", action="auth.login\n", result="failure")
        with self.assertRaises(ValueError):
            log.append(actor="a", action="auth.login", result="failure",
                       request_id="abc\n")
        card = log.export_incident_card(caller_role="admin")
        for line in card.splitlines():
            self.assertNotEqual(line.strip(), "- FORGED security event")
            self.assertNotEqual(line.strip(), "- FORGED target")
        # The real failure event is on the card (not hidden).
        self.assertIn("FORGED security event", card)  # flattened, inline
        self.assertIn("· Login", card)


class M3HiddenFieldsTest(unittest.TestCase):
    def test_string_hidden_fields_fails_closed(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-t253-")
        self.addCleanup(tmp.cleanup)
        requests = []

        def transport(req):
            requests.append(req)
            return WebhookResponse(200, {})

        svc = WebhookService(
            Path(tmp.name) / "webhooks.db",
            server_secret="test-secret-" + "x" * 24,
            transport=transport,
            resolver=lambda host: [PUBLIC_IP],
            jitter=lambda d: d,
            hidden_fields_fn=lambda table: "secret_col")
        self.addCleanup(svc.close)
        svc.create_endpoint(
            "hook", "https://hooks.example.com/gb",
            fields=["title", "secret_col"])
        # Enqueue-time string form:
        svc.enqueue_event(
            "notes", "row.created",
            {"id": 1, "title": "t", "secret_col": "FAKE-HIDDEN"},
            hidden_fields="secret_col")
        svc.deliver_due()
        self.assertEqual(len(requests), 1)
        self.assertNotIn(b"FAKE-HIDDEN", requests[0].body)
        payload = json.loads(requests[0].body)
        self.assertEqual(payload["data"], {"id": 1})


class M4ScannerSplitTest(unittest.TestCase):
    def test_split_key_caught_by_default_scan(self):
        key = "sk-" + "A" * 24
        text = f"example {key[:10]}\n{key[10:]} end\n"
        findings = scanner.scan_text(text, "x.md")  # exemptions on
        self.assertIn("openai-style-key", [f.pattern for f in findings])

    def test_marker_exempts_only_its_own_match(self):
        key = "sk-" + "B" * 24
        line = (f"{key} scan-allow: openai-style-key "
                "documented fake example shape\n")
        self.assertEqual(scanner.scan_text(line, "x.md"), [])
        # Same key split across lines is NOT exempted by a marker.
        split = (f"{key[:10]}\n{key[10:]} scan-allow: "
                 "openai-style-key documented fake example shape\n")
        findings = scanner.scan_text(split, "x.md")
        self.assertIn("openai-style-key", [f.pattern for f in findings])


class M5BoardShapesTest(unittest.TestCase):
    def test_missing_shapes_refused(self):
        shapes = [
            "rk_" + "live_" + "A" * 20,
            "sk_" + "live_" + "A" * 20,
            "xox" + "b-" + "1" * 12,
            "someone@" + "okbank",
            "postgres://user:" + "fakePass123" + "@host/db",
            "sk-ant-" + "A" * 24,
        ]
        for shape in shapes:
            with self.assertRaises(BoardSourceError, msg=shape[:12]):
                _scan_entry_text({"brief": f"note {shape} end"},
                                 "ledger.jsonl", "entry 1")

    def test_plain_text_ok(self):
        _scan_entry_text(
            {"brief": "Wave 32 platform fixes, board 200/10000, "
                      "repo https://github.com/Kunal650/gharbase"},
            "ledger.jsonl", "entry 1")


class M6RateLimitTest(unittest.TestCase):
    def test_presets_exist(self):
        self.assertEqual(PRESETS["backup_manage"].limit, 10)
        self.assertEqual(PRESETS["job_manage"].limit, 30)

    def test_backup_and_jobs_routes_429(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-t253-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3,
            rate_rules={"backup_manage": Rule(limit=1, window_seconds=3600),
                        "job_manage": Rule(limit=1, window_seconds=3600)})
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))

        def req(method, path, body=None, cookie=None, csrf=None):
            conn = http.client.HTTPConnection(app.host, app.port,
                                              timeout=10)
            headers = {}
            data = None
            if body is not None:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            if cookie:
                headers["Cookie"] = cookie
            if csrf and method == "POST":
                headers["X-CSRF-Token"] = csrf
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            payload = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            parsed = json.loads(payload) if payload else None
            return resp.status, hdrs, parsed

        token = app.issue_setup_token_if_needed()
        status, hdrs, parsed = req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com",
             "password": "Tr7!kQ9mzW2xLp8s", "setup_token": token})
        self.assertEqual(status, 201, parsed)
        cookie = hdrs["set-cookie"].split(";")[0]
        csrf = parsed["data"]["csrf_token"]

        # First backup create spends the single slot; second is 429.
        status, _, parsed = req("POST", "/api/v1/backup", {},
                                cookie, csrf)
        self.assertEqual(status, 201, parsed)
        status, _, parsed = req("POST", "/api/v1/backup", {},
                                cookie, csrf)
        self.assertEqual(status, 429, parsed)

        # Jobs enqueue likewise (Audit12 L11: step-up required;
        # the second call is rate-limited before step-up).
        status, _, parsed = req(
            "POST", "/api/v1/jobs/sessions.cleanup",
            {"admin_password": "Tr7!kQ9mzW2xLp8s"}, cookie, csrf)
        self.assertEqual(status, 202, parsed)
        status, _, parsed = req(
            "POST", "/api/v1/jobs/sessions.cleanup", {}, cookie, csrf)
        self.assertEqual(status, 429, parsed)


if __name__ == "__main__":
    unittest.main()
