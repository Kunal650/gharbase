"""Task 33 wiring e2e tests — API keys, rate limit + idle timeout,
audit log, persistent jobs, all through real HTTP on 127.0.0.1.

Run: python3 -m unittest discover -s tests -v   (from repo root)
Fake demo data only, fully offline.
"""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import auth as auth_mod
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.rate_limit import Rule

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Chai" + "Biskut!2345x"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Aloo" + "Paratha!2345x"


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

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class WiringTest(unittest.TestCase):
    def make_app(self, data_dir=None, **kwargs):
        if data_dir is None:
            tmp = tempfile.TemporaryDirectory(prefix="gharbase-task33-")
            self.addCleanup(tmp.cleanup)
            data_dir = Path(tmp.name) / "data"
        kwargs.setdefault("auth_config", TEST_AUTH)
        kwargs.setdefault("heartbeat_seconds", 0.3)
        app = GharBaseApp(data_dir, host="127.0.0.1", port=0, **kwargs)
        app.start()
        self.addCleanup(self._shutdown, app)
        return app

    @staticmethod
    def _shutdown(app):
        try:
            app.stop()
            app.close()
        except Exception:
            pass

    def setup_admin(self, app):
        client = Client(app)
        token = app.issue_setup_token_if_needed()
        self.assertIsNotNone(token)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def login(self, app, email, password):
        client = Client(app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def make_member(self, app, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(app, MEMBER_EMAIL, MEMBER_PASSWORD)

    def make_table(self, admin, name="notes"):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": name,
             "columns": [{"name": "title", "type": "text", "required": True}]})
        self.assertEqual(status, 201, parsed)
        status, _, parsed, _ = admin.request(
            "PATCH", f"/api/v1/tables/{name}/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": False, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)

    def make_key(self, client, name, scopes, **extra):
        status, _, parsed, _ = client.request(
            "POST", "/api/v1/api-keys",
            {"name": name, "scopes": scopes, **extra})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["api_key"], parsed["data"]["raw_key"]

    @staticmethod
    def bearer(raw):
        return {"Authorization": f"Bearer {raw}"}

    # -- API keys -----------------------------------------------------------
    def test_api_key_scopes_header_only_and_lifecycle(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        self.make_table(admin, "stock")
        anon = Client(app)

        _, read_key = self.make_key(admin, "reader", ["read:notes"])
        # Read scope: rows OK, write denied, other table denied,
        # table list needs global read.
        status, _, parsed, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(read_key),
            use_cookie=False)
        self.assertEqual(status, 200, parsed)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "x"},
            headers=self.bearer(read_key), use_cookie=False, use_csrf=False)
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "scope_denied")
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/stock/rows", headers=self.bearer(read_key),
            use_cookie=False)
        self.assertEqual(status, 403)
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables", headers=self.bearer(read_key),
            use_cookie=False)
        self.assertEqual(status, 403)
        # Header only: query-string key is not auth; wrong key generic 401.
        status, _, _, _ = anon.request(
            "GET", f"/api/v1/tables/notes/rows?api_key={read_key}",
            use_cookie=False)
        self.assertEqual(status, 401)
        status, _, parsed, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows",
            headers=self.bearer("gb_live_" + "0" * 16 + ".wrongsecret"),
            use_cookie=False)
        self.assertEqual(status, 401)
        self.assertEqual(parsed["error"]["code"], "invalid_api_key")
        # Keys act on table routes only.
        status, _, parsed, _ = anon.request(
            "GET", "/api/v1/backup", headers=self.bearer(read_key),
            use_cookie=False)
        self.assertEqual(status, 403)
        self.assertEqual(parsed["error"]["code"], "api_key_not_allowed_here")

        # Write scope can insert + delete; per-key rate limit enforced.
        write_info, write_key = self.make_key(
            admin, "writer", ["write:notes"], rate_limit_per_minute=3)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "hello"},
            headers=self.bearer(write_key), use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        row_id = parsed["data"]["row"]["id"]
        status, _, _, _ = anon.request(
            "DELETE", f"/api/v1/tables/notes/rows/{row_id}",
            headers=self.bearer(write_key), use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200)
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(write_key),
            use_cookie=False)
        self.assertEqual(status, 200)  # write implies read, 3rd use
        status, headers, _, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(write_key),
            use_cookie=False)
        self.assertEqual(status, 429)
        self.assertIn("retry-after", headers)

        # List never shows the raw key; revoke kills it instantly.
        status, _, parsed, payload = admin.request("GET", "/api/v1/api-keys")
        self.assertEqual(status, 200, parsed)
        self.assertNotIn(write_key.encode(), payload)
        self.assertNotIn(b"key_hash", payload)
        status, _, parsed, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{write_info['id']}")
        self.assertEqual(status, 200, parsed)
        self.assertIsNotNone(parsed["data"]["api_key"]["revoked_at"])
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(write_key),
            use_cookie=False)
        self.assertEqual(status, 401)

        # Rotation: new key works, old key dead.
        read_info = [k for k in parsed["data"].get("api_keys", [])]
        status, _, parsed, _ = admin.request("GET", "/api/v1/api-keys")
        read_id = [k["id"] for k in parsed["data"]["api_keys"]
                   if k["name"] == "reader"][0]
        status, _, parsed, _ = admin.request(
            "POST", f"/api/v1/api-keys/{read_id}/rotate", {})
        self.assertEqual(status, 201, parsed)
        new_key = parsed["data"]["raw_key"]
        self.assertNotEqual(new_key, read_key)
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(read_key),
            use_cookie=False)
        self.assertEqual(status, 401)
        status, _, _, _ = anon.request(
            "GET", "/api/v1/tables/notes/rows", headers=self.bearer(new_key),
            use_cookie=False)
        self.assertEqual(status, 200)

    def test_member_key_isolation_and_no_admin_minting(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        admin_info, _ = self.make_key(admin, "admin-key", ["read:notes"])
        member = self.make_member(app, admin)
        # Member cannot mint an admin-scoped key.
        status, _, parsed, _ = member.request(
            "POST", "/api/v1/api-keys",
            {"name": "evil", "scopes": ["admin"]})
        self.assertEqual(status, 403, parsed)
        # Member list shows only own keys; admin key revoke looks like 404.
        self.make_key(member, "mine", ["read:notes"])
        status, _, parsed, _ = member.request("GET", "/api/v1/api-keys")
        names = [k["name"] for k in parsed["data"]["api_keys"]]
        self.assertEqual(names, ["mine"])
        status, _, _, _ = member.request(
            "DELETE", f"/api/v1/api-keys/{admin_info['id']}")
        self.assertEqual(status, 404)

    # -- rate limiting before scrypt ----------------------------------------
    def test_login_rate_limit_checked_before_scrypt(self):
        app = self.make_app(rate_rules={"login": Rule(limit=3,
                                                      window_seconds=600)})
        self.setup_admin(app)
        anon = Client(app)
        real_verify = auth_mod.verify_password
        with mock.patch.object(auth_mod, "verify_password",
                               wraps=real_verify) as spy:
            for _ in range(3):
                status, _, _, _ = anon.request(
                    "POST", "/api/v1/auth/login",
                    {"email": ADMIN_EMAIL, "password": "GalatChai!9999x"},
                    use_cookie=False, use_csrf=False)
                self.assertEqual(status, 401)
            self.assertEqual(spy.call_count, 3)
            # 4th attempt: 429 and NO scrypt verify ran.
            status, headers, parsed, _ = anon.request(
                "POST", "/api/v1/auth/login",
                {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
                use_cookie=False, use_csrf=False)
            self.assertEqual(status, 429, parsed)
            self.assertIn("retry-after", headers)
            self.assertEqual(spy.call_count, 3)
        # Audit saw the failures and the denied attempt.
        admin = None
        events = app.audit.query(caller_role="admin", action="auth.login",
                                 limit=50)["events"]
        results = [e["result"] for e in events]
        self.assertEqual(results.count("failure"), 3)
        self.assertEqual(results.count("denied"), 1)

    def test_upload_rate_limit(self):
        app = self.make_app(rate_rules={"upload": Rule(limit=2,
                                                       window_seconds=3600)})
        admin = self.setup_admin(app)
        for i in range(2):
            status, _, parsed, _ = admin.request(
                "POST", f"/api/v1/files?filename=f{i}.txt", b"hello",
                headers={"Content-Type": "text/plain"}, raw=True)
            self.assertEqual(status, 201, parsed)
        status, headers, _, _ = admin.request(
            "POST", "/api/v1/files?filename=f3.txt", b"hello",
            headers={"Content-Type": "text/plain"}, raw=True)
        self.assertEqual(status, 429)
        self.assertIn("retry-after", headers)

    # -- session idle timeout -------------------------------------------------
    def test_session_idle_timeout_and_activity_extends(self):
        clock = [1_700_000_000.0]
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         admin_session_ttl_seconds=100_000,
                         admin_session_idle_seconds=100,
                         session_touch_throttle_seconds=0,
                         now_fn=lambda: clock[0])
        app = self.make_app(auth_config=cfg)
        admin = self.setup_admin(app)
        status, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)
        clock[0] += 60
        status, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)  # activity touched last_seen
        clock[0] += 60  # 120s from creation, only 60s idle
        status, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)
        clock[0] += 101  # idle past the limit
        status, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)  # row deleted, not revivable

    # -- audit events ---------------------------------------------------------
    def test_audit_events_for_all_required_actions(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        anon = Client(app)
        status, _, _, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": "GalatChai!9999x"},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 401)
        admin = self.login(app, ADMIN_EMAIL, ADMIN_PASSWORD)
        self.make_table(admin)  # includes permission.change
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "export me"})
        self.assertEqual(status, 201, parsed)
        key_info, raw_key = self.make_key(admin, "audit-key", ["read:notes"])
        status, _, _, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_info['id']}")
        self.assertEqual(status, 200)
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/tables/notes/export")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["exported_rows"], 1)
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        backup_name = parsed["data"]["backup"]["filename"]
        status, _, parsed, _ = admin.request(
            "POST", f"/api/v1/backup/{backup_name}/restore",
            {"admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        self.assertTrue(parsed["data"]["restore"]["restored_to"]
                        .startswith("restored/"))

        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/audit?limit=200")
        self.assertEqual(status, 200, parsed)
        seen = {(e["action"], e["result"])
                for e in parsed["data"]["events"]}
        for expected in [("auth.login", "success"), ("auth.login", "failure"),
                         ("permission.change", "success"),
                         ("api_key.create", "success"),
                         ("api_key.revoke", "success"),
                         ("data.export", "success"),
                         ("backup.create", "success"),
                         ("backup.restore", "success")]:
            self.assertIn(expected, seen)
        # Chain verifies; export is admin-only and self-logged, no secrets.
        status, _, parsed, _ = admin.request("GET", "/api/v1/audit/verify")
        self.assertTrue(parsed["data"]["ok"], parsed)
        member = self.make_member(app, admin)
        status, _, _, _ = member.request("GET", "/api/v1/audit")
        self.assertEqual(status, 403)
        status, headers, _, payload = admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": ADMIN_PASSWORD})  # Audit9 L6
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["content-disposition"][0])
        self.assertNotIn(raw_key.encode(), payload)
        self.assertNotIn(ADMIN_PASSWORD.encode(), payload)
        events = app.audit.query(caller_role="admin", action="audit.export",
                                 limit=10)["events"]
        self.assertGreaterEqual(len(events), 1)

    # -- jobs persistence -------------------------------------------------------
    def test_jobs_and_schedules_survive_restart(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task33-jobs-")
        self.addCleanup(tmp.cleanup)
        data_dir = Path(tmp.name) / "data"
        app = self.make_app(data_dir=data_dir)
        admin = self.setup_admin(app)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/jobs/backup.create", {})
        self.assertEqual(status, 202, parsed)
        job_id = parsed["data"]["job_id"]
        # Persist a schedule and arm it, then simulate a crash mid-job.
        self.assertTrue(app.scheduler.ensure_interval(
            "test-hourly", "sessions.cleanup", 3600))
        app.scheduler.tick(datetime.now(timezone.utc))
        schedules = {s["name"]: s for s in app.scheduler.list_schedules()}
        next_run = schedules["test-hourly"]["next_run"]
        self.assertIsNotNone(next_run)
        conn = sqlite3.connect(str(data_dir / "jobs.db"))
        conn.execute("UPDATE jobs SET status='running', attempts=1"
                     " WHERE id=?", (job_id,))
        conn.commit()
        conn.close()
        app.stop()
        app.close()

        # Restart on the same data dir: job recovered, schedule kept.
        app2 = self.make_app(data_dir=data_dir)
        anon = Client(app2)
        status, _, parsed, _ = anon.request("GET", "/api/v1/health",
                                            use_cookie=False)
        # Audit2 Low 13: recovery detail is admin-only health now.
        self.assertNotIn("jobs_recovered", parsed["data"])
        self.assertEqual(app2.jobs.recovery_report()["requeued"], 1)
        self.assertFalse(app2.scheduler.ensure_interval(
            "test-hourly", "sessions.cleanup", 3600))
        schedules2 = {s["name"]: s for s in app2.scheduler.list_schedules()}
        self.assertEqual(schedules2["test-hourly"]["next_run"], next_run)
        admin2 = self.login(app2, ADMIN_EMAIL, ADMIN_PASSWORD)
        status, _, parsed, _ = admin2.request(
            "GET", f"/api/v1/jobs/{job_id}")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["job"]["status"], "queued")
        self.assertEqual(app2.jobs.process_due(), 1)
        status, _, parsed, _ = admin2.request(
            "GET", f"/api/v1/jobs/{job_id}")
        job = parsed["data"]["job"]
        self.assertEqual(job["status"], "done", job)
        self.assertIn("filename", job["result"])


if __name__ == "__main__":
    unittest.main()
