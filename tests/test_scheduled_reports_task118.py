"""Task 118 tests: scheduled Hindi summary reports.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only, fully offline:

    python3 -m unittest tests.test_scheduled_reports_task118 -v
"""

from __future__ import annotations

import http.client
import json
import os
import re
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import BACKUP_EXCLUDES, GharBaseApp
from gharbase.auth import AuthConfig

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Neem-" + "Ped-Subah-4821!"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Aam-" + "Baag-Raat-7392!"
SECRET_VALUE = "gupt-mul" + "ya-98765"
DEVANAGARI = re.compile(r"[\u0900-\u097f]")


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True, use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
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

    def adopt_session(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class ScheduledReportsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task118-")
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

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def seed_table(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "dukaan_items",
             "columns": [{"name": "naam", "type": "text",
                          "required": True},
                         {"name": "gupt_note", "type": "text",
                          "hidden": True}]})
        self.assertEqual(status, 201, parsed)
        for naam in ("किताब", "चाय"):
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/tables/dukaan_items/rows",
                {"naam": naam})
            self.assertEqual(status, 201, parsed)
        # Hidden columns are server-managed (not API-writable); plant
        # the secret directly, as a server-side writer would.
        import sqlite3
        conn = sqlite3.connect(str(self.app.db_path))
        conn.execute('UPDATE "dukaan_items" SET "gupt_note"=?',
                     (SECRET_VALUE,))
        conn.commit(); conn.close()

    def run_now_and_process(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule/run", {})
        self.assertEqual(status, 202, parsed)
        self.assertEqual(self.app.jobs.process_due(), 1)
        return self.app.report_schedule_status()

    # -- status / authz ----------------------------------------------------
    def test_default_status_off_and_aggregates_only(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request("GET", "/api/v1/reports")
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertFalse(sched["enabled"])
        self.assertEqual(sched["cadence"], "daily")
        self.assertEqual(sched["daily_at"], "08:00")
        self.assertEqual(sched["retention"], 30)
        self.assertFalse(sched["deliver_outbox"])
        self.assertIsNone(sched["next_run"])
        self.assertIsNone(sched["latest"])
        self.assertEqual(sched["history"], [])
        self.assertTrue(sched["aggregates_only"])
        self.assertRegex(sched["note_hi"], DEVANAGARI)
        self.assertIn("counts only", sched["note_en"])
        self.assertIn("reports", BACKUP_EXCLUDES)

    def test_routes_admin_only_and_csrf(self):
        admin = self.setup_admin()
        member = self.make_member(admin)
        anon = Client(self.app)
        for client, expected in ((anon, 401), (member, 403)):
            for method, path, body in (
                    ("GET", "/api/v1/reports", None),
                    ("POST", "/api/v1/reports/schedule",
                     {"enabled": True}),
                    ("POST", "/api/v1/reports/schedule/run", {}),
                    ("GET", "/api/v1/reports/"
                     "gharbase-report-daily-20260101T000000.000000Z.json",
                     None)):
                status, _, parsed, _ = client.request(method, path, body)
                self.assertEqual(status, expected, (method, path, parsed))
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule", {"enabled": True},
            use_csrf=False)
        self.assertEqual(status, 403, parsed)
        # API key auth never reaches report routes.
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/reports",
            headers={"Authorization": "Bearer gb_test_whatever"})
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"],
                         "api_key_not_allowed_here")

    def test_invalid_settings_refused_trilingual(self):
        admin = self.setup_admin()
        bad = [
            {"enabled": "yes"},
            {"enabled": True, "cadence": "hourly"},
            {"enabled": True, "daily_at": "25:99"},
            {"enabled": True, "daily_at": "8:00"},
            {"enabled": True, "cadence": "weekly", "weekday": 7},
            {"enabled": True, "cadence": "weekly", "weekday": True},
            {"enabled": True, "retention": 0},
            {"enabled": True, "retention": 101},
            {"enabled": True, "retention": "30"},
            {"enabled": True, "deliver_outbox": "yes"},
        ]
        for settings in bad:
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/reports/schedule", settings)
            self.assertEqual(status, 400, (settings, parsed))
            self.assertEqual(parsed["error"]["code"],
                             "report_schedule_invalid")
            self.assertRegex(parsed["error"]["message_hi"], DEVANAGARI)
        self.assertFalse(self.app.report_schedule_status()["enabled"])

    # -- report content ------------------------------------------------------
    def test_run_now_aggregates_only_no_pii(self):
        admin = self.setup_admin()
        self.make_member(admin)
        self.seed_table(admin)
        # A scheduled backup exists so backup status has something real.
        self.app.run_scheduled_backup({"retention": 7})
        status = self.run_now_and_process(admin)
        latest = status["latest"]
        self.assertIsNotNone(latest)
        self.assertEqual(latest["cadence"], "daily")
        self.assertEqual(latest["period_hours"], 24)
        table = [t for t in latest["tables"]
                 if t["name"] == "dukaan_items"][0]
        self.assertEqual(table["total_rows"], 2)
        self.assertEqual(table["new_rows"], 2)
        self.assertEqual(table["updated_rows"], 0)
        self.assertEqual(latest["users"]["total"], 2)
        self.assertEqual(latest["users"]["admins"], 1)
        # Audit30 L4 supersedes: scheduled-backup fields
        # agree with schedule_enabled; the backup schedule
        # is disabled here, so the report carries no
        # scheduled_count/age/size trio.
        self.assertEqual(latest["backup"]["scheduled_count"], 0)
        self.assertIsNone(latest["backup"]["last_backup_age_hours"])
        self.assertRegex(latest["text_hi"], DEVANAGARI)
        self.assertIn("dukaan_items", latest["text_hi"])
        # No PII anywhere: not in the API payload, not on disk.
        blob = json.dumps(status, ensure_ascii=False)
        for secret in (SECRET_VALUE, ADMIN_EMAIL, MEMBER_EMAIL,
                       "gupt_note", "किताब"):
            self.assertNotIn(secret, blob)
        for path in self.app.reports_dir.iterdir():
            text = path.read_text(encoding="utf-8")
            for secret in (SECRET_VALUE, ADMIN_EMAIL, MEMBER_EMAIL,
                           "gupt_note"):
                self.assertNotIn(secret, text)
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
        # History + jailed read of the one report.
        name = status["history"][0]["filename"]
        code, _, parsed, _ = admin.request(
            "GET", f"/api/v1/reports/{name}")
        self.assertEqual(code, 200, parsed)
        self.assertEqual(parsed["data"]["report"]["cadence"], "daily")
        for bad_name in ("../gharbase.db", "report.json",
                         "gharbase-report-daily-x.txt"):
            code, _, parsed, _ = admin.request(
                "GET", f"/api/v1/reports/{bad_name}")
            self.assertEqual(code, 404, (bad_name, parsed))

    def test_daily_schedule_persists_and_fires(self):
        admin = self.setup_admin()
        self.seed_table(admin)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "08:00",
             "retention": 5, "deliver_outbox": False})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertTrue(sched["enabled"])
        self.assertIsNotNone(sched["next_run"])
        rows = [s for s in self.app.scheduler.list_schedules(
            include_payload=True) if s["name"] == "report-scheduled"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["job_name"], "report.scheduled")
        self.assertNotIn(ADMIN_EMAIL, json.dumps(rows[0]["payload"]))
        due = datetime.fromisoformat(sched["next_run"]) \
            + timedelta(minutes=1)
        fired = self.app.scheduler.tick(due)
        self.assertEqual(len(fired), 1)
        self.assertEqual(self.app.jobs.process_due(), 1)
        status = self.app.report_schedule_status()
        self.assertIsNotNone(status["latest"])
        self.assertEqual(status["latest"]["totals"]["new_rows"], 2)
        self.assertIsNotNone(status["last_fired"])
        self.assertEqual(status["recent_failures"], [])

    def test_weekly_anchor_and_period(self):
        admin = self.setup_admin()
        self.seed_table(admin)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "weekly", "weekday": 0,
             "daily_at": "09:30", "retention": 4})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        next_run = datetime.fromisoformat(sched["next_run"])
        self.assertEqual(next_run.weekday(), 0)  # Monday
        self.assertEqual((next_run.hour, next_run.minute), (9, 30))
        status = self.run_now_and_process(admin)
        self.assertEqual(status["latest"]["cadence"], "weekly")
        self.assertEqual(status["latest"]["period_hours"], 24 * 7)
        self.assertIn("हफ़्ते की", status["latest"]["text_hi"])

    def test_disable_keeps_settings_but_stops_next_run(self):
        admin = self.setup_admin()
        admin.request("POST", "/api/v1/reports/schedule",
                      {"enabled": True, "cadence": "daily",
                       "daily_at": "08:00", "retention": 5})
        # Audit10 auth L1: disabling needs step-up.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": False, "cadence": "daily", "daily_at": "08:00",
             "retention": 5, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertFalse(sched["enabled"])
        self.assertIsNone(sched["next_run"])
        self.assertEqual(sched["retention"], 5)
        fired = self.app.scheduler.tick(
            datetime.now().astimezone() + timedelta(days=30))
        self.assertNotIn("report.scheduled",
                         [j["name"] for j in self.app.jobs.list_jobs()
                          if j["id"] in fired])

    # -- delivery / retention / tamper ---------------------------------------
    def test_outbox_delivery_is_local_eml_only(self):
        admin = self.setup_admin()
        self.seed_table(admin)
        admin.request("POST", "/api/v1/reports/schedule",
                      {"enabled": True, "cadence": "daily",
                       "daily_at": "08:00", "retention": 5,
                       "deliver_outbox": True})
        self.run_now_and_process(admin)
        outbox = self.data_dir / "outbox"
        eml = list(outbox.glob("*.eml"))
        self.assertEqual(len(eml), 1)
        text = eml[0].read_text(encoding="utf-8", errors="replace")
        self.assertIn(ADMIN_EMAIL, text)  # addressed to the admin
        self.assertNotIn(SECRET_VALUE, text)
        self.assertNotIn("gupt_note", text)

    def test_retention_prunes_only_own_reports(self):
        admin = self.setup_admin()
        self.app.reports_dir.mkdir(parents=True, exist_ok=True)
        for i in range(1, 6):
            for suffix in (".json", ".txt"):
                path = self.app.reports_dir / (
                    f"gharbase-report-daily-2026010{i}T000000.000000Z"
                    f"{suffix}")
                path.write_text("{}", encoding="utf-8")
                when = time.time() - (10_000 - i * 100)
                os.utime(path, (when, when))
        keep = self.app.reports_dir / "admin-note.txt"
        keep.write_text("mera note", encoding="utf-8")
        # Audit10 auth L1: retention below history prunes, step-up.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/reports/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "08:00",
             "retention": 2, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertEqual(len(sched["history"]), 2)
        self.assertEqual(len(sched["pruned"]), 6)  # 3 pairs
        self.assertTrue(keep.is_file())

    def test_tampered_payload_fails_loudly(self):
        self.setup_admin()
        for payload in ({"cadence": "hourly"},
                        {"cadence": "daily", "retention": 0},
                        {"cadence": "daily", "retention": "all"},
                        {"cadence": "daily", "deliver_outbox": "yes"}):
            with self.assertRaises(Exception):
                self.app.run_scheduled_report(payload)
        self.assertEqual(
            self.app.report_schedule_status()["history"], [])


if __name__ == "__main__":
    unittest.main()
