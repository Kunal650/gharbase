"""Task 87 tests: backup schedule + retention + dashboard status.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only, fully offline:

    python3 -m unittest tests.test_backup_schedule_task87 -v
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

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Neela-" + "Badal-7429!"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Hara-" + "Pahaad-5813!"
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


class BackupScheduleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task87-")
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

    def fake_scheduled(self, stamp, age_seconds):
        path = self.app.backups_dir / f"gharbase-backup-scheduled-{stamp}.zip"
        path.write_bytes(b"fake scheduled backup " + stamp.encode())
        when = time.time() - age_seconds
        os.utime(path, (when, when))
        return path

    # -- status / authz ----------------------------------------------------
    def test_default_status_is_off_and_honest_plain(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/backup/schedule")
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertFalse(sched["enabled"])
        self.assertEqual(sched["cadence"], "daily")
        self.assertEqual(sched["retention"], 7)
        self.assertIsNone(sched["next_run"])
        self.assertIsNone(sched["last_backup"])
        self.assertEqual(sched["recent_failures"], [])
        self.assertFalse(sched["encrypted"])
        self.assertRegex(sched["note_hi"], DEVANAGARI)
        self.assertIn("encrypted", sched["note_en"])
        # Also present in the backup list payload the dashboard loads.
        status, _, parsed, _ = admin.request("GET", "/api/v1/backup")
        self.assertEqual(status, 200, parsed)
        self.assertIn("schedule", parsed["data"])

    def test_schedule_routes_admin_only_and_csrf(self):
        admin = self.setup_admin()
        member = self.make_member(admin)
        anon = Client(self.app)
        for client, expected in ((anon, 401), (member, 403)):
            status, _, parsed, _ = client.request(
                "GET", "/api/v1/backup/schedule")
            self.assertEqual(status, expected, parsed)
            status, _, parsed, _ = client.request(
                "POST", "/api/v1/backup/schedule",
                {"enabled": True, "cadence": "daily",
                 "daily_at": "02:30", "retention": 7})
            self.assertEqual(status, expected, parsed)
            status, _, parsed, _ = client.request(
                "POST", "/api/v1/backup/schedule/run", {})
            self.assertEqual(status, expected, parsed)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 7}, use_csrf=False)
        self.assertEqual(status, 403, parsed)

    def test_invalid_settings_refused_trilingual(self):
        admin = self.setup_admin()
        bad = [
            {"enabled": "yes"},
            {"enabled": True, "cadence": "hourly"},
            {"enabled": True, "cadence": "daily", "daily_at": "25:99"},
            {"enabled": True, "cadence": "daily", "daily_at": "2:30"},
            {"enabled": True, "cadence": "weekly", "weekday": 7},
            {"enabled": True, "cadence": "weekly", "weekday": True},
            {"enabled": True, "retention": 0},
            {"enabled": True, "retention": 101},
            {"enabled": True, "retention": "7"},
            {"enabled": True, "retention": True},
        ]
        for settings in bad:
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/backup/schedule", settings)
            self.assertEqual(status, 400, (settings, parsed))
            self.assertEqual(parsed["error"]["code"],
                             "backup_schedule_invalid")
            self.assertRegex(parsed["error"]["message_hi"], DEVANAGARI)
        # Nothing was created by the refusals.
        self.assertFalse(self.app.backup_schedule_status()["enabled"])

    # -- daily / weekly ------------------------------------------------------
    def test_daily_schedule_persists_and_fires(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 3})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertTrue(sched["enabled"])
        self.assertEqual(sched["daily_at"], "02:30")
        self.assertEqual(sched["retention"], 3)
        self.assertIsNotNone(sched["next_run"])
        # Persisted in jobs.db: a fresh scheduler view sees it.
        rows = [s for s in self.app.scheduler.list_schedules(include_payload=True)
                if s["name"] == "backup-scheduled"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["job_name"], "backup.scheduled")
        self.assertEqual(rows[0]["payload"]["retention"], 3)
        # Fire it by ticking past next_run, then run the queue.
        due = datetime.fromisoformat(sched["next_run"]) + timedelta(minutes=1)
        fired = self.app.scheduler.tick(due)
        self.assertEqual(len(fired), 1)
        self.assertEqual(self.app.jobs.process_due(), 1)
        status = self.app.backup_schedule_status()
        self.assertIsNotNone(status["last_backup"])
        self.assertIn("scheduled-", status["last_backup"]["filename"])
        self.assertEqual(status["scheduled_count"], 1)
        self.assertEqual(status["last_run"]["status"], "done")
        self.assertIsNotNone(status["last_fired"])
        # The scheduled file is downloadable through the jail.
        name = status["last_backup"]["filename"]
        status_code, headers, _, payload = admin.request(
            "GET", f"/api/v1/backup/{name}/download", headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status_code, 200)
        self.assertEqual(headers["x-gharbase-backup-encrypted"], ["false"])
        self.assertTrue(payload.startswith(b"PK"))

    def test_weekly_schedule_anchors_weekday_and_time(self):
        admin = self.setup_admin()
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "weekly", "weekday": 6,
             "daily_at": "03:15", "retention": 4})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertEqual(sched["cadence"], "weekly")
        self.assertEqual(sched["weekday"], 6)
        next_run = datetime.fromisoformat(sched["next_run"])
        self.assertEqual(next_run.weekday(), 6)  # Sunday
        self.assertEqual((next_run.hour, next_run.minute), (3, 15))
        self.assertGreater(next_run, datetime.now().astimezone()
                           - timedelta(minutes=1))
        rows = [s for s in self.app.scheduler.list_schedules(include_payload=True)
                if s["name"] == "backup-scheduled"]
        self.assertEqual(rows[0]["interval_seconds"], 7 * 24 * 3600)

    def test_disable_keeps_settings_but_stops_next_run(self):
        admin = self.setup_admin()
        admin.request("POST", "/api/v1/backup/schedule",
                      {"enabled": True, "cadence": "daily",
                       "daily_at": "01:00", "retention": 5})
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": False, "cadence": "daily", "daily_at": "01:00",
             "retention": 5, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertFalse(sched["enabled"])
        self.assertIsNone(sched["next_run"])
        self.assertEqual(sched["retention"], 5)
        # A tick far in the future fires nothing while disabled.
        fired = self.app.scheduler.tick(
            datetime.now().astimezone() + timedelta(days=30))
        self.assertNotIn("backup.scheduled",
                         [j["name"] for j in self.app.jobs.list_jobs()
                          if j["id"] in fired])

    # -- retention -----------------------------------------------------------
    def test_retention_prunes_only_scheduled_on_save_and_run(self):
        admin = self.setup_admin()
        old = [self.fake_scheduled(f"2026010{i}T000000.000000Z",
                                   age_seconds=10_000 - i * 100)
               for i in range(1, 6)]
        manual = self.app.backups_dir / "gharbase-backup-20260101T000000.000000Z.zip"
        manual.write_bytes(b"manual")
        enc = self.app.backups_dir / "gharbase-backup-20260101T000000.000000Z.gbenc"
        enc.write_bytes(b"encrypted")
        safety = self.app.backups_dir / "pre-restore-20260101"
        safety.mkdir()
        # Saving retention=2 prunes immediately and visibly.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 2, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        sched = parsed["data"]["schedule"]
        self.assertEqual(sched["scheduled_count"], 2)
        self.assertEqual(len(sched["pruned"]), 3)
        self.assertTrue(manual.is_file())
        self.assertTrue(enc.is_file())
        self.assertTrue(safety.is_dir())
        # Run-now creates a real one and prunes back to 2.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/schedule/run", {})
        self.assertEqual(status, 202, parsed)
        self.assertEqual(self.app.jobs.process_due(), 1)
        status = self.app.backup_schedule_status()
        self.assertEqual(status["scheduled_count"], 2)
        self.assertIn("scheduled-", status["last_backup"]["filename"])
        self.assertTrue(manual.is_file())
        self.assertTrue(enc.is_file())

    def test_tampered_payload_retention_fails_loudly(self):
        self.setup_admin()
        with self.assertRaises(ValueError):
            self.app.run_scheduled_backup({"retention": 0})
        with self.assertRaises(ValueError):
            self.app.run_scheduled_backup({"retention": "all"})
        # No backup was created by the refusals.
        self.assertEqual(
            self.app.backup_schedule_status()["scheduled_count"], 0)

    # -- failures visible ------------------------------------------------------
    def test_failure_visible_in_status(self):
        admin = self.setup_admin()
        admin.request("POST", "/api/v1/backup/schedule",
                      {"enabled": True, "cadence": "daily",
                       "daily_at": "02:30", "retention": 2})
        # Force the job to fail: backups_dir becomes a file.
        backups = self.app.backups_dir
        for path in backups.iterdir():
            path.unlink() if path.is_file() else None
        backups.rmdir()
        backups.write_bytes(b"not a directory")
        try:
            status, _, parsed, _ = admin.request(
                "POST", "/api/v1/backup/schedule/run", {})
            self.assertEqual(status, 202, parsed)
            # Drive retries to dead-letter deterministically.
            for _ in range(6):
                self.app.jobs.process_due(
                    now=time.time() + 10_000)
            sched = self.app.backup_schedule_status()
            self.assertTrue(sched["recent_failures"], sched)
            failure = sched["recent_failures"][0]
            self.assertTrue(failure["last_error"])
            self.assertIn(sched["last_run"]["status"], ("dead", "queued"))
        finally:
            backups.unlink()
            backups.mkdir()


if __name__ == "__main__":
    unittest.main()
