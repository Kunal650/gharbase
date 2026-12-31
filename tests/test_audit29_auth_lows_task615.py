"""Task 615: Audit29 auth Low L1 regression pins.

Enabled backup/report schedules could be postponed (next run moved
later) by changing only weekday/daily_at with an admin session +
CSRF and no step-up proof, suppressing future backups/reports
while still looking enabled. Policy pinned here (next-run, not
any-change): step-up (401 step_up_failed without admin_password)
is required only when retiming an enabled existing schedule --
same cadence -- moves its computed next run later by more than
30 s. First creation, enabling a disabled schedule, weekly ->
daily strengthening, unchanged timing (the dashboard always
sends daily_at/weekday), and sooner/equal retiming stay
session-only; disable / retention lowering / daily -> weekly /
deliver_outbox-on keep their existing step-up controls. The
judgement lives in the existing _write_lock + _actor_write_guard
re-judgement path, so a concurrent enable cannot race it.

Fake data only, offline, loopback/in-process app. Run:
python3 -m unittest tests.test_audit29_auth_lows_task615 -v
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp, _schedule_retiming_postpones
from gharbase.auth import AuthConfig

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "-".join(["audit29", "subah", "chai", "615x"])
WRONG_PW = "-".join(["audit29", "galat", "chai", "615x"])


def weekly_shape(now):
    """(initial_weekday, shifted_weekday, daily_at): initial next
    run soon, shifted weekday lands ~6 days later, any time."""
    if now.hour < 22:
        soon = now + timedelta(hours=2)
        return now.weekday(), (now.weekday() - 1) % 7, \
            soon.strftime("%H:%M")
    return (now.weekday() + 1) % 7, now.weekday(), "00:01"


def clock_plus(now, hours):
    return (now + timedelta(hours=hours)).strftime("%H:%M")


class SchedulePostponeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-t615-")
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH)
        self.app.start()
        self.addCleanup(self._shutdown)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = self.req(
            "POST", "/api/v1/setup",
            {"email": "admin615@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        self.admin = {
            "Cookie": headers["set-cookie"].split(";")[0],
            "X-CSRF-Token": parsed["data"]["csrf_token"],
        }

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = None
        return resp.status, out, parsed

    def save(self, path, body):
        status, _, parsed = self.req("POST", path, body, self.admin)
        code = None
        if parsed and isinstance(parsed.get("error"), dict):
            code = parsed["error"].get("code")
        schedule = ((parsed or {}).get("data") or {}).get(
            "schedule") or {}
        return status, code, schedule

    def assert_step_up(self, path, body):
        status, code, _ = self.save(path, body)
        self.assertEqual((status, code), (401, "step_up_failed"))

    def assert_saved(self, path, body):
        status, code, schedule = self.save(path, body)
        self.assertEqual(status, 200, (code, schedule))
        return schedule

    def exercise(self, path, base, get_path):
        """Weekly + daily postponement and session-only controls
        for one schedule route. `base` carries route extras
        (retention / deliver_outbox)."""
        now = datetime.now().astimezone()
        init_wd, shift_wd, weekly_time = weekly_shape(now)

        # First creation: session-only.
        body = {**base, "enabled": True, "cadence": "weekly",
                "daily_at": weekly_time, "weekday": init_wd}
        first = self.assert_saved(path, body)
        self.assertTrue(first["enabled"])
        first_next = datetime.fromisoformat(first["next_run"])

        # Unchanged re-save (dashboard always sends every field):
        # session-only, next run unmoved.
        again = self.assert_saved(path, body)
        self.assertEqual(again["next_run"], first["next_run"])

        # Weekday-only postponement (~+6 days): step-up required,
        # wrong proof refused, schedule unchanged after refusals.
        postponed = dict(body, weekday=shift_wd)
        self.assert_step_up(path, postponed)
        self.assert_step_up(
            path, dict(postponed, admin_password=WRONG_PW))
        status, _, parsed = self.req("GET", get_path,
                                     headers=self.admin)
        self.assertEqual(status, 200, parsed)
        current = parsed["data"]["schedule"]
        self.assertEqual(current["weekday"], init_wd)
        self.assertEqual(current["next_run"], first["next_run"])
        # Correct proof: allowed, next run really moved later.
        moved = self.assert_saved(
            path, dict(postponed, admin_password=ADMIN_PW))
        delta = (datetime.fromisoformat(moved["next_run"])
                 - first_next).total_seconds() / 86400
        self.assertGreater(delta, 5)

        # Strengthening weekly -> daily: session-only.
        daily = {**base, "enabled": True, "cadence": "daily",
                 "daily_at": clock_plus(now, 3),
                 "weekday": now.weekday()}
        self.assert_saved(path, daily)

        # Sooner retiming (+3h -> +2h): session-only, earlier.
        sooner = dict(daily, daily_at=clock_plus(now, 2))
        saved = self.assert_saved(path, sooner)
        sooner_next = datetime.fromisoformat(saved["next_run"])

        # Weekday-only change on a daily schedule moves nothing:
        # session-only.
        self.assert_saved(
            path, dict(sooner, weekday=(now.weekday() + 1) % 7))

        # Daily postponement (+2h -> +3h): step-up required;
        # correct proof allows it.
        later = dict(sooner, daily_at=clock_plus(now, 3))
        self.assert_step_up(path, later)
        moved = self.assert_saved(
            path, dict(later, admin_password=ADMIN_PW))
        self.assertGreater(
            datetime.fromisoformat(moved["next_run"]), sooner_next)
        return later

    def test_backup_schedule_postponement_needs_step_up(self):
        current = self.exercise("/api/v1/backup/schedule",
                                {"retention": 7},
                                "/api/v1/backup/schedule")
        # Existing controls keep requiring step-up.
        self.assert_step_up("/api/v1/backup/schedule",
                            dict(current, enabled=False))
        self.assert_step_up("/api/v1/backup/schedule",
                            dict(current, retention=6))
        self.assert_step_up("/api/v1/backup/schedule",
                            dict(current, cadence="weekly"))

    def test_report_schedule_postponement_needs_step_up(self):
        current = self.exercise(
            "/api/v1/reports/schedule",
            {"retention": 30, "deliver_outbox": False},
            "/api/v1/reports")
        self.assert_step_up("/api/v1/reports/schedule",
                            dict(current, enabled=False))
        self.assert_step_up("/api/v1/reports/schedule",
                            dict(current, retention=29))
        self.assert_step_up("/api/v1/reports/schedule",
                            dict(current, cadence="weekly"))
        self.assert_step_up("/api/v1/reports/schedule",
                            dict(current, deliver_outbox=True))

    def test_enabling_disabled_schedule_retimed_session_only(self):
        now = datetime.now().astimezone()
        for path, base in [
                ("/api/v1/backup/schedule", {"retention": 7}),
                ("/api/v1/reports/schedule",
                 {"retention": 30, "deliver_outbox": False})]:
            body = {**base, "enabled": False, "cadence": "daily",
                    "daily_at": clock_plus(now, 2),
                    "weekday": now.weekday()}
            self.assert_saved(path, body)
            # Enabling with a later time is strengthening, not
            # postponement of a live schedule: session-only.
            enabled = self.assert_saved(
                path, dict(body, enabled=True,
                           daily_at=clock_plus(now, 5)))
            self.assertTrue(enabled["enabled"])


class RetimingHelperTest(unittest.TestCase):
    """Direct pins for the judgement helper (no HTTP)."""

    def status(self, now, **over):
        nxt = (now + timedelta(hours=2)).replace(
            second=0, microsecond=0)
        base = {"enabled": True, "cadence": "daily",
                "daily_at": nxt.strftime("%H:%M"),
                "weekday": now.weekday(),
                "next_run": nxt.isoformat()}
        base.update(over)
        return base, nxt

    def test_one_minute_later_counts_no_ratchet(self):
        now = datetime.now().astimezone()
        status, nxt = self.status(now)
        body = {"enabled": True, "cadence": "daily",
                "daily_at": (nxt + timedelta(minutes=1)).strftime(
                    "%H:%M"),
                "weekday": now.weekday()}
        self.assertTrue(_schedule_retiming_postpones(
            status, body, default_daily_at="02:30"))

    def test_equal_sooner_unchanged_and_weekday_only_daily(self):
        now = datetime.now().astimezone()
        status, nxt = self.status(now)
        for daily_at, weekday in [
                (status["daily_at"], status["weekday"]),
                (status["daily_at"], (now.weekday() + 2) % 7),
                ((nxt - timedelta(minutes=1)).strftime("%H:%M"),
                 status["weekday"])]:
            body = {"enabled": True, "cadence": "daily",
                    "daily_at": daily_at, "weekday": weekday}
            self.assertFalse(_schedule_retiming_postpones(
                status, body, default_daily_at="02:30"), body)

    def test_disabled_cadence_change_and_ill_typed_pass(self):
        now = datetime.now().astimezone()
        status, nxt = self.status(now)
        later = (nxt + timedelta(hours=1)).strftime("%H:%M")
        cases = [
            (dict(status, enabled=False),
             {"enabled": True, "cadence": "daily",
              "daily_at": later, "weekday": 0}),
            (status,
             {"enabled": True, "cadence": "weekly",
              "daily_at": later, "weekday": 0}),
            (status,
             {"enabled": False, "cadence": "daily",
              "daily_at": later, "weekday": 0}),
            # Ill-typed falls through to the setter's typed 400.
            (status,
             {"enabled": True, "cadence": "daily",
              "daily_at": "25:99", "weekday": 0}),
            (status,
             {"enabled": True, "cadence": "daily",
              "daily_at": later, "weekday": "mon"}),
        ]
        for st, body in cases:
            self.assertFalse(_schedule_retiming_postpones(
                st, body, default_daily_at="02:30"), body)

    def test_enabled_unarmed_fails_closed_on_timing_change(self):
        now = datetime.now().astimezone()
        status, nxt = self.status(now, next_run=None)
        body = {"enabled": True, "cadence": "daily",
                "daily_at": (nxt + timedelta(hours=1)).strftime(
                    "%H:%M"),
                "weekday": now.weekday()}
        self.assertTrue(_schedule_retiming_postpones(
            status, body, default_daily_at="02:30"))
        # ...but an unchanged re-save still does not trigger.
        body["daily_at"] = status["daily_at"]
        self.assertFalse(_schedule_retiming_postpones(
            status, body, default_daily_at="02:30"))


class DashboardMirrorTest(unittest.TestCase):
    def test_dashboard_prompts_for_postponement_both_schedules(self):
        js = (Path(__file__).resolve().parent.parent
              / "gharbase" / "dashboard" / "app.js").read_text(
                  encoding="utf-8")
        self.assertIn("function schedulePostpones(last, payload)", js)
        # Definition + backup save + report save call sites, both
        # reusing the existing askSecret step-up prompt flow.
        self.assertGreaterEqual(
            js.count("schedulePostpones(last, payload)"), 2)


if __name__ == "__main__":
    unittest.main()
