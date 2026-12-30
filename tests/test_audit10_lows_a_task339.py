"""Task 339: Audit10 Lows slice A regression tests.

Auth L1 (report-schedule step-up), platform L1-L6 (webhook DNS,
jobs/hooks DAG caps, config cap/dup keys, scheduler payload
materialisation, generator symlink writes, encrypted-backup temp
location) and data L3 app-side (SSE get_user memo per event).
Fake data/temp dirs only; no external calls.

Run: python3 -m unittest tests.test_audit10_lows_a_task339 -v
"""
from __future__ import annotations

import http.client
import json
import os
import sqlite3
import sys
import tempfile
import time
import tracemalloc
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase import backup as backup_mod  # noqa: E402
from gharbase import encrypted_backup as enc_mod  # noqa: E402
from gharbase import webhooks as webhooks_mod  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.config import ConfigError, load_or_create_config  # noqa: E402
from gharbase.hooks import HookRegistry  # noqa: E402
from gharbase.jobs import PersistentJobQueue  # noqa: E402
from gharbase.realtime import Event  # noqa: E402
from gharbase.scheduler import PersistentScheduler  # noqa: E402
from gharbase.table_api import Actor, Column  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookResponse, WebhookService, WebhookTransportError,
    default_resolver)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PW = "subah-ki-chai-339-line-x9"
MEMBER_PW = "subah-ki-chai-339-line"


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in ("POST", "PATCH",
                                                 "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {}
        for name, value in resp.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = json.loads(payload.decode("utf-8")) if payload else None
        return resp.status, headers, parsed


class AppCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-339-")
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = GharBaseApp(self.data_dir, host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PW,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.cookie = headers["set-cookie"][0].split(";")[0]
        client.csrf = parsed["data"]["csrf_token"]
        return client

    def seed_reports(self, count=5):
        self.app.reports_dir.mkdir(parents=True, exist_ok=True)
        for i in range(1, count + 1):
            for suffix in (".json", ".txt"):
                path = self.app.reports_dir / (
                    f"gharbase-report-daily-2026010{i}T000000.000000Z"
                    f"{suffix}")
                path.write_text("{}", encoding="utf-8")
                when = time.time() - (10_000 - i * 100)
                os.utime(path, (when, when))


class TestAuthL1ReportScheduleStepUp(AppCase):
    BASE = {"enabled": True, "cadence": "daily", "daily_at": "08:00",
            "weekday": 0, "retention": 5, "deliver_outbox": False}

    def test_disable_needs_stepup_enable_and_raise_do_not(self):
        admin = self.setup_admin()
        # Enabling stays session-only.
        s, _, p = admin.request("POST", "/api/v1/reports/schedule",
                                self.BASE)
        self.assertEqual(s, 200, p)
        # Raising retention stays session-only.
        s, _, p = admin.request("POST", "/api/v1/reports/schedule",
                                {**self.BASE, "retention": 9})
        self.assertEqual(s, 200, p)
        # Disable without password: refused, still enabled.
        s, _, p = admin.request(
            "POST", "/api/v1/reports/schedule",
            {**self.BASE, "retention": 9, "enabled": False})
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "step_up_failed")
        self.assertTrue(self.app.report_schedule_status()["enabled"])
        # Disable with the admin password works.
        s, _, p = admin.request(
            "POST", "/api/v1/reports/schedule",
            {**self.BASE, "retention": 9, "enabled": False,
             "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertFalse(p["data"]["schedule"]["enabled"])

    def test_retention_lowering_prune_needs_stepup(self):
        admin = self.setup_admin()
        self.seed_reports(5)
        s, _, p = admin.request("POST", "/api/v1/reports/schedule",
                                self.BASE)
        self.assertEqual(s, 200, p)
        self.assertEqual(len(p["data"]["schedule"]["history"]), 5)
        # Lowering to 1 prunes immediately: session alone refused,
        # nothing pruned, retention unchanged.
        s, _, p = admin.request("POST", "/api/v1/reports/schedule",
                                {**self.BASE, "retention": 1})
        self.assertEqual(s, 401, p)
        status = self.app.report_schedule_status()
        self.assertEqual(status["retention"], 5)
        self.assertEqual(len(status["history"]), 5)
        # With step-up it prunes.
        s, _, p = admin.request(
            "POST", "/api/v1/reports/schedule",
            {**self.BASE, "retention": 1, "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertEqual(len(p["data"]["schedule"]["history"]), 1)

    def test_job_enqueue_lowering_needs_stepup(self):
        admin = self.setup_admin()
        s, _, p = admin.request("POST", "/api/v1/reports/schedule",
                                self.BASE)
        self.assertEqual(s, 200, p)
        # Lowered retention via job enqueue: refused without step-up.
        s, _, p = admin.request("POST", "/api/v1/jobs/report.scheduled",
                                {"retention": 1})
        self.assertEqual(s, 401, p)
        # With step-up it enqueues; password never enters payload.
        s, _, p = admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 1, "admin_password": ADMIN_PW})
        self.assertEqual(s, 202, p)
        snap = self.app.jobs.get(p["data"]["job_id"],
                                 include_payload=True)
        self.assertNotIn("admin_password", snap["payload"])
        # Same-retention enqueue stays session-only.
        s, _, p = admin.request("POST", "/api/v1/jobs/report.scheduled",
                                {"retention": 5})
        self.assertEqual(s, 202, p)


class TestDataL3SseGetUserMemo(AppCase):
    def test_get_user_once_per_user_per_event(self):
        app = self.app
        admin = app.auth.create_user(ADMIN_EMAIL, ADMIN_PW,
                                     role="admin")
        member = app.auth.create_user("member@example.com", MEMBER_PW)
        app.tables.create_table(
            "grahak", [Column("naam", "text", required=True)],
            Actor(str(admin["id"]), "admin"))
        app.tables.set_permissions(
            "grahak", Actor(str(admin["id"]), "admin"),
            read_rule="member", write_rule="member", owner_only=False)
        calls = []
        original = app.auth.get_user

        def counting(user_id):
            calls.append(user_id)
            return original(user_id)

        app.auth.get_user = counting
        event = Event(id=1, topic="table.grahak", type="row.created",
                      data={"table": "grahak",
                            "row": {"id": 1, "naam": "Ram",
                                    "owner_id": str(member["id"])}},
                      published_at=0.0)
        # Five subscribers for the same user, same event: one lookup.
        for _ in range(5):
            result = app.sse_event_filter("grahak", member["id"])(event)
            self.assertIsNotNone(result)
        self.assertEqual(calls, [member["id"]])
        # A different user on the same event is looked up once too.
        app.sse_event_filter("grahak", admin["id"])(event)
        self.assertEqual(calls, [member["id"], admin["id"]])
        # A new event re-checks (role/active changes apply).
        event2 = Event(id=2, topic=event.topic, type=event.type,
                       data=dict(event.data), published_at=0.0)
        app.sse_event_filter("grahak", member["id"])(event2)
        self.assertEqual(calls,
                         [member["id"], admin["id"], member["id"]])


def public_ips(count):
    return [f"93.184.216.{i + 1}" for i in range(count)]


class WebhookCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.requests = []
        self.answers = public_ips(1)

    def make_svc(self):
        def transport(request):
            self.requests.append(request)
            return WebhookResponse(200, {})

        svc = WebhookService(
            self.root / "webhooks.db",
            server_secret="".join(["task", "339-", "webh", "ook-", "secr", "et-0", "1234", "5678", "9"]),
            transport=transport,
            resolver=lambda host: list(self.answers),
            jitter=lambda d: d)
        self.addCleanup(svc.close)
        svc.create_endpoint("hook", "https://hooks.example.com/gb",
                            fields=["title"])
        svc.enqueue_event("notes", "row.created",
                          {"id": 1, "title": "x"})
        return svc


class TestPlatformL1WebhookDns(WebhookCase):
    def test_private_answer_past_16_refuses_whole_delivery(self):
        self.answers = public_ips(16) + ["127.0.0.1"]
        svc = self.make_svc()
        summary = svc.deliver_due()
        self.assertEqual(summary["delivered"], 0)
        self.assertEqual(self.requests, [])

    def test_more_than_64_answers_refused(self):
        self.answers = public_ips(65)
        svc = self.make_svc()
        summary = svc.deliver_due()
        self.assertEqual(summary["delivered"], 0)
        self.assertEqual(self.requests, [])

    def test_all_answers_validated_then_pinned_to_16(self):
        self.answers = public_ips(20)
        svc = self.make_svc()
        summary = svc.deliver_due()
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(list(self.requests[0].ips), public_ips(16))

    def test_default_resolver_refuses_over_64_not_truncates(self):
        def fake_getaddrinfo(host, port, proto=0):
            return [(2, 1, 6, "", (ip, 443))
                    for ip in public_ips(65)]

        with mock.patch.object(webhooks_mod.socket, "getaddrinfo",
                               fake_getaddrinfo):
            with self.assertRaises(WebhookTransportError):
                default_resolver("hooks.example.com")

        def fake_20(host, port, proto=0):
            return [(2, 1, 6, "", (ip, 443))
                    for ip in public_ips(20)]

        with mock.patch.object(webhooks_mod.socket, "getaddrinfo",
                               fake_20):
            self.assertEqual(default_resolver("hooks.example.com"),
                             public_ips(20))


def make_dag(depth):
    node = {"v": 1}
    for _ in range(depth):
        node = {"a": node, "b": node}
    return node


class TestPlatformL2DagCaps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_job_result_dag_discarded_fast(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(queue.close)
        queue.register("dag", lambda payload: make_dag(24))
        job_id = queue.enqueue("dag", {})
        started = time.monotonic()
        self.assertEqual(queue.process_due(), 1)
        self.assertLess(time.monotonic() - started, 2.0)
        snap = queue.get(job_id, include_payload=True)
        self.assertEqual(snap["status"], "done")
        self.assertIsNone(snap["result"])

    def test_job_small_shared_result_and_deep_result(self):
        queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(queue.close)
        shared = {"x": 1}
        queue.register("small", lambda payload: {"a": shared,
                                                 "b": shared})
        job_id = queue.enqueue("small", {})
        deep = {"v": 1}
        for _ in range(200):
            deep = {"a": deep}
        queue.register("deep", lambda payload: deep)
        deep_id = queue.enqueue("deep", {})
        self.assertEqual(queue.process_due(), 2)
        self.assertEqual(queue.get(job_id, include_payload=True)
                         ["result"], {"a": {"x": 1}, "b": {"x": 1}})
        snap = queue.get(deep_id, include_payload=True)
        self.assertEqual(snap["status"], "done")
        self.assertIsNone(snap["result"])

    def test_hook_row_dag_truncates_fast(self):
        row = {"id": 7, "a": make_dag(24), "b": make_dag(24)}
        started = time.monotonic()
        payload = HookRegistry._event_payload("t", "row.created", row,
                                              "actor")
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(payload["row_truncated"])
        self.assertEqual(payload["row"], {"id": 7})
        normal = HookRegistry._event_payload(
            "t", "row.created", {"id": 1, "naam": "Ram"}, "actor")
        self.assertFalse(normal["row_truncated"])
        self.assertEqual(normal["row"], {"id": 1, "naam": "Ram"})


class TestPlatformL3Config(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        self.data.mkdir(parents=True)

    def write_config(self, text):
        (self.data / "config.json").write_text(text, encoding="utf-8")

    def test_duplicate_keys_refused(self):
        self.write_config(
            '{"host": "127.0.0.1", "host": "0.0.0.0", "port": 8765}')
        with self.assertRaises(ConfigError):
            load_or_create_config(self.data)

    def test_oversized_config_refused(self):
        self.write_config(json.dumps(
            {"host": "127.0.0.1", "junk": "x" * (70 * 1024)}))
        with self.assertRaises(ConfigError):
            load_or_create_config(self.data)

    def test_config_under_cap_still_loads(self):
        self.write_config(json.dumps(
            {"host": "127.0.0.1", "port": 8765,
             "junk": "x" * (60 * 1024)}))
        config = load_or_create_config(self.data)
        self.assertEqual(config.host, "127.0.0.1")
        self.assertEqual(config.port, 8765)


class TestPlatformL4Scheduler(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.queue = PersistentJobQueue(str(self.root / "jobs.db"))
        self.addCleanup(self.queue.close)
        self.ran = []
        self.queue.register(
            "noop", lambda payload: self.ran.append(payload))
        self.sched = PersistentScheduler(self.queue)

    def test_poisoned_payload_not_materialised_and_disabled(self):
        past = datetime.now(timezone.utc) - timedelta(hours=1)
        self.sched.add_interval("poison", "noop", 60, {"x": 1},
                                start_at=past)
        conn = sqlite3.connect(str(self.root / "jobs.db"))
        conn.execute("UPDATE schedules SET payload_json=? "
                     "WHERE name='poison'", ("x" * (8 * 1024 * 1024),))
        conn.commit()
        conn.close()
        tracemalloc.start()
        try:
            listed = self.sched.list_schedules(include_payload=False)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4 * 1024 * 1024)
        row = [s for s in listed if s["name"] == "poison"][0]
        self.assertTrue(row["invalid"])
        self.assertIsNone(row["payload"])
        # tick disables the poisoned row without firing it.
        fired = self.sched.tick(datetime.now(timezone.utc))
        self.assertEqual(fired, [])
        row = [s for s in self.sched.list_schedules()
               if s["name"] == "poison"][0]
        self.assertFalse(row["enabled"])
        self.assertTrue(row["invalid"])

    def test_healthy_schedule_payload_and_fire_unchanged(self):
        past = datetime.now(timezone.utc) - timedelta(hours=1)
        self.sched.add_interval("healthy", "noop", 60, {"x": 2},
                                start_at=past)
        listed = self.sched.list_schedules(include_payload=True)
        row = [s for s in listed if s["name"] == "healthy"][0]
        self.assertFalse(row["invalid"])
        self.assertEqual(row["payload"], {"x": 2})
        fired = self.sched.tick(datetime.now(timezone.utc))
        self.assertEqual(len(fired), 1)
        self.assertEqual(self.queue.process_due(), 1)
        self.assertEqual(self.ran, [{"x": 2}])


class TestPlatformL5Generators(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_all_generators_refuse_symlinked_output(self):
        import board as board_tool
        import build_public
        import decisions as decisions_tool
        import generate_public
        import open_books
        import weekly_report
        for module in (decisions_tool, generate_public, build_public,
                       board_tool, weekly_report, open_books):
            with self.subTest(module=module.__name__):
                victim = self.root / f"victim-{module.__name__}.md"
                victim.write_text("victim", encoding="utf-8")
                out = self.root / f"out-{module.__name__}.md"
                out.symlink_to(victim)
                with self.assertRaises(OSError):
                    module._write_generated(str(out), "generated")
                self.assertEqual(
                    victim.read_text(encoding="utf-8"), "victim")
                self.assertTrue(out.is_symlink())

    def test_write_generated_normal_and_mode_preserved(self):
        import decisions as decisions_tool
        out = self.root / "DECISIONS.md"
        out.write_text("old", encoding="utf-8")
        os.chmod(out, 0o640)
        decisions_tool._write_generated(str(out), "new content\n")
        self.assertEqual(out.read_text(encoding="utf-8"),
                         "new content\n")
        self.assertEqual(out.stat().st_mode & 0o777, 0o640)
        self.assertFalse(out.is_symlink())

    def test_decisions_main_planted_tmp_symlink_not_followed(self):
        import decisions as decisions_tool
        victim = self.root / "victim.txt"
        victim.write_text("victim", encoding="utf-8")
        out = self.root / "DECISIONS.md"
        Path(str(out) + ".tmp").symlink_to(victim)
        rc = decisions_tool.main(
            ["--decisions", str(ROOT / "public" / "decisions.jsonl"),
             "--out", str(out)])
        self.assertEqual(rc, 0)
        self.assertEqual(victim.read_text(encoding="utf-8"), "victim")
        self.assertFalse(out.is_symlink())
        self.assertIn("decision", out.read_text(
            encoding="utf-8").lower())

    def test_decisions_main_symlinked_out_refused(self):
        import decisions as decisions_tool
        victim = self.root / "victim.txt"
        victim.write_text("victim", encoding="utf-8")
        out = self.root / "DECISIONS.md"
        out.symlink_to(victim)
        rc = decisions_tool.main(
            ["--decisions", str(ROOT / "public" / "decisions.jsonl"),
             "--out", str(out)])
        self.assertEqual(rc, 1)
        self.assertEqual(victim.read_text(encoding="utf-8"), "victim")


class TestPlatformL6EncryptedTemp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def _record_tempdirs(self):
        recorded = []
        real = tempfile.TemporaryDirectory

        def recording(*args, **kwargs):
            recorded.append(kwargs.get("dir"))
            return real(*args, **kwargs)

        return recorded, recording

    def test_verify_temp_beside_enc_file(self):
        enc_dir = self.root / "backups"
        enc_dir.mkdir()
        enc = enc_dir / "missing.gbenc"
        # Fuzz round 31: verify validates the enc path (incl.
        # existence) before creating its temp dir.
        enc.write_bytes(b"fake-enc")
        recorded, recording = self._record_tempdirs()
        with mock.patch.object(enc_mod.tempfile, "TemporaryDirectory",
                               recording):
            with self.assertRaises(Exception):
                enc_mod.verify_encrypted_backup(
                    enc, "task339-verify-password")
        self.assertEqual(recorded, [str(enc_dir)])

    def test_restore_temp_beside_dest(self):
        enc = self.root / "missing.gbenc"
        dest = self.root / "restore-here" / "data"
        recorded, recording = self._record_tempdirs()
        with mock.patch.object(enc_mod.tempfile, "TemporaryDirectory",
                               recording):
            with self.assertRaises(Exception):
                enc_mod.restore_encrypted_backup(
                    enc, dest, "task339-restore-password")
        self.assertEqual(recorded, [str(dest.parent)])

    def test_backup_cli_decrypt_temp_beside_enc_file(self):
        enc_dir = self.root / "backups"
        enc_dir.mkdir()
        enc = enc_dir / "fake.gbenc"
        enc.write_bytes(enc_mod.MAGIC + b"not-a-real-stream")
        recorded = []
        real_mkstemp = tempfile.mkstemp

        def recording_mkstemp(*args, **kwargs):
            recorded.append(kwargs.get("dir"))
            return real_mkstemp(*args, **kwargs)

        with mock.patch("getpass.getpass",
                        return_value="task339-cli-password"), \
                mock.patch.object(backup_mod.tempfile, "mkstemp",
                                  recording_mkstemp):
            rc = backup_mod._main(["verify", str(enc)])
        self.assertEqual(rc, 1)  # fake stream refuses cleanly
        self.assertTrue(recorded)
        self.assertEqual(set(recorded), {str(enc_dir)})


if __name__ == "__main__":
    unittest.main()
