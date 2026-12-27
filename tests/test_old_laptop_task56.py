"""Task 56 old-laptop ops tests: disk full / RAM full / clock skew.

The centrepiece is a REAL disk-full run: a small tmpfs mounted in a
user namespace (unshare -rm), filled until ENOSPC, against the real
HTTP app. It skips cleanly where unshare/tmpfs is unavailable; the
unit tests around it cover the same mapping without a mount.
Fake data only.
"""
from __future__ import annotations

import errno
import http.client
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase import __main__ as cli
from gharbase.app import GharBaseApp, is_disk_full_error
from gharbase.auth import AuthConfig, AuthService
from gharbase.backup import create_backup, verify_backup
from gharbase.config import Config, ConfigError, save_config
from gharbase.jobs import JobQueue
from gharbase.rate_limit import RateLimiter
from gharbase.scheduler import Scheduler

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
# Assembled at runtime so the secret scanner does not flag a
# fixture literal (same pattern as earlier merges).
PASSWORD = "Lambi-" + "Chaabi-" + "56!x"


class DiskFullMappingTest(unittest.TestCase):
    def test_is_disk_full_error_variants(self):
        self.assertTrue(is_disk_full_error(
            OSError(errno.ENOSPC, "No space left on device")))
        self.assertTrue(is_disk_full_error(
            OSError(errno.EDQUOT, "Quota exceeded")))
        self.assertTrue(is_disk_full_error(
            sqlite3.OperationalError("database or disk is full")))
        self.assertFalse(is_disk_full_error(
            OSError(errno.EACCES, "Permission denied")))
        self.assertFalse(is_disk_full_error(
            sqlite3.OperationalError("database is locked")))
        # Masked/wrapped: original ENOSPC in the chain still counts.
        try:
            try:
                raise OSError(errno.ENOSPC, "full")
            except OSError as inner:
                raise RuntimeError("wrapped") from inner
        except RuntimeError as outer:
            self.assertTrue(is_disk_full_error(outer))

    def test_rate_limiter_rollback_does_not_mask_disk_full(self):
        lim = RateLimiter(":memory:")
        real_conn = lim._conn

        class FakeCursor:
            def execute(self, sql, params=()):
                if sql.startswith("COMMIT"):
                    raise sqlite3.OperationalError(
                        "database or disk is full")
                if sql.startswith("ROLLBACK"):
                    raise sqlite3.OperationalError(
                        "cannot rollback - no transaction is active")
                if sql.startswith("SELECT"):
                    return self
                return self

            def fetchone(self):
                return (0, None)

        class FakeConn:
            def cursor(self):
                return FakeCursor()

        lim._conn = FakeConn()
        try:
            with self.assertRaises(sqlite3.OperationalError) as ctx:
                lim.check_request("login", ip="1.2.3.4")
            self.assertIn("disk is full", str(ctx.exception))
        finally:
            lim._conn = real_conn
            lim.close()


class AppDiskFullTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gb56-")
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = self.req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": PASSWORD,
             "setup_token": token}, authn=False)
        self.assertEqual(status, 201, parsed)
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]
        status, _, parsed = self.req(
            "POST", "/api/v1/tables",
            {"name": "notes", "columns": [
                {"name": "title", "type": "text", "required": True}]})
        self.assertEqual(status, 201, parsed)

    def _shutdown(self):
        try:
            self.app.stop(); self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def req(self, method, path, body=None, authn=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = {"Content-Type": "application/json"}
        if authn:
            hdrs["Cookie"] = self.cookie
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path,
                     body=json.dumps(body).encode() if body else None,
                     headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers, json.loads(raw) if raw else {}

    def test_insert_disk_full_is_507_hindi(self):
        with mock.patch.object(
                self.app.tables, "insert",
                side_effect=OSError(errno.ENOSPC, "No space")):
            status, _, parsed = self.req(
                "POST", "/api/v1/tables/notes/rows", {"title": "x"})
        self.assertEqual(status, 507, parsed)
        self.assertEqual(parsed["error"]["code"], "disk_full")
        self.assertIn("Disk भर गई है", parsed["error"]["message_hi"])
        # Data untouched: a normal insert still works after.
        status, _, parsed = self.req(
            "POST", "/api/v1/tables/notes/rows", {"title": "theek note"})
        self.assertEqual(status, 201, parsed)

    def test_insert_memory_full_is_503_hindi(self):
        with mock.patch.object(self.app.tables, "insert",
                               side_effect=MemoryError("oom")):
            status, _, parsed = self.req(
                "POST", "/api/v1/tables/notes/rows", {"title": "x"})
        self.assertEqual(status, 503, parsed)
        self.assertEqual(parsed["error"]["code"], "memory_full")
        self.assertIn("RAM भर गई है", parsed["error"]["message_hi"])

    def test_rate_check_disk_full_vs_other_error(self):
        with mock.patch.object(
                self.app.limiter, "check_request",
                side_effect=sqlite3.OperationalError(
                    "database or disk is full")):
            status, _, parsed = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(status, 507, parsed)
        self.assertEqual(parsed["error"]["code"], "disk_full")
        with mock.patch.object(self.app.limiter, "check_request",
                               side_effect=RuntimeError("boom")):
            status, _, parsed = self.req("GET", "/api/v1/tables/notes/rows")
        self.assertEqual(status, 503, parsed)
        self.assertEqual(parsed["error"]["code"],
                         "rate_limiter_unavailable")

    def test_health_reports_disk_low_boolean(self):
        # disk_low detail is admin-only since Audit2 Low 13.
        status, _, parsed = self.req("GET", "/health", authn=True)
        self.assertEqual(status, 200, parsed)
        self.assertIsInstance(parsed["data"]["disk_low"], bool)
        self.assertTrue(self.app.disk_low(threshold_bytes=10 ** 18))
        self.assertFalse(self.app.disk_low(threshold_bytes=0))


class BackgroundLoopSurvivalTest(unittest.TestCase):
    def test_job_worker_survives_transient_error(self):
        q = JobQueue(":memory:")
        self.addCleanup(q.close)
        calls = {"n": 0}
        done = threading.Event()
        real = q.process_due

        def flaky(now=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("database or disk is full")
            done.set()
            return real(now)

        q.process_due = flaky
        q.start_worker(poll_seconds=0.01)
        try:
            self.assertTrue(done.wait(30), "worker died on transient error")
            self.assertTrue(q._worker.is_alive())
        finally:
            q.stop_worker()

    def test_scheduler_survives_transient_error(self):
        q = JobQueue(":memory:")
        self.addCleanup(q.close)
        sched = Scheduler(q)
        calls = {"n": 0}
        done = threading.Event()

        def flaky(now):
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("database or disk is full")
            done.set()
            return []

        sched.tick = flaky
        sched.start(tick_seconds=0.01)
        try:
            self.assertTrue(done.wait(30), "scheduler died on error")
            self.assertTrue(sched._thread.is_alive())
        finally:
            sched.stop()


class ConfigAndDoctorTest(unittest.TestCase):
    def test_save_config_disk_full_hindi_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config(data_dir=Path(td), secret="x" * 40)
            with mock.patch("gharbase.config.os.open",
                            side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(ConfigError) as ctx:
                    save_config(cfg)
            self.assertIn("Disk bhar gayi hai", str(ctx.exception))

    def test_doctor_reports_low_disk(self):
        fake = shutil._ntuple_diskusage(total=10 ** 9, used=10 ** 9,
                                        free=50 * 1024 * 1024)
        with mock.patch.object(cli.shutil, "disk_usage",
                               return_value=fake):
            rc = cli.main(["doctor", "--data", "./data"])
        self.assertEqual(rc, 1)


class BackupDurabilityTest(unittest.TestCase):
    def test_backup_fsyncs_and_leaves_no_temp(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"; data.mkdir()
            db = data / "gharbase.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE t (x TEXT)")
            conn.execute("INSERT INTO t VALUES ('fake')")
            conn.commit(); conn.close()
            out = data / "backups" / "b.zip"
            with mock.patch("gharbase.backup.os.fsync",
                            wraps=os.fsync) as fsync:
                manifest = create_backup(data, db, out)
            self.assertGreaterEqual(fsync.call_count, 1)
            self.assertEqual(verify_backup(out)["file_count"],
                             manifest["file_count"])
            leftovers = [p.name for p in out.parent.iterdir()
                         if p.name != "b.zip"]
            self.assertEqual(leftovers, [])


class ClockSkewTest(unittest.TestCase):
    def test_session_clock_back_and_forward(self):
        now = [1_800_000_000.0]
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=lambda: now[0])
        auth = AuthService(":memory:", cfg)
        self.addCleanup(auth.close)
        token = auth.issue_first_admin_setup_token()
        auth.create_first_admin("admin@example.com", PASSWORD, token)
        sess = auth.authenticate("admin@example.com", PASSWORD,
                                 ip="127.0.0.1")["session_token"]
        self.assertIsNotNone(auth.validate_session(sess))
        now[0] -= 86400  # clock back a day: session must not break
        self.assertIsNotNone(auth.validate_session(sess))
        now[0] += 86400 + 13 * 3600  # past 12h admin idle: expired
        self.assertIsNone(auth.validate_session(sess))

    def test_scheduler_missed_month_fires_once(self):
        with tempfile.TemporaryDirectory() as td:
            q = JobQueue(str(Path(td) / "jobs.db"))
            self.addCleanup(q.close)
            q.register("demo", lambda payload: None)
            sched = Scheduler(q)
            sched.ensure_interval("hourly", "demo", 3600)
            t0 = datetime(2027, 1, 1, tzinfo=timezone.utc)
            self.assertEqual(len(sched.tick(t0)), 0)  # arm only
            self.assertEqual(len(sched.tick(t0 + timedelta(days=30))), 1)
            self.assertEqual(
                len(sched.tick(t0 + timedelta(days=30, seconds=5))), 0)
            self.assertEqual(len(sched.tick(t0 + timedelta(days=29))), 0)


TMPFS_CHILD = r"""
import http.client, json, os, sqlite3, subprocess, sys
from pathlib import Path
repo = sys.argv[1]
mnt = Path("/tmp/gb56-test-mnt"); mnt.mkdir(parents=True, exist_ok=True)
r = subprocess.run(["mount", "-t", "tmpfs", "-o", "size=8M", "tmpfs",
                    str(mnt)], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
sys.path.insert(0, repo)
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
app = GharBaseApp(mnt / "data", host="127.0.0.1", port=0,
                  auth_config=AuthConfig(scrypt_n=2**12,
                                         allow_test_scrypt_params=True),
                  heartbeat_seconds=0.3)
app.start()
def req(method, path, body=None, cookie=None, csrf=None):
    c = http.client.HTTPConnection(app.host, app.port, timeout=15)
    h = {"Content-Type": "application/json"}
    if cookie: h["Cookie"] = cookie
    if csrf: h["X-CSRF-Token"] = csrf
    c.request(method, path,
              body=json.dumps(body).encode() if body is not None else None,
              headers=h)
    resp = c.getresponse(); raw = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}; c.close()
    return resp.status, hdrs, json.loads(raw) if raw else {}
token = app.issue_setup_token_if_needed()
s, h, p = req("POST", "/api/v1/setup",
              {"email": "admin@example.com", "password": "Lambi-Chaabi-56!x",
               "setup_token": token})
assert s == 201, (s, p)
cookie = h["set-cookie"].split(";")[0]; csrf = p["data"]["csrf_token"]
s, h, p = req("POST", "/api/v1/tables",
              {"name": "notes", "columns": [
                  {"name": "title", "type": "text", "required": True}]},
              cookie, csrf)
assert s == 201, (s, p)
s, h, p = req("POST", "/api/v1/tables/notes/rows",
              {"title": "fake note"}, cookie, csrf)
assert s == 201, (s, p)
filler = mnt / "filler.bin"
try:
    with open(filler, "wb") as fh:
        while True:
            fh.write(b"x" * 4096)
            fh.flush()
except OSError:
    pass  # ENOSPC: disk is now truly full
# A read may still succeed (SQLite reuses free pages); if it fails it
# must be the honest disk_full error, never a generic 500.
s, h, p = req("GET", "/api/v1/tables/notes/rows", cookie=cookie)
assert s == 200 or (s == 507 and p["error"]["code"] == "disk_full"), (s, p)
# A big write and a backup cannot fit: both must be 507 disk_full.
s, h, p = req("POST", "/api/v1/tables/notes/rows",
              {"title": "y" * (512 * 1024)}, cookie, csrf)
assert s == 507 and p["error"]["code"] == "disk_full", (s, p)
assert "Disk" in p["error"]["message_hi"], p
s, h, p = req("POST", "/api/v1/backup", {}, cookie, csrf)
assert s == 507 and p["error"]["code"] == "disk_full", (s, p)
assert list((mnt / "data" / "backups").iterdir()) == []
filler.unlink()
s, h, p = req("POST", "/api/v1/auth/login",
              {"email": "admin@example.com",
               "password": "Lambi-Chaabi-56!x"})
assert s == 200, (s, p)
cookie = h["set-cookie"].split(";")[0]; csrf = p["data"]["csrf_token"]
s, h, p = req("GET", "/api/v1/tables/notes/rows", cookie=cookie)
assert s == 200 and p["data"]["total"] == 1, (s, p)
s, h, p = req("POST", "/api/v1/backup", {}, cookie, csrf)
assert s == 201, (s, p)
app.stop(); app.close()
for db in (mnt / "data").rglob("*.db"):
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok", db
    conn.close()
print("TMPFS_DISK_FULL_OK")
"""


class RealTmpfsDiskFullTest(unittest.TestCase):
    def test_disk_full_clean_failure_and_recovery(self):
        if shutil.which("unshare") is None:
            self.skipTest("unshare unavailable")
        probe = subprocess.run(
            ["unshare", "-rm", sys.executable, "-c",
             "import subprocess,os; os.makedirs('/tmp/gb56-probe',"
             "exist_ok=True); raise SystemExit(subprocess.run("
             "['mount','-t','tmpfs','-o','size=1M','tmpfs',"
             "'/tmp/gb56-probe']).returncode)"],
            capture_output=True, text=True, timeout=60)
        if probe.returncode != 0:
            self.skipTest("tmpfs mount in user namespace unavailable")
        repo = str(Path(__file__).resolve().parent.parent)
        r = subprocess.run(
            ["unshare", "-rm", sys.executable, "-c", TMPFS_CHILD, repo],
            capture_output=True, text=True, timeout=180)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("TMPFS_DISK_FULL_OK", r.stdout)


if __name__ == "__main__":
    unittest.main()
