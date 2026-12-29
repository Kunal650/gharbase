"""Task 475: Audit18 auth Lows (L1-L5) regression pins.

L1 CSV import all_or_nothing error return revalidates (no plan
   disclosed to an evicted session).
L2 MFA confirm / recovery-regenerate / disable rotate the acting
   session (stolen copy of the old token dies; fresh cookie + CSRF).
L3 SSE streams close on eviction (logout / logout-all / password
   change / MFA acts / reset / deactivate / restore), not at the
   30 s reauthorization.
L4 Backup/report cadence daily->weekly and report deliver_outbox
   on need step-up (incl. the report.scheduled job mirror).
L5 API-key / OTP verify (and issue / rate check_many) judge expiry
   on time taken inside the lock, not before queueing.

Fake data only, offline. Secret-shaped literals are built at
runtime. Run:
python3 -m unittest tests.test_audit18_auth_lows_task475 -v
"""

from __future__ import annotations

import http.client
import json
import re
from email import policy
from email.parser import BytesParser
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (Actor as KeyActor, ApiKeyService,
                               InvalidApiKey)
from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig, AuthService
from gharbase.email_otp import EmailOtpService, OutboxTransport
from gharbase.rate_limit import RateLimiter, Rule
from gharbase.realtime import EventBus
from gharbase.totp import decode_secret_b32, totp_at

ADMIN_EMAIL = "admin475@example.com"
ADMIN_PW = "-".join(["audit18", "subah", "chai", "475x"])
MEMBER_PW = "-".join(["audit18", "raat", "kahani", "475x"])
OTP_SECRET = "-".join(["audit18", "otp", "gupt", "475x" * 4])


class FakeClock:
    def __init__(self, start=1_700_000_100.0):  # mid TOTP period
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True, raw=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = {}
        data = raw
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

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]

    def copy(self):
        other = Client(self.app)
        other.cookie, other.csrf = self.cookie, self.csrf
        return other


class HttpCase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True,
                         now_fn=self.clock)
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task475-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=cfg, heartbeat_seconds=0.3,
                               sse_reauthorize_seconds=30.0)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.admin = Client(self.app)
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass

    def login(self):
        client = Client(self.app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def make_table(self, client=None):
        client = client or self.admin
        status, _, parsed = client.request(
            "POST", "/api/v1/tables",
            {"name": "items",
             "columns": [{"name": "title", "type": "text",
                          "required": True},
                         {"name": "qty", "type": "int"}]})
        self.assertEqual(status, 201, parsed)


# --------------------------------------------------------------------- L1

class TestL1ImportErrorReturn(HttpCase):
    def test_all_or_nothing_errors_not_disclosed_after_eviction(self):
        self.make_table()
        attacker = self.login()
        status, _, parsed = attacker.request(
            "POST", "/api/v1/files?filename=data.csv",
            raw=b"title,qty\ngood,1\n,notanint\n")
        self.assertEqual(status, 201, parsed)
        file_id = parsed["data"]["file"]["id"]
        # Control: live session gets the error plan.
        status, _, parsed = attacker.request(
            "POST", "/api/v1/tables/items/import",
            {"file_id": file_id, "mode": "all_or_nothing"})
        self.assertEqual(status, 200, parsed)
        self.assertGreaterEqual(
            parsed["data"]["import"]["error_count"], 1)
        # Slow body: authenticated, then evicted, then released.
        body = json.dumps(
            {"file_id": file_id, "mode": "all_or_nothing"}).encode()
        sock = socket.create_connection(
            (self.app.host, self.app.port), timeout=15)
        self.addCleanup(sock.close)
        head = (
            f"POST /api/v1/tables/items/import HTTP/1.1\r\n"
            f"Host: {self.app.host}:{self.app.port}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Cookie: {attacker.cookie}\r\n"
            f"X-CSRF-Token: {attacker.csrf}\r\n"
            "Connection: close\r\n\r\n").encode()
        sock.sendall(head + body[:len(body) // 2])
        time.sleep(0.6)  # server authenticated, waiting on body
        victim = self.login()
        status, _, _ = victim.request("POST", "/api/v1/auth/logout-all",
                                      {})
        self.assertEqual(status, 200)
        status, _, _ = attacker.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        sock.sendall(body[len(body) // 2:])
        raw = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            raw += chunk
        status_line = raw.split(b"\r\n", 1)[0]
        self.assertIn(b" 401 ", status_line, raw[:400])
        self.assertNotIn(b"error_count", raw)
        self.assertNotIn(b"notanint", raw)


# --------------------------------------------------------------------- L2

class TestL2MfaRotationHttp(HttpCase):
    def test_confirm_regen_disable_rotate_acting_session(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        secret = parsed["data"]["secret"]
        code = totp_at(decode_secret_b32(secret), self.clock.t)
        stolen = self.admin.copy()
        old_cookie, old_csrf = self.admin.cookie, self.admin.csrf
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"password": ADMIN_PW, "code": code})
        self.assertEqual(status, 200, parsed)
        self.assertIn("set-cookie", headers)
        self.assertNotIn("session_token", parsed["data"])
        codes = parsed["data"]["recovery_codes"]
        self.admin.adopt(headers, parsed)
        self.assertNotEqual(self.admin.cookie, old_cookie)
        self.assertNotEqual(self.admin.csrf, old_csrf)
        status, _, _ = stolen.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)  # stolen copy of kept token dead
        status, _, _ = self.admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)

        # Recovery regenerate rotates again.
        stolen = self.admin.copy()
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/recovery-codes",
            {"password": ADMIN_PW, "code": codes[0]})
        self.assertEqual(status, 200, parsed)
        self.assertIn("set-cookie", headers)
        new_codes = parsed["data"]["recovery_codes"]
        self.admin.adopt(headers, parsed)
        status, _, _ = stolen.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, _, _ = self.admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)

        # Disable rotates again.
        stolen = self.admin.copy()
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/auth/mfa/disable",
            {"password": ADMIN_PW, "code": new_codes[0]})
        self.assertEqual(status, 200, parsed)
        self.assertFalse(parsed["data"]["enabled"])
        self.assertIn("set-cookie", headers)
        self.admin.adopt(headers, parsed)
        status, _, _ = stolen.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        status, _, _ = self.admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200)


class TestL2MfaRotationLibrary(unittest.TestCase):
    def test_dead_keep_token_earns_no_replacement(self):
        clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True, now_fn=clock)
        auth = AuthService(config=cfg)
        self.addCleanup(auth.close)
        user = auth.create_user("member475@example.com", MEMBER_PW)
        enrolment = auth.begin_mfa_enrolment(user["id"], MEMBER_PW)
        secret = enrolment["secret"]
        clock.advance(30)
        code = totp_at(decode_secret_b32(secret), clock.t)
        # Merge v65: Audit18 Mediums (Task 471) recheck requires a
        # named acting session to be live, so naming a dead token
        # refuses outright (no recovery codes to an evicted
        # session) -- stricter than this branch's original
        # succeed-with-no-replacement pin.
        from gharbase.auth import StepUpFailed
        with self.assertRaises(StepUpFailed):
            auth.confirm_mfa_enrolment(
                user["id"], code, password=MEMBER_PW,
                keep_session_token="not-a-live-token")
        confirmed = auth.confirm_mfa_enrolment(
            user["id"], code, password=MEMBER_PW)
        self.assertIsNone(confirmed["session_token"])
        # Disable naming no session evicts every session (fail closed).
        session = auth.create_session(user["id"])
        clock.advance(30)
        new_token = auth.disable_mfa(
            user["id"], MEMBER_PW,
            confirmed["recovery_codes"][0])
        self.assertIsNone(new_token)
        self.assertIsNone(auth.validate_session(session))


# --------------------------------------------------------------------- L3

class TestL3BusClose(unittest.TestCase):
    def test_close_owner_session_and_all(self):
        bus = EventBus()
        a1 = bus.subscribe("table.items", owner_key="1",
                           session_key="hash-a")
        a2 = bus.subscribe("table.items", owner_key="1",
                           session_key="hash-b")
        b1 = bus.subscribe("table.items", owner_key="2",
                           session_key="hash-c")
        bus.publish("table.items", {"title": "queued"})
        self.assertEqual(bus.close_session_key("hash-a"), 1)
        self.assertTrue(a1.closed)
        self.assertFalse(a2.closed)  # other session of same owner lives
        self.assertEqual(bus.close_owner("1"), 1)
        self.assertTrue(a2.closed)
        self.assertFalse(b1.closed)
        # Queued events are discarded, never drained after close.
        with self.assertRaises(Exception):
            a2.get(timeout=0.1)
        self.assertEqual(bus.close_owner(None), 0)  # ill-typed: nothing
        self.assertFalse(b1.closed)
        self.assertEqual(bus.close_all(), 1)
        self.assertTrue(b1.closed)


class TestL3SseEvictionHttp(HttpCase):
    def test_logout_all_closes_stream_no_post_eviction_row(self):
        self.make_table()
        attacker = self.login()
        sock = socket.create_connection(
            (self.app.host, self.app.port), timeout=15)
        self.addCleanup(sock.close)
        sock.sendall(
            (f"GET /api/v1/events?table=items HTTP/1.1\r\n"
             f"Host: {self.app.host}:{self.app.port}\r\n"
             f"Cookie: {attacker.cookie}\r\n"
             "Connection: close\r\n\r\n").encode())
        sock.settimeout(5)
        buf = b""
        while b"connected" not in buf:
            chunk = sock.recv(4096)
            self.assertTrue(chunk)
            buf += chunk
        victim = self.login()
        status, _, _ = victim.request("POST", "/api/v1/auth/logout-all",
                                      {})
        self.assertEqual(status, 200)
        status, _, _ = attacker.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 401)
        fresh = self.login()
        status, _, parsed = fresh.request(
            "POST", "/api/v1/tables/items/rows",
            {"title": "after-eviction-row"})
        self.assertEqual(status, 201, parsed)
        sock.settimeout(5)
        got = b""
        closed = False
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    closed = True
                    break
                got += chunk
        except socket.timeout:
            pass
        self.assertNotIn(b"after-eviction-row", got)
        self.assertTrue(closed, "evicted SSE stream did not close")


# --------------------------------------------------------------------- L4

class TestL4ScheduleCadence(HttpCase):
    def test_backup_daily_to_weekly_needs_step_up(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 7})
        self.assertEqual(status, 200, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "weekly", "daily_at": "02:30",
             "weekday": 0, "retention": 7})
        self.assertEqual(status, 401, parsed)
        self.assertEqual(
            self.app.backup_schedule_status()["cadence"], "daily")
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "weekly", "daily_at": "02:30",
             "weekday": 0, "retention": 7, "admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["schedule"]["cadence"], "weekly")
        # Strengthening weekly -> daily stays session-only.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/backup/schedule",
            {"enabled": True, "cadence": "daily", "daily_at": "02:30",
             "retention": 7})
        self.assertEqual(status, 200, parsed)

    def test_report_weakening_and_deliver_need_step_up(self):
        base = {"enabled": True, "cadence": "daily",
                "daily_at": "08:00", "retention": 30,
                "deliver_outbox": False}
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule", base)
        self.assertEqual(status, 200, parsed)
        # daily -> weekly alone.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule",
            {**base, "cadence": "weekly", "weekday": 0})
        self.assertEqual(status, 401, parsed)
        # deliver_outbox on alone.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule",
            {**base, "deliver_outbox": True})
        self.assertEqual(status, 401, parsed)
        status_now = self.app.report_schedule_status()
        self.assertEqual(status_now["cadence"], "daily")
        self.assertFalse(status_now["deliver_outbox"])
        # Both together with step-up.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule",
            {**base, "cadence": "weekly", "weekday": 0,
             "deliver_outbox": True, "admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["schedule"]["cadence"], "weekly")
        self.assertTrue(parsed["data"]["schedule"]["deliver_outbox"])

    def test_report_job_deliver_flip_needs_step_up(self):
        base = {"enabled": True, "cadence": "daily",
                "daily_at": "08:00", "retention": 30,
                "deliver_outbox": False}
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/reports/schedule", base)
        self.assertEqual(status, 200, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 30, "deliver_outbox": True})
        self.assertEqual(status, 401, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/jobs/report.scheduled",
            {"retention": 30, "deliver_outbox": True,
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 202, parsed)
        snap = self.app.jobs.get(parsed["data"]["job_id"],
                                 include_payload=True)
        self.assertNotIn("admin_password", snap["payload"])


# --------------------------------------------------------------------- L5

def queued_call(lock, fn):
    """Run fn in a thread queued on `lock`; return (thread, outcome)."""
    outcome = {}

    def run():
        try:
            outcome["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - test capture
            outcome["value"] = exc

    thread = threading.Thread(target=run)
    thread.start()
    time.sleep(0.4)  # let it reach the lock queue
    return thread, outcome


class TestL5StaleNow(unittest.TestCase):
    def test_api_key_verify_queued_past_expiry_refuses(self):
        clock = FakeClock()
        keys = ApiKeyService(now_fn=clock)
        self.addCleanup(keys.close)
        created = keys.create_key(
            KeyActor(user_id="7", is_admin=True), "short", ["read"],
            ttl_seconds=60)
        self.assertEqual(keys.verify(created.raw_key).id,
                         created.info.id)  # control: live
        with keys._lock:
            thread, outcome = queued_call(
                keys._lock, lambda: keys.verify(created.raw_key))
            clock.advance(3600)  # expiry passes while queued
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(outcome["value"], InvalidApiKey)

    def test_otp_verify_queued_past_expiry_refuses(self):
        clock = FakeClock()
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-task475-otp-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        svc = EmailOtpService(root / "email.db",
                              OutboxTransport(root / "outbox"),
                              secret=OTP_SECRET, clock=clock)
        self.addCleanup(svc.close)
        svc.issue_otp("login", "otp475@example.com", ip="127.0.0.1")
        msg = BytesParser(policy=policy.default).parsebytes(
            sorted((root / "outbox").glob("*.eml"))[-1].read_bytes())
        body = str(msg["Subject"]) + "\n" + msg.get_content()
        match = re.search(r"कोड है: (\d{6})", body)
        self.assertIsNotNone(match)
        code = match.group(1)
        with svc._lock:
            thread, outcome = queued_call(
                svc._lock,
                lambda: svc.verify_otp("login", "otp475@example.com",
                                       code))
            clock.advance(3600)  # past the 600 s TTL while queued
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIs(outcome["value"], False)

    def test_rate_check_many_queued_uses_fresh_window(self):
        clock = FakeClock()
        limiter = RateLimiter(clock=clock)
        rule = Rule(limit=1, window_seconds=60)
        self.assertTrue(limiter.hit("bucket475", rule).allowed)
        self.assertFalse(limiter.hit("bucket475", rule).allowed)
        with limiter._lock:
            thread, outcome = queued_call(
                limiter._lock, lambda: limiter.hit("bucket475", rule))
            clock.advance(3600)  # window passes while queued
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        # Fresh now: the old event aged out, so this hit is allowed
        # (stale now would have denied it against the old window).
        self.assertTrue(outcome["value"].allowed)


if __name__ == "__main__":
    unittest.main()
