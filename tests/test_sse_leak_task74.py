"""Task 74 regression tests — audit H2 (hidden columns leak via SSE)
+ M16 (SSE auth only at subscribe, no per-user cap).

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only. The H2 repro: owner-only member table with a hidden non-writable
``secret`` column; admin updates the member's row; the member's SSE
payload must not contain the hidden value (or the column name), while
an admin subscriber still receives it.
"""

from __future__ import annotations

import http.client
import json
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.realtime import EventBus, RealtimeError

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Nadi-Kinaar" + "e-42-Baithak"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Baarish-Baad" + "al-77-Kitaab"
HIDDEN = "HIDDEN-VALUE"


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {}
        for name, value in resp.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = None
        if payload and "application/json" in (
                headers.get("content-type", [""])[0]):
            parsed = json.loads(payload.decode("utf-8"))
        return resp.status, headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class SseLeakTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task74-")
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.2,
            sse_reauthorize_seconds=0.2, sse_max_subscribers_per_user=3)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.admin = self._setup_admin()
        self.member = self._make_member()

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def _login(self, email, password):
        client = Client(self.app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    def _make_member(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self._login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def make_table(self, name="notes", owner_only=True):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables",
            {"name": name,
             "columns": [
                 {"name": "title", "type": "text", "required": True},
                 {"name": "secret", "type": "text", "hidden": True,
                  "writable": False, "default": HIDDEN}]})
        self.assertEqual(status, 201, parsed)
        status, _, parsed = self.admin.request(
            "PATCH", f"/api/v1/tables/{name}/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": owner_only, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)

    def open_sse(self, client, table="notes", expect=200):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        conn.request("GET", f"/api/v1/events?table={table}",
                     headers={"Cookie": client.cookie})
        resp = conn.getresponse()
        self.assertEqual(resp.status, expect)
        if expect != 200:
            payload = resp.read()
            conn.close()
            return None, (resp, payload)
        resp.fp.raw._sock.settimeout(5)
        self.assertIn(b"connected", resp.readline())
        resp.readline()
        self.addCleanup(conn.close)
        return conn, resp

    def read_until(self, resp, needle: bytes, timeout=5.0):
        deadline, buf = time.time() + timeout, b""
        while time.time() < deadline:
            try:
                line = resp.readline()
            except (socket.timeout, TimeoutError):
                break
            if not line:
                break
            buf += line
            if needle in buf:
                return buf
        return buf

    def read_to_eof(self, resp, timeout=5.0):
        deadline, buf = time.time() + timeout, b""
        while time.time() < deadline:
            try:
                line = resp.readline()
            except (socket.timeout, TimeoutError):
                return buf, False
            if not line:
                return buf, True
            buf += line
        return buf, False

    # -- H2: hidden columns never reach a member -------------------------
    def test_admin_write_hidden_not_leaked_owner_only(self):
        self.make_table(owner_only=True)
        _, member_sse = self.open_sse(self.member)
        _, admin_sse = self.open_sse(self.admin)
        status, _, parsed = self.member.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "pehla"})
        self.assertEqual(status, 201, parsed)
        self.assertNotIn("secret", parsed["data"]["row"])
        row_id = parsed["data"]["row"]["id"]
        got = self.read_until(member_sse, b"pehla")
        self.assertIn(b"pehla", got)
        self.assertNotIn(HIDDEN.encode(), got)
        # The audit repro: ADMIN updates the member's row.
        status, _, parsed = self.admin.request(
            "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
            {"title": "admin-ne-badla"})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["row"]["secret"], HIDDEN)
        got = self.read_until(member_sse, b"admin-ne-badla")
        self.assertIn(b"admin-ne-badla", got)
        self.assertNotIn(HIDDEN.encode(), got)
        self.assertNotIn(b"secret", got)
        # Admin subscriber is entitled to the hidden value.
        got_admin = self.read_until(admin_sse, b"admin-ne-badla")
        self.assertIn(HIDDEN.encode(), got_admin)

    def test_admin_write_hidden_and_owner_not_leaked_shared_table(self):
        self.make_table(name="shared", owner_only=False)
        _, member_sse = self.open_sse(self.member, table="shared")
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables/shared/rows", {"title": "sab-ke-liye"})
        self.assertEqual(status, 201, parsed)
        got = self.read_until(member_sse, b"sab-ke-liye")
        self.assertIn(b"sab-ke-liye", got)
        self.assertNotIn(HIDDEN.encode(), got)
        self.assertNotIn(b"secret", got)
        self.assertNotIn(b"owner_id", got)  # foreign owner redacted

    # -- M16: permission flip / revocation stops established stream -----
    def test_permission_flip_closes_stream_and_reconnect_refused(self):
        self.make_table(owner_only=True)
        _, member_sse = self.open_sse(self.member)
        status, _, parsed = self.admin.request(
            "PATCH", "/api/v1/tables/notes/permissions",
            {"read_rule": "admin", "write_rule": "admin",
             "owner_only": True})
        self.assertEqual(status, 200, parsed)
        _, closed = self.read_to_eof(member_sse)
        self.assertTrue(closed, "stream must close on permission change")
        self.open_sse(self.member, expect=403)

    def test_owner_only_flip_closes_member_stream(self):
        self.make_table(name="shared", owner_only=False)
        _, member_sse = self.open_sse(self.member, table="shared")
        status, _, parsed = self.admin.request(
            "PATCH", "/api/v1/tables/shared/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": True, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        _, closed = self.read_to_eof(member_sse)
        self.assertTrue(closed)

    def test_logout_revokes_established_stream(self):
        self.make_table(owner_only=True)
        _, member_sse = self.open_sse(self.member)
        status, _, parsed = self.member.request(
            "POST", "/api/v1/auth/logout", {})
        self.assertEqual(status, 200, parsed)
        _, closed = self.read_to_eof(member_sse)
        self.assertTrue(closed,
                        "reauthorization must stop a revoked session")

    # -- M16: per-user cap, honest refusal -------------------------------
    def test_per_user_cap_honest_429_and_recovers(self):
        self.make_table(owner_only=True)
        conns = [self.open_sse(self.member)[0] for _ in range(3)]
        _, (resp, payload) = self.open_sse(self.member, expect=429)
        body = json.loads(payload.decode("utf-8"))
        self.assertEqual(body["error"]["code"], "too_many_streams")
        self.assertTrue(any("\u0900" <= ch <= "\u097f"
                            for ch in body["error"]["message_hi"]))
        # Another user is unaffected by this member's cap.
        self.open_sse(self.admin)
        # Closing one frees a slot (poll: server notices on write/close).
        conns[0].close()
        deadline = time.time() + 30  # Task 163: loaded-CI drain room
        while time.time() < deadline:
            if self.app.bus.subscriber_count(
                    owner_key=str(self._member_id())) < 3:
                break
            time.sleep(0.05)
        self.open_sse(self.member)

    def _member_id(self):
        status, _, parsed = self.member.request("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200, parsed)
        return parsed["data"]["user"]["id"]


class EventBusTask74Test(unittest.TestCase):
    def test_transform_redact_withhold_and_fail_closed(self):
        bus = EventBus()
        whole = bus.subscribe("table.notes")
        redacted = bus.subscribe(
            "table.notes",
            transform=lambda e: type(e)(
                e.id, e.topic, e.type,
                {"row": {"title": e.data["row"]["title"]}},
                e.published_at))
        withheld = bus.subscribe("table.notes", transform=lambda e: None)

        def boom(_event):
            raise RuntimeError("filter broke")
        broken = bus.subscribe("table.notes", transform=boom)
        result = bus.publish("table.notes",
                             {"row": {"title": "x", "secret": HIDDEN}},
                             "row.updated")
        self.assertEqual(result.delivered, 2)
        self.assertEqual(whole.get(timeout=1).data["row"]["secret"], HIDDEN)
        self.assertNotIn("secret",
                         redacted.get(timeout=1).data["row"])
        self.assertTrue(broken.closed)  # fail closed, dropped
        with self.assertRaises(Exception):
            withheld.get(timeout=0.2)

    def test_per_user_cap_counts_and_close_topic_prefix(self):
        bus = EventBus(max_subscribers_per_user=2)
        a1 = bus.subscribe("table.notes", owner_key="7")
        bus.subscribe("table.notes.owner.7", owner_key="7")
        with self.assertRaises(RealtimeError):
            bus.subscribe("table.notes", owner_key="7")
        other = bus.subscribe("table.notes2", owner_key="8")
        self.assertEqual(bus.subscriber_count(owner_key="7"), 2)
        a1.close()
        self.assertEqual(bus.subscriber_count(owner_key="7"), 1)
        bus.subscribe("table.notes", owner_key="7")  # slot freed
        closed = bus.close_topic_prefix("table.notes")
        self.assertEqual(closed, 2)
        self.assertFalse(other.closed)  # table.notes2 untouched

    def test_stream_reauthorize_closes(self):
        bus = EventBus()
        sub = bus.subscribe("table.notes")
        frames = list(sub.stream(heartbeat_seconds=0.05,
                                 reauthorize=lambda: False,
                                 reauthorize_seconds=0.05))
        self.assertTrue(sub.closed)
        self.assertEqual(sub.dropped_reason, "reauthorization-failed")
        self.assertTrue(all("heartbeat" in f for f in frames))


if __name__ == "__main__":
    unittest.main()
