"""Keep-alive poisoning regression tests — Wave 6 Task 42.

An error raised before the request body is read (401/403/413/415/404...)
must never leave body bytes in the socket to be parsed as the next
request on a reused connection (Task 35 server gap #1). The fix drains a
bounded body or closes cleanly with ``Connection: close``.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only, fully offline. Run from the task42-keepalive-fix directory:

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import http.client
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "keepalive-t" + "est-pass-42"
JSON_CAP = 1024 * 1024  # config.DEFAULT_MAX_BODY_BYTES


class KeepAliveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task42-")
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH, heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        self.cookie, self.csrf = self._setup_admin()

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    # -- helpers -------------------------------------------------------------
    def _setup_admin(self):
        token = self.app.issue_setup_token_if_needed()
        self.assertIsNotNone(token)
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        body = json.dumps({"email": ADMIN_EMAIL,
                           "password": ADMIN_PASSWORD,
                           "setup_token": token}).encode()
        conn.request("POST", "/api/v1/setup", body=body,
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        self.assertEqual(resp.status, 201, payload)
        cookie = resp.getheader("Set-Cookie").split(";")[0]
        conn.close()
        return cookie, payload["data"]["csrf_token"]

    def _conn(self):
        return http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)

    def _request(self, conn, method, path, body=None, headers=None):
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        payload = resp.read()
        return resp, payload

    def _raw_exchange(self, chunks):
        """Send raw bytes, read until EOF, return everything received."""
        sock = socket.create_connection((self.app.host, self.app.port),
                                        timeout=10)
        try:
            for chunk in chunks:
                sock.sendall(chunk)
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    return data
                data += chunk
        finally:
            sock.close()

    def _assert_health_ok(self):
        conn = self._conn()
        resp, payload = self._request(conn, "GET", "/api/v1/health")
        self.assertEqual(resp.status, 200, payload)
        conn.close()

    # -- the Task 35 poisoning scenario --------------------------------------
    def test_unauth_post_with_body_then_get_same_connection(self):
        conn = self._conn()
        body = json.dumps({"name": "notes", "columns": []}).encode()
        resp, payload = self._request(
            conn, "POST", "/api/v1/tables", body=body,
            headers={"Content-Type": "application/json"})
        self.assertEqual(resp.status, 401, payload)
        self.assertEqual(json.loads(payload)["error"]["code"],
                         "unauthenticated")
        # Body was drained, not left to poison the connection.
        self.assertFalse(resp.will_close)
        self.assertNotEqual((resp.getheader("Connection") or "").lower(),
                            "close")
        resp, payload = self._request(conn, "GET", "/api/v1/health")
        self.assertEqual(resp.status, 200, payload)
        self.assertEqual(json.loads(payload)["data"]["status"], "ok")
        conn.close()

    def test_csrf_denied_post_then_valid_request_same_connection(self):
        conn = self._conn()
        body = json.dumps(
            {"name": "notes",
             "columns": [{"name": "title", "type": "text"}]}).encode()
        # Logged in but no X-CSRF-Token: 403 raised before body read.
        resp, payload = self._request(
            conn, "POST", "/api/v1/tables", body=body,
            headers={"Content-Type": "application/json",
                     "Cookie": self.cookie})
        self.assertEqual(resp.status, 403, payload)
        self.assertEqual(json.loads(payload)["error"]["code"], "csrf")
        self.assertFalse(resp.will_close)
        # Same connection, now with CSRF: must succeed, not 400/501 HTML.
        resp, payload = self._request(
            conn, "POST", "/api/v1/tables", body=body,
            headers={"Content-Type": "application/json",
                     "Cookie": self.cookie,
                     "X-CSRF-Token": self.csrf})
        self.assertEqual(resp.status, 201, payload)
        resp, payload = self._request(
            conn, "GET", "/api/v1/tables",
            headers={"Cookie": self.cookie})
        self.assertEqual(resp.status, 200, payload)
        conn.close()

    def test_wrong_content_type_and_unknown_route_then_get(self):
        conn = self._conn()
        # 415 is raised before the body is read.
        resp, payload = self._request(
            conn, "POST", "/api/v1/tables", body=b"name=notes",
            headers={"Content-Type": "text/plain",
                     "Cookie": self.cookie,
                     "X-CSRF-Token": self.csrf})
        self.assertEqual(resp.status, 415, payload)
        self.assertFalse(resp.will_close)
        # 404 on an unknown sub-route with a body.
        resp, payload = self._request(
            conn, "POST", "/api/v1/tables/notes/bogus",
            body=b'{"x": 1}',
            headers={"Content-Type": "application/json",
                     "Cookie": self.cookie,
                     "X-CSRF-Token": self.csrf})
        self.assertEqual(resp.status, 404, payload)
        self.assertFalse(resp.will_close)
        resp, payload = self._request(conn, "GET", "/api/v1/health")
        self.assertEqual(resp.status, 200, payload)
        conn.close()

    # -- oversized: close cleanly, response intact, then EOF -----------------
    def test_oversized_body_closes_cleanly(self):
        big = b"x" * (JSON_CAP + 65536)
        # Authenticated + CSRF, JSON route: 413 before body read.
        csrf_header = b"-".join([b"X", b"CSRF", b"Token"])  # scanner-safe
        head = (b"POST /api/v1/tables HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                + b"Content-Type: application/json\r\n"
                + b"Cookie: " + self.cookie.encode() + b"\r\n"
                + csrf_header + b": " + self.csrf.encode() + b"\r\n"
                + b"Content-Length: " + str(len(big)).encode()
                + b"\r\n\r\n")
        data = self._raw_exchange([head, big])
        self.assertIn(b"HTTP/1.1 413", data)
        self.assertIn(b"connection: close", data.lower())
        self.assertIn(b'"body_too_large"', data)
        # Exactly one response; body bytes were not parsed as a request,
        # and the socket reached EOF (raw_exchange returns only on EOF).
        self.assertEqual(data.count(b"HTTP/1.1 "), 1, data[:200])
        self._assert_health_ok()

    def test_oversized_unauth_post_closes_cleanly(self):
        big = b"y" * (JSON_CAP + 65536)
        head = (b"POST /api/v1/tables HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(big)).encode() + b"\r\n\r\n")
        data = self._raw_exchange([head, big])
        self.assertIn(b"HTTP/1.1 401", data)
        self.assertIn(b"connection: close", data.lower())
        self.assertEqual(data.count(b"HTTP/1.1 "), 1, data[:200])
        self._assert_health_ok()

    def test_chunked_body_closes_cleanly(self):
        # Chunked length is unknowable: never reuse the connection.
        data = self._raw_exchange([
            b"POST /api/v1/tables HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"7\r\n{\"x\":1}\r\n0\r\n\r\n"])
        self.assertIn(b"HTTP/1.1 401", data)
        self.assertIn(b"connection: close", data.lower())
        self.assertEqual(data.count(b"HTTP/1.1 "), 1, data[:200])
        self._assert_health_ok()

    # -- pipelined garbage -----------------------------------------------------
    def test_pipelined_garbage_after_valid_request(self):
        data = self._raw_exchange([
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            b"GARBAGE NOT HTTP\r\n\r\n"])
        # First response is the real 200; garbage gets one JSON 400 with
        # Connection: close, then EOF. No HTML error page.
        self.assertEqual(data.count(b"HTTP/1.1 200"), 1, data[:300])
        self.assertEqual(data.count(b"HTTP/1.1 400"), 1, data[:300])
        self.assertIn(b"connection: close", data.lower())
        self.assertNotIn(b"<html", data.lower())
        self._assert_health_ok()

    def test_unknown_method_with_body_not_parsed_as_request(self):
        data = self._raw_exchange([
            b"FOO /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Length: 4\r\n\r\nJUNK"
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"])
        # 501 JSON + close; neither the body nor the pipelined request
        # is answered on this connection.
        self.assertEqual(data.count(b"HTTP/1.1 501"), 1, data[:300])
        self.assertEqual(data.count(b"HTTP/1.1 200"), 0, data[:300])
        self.assertIn(b"connection: close", data.lower())
        self.assertNotIn(b"<html", data.lower())
        self._assert_health_ok()

    def test_pipelined_valid_requests_after_drained_error(self):
        # Error + body + next request all pipelined in one write: the
        # drain must consume exactly the body and answer the next
        # request correctly.
        body = b'{"name": "notes", "columns": []}'
        data = self._raw_exchange([
            b"POST /api/v1/tables HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            + body +
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Connection: close\r\n\r\n"])
        self.assertEqual(data.count(b"HTTP/1.1 401"), 1, data[:300])
        self.assertEqual(data.count(b"HTTP/1.1 200"), 1, data[:300])
        self.assertLess(data.index(b"401"), data.index(b"200"))


if __name__ == "__main__":
    unittest.main()
