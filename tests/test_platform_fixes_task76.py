"""Audit2 M4+M14+M15 regression tests — Wave 10 Task 76.

M4  trusted-proxy + non-loopback bind refuses in the constructor
    (explicit --allow-unsafe-proxy-bind is the only way through).
M14 HEAD responses carry no body on any route; pipelined HEAD+GET on
    one keep-alive connection stays aligned.
M15 board is cached on source mtime/size (generated truth preserved:
    any source change rebuilds + re-verifies) and health/board/static
    consume the api_anon rate-limit preset.

Real HTTP against a real app on 127.0.0.1, fake data only, offline.
"""

from __future__ import annotations

import http.client
import json
import shutil
import socket
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.proxy import ProxyConfigError, validate_proxy_settings
from gharbase.rate_limit import Rule

ROOT = Path(__file__).resolve().parent.parent
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


def make_app(tmp, **kw):
    kw.setdefault("host", "127.0.0.1")
    kw.setdefault("port", 0)
    kw.setdefault("auth_config", TEST_AUTH)
    app = GharBaseApp(Path(tmp) / "data", **kw)
    app.start()
    return app


class TestProxyBindRefusal(unittest.TestCase):
    def test_validate_refuses_non_loopback(self):
        with self.assertRaises(ProxyConfigError):
            validate_proxy_settings(trusted_proxy=True,
                                    allowed_hosts=["example.com"],
                                    tls_cert=None, host="0.0.0.0")

    def test_validate_loopback_ok_and_unsafe_flag_ok(self):
        self.assertEqual(
            validate_proxy_settings(trusted_proxy=True,
                                    allowed_hosts=["example.com"],
                                    tls_cert=None, host="127.0.0.1"),
            ("example.com",))
        self.assertEqual(
            validate_proxy_settings(trusted_proxy=True,
                                    allowed_hosts=["example.com"],
                                    tls_cert=None, host="0.0.0.0",
                                    allow_unsafe_proxy_bind=True),
            ("example.com",))

    def test_constructor_refuses_before_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ProxyConfigError):
                GharBaseApp(Path(tmp) / "data", host="0.0.0.0", port=0,
                            auth_config=TEST_AUTH, trusted_proxy=True,
                            allowed_hosts=["example.com"])

    def test_constructor_unsafe_flag_constructs(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Public-bind gate first: strong admin on loopback, then
            # restart on 0.0.0.0 with the explicit unsafe opt-in.
            app = make_app(tmp)
            token = app.issue_setup_token_if_needed()
            conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
            conn.request("POST", "/api/v1/setup", json.dumps({
                "email": "admin@example.com",
                "password": "majboot-kunji-9876!",
                "setup_token": token}),
                {"Content-Type": "application/json"})
            self.assertEqual(conn.getresponse().status, 201)
            conn.close()
            app.stop()
            app.close()
            app = make_app(tmp, host="0.0.0.0", trusted_proxy=True,
                           allowed_hosts=["example.com"],
                           allow_unsafe_proxy_bind=True)
            try:
                self.assertTrue(app.trusted_proxy)
            finally:
                app.stop()
                app.close()


class HttpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task76-")
        self.addCleanup(self.tmp.cleanup)
        self.apps = []
        self.addCleanup(self._close_apps)

    def _close_apps(self):
        for app in self.apps:
            try:
                app.stop()
                app.close()
            except Exception:
                pass

    def app(self, **kw):
        app = make_app(self.tmp.name, **kw)
        self.apps.append(app)
        return app


class TestHeadNoBody(HttpCase):
    def test_head_routes_bodyless_and_connection_reusable(self):
        app = self.app()
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        for path in ("/health", "/api/v1/board", "/nope", "/"):
            conn.request("HEAD", path)
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(body, b"", f"HEAD {path} carried a body")
            self.assertGreater(int(resp.getheader("Content-Length")), 0,
                               f"HEAD {path} lost its Content-Length")
        # Same connection still aligned after four HEADs.
        conn.request("GET", "/health")
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertTrue(json.loads(resp.read())["ok"])
        conn.close()

    def test_pipelined_head_then_get_raw_socket(self):
        app = self.app()
        with socket.create_connection((app.host, app.port), timeout=10) as s:
            s.sendall(b"HEAD /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                      b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      b"Connection: close\r\n\r\n")
            raw = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                raw += chunk
        # Exactly two status lines, and the first response's headers are
        # immediately followed by the second status line (no HEAD body
        # bytes in between to desync a compliant client).
        self.assertEqual(raw.count(b"HTTP/1.1 200"), 2)
        first_head, _, rest = raw.partition(b"\r\n\r\n")
        self.assertTrue(rest.startswith(b"HTTP/1.1 200"),
                        f"HEAD body desync: {rest[:80]!r}")


class TestBoardCacheAndRateLimit(HttpCase):
    def _public_copy(self):
        public = Path(self.tmp.name) / "public"
        public.mkdir()
        for name in ("ledger.jsonl", "open-books.jsonl"):
            shutil.copy(ROOT / "public" / name, public / name)
        return public

    def test_board_cached_but_source_change_rebuilds(self):
        public = self._public_copy()
        app = self.app(public_dir=public)
        first = app.board()
        self.assertEqual(first["status"], "ok")
        passed = first["tasks_passed"]
        # Mutating a returned copy must not poison the cache.
        first["tasks_passed"] = 999999
        self.assertEqual(app.board()["tasks_passed"], passed)
        # Tamper with the source: cache key changes, rebuild re-verifies
        # and the board goes honestly unavailable (never stale numbers).
        ledger = public / "ledger.jsonl"
        ledger.write_text(ledger.read_text().replace("PASS", "PXSS", 1))
        broken = app.board()
        self.assertEqual(broken["status"], "unavailable")
        self.assertIsNone(broken["tasks_passed"])

    def test_health_board_static_rate_limited(self):
        app = self.app(rate_rules={"api_anon": Rule(limit=3,
                                                     window_seconds=60)})
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        statuses = []
        # Task 212 (Audit4 board L3): surfaces have separate buckets, so
        # exhaust one bucket (health x4 at limit 3) to see the 429.
        for path in ("/health", "/health", "/health", "/health"):
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            statuses.append(resp.status)
        conn.close()
        self.assertEqual(statuses[:3], [200, 200, 200])
        self.assertEqual(statuses[3], 429)


if __name__ == "__main__":
    unittest.main()
