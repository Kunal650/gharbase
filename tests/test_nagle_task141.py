"""TCP_NODELAY regression tests — Wave 18 Task 141.

Load v2 (Task 136) found a ~100 ms p50 floor under every keep-alive
request, including /health, while fresh connections answered in
~7 ms: responses go out as a header block then a body write, and with
Nagle on the small body segment waits for the client's delayed ACK.
The fix is ``disable_nagle_algorithm = True`` on the request handler,
which StreamRequestHandler.setup() turns into TCP_NODELAY on each
accepted connection.

Real HTTP against a real app on 127.0.0.1 (ephemeral port), fake data
only, fully offline:

    python3 -m unittest tests.test_nagle_task141 -v
"""

from __future__ import annotations

import http.client
import socket
import statistics
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.rate_limit import Rule

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


class NagleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task141-")
        # api_anon raised so the latency probe measures the socket, not
        # the shipped 60/min/IP cap; shipped defaults are untouched.
        self.app = GharBaseApp(
            Path(self.tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=TEST_AUTH, heartbeat_seconds=0.3,
            rate_rules={"api_anon": Rule(limit=1_000_000,
                                         window_seconds=60)})
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def _health(self, conn):
        conn.request("GET", "/health")
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200, body)
        return body

    def test_handler_disables_nagle(self):
        handler_cls = self.app.server.RequestHandlerClass
        self.assertTrue(handler_cls.disable_nagle_algorithm)

    def test_accepted_connection_gets_tcp_nodelay(self):
        # The class attribute is only a promise; prove the accepted
        # socket really gets TCP_NODELAY set on it during setup().
        real_setsockopt = socket.socket.setsockopt
        seen = []

        def recording_setsockopt(sock, level, optname, value, *args):
            try:
                local_port = sock.getsockname()[1]
            except OSError:
                local_port = None
            seen.append((local_port, level, optname, value))
            return real_setsockopt(sock, level, optname, value, *args)

        with mock.patch.object(socket.socket, "setsockopt",
                               recording_setsockopt):
            conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                              timeout=10)
            try:
                self._health(conn)
            finally:
                conn.close()
        # Client sockets also get TCP_NODELAY (socket.create_connection
        # sets it), so only count sockets whose local port is the
        # server's: the accepted connection, not the probe client.
        nodelay = [value for local_port, level, optname, value in seen
                   if local_port == self.app.port
                   and level == socket.IPPROTO_TCP
                   and optname == socket.TCP_NODELAY]
        self.assertTrue(nodelay, f"no TCP_NODELAY setsockopt in {seen}")
        self.assertTrue(all(nodelay))

    def test_keepalive_median_well_under_old_floor(self):
        # Before the fix this median sat at ~98 ms on this box shape
        # (load v2: /health p50 94 ms single-client). Median, not max,
        # so a loaded shared box cannot flake it; 50 ms is half the
        # old floor and far above the post-fix ~1-3 ms.
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        try:
            self._health(conn)  # warm-up, not sampled
            samples_ms = []
            for _ in range(30):
                started = time.perf_counter()
                self._health(conn)
                samples_ms.append((time.perf_counter() - started) * 1000)
        finally:
            conn.close()
        median_ms = statistics.median(samples_ms)
        self.assertLess(
            median_ms, 50.0,
            f"keep-alive /health median {median_ms:.2f} ms is back "
            f"near the Nagle floor; samples={samples_ms}")


if __name__ == "__main__":
    unittest.main()
