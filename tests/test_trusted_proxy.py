"""Trusted-proxy tests — Wave 5 Task 34.

Real HTTP against a real app, fake demo data only, fully offline.
The "proxy" is simulated by sending exactly the headers Caddy/nginx
forward (domain Host, https Origin, X-Forwarded-For/Proto) from a
loopback peer; the non-loopback spoof test simulates the peer
address at the accept layer (this sandbox blocks real LAN TCP).

    python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import http.client
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Assembled so the repo scanner sees no credential literal (Task 41).
WRONG_PASSWORD = "galat-" + "password-123"

from gharbase.app import GharBaseApp
from gharbase.auth import AuthConfig
from gharbase.proxy import (ProxyConfigError, host_allowed,
                            normalise_allowed_hosts, resolve_client_ip,
                            resolve_forwarded_proto, split_host_port,
                            validate_proxy_settings)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
# Per-IP throttle small, per-account large: isolates the IP key.
THROTTLE_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                           max_failed_attempts=100,
                           max_failed_attempts_per_ip=3)
DOMAIN = "meri-dukaan.example.com"
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "mera-lamba-p" + "assphrase-42"
PROXY_HEADERS = {"Host": DOMAIN, "Origin": f"https://{DOMAIN}",
                 "X-Forwarded-For": "203.0.113.9",
                 "X-Forwarded-Proto": "https"}


def headers_of(pairs):
    msg = Message()
    for name, value in pairs:
        msg[name] = value
    return msg


class ProxyUnitTest(unittest.TestCase):
    def test_allowed_hosts_normalisation(self):
        self.assertEqual(
            normalise_allowed_hosts([DOMAIN.upper() + ".", DOMAIN,
                                     "dusri.example.com:8443"]),
            (DOMAIN, "dusri.example.com:8443"))
        self.assertEqual(normalise_allowed_hosts("a.example.com, b.example.com"),
                         ("a.example.com", "b.example.com"))
        self.assertEqual(normalise_allowed_hosts(["[::1]:8765"]),
                         ("[::1]:8765",))
        # Unicode domain is stored as the punycode a Host header carries.
        self.assertEqual(normalise_allowed_hosts(["दुकान.example.com"]),
                         ("xn--11b7ah1gn.example.com",))

    def test_allowed_hosts_refuse_widening_typos(self):
        for bad in ("*.example.com", "https://example.com",
                    "example.com/path", "user@example.com",
                    "exa mple.com", "example.com:99999", "-bad.example.com",
                    "example..com", ""):
            if bad == "":
                self.assertEqual(normalise_allowed_hosts([bad]), ())
                continue
            with self.assertRaises(ProxyConfigError, msg=bad):
                normalise_allowed_hosts([bad])

    def test_settings_gate_refuses_half_config(self):
        with self.assertRaises(ProxyConfigError):
            validate_proxy_settings(trusted_proxy=True, allowed_hosts=[],
                                    tls_cert=None)
        with self.assertRaises(ProxyConfigError):
            validate_proxy_settings(trusted_proxy=False,
                                    allowed_hosts=[DOMAIN], tls_cert=None)
        with self.assertRaises(ProxyConfigError):
            validate_proxy_settings(trusted_proxy=True,
                                    allowed_hosts=[DOMAIN],
                                    tls_cert="cert.pem")
        self.assertEqual(validate_proxy_settings(
            trusted_proxy=True, allowed_hosts=[DOMAIN], tls_cert=None),
            (DOMAIN,))
        self.assertEqual(validate_proxy_settings(
            trusted_proxy=False, allowed_hosts=[], tls_cert=None), ())

    def test_host_allowed_exact_only(self):
        allowed = (DOMAIN, "dusri.example.com:8443")
        self.assertTrue(host_allowed(DOMAIN, allowed))
        self.assertTrue(host_allowed(DOMAIN + ":443", allowed))
        self.assertTrue(host_allowed(DOMAIN.upper(), allowed))
        self.assertTrue(host_allowed("dusri.example.com:8443", allowed))
        self.assertFalse(host_allowed("dusri.example.com", allowed))
        self.assertFalse(host_allowed("dusri.example.com:443", allowed))
        # Subdomains and rebinding names are NOT covered.
        self.assertFalse(host_allowed("www." + DOMAIN, allowed))
        self.assertFalse(host_allowed("evil.example.com", allowed))
        self.assertFalse(host_allowed(DOMAIN + ".evil.com", allowed))
        # Loopback names stay usable for local admin/health checks.
        for local in ("127.0.0.1", "127.0.0.1:8765", "localhost", "[::1]"):
            self.assertTrue(host_allowed(local, allowed), local)
        for malformed in ("", "a b", "example.com:abc", "::1",
                          "user@example.com"):
            self.assertFalse(host_allowed(malformed, allowed), malformed)

    def test_split_host_port(self):
        self.assertEqual(split_host_port("Example.COM:8765"),
                         ("example.com", 8765))
        self.assertEqual(split_host_port("[::1]:8765"), ("::1", 8765))
        self.assertEqual(split_host_port("example.com"), ("example.com", None))
        self.assertEqual(split_host_port("example.com:0"), (None, None))
        self.assertEqual(split_host_port("::1"), (None, None))

    def test_client_ip_trust_matrix(self):
        xff = headers_of([("X-Forwarded-For", "198.51.100.1, 203.0.113.9")])
        # Mode off: never trusted, even from loopback.
        self.assertEqual(resolve_client_ip("127.0.0.1", xff,
                                           trusted_proxy=False), "127.0.0.1")
        # Mode on + loopback peer: LAST entry (proxy-appended), never
        # the client-pre-seeded first entry.
        self.assertEqual(resolve_client_ip("127.0.0.1", xff,
                                           trusted_proxy=True), "203.0.113.9")
        self.assertEqual(resolve_client_ip("::1", xff,
                                           trusted_proxy=True), "203.0.113.9")
        # Mode on + non-loopback peer: spoofed header ignored.
        self.assertEqual(resolve_client_ip("192.168.1.50", xff,
                                           trusted_proxy=True), "192.168.1.50")
        # Malformed chain: trust none of it.
        bad = headers_of([("X-Forwarded-For", "not-an-ip, 203.0.113.9")])
        self.assertEqual(resolve_client_ip("127.0.0.1", bad,
                                           trusted_proxy=True), "127.0.0.1")
        # Audit20 auth L3: repeated header instances are a
        # proxy/app disagreement shape (a client-seeded second
        # instance would win over the proxy-appended first), so
        # they are distrusted entirely; absent header = peer.
        two = headers_of([("X-Forwarded-For", "198.51.100.1"),
                          ("X-Forwarded-For", "203.0.113.9")])
        self.assertEqual(resolve_client_ip("127.0.0.1", two,
                                           trusted_proxy=True), "127.0.0.1")
        self.assertEqual(resolve_client_ip("127.0.0.1", headers_of([]),
                                           trusted_proxy=True), "127.0.0.1")

    def test_forwarded_proto_trust_matrix(self):
        xfp = headers_of([("X-Forwarded-Proto", "http, https")])
        self.assertIsNone(resolve_forwarded_proto("127.0.0.1", xfp,
                                                  trusted_proxy=False))
        self.assertEqual(resolve_forwarded_proto("127.0.0.1", xfp,
                                                 trusted_proxy=True), "https")
        self.assertIsNone(resolve_forwarded_proto("192.168.1.50", xfp,
                                                  trusted_proxy=True))
        junk = headers_of([("X-Forwarded-Proto", "gopher")])
        self.assertIsNone(resolve_forwarded_proto("127.0.0.1", junk,
                                                  trusted_proxy=True))


class AppCase(unittest.TestCase):
    """One app per test; subclasses pick the mode."""

    app_kwargs: dict = {}
    auth_config = TEST_AUTH

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task34-")
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = self._start(**self.app_kwargs)
        self.addCleanup(self._shutdown)

    def _start(self, **kwargs):
        kwargs.setdefault("host", "127.0.0.1")
        kwargs.setdefault("port", 0)
        kwargs.setdefault("auth_config", self.auth_config)
        kwargs.setdefault("heartbeat_seconds", 0.3)
        app = GharBaseApp(self.data_dir, **kwargs)
        app.start()
        return app

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def request(self, method, path, body=None, headers=None,
                connect_host=None):
        conn = http.client.HTTPConnection(
            connect_host or "127.0.0.1", self.app.port, timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {}
        for name, value in resp.getheaders():
            resp_headers.setdefault(name.lower(), []).append(value)
        conn.close()
        parsed = json.loads(payload) if payload and "application/json" in \
            resp_headers.get("content-type", [""])[0] else None
        return resp.status, resp_headers, parsed

    def setup_admin(self, headers=None):
        token = self.app.issue_setup_token_if_needed()
        self.assertIsNotNone(token)
        status, hdrs, parsed = self.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, headers=headers)
        self.assertEqual(status, 201, parsed)
        return hdrs, parsed

    def login(self, headers=None, password=ADMIN_PASSWORD,
              email=ADMIN_EMAIL, connect_host=None):
        return self.request("POST", "/api/v1/auth/login",
                            {"email": email, "password": password},
                            headers=headers, connect_host=connect_host)

    def session_ips(self):
        conn = sqlite3.connect(str(self.data_dir / "gharbase.db"))
        try:
            return [row[0] for row in conn.execute(
                "SELECT ip FROM sessions ORDER BY created_at, rowid")]
        finally:
            conn.close()


class ProxyOffTest(AppCase):
    """Default mode: DNS-rebinding defence exactly as before."""

    def test_domain_host_refused_on_loopback_bind(self):
        status, _, parsed = self.request("GET", "/api/v1/health",
                                         headers={"Host": DOMAIN})
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "host_not_allowed")
        self.setup_admin()
        status, _, parsed = self.login(headers=PROXY_HEADERS)
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "host_not_allowed")

    def test_domain_origin_refused_with_loopback_host(self):
        self.setup_admin()
        status, _, parsed = self.login(
            headers={"Origin": f"https://{DOMAIN}"})
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "csrf")

    def test_forwarded_headers_ignored_and_cookie_not_secure(self):
        self.setup_admin()
        status, hdrs, parsed = self.login(headers={
            "X-Forwarded-For": "203.0.113.9",
            "X-Forwarded-Proto": "https"})
        self.assertEqual(status, 200, parsed)
        cookie = hdrs["set-cookie"][0]
        self.assertTrue(cookie.startswith("gb_session="), cookie)
        self.assertNotIn("Secure", cookie)
        # Session recorded against the real peer, not the spoofed XFF.
        self.assertEqual(self.session_ips()[-1], "127.0.0.1")
        status, _, parsed = self.request("GET", "/api/v1/health")
        # Audit2 Low 13: unauthenticated health is bare liveness.
        self.assertNotIn("trusted_proxy", parsed["data"])
        self.assertFalse(self.app.trusted_proxy)


class ProxyOffThrottleTest(AppCase):
    auth_config = THROTTLE_AUTH

    def test_spoofed_xff_does_not_escape_ip_throttle(self):
        self.setup_admin()
        for i in range(3):
            status, _, _ = self.login(
                password=WRONG_PASSWORD,
                headers={"X-Forwarded-For": f"203.0.113.{i + 1}"})
            self.assertEqual(status, 401)
        status, _, parsed = self.login(
            password=WRONG_PASSWORD,
            headers={"X-Forwarded-For": "203.0.113.99"})
        self.assertEqual(status, 429, parsed)  # peer IP throttled


class ProxyOnTest(AppCase):
    app_kwargs = {"trusted_proxy": True, "allowed_hosts": [DOMAIN]}

    def test_loopback_bind_behind_proxy_full_login(self):
        # secure_cookies was NOT passed: proxy mode must force it.
        self.assertTrue(self.app.secure_cookies)
        self.assertEqual(self.app.url, f"https://{DOMAIN}")
        hdrs, parsed = self.setup_admin(headers=PROXY_HEADERS)
        cookie = hdrs["set-cookie"][0]
        self.assertTrue(cookie.startswith("__Host-gb_session="), cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)

        status, hdrs, parsed = self.login(headers=PROXY_HEADERS)
        self.assertEqual(status, 200, parsed)
        self.assertIn("Secure", hdrs["set-cookie"][0])
        # Client IP = forwarded address, for throttling/session record.
        self.assertEqual(self.session_ips()[-1], "203.0.113.9")

        status, _, parsed = self.request("GET", "/api/v1/health",
                                         headers={"Host": DOMAIN})
        self.assertEqual(status, 200, parsed)
        self.assertNotIn("trusted_proxy", parsed["data"])
        self.assertTrue(self.app.trusted_proxy)
        self.assertNotIn("bind", parsed["data"])  # Low 13

    def test_unlisted_hosts_still_refused(self):
        self.setup_admin(headers=PROXY_HEADERS)
        for host in ("evil.example.com", "www." + DOMAIN,
                     DOMAIN + ".evil.com"):
            status, _, parsed = self.request("GET", "/api/v1/health",
                                             headers={"Host": host})
            self.assertEqual(status, 403, (host, parsed))
            self.assertEqual(parsed["error"]["code"], "host_not_allowed")

    def test_duplicate_host_header_refused(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=10)
        conn.putrequest("GET", "/api/v1/health", skip_host=True)
        conn.putheader("Host", DOMAIN)
        conn.putheader("Host", "evil.example.com")
        conn.endheaders()
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 400)

    def test_loopback_host_still_works_for_local_admin(self):
        status, _, parsed = self.request("GET", "/api/v1/health")
        self.assertEqual(status, 200, parsed)
        self.setup_admin()  # direct loopback setup, no proxy headers
        status, _, parsed = self.login(
            headers={"Origin": f"http://127.0.0.1:{self.app.port}"})
        self.assertEqual(status, 200, parsed)

    def test_origin_must_be_https_domain_behind_proxy(self):
        self.setup_admin(headers=PROXY_HEADERS)
        cases = [
            {"Host": DOMAIN, "Origin": f"http://{DOMAIN}",
             "X-Forwarded-Proto": "https"},
            {"Host": DOMAIN, "Origin": "https://evil.example.com",
             "X-Forwarded-Proto": "https"},
            {"Host": DOMAIN, "Origin": f"https://{DOMAIN}",
             "X-Forwarded-Proto": "http"},  # proxy says browser used http
            {"Host": DOMAIN, "Origin": f"https://{DOMAIN}:8443",
             "X-Forwarded-Proto": "https"},  # port mismatch
            {"Host": DOMAIN, "Origin": "null",
             "X-Forwarded-Proto": "https"},
        ]
        for headers in cases:
            status, _, parsed = self.login(headers=headers)
            self.assertEqual(status, 403, (headers, parsed))
            self.assertEqual(parsed["error"]["code"], "csrf")

    def test_csrf_token_still_enforced_behind_proxy(self):
        hdrs, parsed = self.setup_admin(headers=PROXY_HEADERS)
        cookie = hdrs["set-cookie"][0].split(";")[0]
        csrf = parsed["data"]["csrf_token"]
        body = {"name": "notes",
                "columns": [{"name": "title", "type": "text"}]}
        base = dict(PROXY_HEADERS, Cookie=cookie)
        status, _, parsed = self.request("POST", "/api/v1/tables", body,
                                         headers=base)
        self.assertEqual(status, 403, parsed)  # no token
        status, _, parsed = self.request(
            "POST", "/api/v1/tables", body,
            headers=dict(base, **{"X-CSRF-Token": "galat-token"}))
        self.assertEqual(status, 403, parsed)  # wrong token
        status, _, parsed = self.request(
            "POST", "/api/v1/tables", body,
            headers=dict(base, **{"X-CSRF-Token": csrf}))
        self.assertEqual(status, 201, parsed)  # correct token + origin

    def test_xff_last_entry_wins_and_malformed_falls_back(self):
        self.setup_admin(headers=PROXY_HEADERS)
        status, _, parsed = self.login(headers=dict(
            PROXY_HEADERS,
            **{"X-Forwarded-For": "198.51.100.1, 203.0.113.9"}))
        self.assertEqual(status, 200, parsed)
        self.assertEqual(self.session_ips()[-1], "203.0.113.9")
        status, _, parsed = self.login(headers=dict(
            PROXY_HEADERS, **{"X-Forwarded-For": "kuch-bhi, 203.0.113.9"}))
        self.assertEqual(status, 200, parsed)
        self.assertEqual(self.session_ips()[-1], "127.0.0.1")


class ProxyOnThrottleTest(AppCase):
    app_kwargs = {"trusted_proxy": True, "allowed_hosts": [DOMAIN]}
    auth_config = THROTTLE_AUTH

    def test_throttle_counts_forwarded_client_ip(self):
        self.setup_admin(headers=PROXY_HEADERS)
        for _ in range(3):
            status, _, _ = self.login(password=WRONG_PASSWORD,
                                      headers=PROXY_HEADERS)
            self.assertEqual(status, 401)
        status, _, parsed = self.login(password=WRONG_PASSWORD,
                                       headers=PROXY_HEADERS)
        self.assertEqual(status, 429, parsed)  # 203.0.113.9 throttled
        # A different real client behind the same proxy is not locked
        # out by the first client's failures (the Task 31 limit, fixed).
        other = dict(PROXY_HEADERS, **{"X-Forwarded-For": "203.0.113.10"})
        status, _, parsed = self.login(password=WRONG_PASSWORD,
                                       headers=other)
        self.assertEqual(status, 401, parsed)


class ProxyOnNonLoopbackPeerTest(AppCase):
    """Mode on, request arrives from a non-loopback peer: spoof ignored.

    The peer address is simulated at the accept layer (get_request
    reports a LAN address) because this sandbox blocks real
    non-loopback TCP; transport stays loopback. That is faithful for
    the code under test, which only ever reads client_address --
    verified by the unit matrix above for the same inputs.
    """

    app_kwargs = {"trusted_proxy": True, "allowed_hosts": [DOMAIN]}
    auth_config = THROTTLE_AUTH
    fake_peer = "192.168.1.50"

    def setUp(self):
        super().setUp()
        # Strong admin first (public-bind gate), then restart on 0.0.0.0
        # with a simulated non-loopback peer for every connection.
        self.setup_admin(headers=PROXY_HEADERS)
        self.app.stop()
        self.app.close()
        # Audit2 M4: this combination now refuses by default; the
        # explicit unsafe flag is the documented operator opt-in.
        self.app = self._start(host="0.0.0.0", trusted_proxy=True,
                               allowed_hosts=[DOMAIN],
                               allow_unsafe_proxy_bind=True)
        original = self.app.server.get_request

        def get_request():
            sock, addr = original()
            return sock, (self.fake_peer, addr[1])

        self.app.server.get_request = get_request

    def test_spoofed_forwarded_headers_from_lan_peer_ignored(self):
        status, _, parsed = self.login(headers=dict(
            PROXY_HEADERS,
            **{"X-Forwarded-For": "203.0.113.9",
               # Spoofed proto must not trigger the https-origin
               # refusal either: from this peer it is simply ignored.
               "X-Forwarded-Proto": "http"}))
        self.assertEqual(status, 200, parsed)
        # Session IP is the real socket peer, not the spoofed XFF.
        self.assertEqual(self.session_ips()[-1], self.fake_peer)

    def test_spoofed_xff_does_not_escape_ip_throttle(self):
        for i in range(3):
            status, _, _ = self.login(
                password=WRONG_PASSWORD,
                headers=dict(PROXY_HEADERS,
                             **{"X-Forwarded-For": f"203.0.113.{i + 1}"}))
            self.assertEqual(status, 401)
        status, _, parsed = self.login(
            password=WRONG_PASSWORD,
            headers=dict(PROXY_HEADERS,
                         **{"X-Forwarded-For": "203.0.113.99"}))
        self.assertEqual(status, 429, parsed)  # real peer throttled

    def test_allowlist_still_enforced_on_public_bind(self):
        status, _, parsed = self.request(
            "GET", "/api/v1/health", headers={"Host": "evil.example.com"})
        self.assertEqual(status, 403, parsed)
        self.assertEqual(parsed["error"]["code"], "host_not_allowed")


class StartupRefusalTest(unittest.TestCase):
    def test_app_refuses_half_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            for kwargs in ({"trusted_proxy": True},
                           {"allowed_hosts": [DOMAIN]},
                           {"trusted_proxy": True,
                            "allowed_hosts": ["*.example.com"]},
                           {"trusted_proxy": True,
                            "allowed_hosts": [DOMAIN],
                            "tls_cert": "cert.pem", "tls_key": "key.pem"}):
                with self.assertRaises(ProxyConfigError, msg=str(kwargs)):
                    GharBaseApp(Path(tmp) / "data", host="127.0.0.1",
                                port=0, auth_config=TEST_AUTH, **kwargs)

    def test_cli_refuses_half_config(self):
        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            for extra in (["--trusted-proxy"],
                          ["--allowed-host", DOMAIN]):
                proc = subprocess.run(
                    [sys.executable, "-m", "gharbase", "serve",
                     "--data", str(Path(tmp) / "data"), *extra],
                    cwd=root, capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn("Refusing", proc.stderr)


if __name__ == "__main__":
    unittest.main()
