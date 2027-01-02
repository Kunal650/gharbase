#!/usr/bin/env python3
"""Task 723 (Wave 130, auth slice): Audit38 auth L1 + L2.

L1: the next-next-next identity-assertion header set
(134 spellings: Kong/Tyk/Apigee/Gravitee/Zuplo consumer,
Tailscale/NetBird/ZeroTier, Shibboleth/SAML/CAS/OIDC,
Clerk/Auth0/Firebase/Supabase/WorkOS/Stytch/Cognito,
Vault/Consul/Nomad/k8s/mesh, bare token carriers and
generic person/role spellings) was silently ignored on
canonical v123 (admin-me and admin /health answered 200;
no bypass -- anon 401, member 403). v125 already carries
Task 711 (Audit36/37, 148 names) and fuzz52, which had
already refused one of the 134 (X-Device-Id); the other
133 still answered 200. The hoisted refusal block now
refuses all 134 typed 400 bad_request on every route,
empty/blank/comma/duplicate values included. Legit
advisory/tracing/client-hints/SSE headers and the
dashboard X-CSRF-Token spelling keep passing.

L2: setup / login / MFA-completion accepted
Sec-Fetch-Site: cross-site and/or a cross-host Referer
when Origin was absent (201/200/200 + session cookie).
Those three session-issuing endpoints now refuse either
cross-site signal with the existing CSRF shape (403,
code csrf, rated/audited like a cross-Origin refusal)
when Origin is absent, and issue no session cookie.
Same-origin/same-site/none Sec-Fetch-Site and
same-host/absent/relative Referer keep working, as do
non-browser clients sending neither signal. A present
same-origin Origin keeps its old meaning (the fetch /
referer signals are only consulted when Origin is
absent); a cross Origin was and stays 403 csrf.
Other session-rotating endpoints (change-password,
MFA confirm/disable/recovery-codes) already require a
live session plus the X-CSRF-Token header, which a
cross-site form cannot set, so they are not the same
class; one is pinned below.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit38_auth_task723 -v
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.totp import hotp  # noqa: E402
from gharbase.totp import (  # noqa: E402
    decode_secret_b32 as decode_seed_b32)

PW = "Meri" + "Kitab#2026x"
PW2 = "Nayi" + "Kitab#2026y"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)
ADMIN = "admin@example.com"
MEMBER = "member@example.com"
EVIL_REF = "http://evil.example/login"

# Audit38 auth L1 probe set (134; 133 ignored on v125,
# X-Device-Id already refused by fuzz52).
AUDIT38_NAMES = (
    # Kong / Tyk / Apigee / Gravitee / Zuplo consumer
    "X-Consumer-Id", "X-Consumer-Username",
    "X-Consumer-Custom-Id", "X-Credential-Identifier",
    "X-Authenticated-Scope", "X-Tyk-Api-Key",
    "X-Apigee-User", "X-Gravitee-User", "X-Zuplo-User",
    # Tailscale / NetBird / ZeroTier
    "Tailscale-User-Login", "Tailscale-User-Name",
    "Tailscale-User-Profile-Pic", "X-Tailscale-User",
    "X-Netbird-User", "X-Zerotier-Identity",
    # Shibboleth / SAML / CAS / OIDC
    "Shib-Identity-Provider", "Shib-Session-Id",
    "X-Shib-Identity", "Eppn", "Persistent-Id",
    "X-Saml-Assertion", "X-Saml-Subject", "X-Cas-User",
    "X-Oidc-Claim-Sub", "X-Oidc-Claim-Email",
    "Oidc-Claim-Sub",
    # Clerk / Auth0 / Firebase / Supabase / WorkOS /
    # Stytch / Cognito
    "X-Clerk-User-Id", "X-Clerk-Session-Id",
    "X-Auth0-User", "X-Firebase-Uid", "X-Supabase-User",
    "X-Workos-User", "X-Stytch-User",
    "X-Cognito-Identity-Id", "X-Amz-Security-Token",
    "X-Amz-Identity-Id",
    # Vault / Consul / Nomad / k8s / service-mesh
    "X-Vault-Token", "X-Vault-Namespace",
    "X-Consul-Token", "X-Nomad-Token",
    "X-Kubernetes-Service-Account", "L5d-Client-Id",
    "X-Envoy-Peer-Metadata", "X-Istio-Identity",
    "X-Spiffe-Svid", "X-Svid",
    # bare / alternate token carriers
    "Authentication", "Authorisation", "Auth", "Token",
    "Bearer", "Access-Token", "Id-Token",
    "Refresh-Token", "Session-Token", "Csrf-Token",
    "X-Basic-Auth", "X-Password", "X-Pin", "X-Passcode",
    "X-One-Time-Code", "X-Verification-Code",
    "X-Recovery-Code", "X-Backup-Code", "X-Totp",
    "X-Totp-Code", "X-Webauthn", "X-Passkey",
    "X-Biometric",
    # generic person/role/tenant next spellings
    "X-User-Name", "X-Display-Name", "X-Full-Name",
    "X-First-Name", "X-Last-Name", "X-Phone", "X-Mobile",
    "X-Employee-Id", "X-Staff-Id", "X-Member-Id",
    "X-Member", "X-Customer", "X-Tenant-Email",
    "X-Role-Id", "X-Role-Name", "X-Permission",
    "X-Authorities", "X-Claims", "X-Claim-Sub",
    "X-Claim-Email", "X-Department", "X-Branch-Id",
    "X-Shop", "X-Store", "X-Business-Id", "X-Seller-Id",
    "X-Vendor-Id", "X-Device-Id", "X-Fingerprint",
    "X-Trusted-User", "X-Verified-User", "X-Logged-In",
    "X-Is-Authenticated", "X-Auth-Type", "X-Auth-Method",
    "X-Login-Email", "X-Login-Id", "X-Account",
    "X-Account-Email", "X-Profile-Id", "X-Person-Id",
    "X-Contact-Id", "X-External-Id",
    "X-Remote-Email-Address", "X-Authenticated-Email",
    "X-Forwarded-Preferred-User", "X-Forwarded-Username",
    "X-Forwarded-Roles", "X-Forwarded-Subject",
    "X-Proxy-Remote-User", "X-Original-Remote-User",
    "X-Behalf", "X-Delegation", "X-Grant", "X-Consent",
    "X-Admin-Token", "X-Root", "X-Is-Root",
    "X-Owner-Token", "X-Master-Key", "X-Service-Account",
    "X-Service-Identity", "X-Workload-Identity",
    "X-Machine-Id", "X-Host-Id",
)

# One name per family for the every-route spot check.
ROUTE_SAMPLE = (
    "X-Consumer-Username", "X-Tyk-Api-Key",
    "Tailscale-User-Login", "Shib-Session-Id", "Eppn",
    "X-Saml-Assertion", "X-Clerk-User-Id",
    "X-Firebase-Uid", "X-Amz-Security-Token",
    "X-Vault-Token", "X-Spiffe-Svid", "Authentication",
    "Auth", "Token", "Bearer", "Csrf-Token",
    "X-Password", "X-Totp-Code", "X-Passkey",
    "X-User-Name", "X-Employee-Id", "X-Role-Id",
    "X-Permission", "X-Authorities", "X-Claims",
    "X-Forwarded-Username", "X-Forwarded-Roles",
    "X-Forwarded-Subject", "X-Admin-Token",
    "X-Master-Key", "X-Service-Account", "X-Device-Id",
)

LEGIT_HEADERS = {
    "Accept": "application/json",
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "hi-IN,hi;q=0.9",
    "User-Agent": "Mozilla/5.0 (test)",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Dest": "empty",
    "Sec-CH-UA": '"Chromium";v="120"',
    "Sec-CH-UA-Mobile": "?0",
    "Sec-CH-UA-Platform": '"Linux"',
    "Cache-Control": "no-cache",
    "Priority": "u=1",
    "DNT": "1",
    "Save-Data": "on",
    "X-Timezone": "Asia/Kolkata",
    "X-Locale": "hi-IN",
    "X-Forwarded-For": "127.0.0.1",
    "X-Forwarded-Proto": "http",
    "Forwarded": "for=127.0.0.1;proto=http",
    "Traceparent":
        "00-4bf92f3577b34da6a3ce929d0e0e4736-"
        "00f067aa0ba902b7-01",
    "Tracestate": "vendor=value",
    "Baggage": "key=value",
    "X-Request-Id": "test-request-1",
    "X-Correlation-Id": "test-correlation-1",
    "Last-Event-ID": "42",
    "If-None-Match": '"x"',
}


def session_cookie_values(headers):
    """Non-empty session cookie values in a response."""
    out = []
    for name, value in headers:
        if name.lower() != "set-cookie":
            continue
        first = value.split(";")[0].strip()
        if "=" in first:
            cname, _, cval = first.partition("=")
            if cname.strip().endswith("gb_session") \
                    and cval.strip():
                out.append(cval.strip())
    return out


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def req(self, method, path, body=None, headers=None,
            raw_headers=None, cookie=True, csrf=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type",
                            "application/json")
        if cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if csrf and self.csrf and method != "GET":
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.putrequest(method, path, skip_host=True,
                        skip_accept_encoding=True)
        if not any(k.lower() == "host" for k in hdrs):
            conn.putheader(
                "Host", f"{self.app.host}:{self.app.port}")
        for name, value in hdrs.items():
            conn.putheader(name, value)
        for name, value in (raw_headers or []):
            conn.putheader(name, value)
        if data is not None:
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        resp = conn.getresponse()
        raw = resp.read()
        out_headers = resp.getheaders()
        conn.close()
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = None
        return resp.status, out_headers, parsed, raw

    def adopt(self, headers, payload):
        values = session_cookie_values(headers)
        if values:
            self.cookie = f"gb_session={values[-1]}"
        if payload and payload.get("data", {}).get(
                "csrf_token"):
            self.csrf = payload["data"]["csrf_token"]


def code_at(seed_b32, offset_periods=0):
    counter = int(time.time() // 30) + offset_periods
    return hotp(decode_seed_b32(seed_b32), counter)


class Audit38Base(unittest.TestCase):
    def make_app(self, setup=True):
        tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-task723-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1",
            port=0, auth_config=TEST_AUTH,
            heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(app.stop)
        admin = Client(app)
        token = app.issue_setup_token_if_needed()
        if setup:
            s, h, p, _ = admin.req(
                "POST", "/api/v1/setup",
                {"email": ADMIN, "password": PW,
                 "setup_token": token}, cookie=False,
                csrf=False)
            self.assertEqual(s, 201, p)
            admin.adopt(h, p)
        return app, admin, token

    def create_member(self, admin, email=MEMBER):
        s, _, p, _ = admin.req(
            "POST", "/api/v1/auth/users",
            {"email": email, "password": PW,
             "role": "user", "admin_password": PW})
        self.assertIn(s, (200, 201), p)

    def login(self, app, email=MEMBER, password=PW,
              headers=None, raw_headers=None):
        client = Client(app)
        s, h, p, _ = client.req(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            headers=headers, raw_headers=raw_headers,
            cookie=False, csrf=False)
        if s == 200:
            client.adopt(h, p)
        return client, s, h, p

    def assert_csrf_refusal(self, s, h, p, label):
        self.assertEqual(s, 403, (label, p))
        self.assertEqual(p["error"]["code"], "csrf",
                         (label, p))
        self.assertEqual(session_cookie_values(h), [],
                         (label, h))


class Audit38AuthHeaderRefusal(Audit38Base):
    def setUp(self):
        self.assertEqual(len(AUDIT38_NAMES), 134)
        self.assertEqual(
            len({n.lower() for n in AUDIT38_NAMES}), 134)
        self.app, self.admin, _ = self.make_app()
        self.create_member(self.admin)
        self.member, s, _, p = self.login(self.app)
        self.assertEqual(s, 200, p)
        self.anon = Client(self.app)

    def test_all_names_refused_on_auth_me(self):
        s, _, p, _ = self.admin.req("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        self.assertEqual(
            p["data"]["user"]["role"], "admin", p)
        # Task 711 controls still refuse (not redone).
        for name in ("X-User", "Remote-User", "X-Is-Admin",
                     "X-Remote-User"):
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                headers={name: MEMBER})
            self.assertEqual(s, 400, (name, p))
        for name in AUDIT38_NAMES:
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                headers={name: MEMBER})
            self.assertEqual(s, 400, (name, p))
            self.assertEqual(
                p["error"]["code"], "bad_request",
                (name, p))
        for name in ("x-consumer-username",
                     "AUTHENTICATION", "x-password",
                     "tailscale-user-login", "token"):
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                headers={name: MEMBER})
            self.assertEqual(s, 400, (name, p))

    def test_no_bypass_anon_and_member(self):
        s, _, p, _ = self.anon.req(
            "GET", "/api/v1/auth/me", cookie=False)
        self.assertEqual(s, 401, p)
        s, _, p, _ = self.member.req(
            "GET", "/api/v1/auth/users")
        self.assertEqual(s, 403, p)
        for name in AUDIT38_NAMES:
            s, _, p, _ = self.anon.req(
                "GET", "/api/v1/auth/me", cookie=False,
                headers={name: ADMIN})
            self.assertEqual(s, 400, (name, p))
            s, _, p, _ = self.member.req(
                "GET", "/api/v1/auth/users",
                headers={name: "admin"})
            self.assertEqual(s, 400, (name, p))

    def test_refused_on_every_route(self):
        # All 134 on /health (admin full detail must not
        # answer under an ignored assertion), chunked
        # over fresh apps: the known-public health bucket
        # (60/min) is charged before the hoisted refusal
        # and would 429 a single-app sweep.
        for start in range(0, len(AUDIT38_NAMES), 30):
            _, admin, _ = self.make_app()
            for name in AUDIT38_NAMES[start:start + 30]:
                s, _, p, _ = admin.req(
                    "GET", "/health",
                    headers={name: MEMBER})
                self.assertEqual(s, 400, (name, p))
                self.assertEqual(
                    p["error"]["code"], "bad_request",
                    (name, p))
        route_names = {
            "/": ROUTE_SAMPLE,
            "/no-such-route": ROUTE_SAMPLE,
            # Short sample: its known-public rate bucket
            # is charged before the hoisted refusal.
            "/api/v1/health": (
                "X-Consumer-Username", "Authentication",
                "X-Password", "X-Admin-Token", "Token",
                "X-Device-Id"),
        }
        for path, names in route_names.items():
            for name in names:
                s, _, p, _ = self.admin.req(
                    "GET", path, headers={name: MEMBER})
                self.assertEqual(s, 400, (path, name, p))
                self.assertEqual(
                    p["error"]["code"], "bad_request",
                    (path, name, p))
        s, _, p, _ = self.admin.req("GET", "/no-such-route")
        self.assertEqual(s, 404, p)
        # Session-issuing POSTs refuse too, no cookie.
        for path, body in (
                ("/api/v1/setup",
                 {"email": ADMIN, "password": PW,
                  "setup_token": "x"}),
                ("/api/v1/auth/login",
                 {"email": MEMBER, "password": PW}),
                ("/api/v1/auth/login/mfa",
                 {"challenge_token": "x", "code": "000000"})):
            s, h, p, _ = self.anon.req(
                "POST", path, body, cookie=False,
                csrf=False,
                headers={"X-Admin-Token": "x"})
            self.assertEqual(s, 400, (path, p))
            self.assertEqual(session_cookie_values(h), [],
                             (path, h))

    def test_value_shapes_refused(self):
        for name in ("X-Consumer-Username",
                     "Authentication", "X-Password",
                     "X-Admin-Token", "Token",
                     "X-Forwarded-Username"):
            for value in ("", " ", "admin,root"):
                s, _, p, _ = self.admin.req(
                    "GET", "/api/v1/auth/me",
                    raw_headers=[(name, value)])
                self.assertEqual(s, 400, (name, value, p))
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                raw_headers=[(name, "a"), (name, "b")])
            self.assertEqual(s, 400, (name, "dup", p))
            s, _, p, _ = self.admin.req(
                "GET", "/health",
                raw_headers=[(name, "")])
            self.assertEqual(s, 400, (name, "health", p))

    def test_legit_headers_still_pass(self):
        s, _, p, _ = self.admin.req(
            "GET", "/api/v1/auth/me",
            headers=LEGIT_HEADERS)
        self.assertEqual(s, 200, p)
        self.assertEqual(
            p["data"]["user"]["role"], "admin", p)
        s, _, p, _ = self.member.req(
            "GET", "/api/v1/auth/me",
            headers=LEGIT_HEADERS)
        self.assertEqual(s, 200, p)
        s, _, p, _ = self.anon.req(
            "GET", "/health", cookie=False,
            headers=LEGIT_HEADERS)
        self.assertEqual(s, 200, p)
        s, _, _, raw = self.anon.req(
            "GET", "/", cookie=False,
            headers=LEGIT_HEADERS)
        self.assertEqual(s, 200)
        self.assertIn(b"<html", raw.lower())
        # Dashboard mutation: X-CSRF-Token (not the
        # refused bare Csrf-Token) plus legit headers.
        # If-None-Match dropped: conditional headers on
        # mutations refuse by the older fuzz45 rule.
        legit_mutation = {
            k: v for k, v in LEGIT_HEADERS.items()
            if k != "If-None-Match"}
        s, _, p, _ = self.admin.req(
            "POST", "/api/v1/tables",
            {"name": "notes", "columns": [
                {"name": "title", "type": "text"}]},
            headers=legit_mutation)
        self.assertIn(s, (200, 201), p)
        # Cross-site signals alone do not refuse reads;
        # L2 is scoped to session-issuing endpoints.
        s, _, p, _ = self.admin.req(
            "GET", "/api/v1/auth/me",
            headers={"Sec-Fetch-Site": "cross-site",
                     "Referer": EVIL_REF})
        self.assertEqual(s, 200, p)


class Audit38SetupCrossSite(Audit38Base):
    CROSS = (
        ("sfs-cross-only",
         {"Sec-Fetch-Site": "cross-site"}, None),
        ("ref-evil-only", {"Referer": EVIL_REF}, None),
        ("sfs-cross+ref-evil",
         {"Sec-Fetch-Site": "cross-site",
          "Referer": EVIL_REF}, None),
        ("sfs-same-site+ref-evil",
         {"Sec-Fetch-Site": "same-site",
          "Referer": EVIL_REF}, None),
        ("sfs-none+ref-evil",
         {"Sec-Fetch-Site": "none",
          "Referer": EVIL_REF}, None),
        ("sfs-bogus+ref-evil",
         {"Sec-Fetch-Site": "bogus",
          "Referer": EVIL_REF}, None),
        ("sfs-cross-upper",
         {"Sec-Fetch-Site": "CROSS-SITE"}, None),
        ("sfs-cross-spaces",
         {"Sec-Fetch-Site": " cross-site "}, None),
        ("sfs-cross-comma",
         {"Sec-Fetch-Site": "same-origin, cross-site"},
         None),
        ("dup-sfs-cross-first", {},
         [("Sec-Fetch-Site", "cross-site"),
          ("Sec-Fetch-Site", "same-origin")]),
        ("dup-sfs-cross-second", {},
         [("Sec-Fetch-Site", "same-origin"),
          ("Sec-Fetch-Site", "cross-site")]),
        ("ref-scheme-relative",
         {"Referer": "//evil.example/login"}, None),
        ("ref-userinfo-evil-host",
         {"Referer":
          "http://127.0.0.1@evil.example/login"}, None),
        ("empty-origin+sfs-cross",
         {"Origin": "", "Sec-Fetch-Site": "cross-site"},
         None),
        ("origin-evil",
         {"Origin": "http://evil.example",
          "Sec-Fetch-Site": "same-origin"}, None),
    )

    def test_setup_cross_refused_then_legit_works(self):
        for label, headers, raw in self.CROSS:
            app, admin, token = self.make_app(setup=False)
            s, h, p, _ = admin.req(
                "POST", "/api/v1/setup",
                {"email": ADMIN, "password": PW,
                 "setup_token": token},
                headers=headers, raw_headers=raw,
                cookie=False, csrf=False)
            self.assert_csrf_refusal(s, h, p, label)
            # Refusal burns neither token nor signup
            # budget: the real setup still lands.
            s, h, p, _ = admin.req(
                "POST", "/api/v1/setup",
                {"email": ADMIN, "password": PW,
                 "setup_token": token},
                cookie=False, csrf=False)
            self.assertEqual(s, 201, (label, p))
            self.assertTrue(session_cookie_values(h),
                            (label, h))

    def test_setup_legit_signals_accepted(self):
        legit = (
            ("none", {}),
            ("sfs-same-origin+ref-same",
             {"Sec-Fetch-Site": "same-origin",
              "Referer": "http://127.0.0.1/"}),
            ("sfs-same-site",
             {"Sec-Fetch-Site": "same-site"}),
            ("sfs-none", {"Sec-Fetch-Site": "none"}),
            ("sfs-bogus", {"Sec-Fetch-Site": "bogus"}),
            ("ref-same-host-other-port",
             {"Referer": "http://127.0.0.1:9999/"}),
            ("ref-relative", {"Referer": "/setup"}),
        )
        for label, headers in legit:
            app, admin, token = self.make_app(setup=False)
            s, h, p, _ = admin.req(
                "POST", "/api/v1/setup",
                {"email": ADMIN, "password": PW,
                 "setup_token": token},
                headers=headers, cookie=False,
                csrf=False)
            self.assertEqual(s, 201, (label, p))
            self.assertTrue(session_cookie_values(h),
                            (label, h))
        # Present same-origin Origin: fetch/referer
        # signals are not consulted (documented scope).
        app, admin, token = self.make_app(setup=False)
        s, h, p, _ = admin.req(
            "POST", "/api/v1/setup",
            {"email": ADMIN, "password": PW,
             "setup_token": token},
            headers={
                "Origin": f"http://{app.host}:{app.port}",
                "Sec-Fetch-Site": "cross-site",
                "Referer": EVIL_REF},
            cookie=False, csrf=False)
        self.assertEqual(s, 201, p)
        self.assertTrue(session_cookie_values(h), h)


class Audit38LoginCrossSite(Audit38Base):
    def test_login_cross_refused_legit_accepted(self):
        app, admin, _ = self.make_app()
        self.create_member(admin)
        cross = (
            ("sfs-cross+ref-evil",
             {"Sec-Fetch-Site": "cross-site",
              "Referer": EVIL_REF}, None),
            ("sfs-cross-only",
             {"Sec-Fetch-Site": "cross-site"}, None),
            ("sfs-cross+ref-same",
             {"Sec-Fetch-Site": "cross-site",
              "Referer": "http://127.0.0.1/"}, None),
            ("sfs-same-site+ref-evil",
             {"Sec-Fetch-Site": "same-site",
              "Referer": EVIL_REF}, None),
            ("sfs-none+ref-evil",
             {"Sec-Fetch-Site": "none",
              "Referer": EVIL_REF}, None),
            ("sfs-bogus+ref-evil",
             {"Sec-Fetch-Site": "bogus",
              "Referer": EVIL_REF}, None),
            ("ref-evil-only", {"Referer": EVIL_REF}, None),
            ("sfs-cross-upper",
             {"Sec-Fetch-Site": "CROSS-SITE"}, None),
            ("sfs-cross-spaces",
             {"Sec-Fetch-Site": " cross-site "}, None),
            ("dup-sfs", {},
             [("Sec-Fetch-Site", "cross-site"),
              ("Sec-Fetch-Site", "same-origin")]),
            ("dup-ref", {},
             [("Referer", "http://127.0.0.1/"),
              ("Referer", EVIL_REF)]),
            ("origin-evil",
             {"Origin": "http://evil.example",
              "Sec-Fetch-Site": "same-origin"}, None),
            ("ref-malformed-ipv6",
             {"Referer": "http://[::1/login"}, None),
            ("origin-malformed-ipv6",
             {"Origin": "http://[::1"}, None),
        )
        for label, headers, raw in cross:
            _, s, h, p = self.login(
                app, headers=headers, raw_headers=raw)
            self.assert_csrf_refusal(s, h, p, label)
        # Wrong password under a cross signal is the
        # same 403, not a credential oracle.
        _, s, h, p = self.login(
            app, password=PW2,
            headers={"Sec-Fetch-Site": "cross-site"})
        self.assert_csrf_refusal(s, h, p, "wrong-pw-cross")
        # Legit signals still log in, and the refusals
        # above did not burn the login bucket (8 legit
        # logins fit the 10/10min preset after 15
        # refusals).
        legit = (
            ("none", {}),
            ("sfs-same-origin+ref-same",
             {"Sec-Fetch-Site": "same-origin",
              "Referer":
              f"http://{app.host}:{app.port}/"}),
            ("sfs-same-site",
             {"Sec-Fetch-Site": "same-site"}),
            ("sfs-none", {"Sec-Fetch-Site": "none"}),
            ("sfs-bogus", {"Sec-Fetch-Site": "bogus"}),
            ("ref-same-host", {"Referer": "http://127.0.0.1/"}),
            ("ref-relative", {"Referer": "/login"}),
            ("origin-same+sfs-cross",
             {"Origin": f"http://{app.host}:{app.port}",
              "Sec-Fetch-Site": "cross-site",
              "Referer": EVIL_REF}),
        )
        for label, headers in legit:
            _, s, h, p = self.login(app, headers=headers)
            self.assertEqual(s, 200, (label, p))
            self.assertTrue(session_cookie_values(h),
                            (label, h))


class Audit38MfaCrossSite(Audit38Base):
    def test_mfa_completion_cross_refused(self):
        app, admin, _ = self.make_app()
        self.create_member(admin, "mfa@example.com")
        client, s, _, p = self.login(app, "mfa@example.com")
        self.assertEqual(s, 200, p)
        s, _, p, _ = client.req(
            "POST", "/api/v1/auth/mfa/enrol",
            {"password": PW})
        self.assertEqual(s, 200, p)
        seed = p["data"]["secret"]
        s, h, p, _ = client.req(
            "POST", "/api/v1/auth/mfa/confirm",
            {"password": PW,
             "code": code_at(seed, -1)})
        self.assertEqual(s, 200, p)
        recovery = p["data"]["recovery_codes"]
        self.assertGreaterEqual(len(recovery), 5)

        def challenge():
            _, s, h, p = self.login(app, "mfa@example.com")
            self.assertEqual(s, 200, p)
            self.assertTrue(p["data"].get("mfa_required"),
                            p)
            self.assertEqual(session_cookie_values(h), [],
                             h)
            return p["data"]["challenge_token"]

        def complete(ch, code, headers=None, raw=None):
            anon = Client(app)
            return anon.req(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": ch, "code": code},
                headers=headers, raw_headers=raw,
                cookie=False, csrf=False)

        # Cross signals refuse before the challenge or
        # the recovery code is spent: the same pair
        # still completes legitimately afterwards.
        ch = challenge()
        for label, headers, raw in (
                ("sfs-cross+ref-evil",
                 {"Sec-Fetch-Site": "cross-site",
                  "Referer": EVIL_REF}, None),
                ("ref-evil-only",
                 {"Referer": EVIL_REF}, None),
                ("sfs-cross-upper-spaced",
                 {"Sec-Fetch-Site": " CROSS-SITE "}, None),
                ("dup-sfs", {},
                 [("Sec-Fetch-Site", "same-origin"),
                  ("Sec-Fetch-Site", "cross-site")])):
            s, h, p, _ = complete(
                ch, recovery[0], headers, raw)
            self.assert_csrf_refusal(s, h, p, label)
        s, h, p, _ = complete(ch, recovery[0])
        self.assertEqual(s, 200, p)
        self.assertTrue(session_cookie_values(h), h)

        # Cross Origin was already 403 and likewise
        # spends neither challenge nor code.
        ch = challenge()
        s, h, p, _ = complete(
            ch, recovery[1],
            {"Origin": "http://evil.example"})
        self.assert_csrf_refusal(s, h, p, "origin-evil")
        s, h, p, _ = complete(ch, recovery[1])
        self.assertEqual(s, 200, p)
        self.assertTrue(session_cookie_values(h), h)

        # Legit signal shapes complete.
        for i, (label, headers) in enumerate((
                ("sfs-same-site+ref-same",
                 {"Sec-Fetch-Site": "same-site",
                  "Referer": "http://127.0.0.1/"}),
                ("sfs-none", {"Sec-Fetch-Site": "none"}),
                ("origin-same+sfs-cross",
                 {"Origin":
                  f"http://{app.host}:{app.port}",
                  "Sec-Fetch-Site": "cross-site"}))):
            ch = challenge()
            s, h, p, _ = complete(
                ch, recovery[2 + i], headers)
            self.assertEqual(s, 200, (label, p))
            self.assertTrue(session_cookie_values(h),
                            (label, h))


class Audit38RotatedSessionGate(Audit38Base):
    def test_change_password_csrf_token_still_gates(self):
        # Session rotation, but not the L2 class: a live
        # session plus X-CSRF-Token is required, which a
        # cross-site form cannot set. Without the token
        # the cross signals change nothing (403 csrf);
        # with it, the rotation lands.
        app, admin, _ = self.make_app()
        cross = {"Sec-Fetch-Site": "cross-site",
                 "Referer": EVIL_REF}
        s, h, p, _ = admin.req(
            "POST", "/api/v1/auth/change-password",
            {"current_password": PW, "new_password": PW2},
            headers=cross, csrf=False)
        self.assert_csrf_refusal(s, h, p, "no-csrf-token")
        s, h, p, _ = admin.req(
            "POST", "/api/v1/auth/change-password",
            {"current_password": PW, "new_password": PW2},
            headers=cross)
        self.assertEqual(s, 200, p)
        self.assertTrue(session_cookie_values(h), h)


if __name__ == "__main__":
    unittest.main()
