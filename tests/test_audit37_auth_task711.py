#!/usr/bin/env python3
"""Task 711 (Wave 127, auth slice): Audit37 auth L1 +
still-open Audit36 auth L1.

Identity-assertion header refusal missed the next-next
proxy/IdP/mTLS set: 124 of the 126 Audit37 spellings
(Authentik/Authelia/oauth2-proxy/Keycloak/Pomerium/
ALB/GCP IAP/Azure EasyAuth/Cloudflare service tokens/
Envoy XFCC + generic X-User/X-Roles/X-Groups/X-Jwt/
X-Session-Id/X-Otp ...) and all 22 Audit36 spellings
were silently ignored (admin-me 200 role=admin; no
bypass -- anon 401, member 403). The hoisted refusal
block above static/health dispatch now refuses all
148 names typed 400 bad_request on every route
(X-Actor/X-Actor-Id already refused via fuzz51;
X-Auth-Token/Api-Key hoisted from the /api/v1-only
fuzz46 block). Dashboard sends X-CSRF-Token, never
X-Csrf/X-Xsrf; Accept/forwarding/tracing/
Last-Event-ID stay advisory/held.

Fake data only, offline. Run:
python3 -m unittest tests.test_audit37_auth_task711 -v
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402

PW = "Meri" + "Kitab#2026x"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12,
                       allow_test_scrypt_params=True)
ADMIN = "admin@example.com"
MEMBER = "member@example.com"

# Audit37 L1 probe set (126; 124 ignored pre-fix,
# X-Auth-Token/Api-Key refused /api/v1-only).
AUDIT37_NAMES = (
    "X-Authentik-Username", "X-Authentik-Email", "X-Authentik-Groups",
    "X-Authentik-Uid", "Remote-Groups", "Remote-Email", "Remote-Name",
    "X-Forwarded-Groups", "X-Forwarded-Preferred-Username",
    "X-Auth-Request-Groups", "X-Auth-Request-Access-Token",
    "X-Auth-Request-Redirect", "X-Auth-Subject", "X-Auth-Userid",
    "X-Auth-Username", "X-Auth-Email", "X-Auth-Roles", "X-Auth-Groups",
    "X-Pomerium-Claim-Email", "X-Pomerium-Jwt-Assertion",
    "X-Amzn-Oidc-Accesstoken", "X-Goog-Iap-Jwt-Assertion",
    "X-Goog-Authenticated-User-Id", "X-MS-Client-Principal",
    "X-MS-Client-Principal-Id", "X-MS-Client-Principal-Name",
    "X-MS-Token-Aad-Id-Token", "Cf-Access-Client-Id",
    "Cf-Access-Client-Secret", "X-Forwarded-Tls-Client-Cert",
    "X-Forwarded-Client-Cert", "X-SSL-Client-S-DN", "X-SSL-Client-I-DN",
    "X-Client-Certificate", "Ssl-Client-Verify", "X-Spiffe-Id",
    "X-Client-DN", "X-Cert-Subject", "X-User", "X-Username",
    "X-User-Email", "X-Email", "X-Uid", "X-User-Uuid", "X-Actor",
    "X-Actor-Id", "X-Subject", "X-Sub", "X-Principal", "X-Principal-Id",
    "X-Identity", "X-Real-User", "X-Original-User", "X-Effective-User",
    "X-Proxy-User", "X-Behalf-Of", "X-Impersonated-User", "X-Switch-User",
    "X-Login-As", "X-View-As", "X-Delegated", "X-Acting-User",
    "X-Acting-As", "X-Roles", "X-User-Roles", "X-Groups", "X-Group",
    "X-Permissions", "X-Scope", "X-Scopes", "X-Is-Staff", "X-Is-Superuser",
    "X-Superuser", "X-Staff", "X-Admin-User", "X-Privilege",
    "X-Access-Level", "X-Clearance", "X-Is-Verified", "X-Verified",
    "X-Authenticated", "X-Auth-Verified", "X-Trusted", "X-Internal",
    "X-Internal-Request", "X-Tenant-Name", "X-Tenant-Code",
    "X-Organization-Id", "X-Organisation-Id", "X-Org", "X-Workspace",
    "X-Account-Id", "X-Customer-Id", "X-Company-Id", "X-Team-Id",
    "X-Project", "X-Namespace", "X-Schema", "X-Database", "X-Shop-Id",
    "X-Store-Id", "X-Auth", "X-Auth-Token", "X-Jwt", "X-Bearer",
    "X-Bearer-Token", "X-Refresh-Token", "X-Id-Token", "X-Oidc-Token",
    "X-Sso-Token", "Api-Key", "X-Key", "X-Secret", "X-Shared-Secret",
    "X-Service-Token", "X-Internal-Token", "X-Session", "X-Session-Id",
    "X-Cookie", "X-Login", "X-Csrf", "X-Xsrf", "X-Otp", "X-Mfa-Code",
    "X-Step-Up", "X-Stepup",
)

# Audit36 auth L1 set (22, still open pre-fix;
# fixed together here per Audit37 fix shape).
AUDIT36_NAMES = (
    "Remote-User", "X-User-Id", "X-Forwarded-User", "X-Forwarded-Email",
    "X-Auth-User", "X-Auth-Request-Email", "Cf-Access-Jwt-Assertion",
    "Cf-Access-Authenticated-User-Email", "X-Amzn-Oidc-Identity",
    "X-Amzn-Oidc-Data", "X-Goog-Authenticated-User-Email",
    "X-SSL-Client-Verify", "X-SSL-Client-DN", "X-Client-Cert",
    "Client-Cert", "X-DPoP", "X-Client-Id", "X-Admin", "X-Is-Admin",
    "X-Impersonate", "X-Act-As", "X-Delegated-User",
)

ALL_NAMES = AUDIT37_NAMES + AUDIT36_NAMES

# One name per family for the every-route spot check.
ROUTE_SAMPLE = (
    "X-Authentik-Username", "Remote-Groups",
    "X-Forwarded-Groups", "X-Auth-Roles",
    "X-Pomerium-Jwt-Assertion", "X-Amzn-Oidc-Accesstoken",
    "X-Goog-Iap-Jwt-Assertion", "X-MS-Client-Principal",
    "Cf-Access-Client-Secret", "X-Forwarded-Client-Cert",
    "X-SSL-Client-S-DN", "X-Spiffe-Id", "X-User",
    "X-Actor", "X-Principal-Id", "X-Login-As", "X-Roles",
    "X-Permissions", "X-Tenant-Name", "X-Workspace",
    "X-Jwt", "X-Refresh-Token", "X-Session-Id", "X-Csrf",
    "X-Xsrf", "X-Otp", "X-Step-Up", "X-Auth-Token",
    "Api-Key", "Remote-User", "X-User-Id",
    "Cf-Access-Jwt-Assertion", "X-Client-Cert",
    "X-DPoP", "X-Admin", "X-Impersonate", "X-Act-As",
)

LEGIT_HEADERS = {
    "Accept": "application/json",
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "hi-IN,hi;q=0.9",
    "User-Agent": "Mozilla/5.0 (test)",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "Cache-Control": "no-cache",
    "Priority": "u=1",
    "X-Timezone": "Asia/Kolkata",
    "X-Locale": "hi-IN",
    "X-Forwarded-For": "127.0.0.1",
    "X-Forwarded-Proto": "http",
    "Forwarded": "for=127.0.0.1;proto=http",
    "Traceparent":
        "00-4bf92f3577b34da6a3ce929d0e0e4736-"
        "00f067aa0ba902b7-01",
    "X-Request-Id": "test-request-1",
    "Last-Event-ID": "42",
    "If-None-Match": '"x"',
}


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def req(self, method, path, body=None, headers=None,
            cookie=True):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type",
                            "application/json")
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(raw.decode())
        except Exception:
            parsed = None
        return resp.status, out, parsed, raw

    def adopt(self, headers, payload):
        sc = headers.get("set-cookie")
        if sc:
            self.cookie = sc.split(";")[0]
        if payload and payload.get("data", {}).get(
                "csrf_token"):
            self.csrf = payload["data"]["csrf_token"]


class Audit37AuthHeaderRefusal(unittest.TestCase):
    def setUp(self):
        self.assertEqual(len(AUDIT37_NAMES), 126)
        self.assertEqual(len(AUDIT36_NAMES), 22)
        self.assertEqual(
            len({n.lower() for n in ALL_NAMES}), 148)
        tmp = tempfile.TemporaryDirectory(
            prefix="gharbase-task711-")
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1",
            port=0, auth_config=TEST_AUTH,
            heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self.app.stop)
        self.admin = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        s, h, p, _ = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": ADMIN, "password": PW,
             "setup_token": token}, cookie=False)
        self.assertIn(s, (200, 201), p)
        self.admin.adopt(h, p)
        s, _, p, _ = self.admin.req(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER, "password": PW,
             "role": "user", "admin_password": PW})
        self.assertIn(s, (200, 201), p)
        self.member = Client(self.app)
        s, h, p, _ = self.member.req(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER, "password": PW},
            cookie=False)
        self.assertEqual(s, 200, p)
        self.member.adopt(h, p)
        self.anon = Client(self.app)

    def test_all_names_refused_on_auth_me(self):
        # Controls: un-headered answers unchanged.
        s, _, p, _ = self.admin.req("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        self.assertEqual(
            p["data"]["user"]["role"], "admin", p)
        s, _, p, _ = self.anon.req(
            "GET", "/api/v1/auth/me", cookie=False)
        self.assertEqual(s, 401, p)
        s, _, p, _ = self.member.req(
            "GET", "/api/v1/auth/users")
        self.assertEqual(s, 403, p)
        # Every Audit37 + Audit36 name: admin-me is a
        # typed 400, never the old silent 200.
        for name in ALL_NAMES:
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                headers={name: MEMBER})
            self.assertEqual(s, 400, (name, p))
            self.assertEqual(
                p["error"]["code"], "bad_request",
                (name, p))
        # Header names are case-insensitive.
        for name in ("x-user", "X-USER", "remote-user",
                     "x-csrf", "cf-access-client-secret"):
            s, _, p, _ = self.admin.req(
                "GET", "/api/v1/auth/me",
                headers={name: MEMBER})
            self.assertEqual(s, 400, (name, p))

    def test_no_bypass_anon_and_member(self):
        # No name grants anything: anon-me and the
        # member hitting the admin user list are
        # refused 400 (never 200) under every name.
        for name in ALL_NAMES:
            s, _, p, _ = self.anon.req(
                "GET", "/api/v1/auth/me", cookie=False,
                headers={name: ADMIN})
            self.assertEqual(s, 400, (name, p))
            s, _, p, _ = self.member.req(
                "GET", "/api/v1/auth/users",
                headers={name: ADMIN})
            self.assertEqual(s, 400, (name, p))

    def test_refused_on_every_route_sample(self):
        # Hoisted block: shell, health and even an
        # unknown path refuse instead of answering
        # 200/404 ignoring the assertion.
        # /api/v1/health gets a short sample only: its
        # known-public rate bucket is charged before
        # the hoisted refusal and would 429 a long run
        # (refused either way, but pin the 400 shape).
        route_names = {
            "/health": ROUTE_SAMPLE,
            "/api/v1/health": (
                "X-User", "X-Auth-Token", "Api-Key",
                "Remote-User", "X-Jwt", "X-Csrf"),
            "/": ROUTE_SAMPLE,
            "/no-such-route": ROUTE_SAMPLE,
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
        # The dashboard CSRF spelling (X-CSRF-Token,
        # not the refused X-Csrf/X-Xsrf) still works
        # on a mutation, legit headers alongside
        # (If-None-Match dropped here: conditional
        # headers on mutations refuse by the older
        # fuzz45 rule, GET revalidation above passes).
        legit_mutation = {
            k: v for k, v in LEGIT_HEADERS.items()
            if k != "If-None-Match"}
        s, _, p, _ = self.admin.req(
            "POST", "/api/v1/tables",
            {"name": "notes", "columns": [
                {"name": "title", "type": "text"}]},
            headers=legit_mutation)
        self.assertIn(s, (200, 201), p)


if __name__ == "__main__":
    unittest.main()
