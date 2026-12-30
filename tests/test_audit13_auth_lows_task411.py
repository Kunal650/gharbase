"""Task 411: Audit13 AUTH Lows L1-L4 regressions.

L1 pre-proof rate buckets burned to block incident-response acts
   (deactivate/backup/MFA) -- charge after proof / separate buckets,
   wrong proofs still limited.
L2 admin_password persisted in job payloads for non-backup kinds.
L3 unauthenticated cross-origin auth refusals unrated/unaudited.
L4 API-key name lone surrogate 500 / control chars stored.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit13_auth_lows_task411 -v
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, ValidationError)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.jobs import JobError  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "subah-ki-chai-411-line-x9"
MEMBER_PW = "meri-kitab-411-dost-y7"
WRONG_PW = "galat-password-411-z3"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None,
                use_cookie=True, raw_body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), None
        if raw_body is not None:
            data = raw_body
            hdrs.setdefault("Content-Type", "application/json")
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        if use_cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {}
        for k, v in resp.getheaders():
            out.setdefault(k.lower(), []).append(v)
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-411-")
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        client = Client(app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"setup_token": app.issue_setup_token_if_needed(),
             "email": "admin@example.com", "password": ADMIN_PW},
            use_cookie=False)
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return app, client

    def make_member(self, admin):
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": MEMBER_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["user"]["id"]

    def burn_credential_change(self, admin):
        """9 wrong step-ups on user-create (probe shape). With the
        member-create charge the 10/hour bucket is full; 9 failures
        stay under auth's step-up lockout threshold (10)."""
        for i in range(9):
            status, _h, parsed, _ = admin.request(
                "POST", "/api/v1/auth/users",
                {"email": f"junk{i}@example.com", "password": MEMBER_PW,
                 "admin_password": WRONG_PW})
            self.assertEqual(status, 401, (i, parsed))


class TestL1CredentialBucket(AppCase):
    def test_burned_bucket_does_not_block_deactivate(self):
        _app, admin = self.make_app()
        member_id = self.make_member(admin)
        self.burn_credential_change(admin)
        # Correct proof: deactivate (incident response) succeeds
        # even though credential_change is full.
        status, _h, parsed, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertFalse(parsed["data"]["user"]["is_active"])
        # Wrong proofs were still limited: the bucket really is
        # full, so a correct-proof user-create (churn-limited,
        # hard charge after proof) is 429.
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "late@example.com", "password": MEMBER_PW,
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 429, parsed)

    def test_burned_bucket_does_not_block_mfa_enrol(self):
        _app, admin = self.make_app()
        self.make_member(admin)
        self.burn_credential_change(admin)
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/auth/mfa/enrol",
            {"password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)

    def test_wrong_mfa_proofs_still_401_not_unlimited(self):
        _app, admin = self.make_app()
        for i in range(3):
            status, _h, parsed, _ = admin.request(
                "POST", "/api/v1/auth/mfa/enrol",
                {"password": WRONG_PW})
            self.assertEqual(status, 401, (i, parsed))


class TestL1BackupBucket(AppCase):
    def test_wrong_downloads_do_not_block_backup_create(self):
        _app, admin = self.make_app()
        status, _h, parsed, _ = admin.request("POST", "/api/v1/backup",
                                              {})
        self.assertEqual(status, 201, parsed)
        name = parsed["data"]["backup"]["filename"]
        # 9 wrong-password downloads: correct download still works.
        for i in range(9):
            status, _h, _p, _r = admin.request(
                "GET", f"/api/v1/backup/{name}/download",
                headers={"X-Admin-Password": WRONG_PW})
            self.assertEqual(status, 401, i)
        status, _h, _p, raw = admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(status, 200)
        self.assertTrue(raw)
        # 10 more wrong downloads (probe shape: this burned
        # backup_manage and blocked create). Create still works:
        # failures spend backup_proof, never backup_manage.
        for i in range(10):
            status, _h, _p, _r = admin.request(
                "GET", f"/api/v1/backup/{name}/download",
                headers={"X-Admin-Password": WRONG_PW})
            self.assertEqual(status, 401, i)
        status, _h, parsed, _ = admin.request("POST", "/api/v1/backup",
                                              {})
        self.assertEqual(status, 201, parsed)


class TestL2JobPayloadPassword(AppCase):
    def test_admin_password_not_persisted_any_kind(self):
        _app, admin = self.make_app()
        for kind in ("sessions.cleanup", "rate_limit.prune",
                     "backup.create"):
            status, _h, parsed, _ = admin.request(
                "POST", f"/api/v1/jobs/{kind}",
                {"admin_password": ADMIN_PW})  # fuzz40: unknown keys refused
            self.assertEqual(status, 202, (kind, parsed))
            job_id = parsed["data"]["job_id"]
            status, _h, parsed, raw = admin.request(
                "GET", f"/api/v1/jobs/{job_id}")
            self.assertEqual(status, 200, parsed)
            payload = parsed["data"]["job"]["payload"]
            self.assertNotIn("admin_password", payload, kind)
            self.assertNotIn(ADMIN_PW.encode(), raw, kind)

    def test_nested_admin_password_refused(self):
        app, admin = self.make_app()
        status, _h, parsed, _ = admin.request(
            "POST", "/api/v1/jobs/sessions.cleanup",
            {"admin_password": ADMIN_PW,
             "nested": {"admin_password": ADMIN_PW}})
        self.assertEqual(status, 400, parsed)
        # Library layer refuses any caller, any depth.
        with self.assertRaises(JobError):
            app.jobs.enqueue("sessions.cleanup",
                             {"a": [{"admin_password": "x"}]})


class TestL3CrossOriginAuth(AppCase):
    def test_cross_origin_login_rated_and_audited_capped(self):
        app, _admin = self.make_app()
        anon = Client(app)
        before = app.audit.count()
        codes = []
        for _ in range(70):
            status, _h, _p, _r = anon.request(
                "POST", "/api/v1/auth/login",
                {"email": "admin@example.com", "password": WRONG_PW},
                headers={"Origin": "https://evil.example.com"},
                use_cookie=False)
            codes.append(status)
        # Rated: 403s first, then 429 past the auth_failure cap.
        self.assertEqual(codes[0], 403)
        self.assertIn(429, codes)
        self.assertLess(codes.count(403), 70)
        # Audited, but capped (denied-audit cap 5/10min per action):
        # some rows, nowhere near one per request.
        delta = app.audit.count() - before
        self.assertGreaterEqual(delta, 1)
        self.assertLessEqual(delta, 5)

    def test_same_origin_login_unaffected(self):
        app, _admin = self.make_app()
        anon = Client(app)
        status, _h, parsed, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": WRONG_PW},
            use_cookie=False)
        self.assertEqual(status, 401, parsed)


class TestL4ApiKeyName(AppCase):
    def test_control_and_surrogate_names_typed_refusal_library(self):
        tmp = tempfile.TemporaryDirectory(prefix="gharbase-411-keys-")
        self.addCleanup(tmp.cleanup)
        svc = ApiKeyService(str(Path(tmp.name) / "keys.db"))
        self.addCleanup(svc.close)
        actor = KeyActor(user_id="1", is_admin=True)
        for bad in ("bad\x00name", "bad\x1b[31mname", "bad\x7fname",
                    "bad\x85name", "bad\ud800name"):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                svc.create_key(actor, bad, ["read:grahak"])
        # Normal Hindi/space name still fine.
        created = svc.create_key(actor, "मेरी key 1", ["read:grahak"])
        self.assertEqual(created.info.name, "मेरी key 1")

    def test_control_and_surrogate_names_400_not_500_http(self):
        _app, admin = self.make_app()
        for bad in ("bad\x01name", "bad\ud800name"):
            raw = json.dumps(
                {"name": bad, "scopes": ["read:grahak"]}).encode()
            status, _h, parsed, _r = admin.request(
                "POST", "/api/v1/api-keys", raw_body=raw)
            self.assertEqual(status, 400, (repr(bad), parsed))


if __name__ == "__main__":
    unittest.main()
