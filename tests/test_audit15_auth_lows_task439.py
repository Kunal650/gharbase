"""Task 439: Audit15 auth Low L1 -- huge user-id 500.

POST /api/v1/auth/users/<30-digit>/deactivate|activate|reset-mfa
parsed the id with int() and bound it in auth.get_user, where a
value past SQLite's signed-64-bit INTEGER raised OverflowError
(HTTP 500) instead of the unknown-user 404. The guard now lives in
auth (_valid_user_id: a real AUTOINCREMENT id shape), so every
user-id entry point behaves like an unknown user; the same shape
on the API-key mint owner_id is refused in app.py before
create_key's owner-exists bind. No check weakened: admin + CSRF +
step-up ordering is unchanged, and a merely-unknown in-range id
still 404s exactly as before.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit15_auth_lows_task439 -v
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

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, InvalidCredentials, StepUpFailed)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "subah-ki-chai-439-line-x9"
MEMBER_PW = "meri-kitab-439-dost-y7"
HUGE = "9" * 30                      # the Audit15 probe shape
MAX_ID = 2 ** 63 - 1                 # largest bindable user id


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "PATCH", "DELETE", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, headers, \
            json.loads(payload) if payload else None

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HugeUserIdCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app = GharBaseApp(Path(tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(lambda: (self.app.stop(), self.app.close()))
        self.admin = Client(self.app)
        status, headers, parsed = self.admin.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": self.app.issue_setup_token_if_needed()})
        self.assertEqual(status, 201, parsed)
        self.admin.adopt(headers, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": MEMBER_PW,
             "role": "user", "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        self.member = parsed["data"]["user"]

    def member_client(self):
        client = Client(self.app)
        status, headers, parsed = client.request(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com", "password": MEMBER_PW})
        self.assertEqual(status, 200, parsed)
        client.adopt(headers, parsed)
        return client

    # -- the reported routes -------------------------------------------
    def test_huge_id_admin_acts_are_404_not_500(self):
        for target in (HUGE, str(MAX_ID + 1), "-" + HUGE, "9" * 100,
                       str(MAX_ID), "not-a-user"):
            for act in ("deactivate", "activate", "reset-mfa"):
                status, _, parsed = self.admin.request(
                    "POST", f"/api/v1/auth/users/{target}/{act}",
                    # Merge v91: fuzz41 refuses unknown keys, so
                    # supply only the field each act reads
                    # (deactivate/activate admin_password,
                    # reset-mfa password).
                    ({"password": ADMIN_PW} if act == "reset-mfa"
                     else {"admin_password": ADMIN_PW}))
                self.assertEqual(status, 404, (target, act, parsed))
                self.assertEqual(parsed["error"]["code"], "not_found")
        # Nothing was acted on; the admin session is untouched.
        self.assertTrue(
            self.app.auth.get_user(self.member["id"])["is_active"])
        status, _, parsed = self.admin.request(
            "GET", "/api/v1/auth/users")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(len(parsed["data"]["users"]), 2)

    def test_authz_still_first_for_huge_id(self):
        anon = Client(self.app)
        status, _, _ = anon.request(
            "POST", f"/api/v1/auth/users/{HUGE}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 401)
        member = self.member_client()
        status, _, _ = member.request(
            "POST", f"/api/v1/auth/users/{HUGE}/deactivate",
            {"admin_password": MEMBER_PW})
        self.assertEqual(status, 403)

    def test_real_id_acts_leading_zeros_refused(self):
        # Merge v91: Audit26 auth L6 (Task 579) refuses
        # non-canonical id aliases (zero-padded included)
        # with typed 404; the plain real id still acts.
        padded = f"{self.member['id']:030d}"
        status, _, parsed = self.admin.request(
            "POST", f"/api/v1/auth/users/{padded}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 404, parsed)
        self.assertTrue(
            self.app.auth.get_user(self.member["id"])["is_active"])
        status, _, parsed = self.admin.request(
            "POST",
            f"/api/v1/auth/users/{self.member['id']}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertFalse(
            self.app.auth.get_user(self.member["id"])["is_active"])
        status, _, parsed = self.admin.request(
            "POST",
            f"/api/v1/auth/users/{self.member['id']}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(
            self.app.auth.get_user(self.member["id"])["is_active"])
        status, _, parsed = self.admin.request(
            "POST",
            f"/api/v1/auth/users/{self.member['id']}/reset-mfa",
            {"password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertFalse(parsed["data"]["had_mfa"])

    # -- auth-layer entry points, same shape ----------------------------
    def test_auth_user_id_entry_points_fail_closed(self):
        auth = self.app.auth
        admin_id = auth.list_users()[0]["id"]
        for bad in (10 ** 30, MAX_ID + 1, -10 ** 30, 0, -1,
                    True, "1", 1.0, None):
            self.assertIsNone(auth.get_user(bad), bad)
            self.assertIsNone(auth.set_user_active(bad, False), bad)
            self.assertEqual(auth.revoke_all_sessions(bad), 0, bad)
            self.assertEqual(
                auth.mfa_status(bad),
                {"enabled": False, "pending": False,
                 "pending_expires_at": None, "confirmed_at": None,
                 "recovery_codes_remaining": 0}, bad)
            with self.assertRaises(StepUpFailed, msg=repr(bad)):
                auth.verify_user_password(bad, ADMIN_PW)
            with self.assertRaises(InvalidCredentials, msg=repr(bad)):
                auth.create_session(bad)
        # Real ids are unaffected by the guard.
        self.assertEqual(auth.get_user(admin_id)["email"],
                         "admin@example.com")
        self.assertTrue(auth.get_user(self.member["id"])["is_active"])
        self.assertIsNone(auth.get_user(MAX_ID))  # unknown, in range

    def test_admin_reset_mfa_huge_target_stepup_first(self):
        auth = self.app.auth
        admin_id = auth.list_users()[0]["id"]
        # Correct admin proof + absurd target: nothing to reset.
        self.assertFalse(auth.admin_reset_mfa(
            10 ** 30, admin_id=admin_id, admin_password=ADMIN_PW))
        # Wrong proof still refuses as step-up, target shape or not:
        # the guard must not become a proof bypass / oracle.
        with self.assertRaises(StepUpFailed):
            auth.admin_reset_mfa(
                10 ** 30, admin_id=admin_id,
                admin_password="wrong-pas" + "sword-439")
        # Absurd acting-admin id is likewise a step-up refusal.
        with self.assertRaises(StepUpFailed):
            auth.admin_reset_mfa(
                self.member["id"], admin_id=10 ** 30,
                admin_password=ADMIN_PW)

    # -- same shape: API-key mint owner_id ------------------------------
    def test_api_key_mint_huge_owner_is_400_not_500(self):
        for owner in (HUGE, 10 ** 30, str(MAX_ID + 1),
                      "0" * 20 + HUGE):
            status, _, parsed = self.admin.request(
                "POST", "/api/v1/api-keys",
                {"name": "huge-owner", "scopes": ["read:*"],
                 "ttl_seconds": 86400, "owner_id": owner,
                 "admin_password": ADMIN_PW})
            self.assertEqual(status, 400, (owner, parsed))
            self.assertEqual(parsed["error"]["code"], "validation")
        status, _, parsed = self.admin.request("GET", "/api/v1/api-keys")
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys"], [])
        # A real cross-owner mint (zero-padded) still works.
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "member-key", "scopes": ["read:*"],
             "ttl_seconds": 86400,
             "owner_id": f"{self.member['id']:030d}",
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        self.assertEqual(parsed["data"]["api_key"]["owner_id"],
                         str(self.member["id"]))

    def test_api_key_mint_huge_owner_member_still_403(self):
        # Member cross-owner refusal shape is unchanged (403 inside
        # create_key), not re-labelled by the admin-only bound.
        member = self.member_client()
        status, _, parsed = member.request(
            "POST", "/api/v1/api-keys",
            {"name": "not-mine", "scopes": ["read:*"],
             "ttl_seconds": 86400, "owner_id": HUGE})
        self.assertEqual(status, 403, parsed)


if __name__ == "__main__":
    unittest.main()
