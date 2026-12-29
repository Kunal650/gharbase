"""Task 307 — Audit9 auth Lows L4-L8.

L4 MFA completion race vs credential eviction: challenge consumption
   and session mint are one BEGIN IMMEDIATE transaction, so a
   password change / MFA reset / deactivation either commits first
   (completion refuses) or blocks and then revokes the new session.
L5 MFA enrolment confirm refuses a future-window TOTP (like Audit7
   L5 login) without burning the code for its own period.
L6 Step-up (acting admin's password) for deactivate/activate of ANY
   user, webhook delete/rotate-secret/test, audit-log export.
L7 Audit actor identity/growth: login/setup failure actor is
   "anonymous" with a hashed label fingerprint in details (never the
   attacker-supplied email); API-key audit actor is the owner's
   email like every other route; login/MFA failure appends are
   under the denied-audit cap.
L8 api_keys.verify() checks the owner exists and is active when the
   DB holds the users table; generic failure, non-numeric/overlong
   owner ids fail closed.

Fake data, temp/memory DBs, loopback HTTP only.
Run: python3 -m unittest tests.test_audit9_auth_lows_task307 -v
"""
from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor as KeyActor, ApiKeyService, InvalidApiKey
from gharbase.app import GharBaseApp
from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           InvalidMfaCode)
from gharbase.totp import decode_secret_b32, totp_at

PW = "subah-ki-chai-307-line"
ADMIN_PW = "Kitaab!" + "Ghoda-" + "307x"
WRONG_PW = "wrong-password-307"
TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_auth(clock=None, db=":memory:"):
    clock = clock or FakeClock()
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     now_fn=clock)
    return AuthService(db, cfg), clock


def enrol_mfa(auth, clock, user_id, password=PW):
    start = auth.begin_mfa_enrolment(user_id, password)
    secret = decode_secret_b32(start["secret"])
    auth.confirm_mfa_enrolment(user_id, totp_at(secret, clock.t),
                               password=password)
    clock.advance(30)  # next counter for the login code
    return secret


class TestL5FutureTotpEnrolment(unittest.TestCase):
    def test_future_code_refused_not_burned(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", PW)
        start = auth.begin_mfa_enrolment(user["id"], PW)
        secret = decode_secret_b32(start["secret"])
        future_code = totp_at(secret, clock.t + 30)
        with self.assertRaises(InvalidMfaCode):
            auth.confirm_mfa_enrolment(user["id"], future_code,
                                       password=PW)
        # Still pending (one wrong attempt counted), not activated.
        status = auth.mfa_status(user["id"])
        self.assertTrue(status["pending"])
        self.assertFalse(status["enabled"])
        # The same code works in its own period.
        clock.advance(30)
        confirmed = auth.confirm_mfa_enrolment(user["id"], future_code,
                                               password=PW)
        self.assertTrue(confirmed["enabled"])
        self.assertTrue(auth.mfa_status(user["id"])["enabled"])


class TestL4MfaCompletionRace(unittest.TestCase):
    def _challenge(self, auth, clock, email="member@example.com"):
        user = auth.create_user(email, PW)
        secret = enrol_mfa(auth, clock, user["id"])
        result = auth.authenticate(email, PW, ip="198.51.100.7")
        self.assertTrue(result["mfa_required"])
        return user, secret, result["challenge_token"]

    def test_eviction_first_completion_refuses(self):
        # Deactivation, MFA reset and password change each kill the
        # challenge; completion afterwards mints nothing.
        for evict in ("deactivate", "reset", "password"):
            with self.subTest(evict=evict):
                auth, clock = make_auth()
                self.addCleanup(auth.close)
                admin = auth.create_user("admin@example.com", ADMIN_PW,
                                         role="admin")
                user, secret, challenge = self._challenge(auth, clock)
                if evict == "deactivate":
                    auth.set_user_active(user["id"], False)
                elif evict == "reset":
                    auth.admin_reset_mfa(
                        user["id"], admin_id=admin["id"],
                        admin_password=ADMIN_PW)
                else:
                    auth.change_password(user["id"], PW,
                                         "nayi-subah-ki-chai-307")
                with self.assertRaises(InvalidMfaCode):
                    auth.complete_mfa_login(
                        challenge, totp_at(secret, clock.t),
                        ip="198.51.100.7")

    def test_mint_atomic_with_challenge_consumption(self):
        # Two instances on one DB file. While completion is inside
        # its transaction (patched insert point), a deactivation on
        # the other instance must BLOCK on the write lock, then
        # revoke the just-minted session with all the others -- the
        # session never survives the eviction.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "gharbase.db")
            clock = FakeClock()
            auth_a, _ = make_auth(clock, db)
            auth_b, _ = make_auth(clock, db)
            self.addCleanup(auth_a.close)
            self.addCleanup(auth_b.close)
            user, secret, challenge = self._challenge(auth_a, clock)

            eviction_done = threading.Event()
            observed = {}

            def evict():
                auth_b.set_user_active(user["id"], False)
                eviction_done.set()

            orig_insert = auth_a._insert_session_locked

            def patched_insert(user_id, ip="", user_agent=""):
                thread = threading.Thread(target=evict, daemon=True)
                thread.start()
                observed["thread"] = thread
                # Give the eviction every chance to land mid-mint.
                observed["landed_mid_mint"] = eviction_done.wait(0.4)
                return orig_insert(user_id, ip=ip, user_agent=user_agent)

            auth_a._insert_session_locked = patched_insert
            result = auth_a.complete_mfa_login(
                challenge, totp_at(secret, clock.t), ip="198.51.100.7")
            token = result["session_token"]
            # Eviction could not commit while the mint txn was open.
            self.assertFalse(observed["landed_mid_mint"])
            observed["thread"].join(timeout=10)
            self.assertTrue(eviction_done.is_set())
            # ...and once it landed, the minted session died with it.
            self.assertIsNone(auth_a.validate_session(token))
            self.assertFalse(auth_a.get_user(user["id"])["is_active"])


    def test_password_change_rotation_still_mints_atomically(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", PW)
        kept = auth.create_session(user["id"])
        other = auth.create_session(user["id"])
        clock.advance(1)
        token = auth.change_password(
            user["id"], PW, "nayi-subah-ki-chai-307",
            keep_session_token=kept)
        self.assertIsNotNone(token)
        self.assertIsNotNone(auth.validate_session(token))
        self.assertIsNone(auth.validate_session(kept))
        self.assertIsNone(auth.validate_session(other))


class TestL8ApiKeyOwnerCheck(unittest.TestCase):
    def test_verify_checks_owner_exists_and_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "gharbase.db")
            auth, _clock = make_auth(db=db)
            self.addCleanup(auth.close)
            admin = auth.create_user("admin@example.com", ADMIN_PW,
                                     role="admin")
            member = auth.create_user("member@example.com", PW)
            keys = ApiKeyService(db)
            self.addCleanup(keys.close)
            created = keys.create_key(
                KeyActor(user_id=str(member["id"]), is_admin=False),
                "member-key", ["read"])
            self.assertEqual(keys.verify(created.raw_key).owner_id,
                             str(member["id"]))
            # Deactivated owner: generic refusal, no rate budget spent
            # is asserted via last_used_at staying put.
            before = keys.verify(created.raw_key).last_used_at
            auth.set_user_active(member["id"], False)
            with self.assertRaises(InvalidApiKey):
                keys.verify(created.raw_key)
            auth.set_user_active(member["id"], True)
            # Audit20 auth M2 superseded the old revive shape:
            # deactivation revoked the key in its transaction, so
            # reactivation does not revive it. A fresh key verifies.
            with self.assertRaises(InvalidApiKey):
                keys.verify(created.raw_key)
            created = keys.create_key(
                KeyActor(user_id=str(member["id"]), is_admin=False),
                "member-key-2", ["read"])
            self.assertEqual(keys.verify(created.raw_key).owner_id,
                             str(member["id"]))
            self.assertGreaterEqual(
                keys.verify(created.raw_key).last_used_at, before)
            # Deleted owner row: generic refusal.
            conn = sqlite3.connect(db)
            conn.execute("DELETE FROM users WHERE id = ?",
                         (member["id"],))
            conn.commit()
            with self.assertRaises(InvalidApiKey):
                keys.verify(created.raw_key)
            # Tampered non-numeric / overlong owner ids fail closed
            # generically (no int() overflow, no exception leak).
            for bad_owner in ("demo-admin", "9" * 40, " 1", "", "0"):
                conn.execute("UPDATE api_keys SET owner_id = ?",
                             (bad_owner,))
                conn.commit()
                with self.assertRaises(InvalidApiKey, msg=bad_owner):
                    keys.verify(created.raw_key)
            conn.close()
            # Admin's own key still verifies (owner exists + active).
            admin_key = keys.create_key(
                KeyActor(user_id=str(admin["id"]), is_admin=True),
                "admin-key", ["read"])
            self.assertEqual(keys.verify(admin_key.raw_key).owner_id,
                             str(admin["id"]))

    def test_standalone_no_users_table_keeps_label_owners(self):
        keys = ApiKeyService(":memory:")
        self.addCleanup(keys.close)
        created = keys.create_key(
            KeyActor(user_id="demo-admin", is_admin=True),
            "standalone", ["read"])
        self.assertEqual(keys.verify(created.raw_key).owner_id,
                         "demo-admin")


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs, data = dict(headers or {}), None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, hdrs_out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpCase(unittest.TestCase):
    def make_app(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app):
        client = Client(app)
        token = app.auth.issue_first_admin_setup_token()
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        client.adopt(headers, parsed)
        return client

    def make_member(self, admin, email="member@example.com"):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": email, "password": PW, "role": "user",
             "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["user"]

    def audit_events(self, app, action, result=None):
        events = app.audit.query(caller_role="admin", action=action,
                                 limit=500)["events"]
        if result is not None:
            events = [e for e in events if e["result"] == result]
        return events


class TestL6StepUp(HttpCase):
    def test_member_deactivate_activate_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member = self.make_member(admin)
        url = f"/api/v1/auth/users/{member['id']}"
        for body in ({}, {"admin_password": WRONG_PW}):
            status, _, parsed, _ = admin.request(
                "POST", url + "/deactivate", body)
            self.assertEqual(status, 401, parsed)
            self.assertEqual(parsed["error"]["code"], "step_up_failed")
        self.assertTrue(app.auth.get_user(member["id"])["is_active"])
        status, _, parsed, _ = admin.request(
            "POST", url + "/deactivate", {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertFalse(app.auth.get_user(member["id"])["is_active"])
        # Reactivate: same step-up.
        status, _, parsed, _ = admin.request(
            "POST", url + "/activate", {})
        self.assertEqual(status, 401, parsed)
        self.assertFalse(app.auth.get_user(member["id"])["is_active"])
        status, _, parsed, _ = admin.request(
            "POST", url + "/activate", {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(app.auth.get_user(member["id"])["is_active"])
        # Self-deactivate is refused outright (400), no act performed.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users/1/deactivate", {})
        self.assertEqual(status, 400, parsed)

    def test_webhook_delete_rotate_test_need_stepup(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "hook", "url": "https://example.com/hook",
             "events": ["row.created"], "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        wid = parsed["data"]["webhook"]["id"]
        base = f"/api/v1/webhooks/{wid}"
        # Closing the tap (disable) stays session-only.
        status, _, parsed, _ = admin.request(
            "PATCH", base, {"enabled": False})
        self.assertEqual(status, 200, parsed)
        # Test / rotate / delete: no password and wrong password refuse.
        for method, path in (("POST", base + "/test"),
                             ("POST", base + "/rotate-secret"),
                             ("DELETE", base)):
            for body in ({}, {"admin_password": WRONG_PW}):
                status, _, parsed, _ = admin.request(method, path, body)
                self.assertEqual(status, 401, (method, path, parsed))
        self.assertEqual(len(app.webhooks.list_endpoints()), 1)
        # Re-enable (step-up, Audit8) so the test ping can deliver.
        status, _, parsed, _ = admin.request(
            "PATCH", base,
            {"enabled": True, "admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        # With the password each works (body form).
        status, _, parsed, _ = admin.request(
            "POST", base + "/test", {"admin_password": ADMIN_PW})
        self.assertEqual(status, 202, parsed)
        status, _, parsed, _ = admin.request(
            "POST", base + "/rotate-secret",
            {"admin_password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertTrue(parsed["data"]["signing_secret"])
        # Header form also works for DELETE (no-body callers).
        status, _, parsed, _ = admin.request(
            "DELETE", base, headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(app.webhooks.list_endpoints(), [])

    def test_audit_export_needs_stepup_header(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        status, _, parsed, _ = admin.request("GET", "/api/v1/audit/export")
        self.assertEqual(status, 401, parsed)
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": WRONG_PW})
        self.assertEqual(status, 401, parsed)
        status, headers, _, payload = admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["content-disposition"])
        self.assertNotIn(ADMIN_PW.encode(), payload)
        # Query stays session-only.
        status, _, parsed, _ = admin.request("GET", "/api/v1/audit")
        self.assertEqual(status, 200, parsed)

    def test_dashboard_prompts_for_new_stepup_acts(self):
        js = (Path(__file__).parent.parent / "gharbase" / "dashboard"
              / "app.js").read_text()
        # Deactivate/activate prompt for every target (no admin-only
        # gate), webhook test/rotate/delete prompt too.
        self.assertNotIn("Audit7 M1 step-up for admin targets", js)
        self.assertGreaterEqual(js.count("Audit9 L6"), 5)
        self.assertIn('api("DELETE", base,', js)
        self.assertIn('"/rotate-secret",', js)
        self.assertIn('"/test",', js)


class TestL7AuditActorAndGrowth(HttpCase):
    def test_login_failure_actor_anonymous_with_fingerprint(self):
        app = self.make_app()
        self.setup_admin(app)
        anon = Client(app)
        status, _, _, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "victim@example.com", "password": WRONG_PW})
        self.assertEqual(status, 401)
        failures = self.audit_events(app, "auth.login", "failure")
        self.assertEqual(len(failures), 1)
        event = failures[0]
        self.assertEqual(event["actor"], "anonymous")
        self.assertNotIn("victim@example.com", json.dumps(event))
        fp = event["details"].get("account_fp", "")
        self.assertEqual(len(fp), 16)
        int(fp, 16)  # hex fingerprint, not the address

    def test_login_and_mfa_failure_appends_capped(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        anon = Client(app)
        for _ in range(8):
            status, _, _, _ = anon.request(
                "POST", "/api/v1/auth/login",
                {"email": "admin@example.com", "password": WRONG_PW})
            self.assertIn(status, (401, 429))
        failures = self.audit_events(app, "auth.login", "failure")
        self.assertGreaterEqual(len(failures), 1)
        self.assertLessEqual(len(failures), 5)  # denied-audit cap
        # MFA failures: enrol for admin, then guess wrong codes.
        clock_t = time.time()
        start = app.auth.begin_mfa_enrolment(1, ADMIN_PW)
        secret = decode_secret_b32(start["secret"])
        app.auth.confirm_mfa_enrolment(
            1, totp_at(secret, clock_t), password=ADMIN_PW)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": ADMIN_PW})
        self.assertEqual(status, 200, parsed)
        challenge = parsed["data"]["challenge_token"]
        for _ in range(8):
            status, _, _, _ = anon.request(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": challenge, "code": "000000"})
            self.assertIn(status, (401, 429))
        mfa_failures = self.audit_events(app, "auth.mfa", "failure")
        self.assertGreaterEqual(len(mfa_failures), 1)
        self.assertLessEqual(len(mfa_failures), 5)
        self.assertTrue(all(e["actor"] == "anonymous"
                            for e in mfa_failures))

    def test_api_key_audit_actor_is_email(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "audit-key", "scopes": ["read"]})
        self.assertEqual(status, 201, parsed)
        key_id = parsed["data"]["api_key"]["id"]
        status, _, parsed, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}", {})
        self.assertEqual(status, 200, parsed)
        for action in ("api_key.create", "api_key.revoke"):
            events = self.audit_events(app, action, "success")
            self.assertTrue(events, action)
            self.assertTrue(
                all(e["actor"] == "admin@example.com" for e in events),
                (action, [e["actor"] for e in events]))


if __name__ == "__main__":
    unittest.main()
