"""Task 487 — Audit19 auth Lows L1-L4 regressions.

L1 last-admin guard was check-then-act across instances (zero
   active admins reachable); the guard now lives inside
   set_user_active's BEGIN IMMEDIATE.
L2 API-key aggregate rate ceiling multiplied by scope class
   (read+write+admin at 2/min each delivered 6/min); an
   owner-total window now caps all classes together.
L3 password-guessing budget split between login and step-up
   (10 + 10 guesses); both surfaces now share one budget --
   step-up failures spend the row login admission judges and
   record on account/IP+account, step-up admission judges
   account/IP+account, while login failures never spend the
   shared row (an unauthenticated burn must not lock the
   owner's step-up, Audit2 M3).
L4 login throttle survived the compromise-response password
   change; account-scoped rows are cleared in the change
   transaction, the pure-IP row stays.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit19_auth_lows_task487 -v
"""
from __future__ import annotations

import http.client
import sqlite3
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor, ApiKeyService, RateLimited as KeyRateLimited, ScopeDenied)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidCredentials, LastAdminError,
    RateLimited, StepUpFailed)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "subah-ki-chai-487-line-x9"
MEMBER_PW = "meri-kitab-487-dost-y7"
NEW_PW = "nayi-subah-487-chai-z8"
WRONG_PW = "galat-password-487-z3"
IP = "203.0.113.9"
OTHER_IP = "198.51.100.7"


def make_auth(db=":memory:"):
    auth = AuthService(db, TEST_AUTH)
    return auth


class TestL1LastAdmin(unittest.TestCase):
    def test_sole_admin_deactivate_refused_library(self):
        auth = make_auth()
        self.addCleanup(auth.close)
        admin = auth.create_user("admin@example.com", ADMIN_PW,
                                 role="admin")
        with self.assertRaises(LastAdminError):
            auth.set_user_active(admin["id"], False)
        self.assertTrue(auth.get_user(admin["id"])["is_active"])
        self.assertEqual(auth.count_active_admins(), 1)

    def test_member_deactivate_with_sole_admin_still_works(self):
        auth = make_auth()
        self.addCleanup(auth.close)
        auth.create_user("admin@example.com", ADMIN_PW, role="admin")
        member = auth.create_user("member@example.com", MEMBER_PW)
        updated = auth.set_user_active(member["id"], False)
        self.assertFalse(updated["is_active"])
        self.assertEqual(auth.count_active_admins(), 1)

    def test_cross_instance_stale_count_refused(self):
        # Probe shape, library level: A judges count=2, the other
        # instance deactivates A (count 1), A's stale deactivation
        # of B must refuse inside its own transaction.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "gharbase.db")
            auth_a, auth_b = make_auth(db), make_auth(db)
            self.addCleanup(auth_a.close)
            self.addCleanup(auth_b.close)
            admin_a = auth_a.create_user(
                "a@example.com", ADMIN_PW, role="admin")
            admin_b = auth_a.create_user(
                "b@example.com", ADMIN_PW, role="admin")
            self.assertEqual(auth_a.count_active_admins(), 2)
            auth_b.set_user_active(admin_a["id"], False)
            with self.assertRaises(LastAdminError):
                auth_a.set_user_active(admin_b["id"], False)
            self.assertEqual(auth_a.count_active_admins(), 1)
            self.assertTrue(auth_a.get_user(admin_b["id"])["is_active"])

    def test_already_inactive_admin_deactivate_is_noop(self):
        auth = make_auth()
        self.addCleanup(auth.close)
        admin_a = auth.create_user("a@example.com", ADMIN_PW,
                                   role="admin")
        admin_b = auth.create_user("b@example.com", ADMIN_PW,
                                   role="admin")
        auth.set_user_active(admin_b["id"], False)
        updated = auth.set_user_active(admin_b["id"], False)
        self.assertFalse(updated["is_active"])
        self.assertTrue(auth.get_user(admin_a["id"])["is_active"])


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
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class TestL1HttpRace(unittest.TestCase):
    def test_stale_http_deactivate_refused_not_zero_admins(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        admin = Client(app)
        status, headers, parsed = admin.request("POST", "/api/v1/setup", {
            "email": "admin@example.com", "password": ADMIN_PW,
            "setup_token": app.issue_setup_token_if_needed()})
        self.assertEqual(status, 201, parsed)
        admin.adopt(headers, parsed)
        status, _h, parsed = admin.request("POST", "/api/v1/auth/users", {
            "email": "admin2@example.com", "password": ADMIN_PW,
            "role": "admin", "admin_password": ADMIN_PW})
        self.assertEqual(status, 201, parsed)
        admin_b_id = parsed["data"]["user"]["id"]

        # Merge v68: the binding judge is inside set_user_active's
        # BEGIN IMMEDIATE (Task 487 L1) with the named actor
        # rechecked first (Task 483 M1), so pause at that entry
        # instead of the removed friendly count pre-check. The
        # other instance deactivating the actor means the stale
        # act is refused as evicted (401) before the last-admin
        # judge; either refusal keeps one active admin.
        entered, release = threading.Event(), threading.Event()
        orig = app.auth.set_user_active
        state = {"done": False}

        def pause_before_act(*args, **kwargs):
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(15)
            return orig(*args, **kwargs)

        app.auth.set_user_active = pause_before_act
        box = {}

        def act():
            box["result"] = admin.request(
                "POST", f"/api/v1/auth/users/{admin_b_id}/deactivate",
                {"admin_password": ADMIN_PW})

        thread = threading.Thread(target=act, daemon=True)
        thread.start()
        self.assertTrue(entered.wait(10), "act never reached")
        other = AuthService(str(app.db_path), TEST_AUTH)
        try:
            other.set_user_active(1, False)
        finally:
            other.close()
        release.set()
        thread.join(20)
        app.auth.set_user_active = orig
        self.assertFalse(thread.is_alive())
        status, _h, parsed = box["result"]
        self.assertEqual(status, 401, parsed)
        self.assertEqual(app.auth.count_active_admins(), 1)
        self.assertTrue(app.auth.get_user(admin_b_id)["is_active"])


class TestL2AggregateTotal(unittest.TestCase):
    def make_svc(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        return svc

    def test_probe_shape_three_classes_share_total(self):
        svc = self.make_svc()
        actor = Actor(user_id="7", is_admin=True)
        keys = {}
        for name, scope in (("reader", "read:*"), ("writer", "write:*"),
                            ("adminer", "admin:*")):
            keys[name] = svc.create_key(
                actor, name, [scope], ttl_seconds=3600,
                rate_limit_per_minute=2).raw_key
        ok = 0
        for action, raw in (("read", keys["reader"]),
                            ("write", keys["writer"]),
                            ("admin", keys["adminer"])):
            for _ in range(2):
                try:
                    svc.verify(raw, action=action)
                    ok += 1
                except KeyRateLimited:
                    pass
        # Was 6 (2 per class); the owner total is 2.
        self.assertEqual(ok, 2)

    def test_total_is_highest_live_rate_not_sum(self):
        svc = self.make_svc()
        member = Actor(user_id="2")
        writer = svc.create_key(member, "w", ["write"],
                                rate_limit_per_minute=2)
        reader = svc.create_key(member, "r", ["read"],
                                rate_limit_per_minute=10)
        for _ in range(2):
            svc.verify(writer.raw_key, action="write", table="items")
        ok = limited = 0
        for _ in range(12):
            try:
                svc.verify(reader.raw_key, action="read", table="items")
                ok += 1
            except KeyRateLimited:
                limited += 1
        # Total ceiling 10: 2 writes + 8 reads.
        self.assertEqual((ok, limited), (8, 4))

    def test_denied_probes_do_not_burn_total(self):
        svc = self.make_svc()
        member = Actor(user_id="2")
        denied = svc.create_key(member, "d", ["read:orders"],
                                rate_limit_per_minute=2)
        reader = svc.create_key(member, "r", ["read"],
                                rate_limit_per_minute=2)
        for _ in range(2):
            with self.assertRaises(ScopeDenied):
                svc.verify(denied.raw_key, action="write",
                           table="items")
        # Legitimate total throughput is untouched by the probes.
        svc.verify(reader.raw_key, action="read", table="items")
        svc.verify(reader.raw_key, action="read", table="items")
        with self.assertRaises(KeyRateLimited):
            svc.verify(reader.raw_key, action="read", table="items")

    def test_total_window_is_per_environment(self):
        svc = self.make_svc()
        actor = Actor(user_id="7", is_admin=True)
        live = svc.create_key(actor, "live", ["read"],
                              rate_limit_per_minute=2)
        test = svc.create_key(actor, "test", ["write"], env="test",
                              rate_limit_per_minute=2)
        for _ in range(2):
            svc.verify(live.raw_key, action="read")
        # Test-environment throughput has its own total window.
        for _ in range(2):
            svc.verify(test.raw_key, action="write",
                       allow_test_keys=True)
        with self.assertRaises(KeyRateLimited):
            svc.verify(test.raw_key, action="write",
                       allow_test_keys=True)


class TestL3SharedBudget(unittest.TestCase):
    def make_user(self):
        auth = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("victim@example.com", ADMIN_PW,
                                role="admin")
        return auth, user

    def wrong_stepups(self, auth, uid, n, ip=""):
        guesses = 0
        for _ in range(n):
            try:
                auth.verify_user_password(uid, WRONG_PW, ip=ip)
            except StepUpFailed:
                guesses += 1
            except RateLimited:
                break
        return guesses

    def wrong_logins(self, auth, n, ip=IP):
        guesses = 0
        for _ in range(n):
            try:
                auth.authenticate("victim@example.com", WRONG_PW, ip=ip)
            except InvalidCredentials:
                guesses += 1
            except RateLimited:
                break
        return guesses

    def test_probe_shape_stepup_then_login(self):
        auth, user = self.make_user()
        self.assertEqual(self.wrong_stepups(auth, user["id"], 15), 10)
        # No further login guesses: the shared budget is spent.
        self.assertEqual(self.wrong_logins(auth, 15), 0)
        with self.assertRaises(RateLimited):
            auth.authenticate("victim@example.com", ADMIN_PW, ip=IP)

    def test_login_then_stepup_same_ip(self):
        auth, user = self.make_user()
        self.assertEqual(self.wrong_logins(auth, 15), 10)
        self.assertEqual(
            self.wrong_stepups(auth, user["id"], 15, ip=IP), 0)
        with self.assertRaises(RateLimited):
            auth.verify_user_password(user["id"], ADMIN_PW, ip=IP)

    def test_mixed_surfaces_share_one_budget(self):
        auth, user = self.make_user()
        self.assertEqual(
            self.wrong_stepups(auth, user["id"], 5, ip=IP), 5)
        self.assertEqual(self.wrong_logins(auth, 15), 5)
        self.assertEqual(
            self.wrong_stepups(auth, user["id"], 15, ip=IP), 0)

    def test_login_burn_does_not_lock_owner_stepup_elsewhere(self):
        # Audit2 M3 preserved: unauthenticated login failures from
        # one IP do not lock the owner's step-up (or login) from
        # another IP.
        auth, user = self.make_user()
        self.assertEqual(self.wrong_logins(auth, 15), 10)
        auth.verify_user_password(user["id"], ADMIN_PW, ip=OTHER_IP)
        result = auth.authenticate("victim@example.com", ADMIN_PW,
                                   ip=OTHER_IP)
        self.assertIn("session_token", result)

    def test_correct_login_clears_stepup_budget(self):
        auth, user = self.make_user()
        self.assertEqual(self.wrong_stepups(auth, user["id"], 9), 9)
        auth.authenticate("victim@example.com", ADMIN_PW, ip=IP)
        self.assertEqual(self.wrong_stepups(auth, user["id"], 9), 9)
        auth.verify_user_password(user["id"], ADMIN_PW)

    def test_unknown_email_burn_does_not_lock_real_account(self):
        auth, _user = self.make_user()
        for _ in range(10):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate("ghost@example.com", WRONG_PW, ip=IP)
        result = auth.authenticate("victim@example.com", ADMIN_PW,
                                   ip=IP)
        self.assertIn("session_token", result)


class TestL4ThrottleResetOnPasswordChange(unittest.TestCase):
    def make_user(self):
        auth = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("victim@example.com", ADMIN_PW,
                                role="admin")
        return auth, user

    def wrong_logins(self, auth, n, ip=IP, email="victim@example.com"):
        for _ in range(n):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(email, WRONG_PW, ip=ip)

    def test_probe_shape_pre_change_failures_cleared(self):
        auth, user = self.make_user()
        self.wrong_logins(auth, 9)
        auth.change_password(user["id"], ADMIN_PW, NEW_PW)
        # One wrong guess against the NEW password counts fresh...
        self.wrong_logins(auth, 1)
        # ...and the correct new password still logs in.
        result = auth.authenticate("victim@example.com", NEW_PW, ip=IP)
        self.assertIn("session_token", result)

    def test_locked_account_reset_by_change_from_other_ip(self):
        auth, user = self.make_user()
        self.wrong_logins(auth, 10)
        with self.assertRaises(RateLimited):
            auth.authenticate("victim@example.com", ADMIN_PW, ip=IP)
        auth.change_password(user["id"], ADMIN_PW, NEW_PW, ip=OTHER_IP)
        result = auth.authenticate("victim@example.com", NEW_PW, ip=IP)
        self.assertIn("session_token", result)

    def test_pure_ip_row_survives_password_change(self):
        # Credential stuffing from one IP across accounts keeps its
        # pure-IP count: changing one account's password must not
        # launder the IP row (threshold 50).
        auth, user = self.make_user()
        for i in range(49):
            with self.assertRaises(InvalidCredentials):
                auth.authenticate(f"ghost{i}@example.com", WRONG_PW,
                                  ip=IP)
        self.wrong_logins(auth, 1)  # pure-IP count reaches 50
        auth.change_password(user["id"], ADMIN_PW, NEW_PW, ip=OTHER_IP)
        # The victim's account rows cleared, but the pure-IP lock
        # still refuses login from the stuffing IP...
        with self.assertRaises(RateLimited):
            auth.authenticate("victim@example.com", NEW_PW, ip=IP)
        # ...while another IP logs in fine.
        result = auth.authenticate("victim@example.com", NEW_PW,
                                   ip=OTHER_IP)
        self.assertIn("session_token", result)

    def test_other_account_throttle_untouched(self):
        auth, user = self.make_user()
        auth.create_user("other@example.com", MEMBER_PW)
        self.wrong_logins(auth, 9, email="other@example.com")
        auth.change_password(user["id"], ADMIN_PW, NEW_PW)
        self.wrong_logins(auth, 1, email="other@example.com")
        with self.assertRaises(RateLimited):
            auth.authenticate("other@example.com", MEMBER_PW, ip=IP)

    def test_legacy_throttle_table_gains_account_tag(self):
        # Pre-Task-487 DB: login_throttle without account_key_hash.
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "gharbase.db")
            conn = sqlite3.connect(db)
            conn.execute(
                "CREATE TABLE login_throttle (key_hash TEXT PRIMARY KEY,"
                " failure_count INTEGER NOT NULL,"
                " first_failure_at REAL NOT NULL,"
                " locked_until REAL NOT NULL DEFAULT 0,"
                " updated_at REAL NOT NULL)")
            conn.commit()
            conn.close()
            auth = make_auth(db)
            self.addCleanup(auth.close)
            cols = {r[1] for r in auth._conn.execute(
                "PRAGMA table_info(login_throttle)")}
            self.assertIn("account_key_hash", cols)
            user = auth.create_user("victim@example.com", ADMIN_PW,
                                    role="admin")
            self.wrong_logins(auth, 9)
            auth.change_password(user["id"], ADMIN_PW, NEW_PW)
            result = auth.authenticate("victim@example.com", NEW_PW,
                                       ip=IP)
            self.assertIn("session_token", result)

    def test_new_password_still_brute_force_protected(self):
        auth, user = self.make_user()
        self.wrong_logins(auth, 9)
        auth.change_password(user["id"], ADMIN_PW, NEW_PW)
        self.wrong_logins(auth, 10)
        with self.assertRaises(RateLimited):
            auth.authenticate("victim@example.com", NEW_PW, ip=IP)


if __name__ == "__main__":
    unittest.main()
