"""Task 435 — Audit15 auth Mediums M1 + M2.

M1: a duplicate user-create (409) leaked an open write transaction;
every later login/step-up then 500'd and other DB writers hit
"database is locked". _insert_user/create_user now roll back, and
_admit_login/_admit_stepup/_finish_stepup BEGIN inside their try so
a failed BEGIN rolls back instead of leaking the write lock.

M2: step-up / credential acts outside Audit14's revalidation still
completed after eviction (live-probed: webhook create, deactivate,
MFA recovery-regen, admin MFA reset). The Audit14 pattern —
_write_lock across session/actor revalidation + step-up + act — now
covers webhook create/update/delete/rotate/test,
deactivate/activate, MFA enrol/confirm/disable/recovery-regen,
admin MFA reset, backup restore (upload + by-name) / download,
audit export, table-permission widening (session and API-key
callers), and cross-owner API-key revoke. Deterministic pauses
prove both orders: eviction first -> 401 and no act; act first
(paused inside the lock after its proof) -> eviction serialises
behind it. Fake data, offline.
Run: python3 -m unittest tests.test_audit15_auth_task435 -v
"""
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

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, UserAlreadyExists)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "77y"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True, headers=None, raw=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if raw is not None:
            data = raw
        elif body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if use_cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if use_csrf and self.csrf and method in (
                "POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        payload = r.read()
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, out, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class Audit15AuthTest(unittest.TestCase):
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
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": app.issue_setup_token_if_needed()},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def login(self, app, email, pw, recovery=None):
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": pw},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        if p["data"].get("mfa_required"):
            self.assertIsNotNone(recovery)
            s, h, p, _ = c.request(
                "POST", "/api/v1/auth/login/mfa",
                {"challenge_token": p["data"]["challenge_token"],
                 "code": recovery},
                use_cookie=False, use_csrf=False)
            self.assertEqual(s, 200, p)
        c.adopt(h, p)
        return c

    def login_admin(self, app, pw=ADMIN_PW):
        return self.login(app, "admin@example.com", pw)

    def create_member(self, admin):
        s, _, p, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": MEMBER_PW,
             "role": "user", "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        return p["data"]["user"]

    def enrol_mfa(self, client, pw):
        s, _, p, _ = client.request("POST", "/api/v1/auth/mfa/enrol",
                                    {"password": pw})
        self.assertEqual(s, 200, p)
        secret = p["data"]["secret"]
        code = totp_at(decode_secret_b32(secret), time.time())
        s, h, p, _ = client.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"password": pw, "code": code})
        self.assertEqual(s, 200, p)
        # Audit18 auth L2: confirm rotates the acting session.
        client.adopt(h, p)
        return secret, p["data"]["recovery_codes"]

    # -- deterministic race helpers (Audit14 shape) -------------------
    def pause_once(self, obj, name, after=False):
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"] and not after:
                state["done"] = True
                entered.set()
                release.wait(15)
                return orig(*args, **kwargs)
            result = orig(*args, **kwargs)
            if not state["done"] and after:
                state["done"] = True
                entered.set()
                release.wait(15)
            return result

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: (release.set(),
                                 setattr(obj, name, orig)))
        return entered, release, orig

    def spawn(self, fn):
        box = {}

        def run():
            try:
                box["result"] = fn()
            except BaseException as exc:
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, box

    def finish(self, t, box):
        t.join(20)
        self.assertFalse(t.is_alive(), "request thread stuck (deadlock?)")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def evict_then_attempt(self, attempt, evict, pause_obj, pause_name,
                           after=False):
        """Pause the attempt after it authenticated but before it can
        act, run eviction to completion, release: the act must be
        refused on the dead session."""
        entered, release, orig = self.pause_once(
            pause_obj, pause_name, after=after)
        t, box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "attempt never reached pause")
        s, _, p, _ = evict()
        self.assertEqual(s, 200, p)
        release.set()
        result = self.finish(t, box)
        setattr(pause_obj, pause_name, orig)
        return result

    def act_then_evict_serialised(self, attempt, evict, pause_obj,
                                  pause_name, after=False):
        """Pause the attempt inside _write_lock after its proof:
        eviction must not complete until the act finishes."""
        entered, release, orig = self.pause_once(
            pause_obj, pause_name, after=after)
        t, box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "attempt never reached pause")
        evict_t, evict_box = self.spawn(evict)
        evict_t.join(0.6)
        self.assertTrue(
            evict_t.is_alive(),
            "eviction completed during the act instead of serialising")
        release.set()
        result = self.finish(t, box)
        evict_result = self.finish(evict_t, evict_box)
        setattr(pause_obj, pause_name, orig)
        return result, evict_result

    def logout_all(self, client):
        return lambda: client.request("POST", "/api/v1/auth/logout-all",
                                      {})

    # ================= M1 ==========================================
    def test_m1_duplicate_create_user_no_txn_leak_library(self):
        auth = AuthService(":memory:", config=TEST_AUTH)
        self.addCleanup(auth.close)
        auth.create_user("a@example.com", MEMBER_PW)
        with self.assertRaises(UserAlreadyExists):
            auth.create_user("a@example.com", MEMBER_PW)
        self.assertFalse(auth._conn.in_transaction)
        # The next login/step-up admission works (was: raw
        # OperationalError "cannot start a transaction...").
        result = auth.authenticate("a@example.com", MEMBER_PW)
        self.assertIn("session_token", result)
        uid = result["user"]["id"]
        auth.verify_user_password(uid, MEMBER_PW)
        self.assertFalse(auth._conn.in_transaction)

    def test_m1_duplicate_user_create_http_then_login_and_mint(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.create_member(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": MEMBER_PW,
             "role": "user", "admin_password": ADMIN_PW})
        self.assertEqual(s, 409, p)
        self.assertFalse(app.auth._conn.in_transaction)
        # Member + admin login and own key mint all work immediately
        # (pre-fix: 500 / "database is locked").
        self.login(app, "member@example.com", MEMBER_PW)
        self.login_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read:*"], "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)

    def test_m1_begin_inside_try_rolls_back_leaked_txn(self):
        # Belt-and-braces: even if some other bug leaks a write
        # transaction, the failed BEGIN in admission rolls it back
        # instead of wedging every later attempt.
        auth = AuthService(":memory:", config=TEST_AUTH)
        self.addCleanup(auth.close)
        user = auth.create_user("a@example.com", MEMBER_PW)
        auth._conn.execute("BEGIN IMMEDIATE")
        auth._conn.execute(
            "UPDATE users SET updated_at = updated_at WHERE id = ?",
            (user["id"],))
        self.assertTrue(auth._conn.in_transaction)
        with self.assertRaises(sqlite3.OperationalError):
            auth.authenticate("a@example.com", MEMBER_PW)
        self.assertFalse(auth._conn.in_transaction)
        result = auth.authenticate("a@example.com", MEMBER_PW)
        self.assertIn("session_token", result)
        # Same for step-up admission.
        auth._conn.execute("BEGIN IMMEDIATE")
        with self.assertRaises(sqlite3.OperationalError):
            auth.verify_user_password(user["id"], MEMBER_PW)
        self.assertFalse(auth._conn.in_transaction)
        auth.verify_user_password(user["id"], MEMBER_PW)

    # ================= M2 live-probed four ==========================
    def test_m2_webhook_create_after_eviction_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/webhooks",
                {"name": "exfil", "url": "https://example.com/hook",
                 "events": ["row.created"],
                 "admin_password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertEqual(app.webhooks.list_endpoints(), [])

    def test_m2_webhook_create_serialises_before_password_change(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        responder = self.login_admin(app)
        (s, _, p, _), (es, _, ep, _) = self.act_then_evict_serialised(
            lambda: stolen.request(
                "POST", "/api/v1/webhooks",
                {"name": "hook", "url": "https://example.com/hook",
                 "events": ["row.created"],
                 "admin_password": ADMIN_PW}),
            lambda: responder.request(
                "POST", "/api/v1/auth/change-password",
                {"current_password": ADMIN_PW,
                 "new_password": NEW_PW}),
            app.auth, "verify_user_password", after=True)
        self.assertEqual(s, 201, p)
        self.assertEqual(es, 200, ep)

    def test_m2_deactivate_activate_after_eviction_refused(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        member = self.create_member(stolen)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST",
                f"/api/v1/auth/users/{member['id']}/deactivate",
                {"admin_password": ADMIN_PW}),
            self.logout_all(responder),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.auth.get_user(member["id"])["is_active"])
        # Legit deactivate, then activate-after-eviction refused too.
        admin = self.login_admin(app)
        s, _, p, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        stolen2 = self.login_admin(app)
        responder2 = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen2.request(
                "POST", f"/api/v1/auth/users/{member['id']}/activate",
                {"admin_password": ADMIN_PW}),
            self.logout_all(responder2),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertFalse(app.auth.get_user(member["id"])["is_active"])

    def test_m2_deactivate_serialises_before_eviction(self):
        app = self.make_app()
        stolen = self.setup_admin(app)
        member = self.create_member(stolen)
        responder = self.login_admin(app)
        (s, _, p, _), (es, _, ep, _) = self.act_then_evict_serialised(
            lambda: stolen.request(
                "POST",
                f"/api/v1/auth/users/{member['id']}/deactivate",
                {"admin_password": ADMIN_PW}),
            self.logout_all(responder),
            app.auth, "verify_user_password", after=True)
        self.assertEqual(s, 200, p)
        self.assertEqual(es, 200, ep)
        self.assertFalse(app.auth.get_user(member["id"])["is_active"])

    def _member_with_mfa(self, app):
        admin = self.setup_admin(app)
        member = self.create_member(admin)
        m1 = self.login(app, "member@example.com", MEMBER_PW)
        _secret, recovery = self.enrol_mfa(m1, MEMBER_PW)
        owner = self.login(app, "member@example.com", MEMBER_PW,
                           recovery=recovery[1])
        return admin, member, m1, owner, recovery

    def test_m2_mfa_recovery_regen_after_eviction_refused(self):
        app = self.make_app()
        _admin, member, m1, owner, recovery = \
            self._member_with_mfa(app)
        before = app.auth.mfa_status(member["id"])
        s, _, p, _ = self.evict_then_attempt(
            lambda: m1.request(
                "POST", "/api/v1/auth/mfa/recovery-codes",
                {"password": MEMBER_PW, "code": recovery[0]}),
            self.logout_all(owner),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertNotIn("recovery_codes", json.dumps(p))
        after = app.auth.mfa_status(member["id"])
        self.assertEqual(after["recovery_codes_remaining"],
                         before["recovery_codes_remaining"])
        # The unspent old code still works: nothing was regenerated.
        self.login(app, "member@example.com", MEMBER_PW,
                   recovery=recovery[0])

    def test_m2_mfa_recovery_regen_serialises_before_eviction(self):
        app = self.make_app()
        _admin, _member, m1, owner, recovery = \
            self._member_with_mfa(app)
        (s, _, p, _), (es, _, ep, _) = self.act_then_evict_serialised(
            lambda: m1.request(
                "POST", "/api/v1/auth/mfa/recovery-codes",
                {"password": MEMBER_PW, "code": recovery[0]}),
            self.logout_all(owner),
            app.auth, "regenerate_recovery_codes")
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["recovery_codes"])
        self.assertEqual(es, 200, ep)

    def test_m2_admin_mfa_reset_after_eviction_refused(self):
        app = self.make_app()
        admin, member, _m1, _owner, _recovery = \
            self._member_with_mfa(app)
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", f"/api/v1/auth/users/{member['id']}/reset-mfa",
                {"password": ADMIN_PW}),
            self.logout_all(responder),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.auth.mfa_status(member["id"])["enabled"])
        self.assertIsNotNone(admin)

    def test_m2_admin_mfa_reset_serialises_before_eviction(self):
        app = self.make_app()
        _admin, member, _m1, _owner, _recovery = \
            self._member_with_mfa(app)
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        (s, _, p, _), (es, _, ep, _) = self.act_then_evict_serialised(
            lambda: stolen.request(
                "POST", f"/api/v1/auth/users/{member['id']}/reset-mfa",
                {"password": ADMIN_PW}),
            self.logout_all(responder),
            app.auth, "admin_reset_mfa")
        self.assertEqual(s, 200, p)
        self.assertTrue(p["data"]["mfa_reset"])
        self.assertEqual(es, 200, ep)
        self.assertFalse(app.auth.mfa_status(member["id"])["enabled"])

    # ================= M2 same-shape routes =========================
    def test_m2_webhook_update_delete_rotate_test_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "hook", "url": "https://example.com/hook",
             "events": ["row.created"], "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        wid = p["data"]["webhook"]["id"]
        attempts = [
            ("PATCH", f"/api/v1/webhooks/{wid}",
             {"url": "https://example.org/other",
              "admin_password": ADMIN_PW}),
            ("POST", f"/api/v1/webhooks/{wid}/rotate-secret",
             {"admin_password": ADMIN_PW}),
            ("POST", f"/api/v1/webhooks/{wid}/test",
             {"admin_password": ADMIN_PW}),
            ("DELETE", f"/api/v1/webhooks/{wid}",
             {"admin_password": ADMIN_PW}),
        ]
        for method, path, body in attempts:
            stolen = self.login_admin(app)
            responder = self.login_admin(app)
            s, _, p, _ = self.evict_then_attempt(
                lambda m=method, pa=path, b=body, c=stolen:
                    c.request(m, pa, b),
                self.logout_all(responder), app, "rate_check")
            self.assertEqual(s, 401, (method, path, p))
            endpoint = app.webhooks.get_endpoint(wid)
            self.assertEqual(endpoint["url"],
                             "https://example.com/hook")
            self.assertEqual(app.webhooks.list_deliveries(wid), [])
        # Still fully usable by a live admin afterwards.
        admin = self.login_admin(app)
        s, _, p, _ = admin.request(
            "PATCH", f"/api/v1/webhooks/{wid}", {"name": "renamed"})
        self.assertEqual(s, 200, p)

    def test_m2_mfa_enrol_confirm_after_eviction_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member = self.create_member(admin)
        m1 = self.login(app, "member@example.com", MEMBER_PW)
        owner = self.login(app, "member@example.com", MEMBER_PW)
        s, _, p, _ = self.evict_then_attempt(
            lambda: m1.request("POST", "/api/v1/auth/mfa/enrol",
                               {"password": MEMBER_PW}),
            self.logout_all(owner),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        status = app.auth.mfa_status(member["id"])
        self.assertFalse(status["enabled"])
        self.assertFalse(status["pending"])
        # Legit enrol, then confirm-after-eviction refused.
        m1 = self.login(app, "member@example.com", MEMBER_PW)
        s, _, p, _ = m1.request("POST", "/api/v1/auth/mfa/enrol",
                                {"password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        secret = p["data"]["secret"]
        code = totp_at(decode_secret_b32(secret), time.time())
        owner = self.login(app, "member@example.com", MEMBER_PW)
        s, _, p, _ = self.evict_then_attempt(
            lambda: m1.request(
                "POST", "/api/v1/auth/mfa/confirm",
                {"password": MEMBER_PW, "code": code}),
            self.logout_all(owner),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertFalse(app.auth.mfa_status(member["id"])["enabled"])

    def test_m2_mfa_disable_after_eviction_refused(self):
        app = self.make_app()
        _admin, member, m1, owner, recovery = \
            self._member_with_mfa(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: m1.request(
                "POST", "/api/v1/auth/mfa/disable",
                {"password": MEMBER_PW, "code": recovery[0]}),
            self.logout_all(owner),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.auth.mfa_status(member["id"])["enabled"])

    def test_m2_backup_download_and_audit_export_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        name = p["data"]["backup"]["filename"]
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, raw = self.evict_then_attempt(
            lambda: stolen.request(
                "GET", f"/api/v1/backup/{name}/download",
                headers={"X-Admin-Password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertFalse(raw.startswith(b"PK"))
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, raw = self.evict_then_attempt(
            lambda: stolen.request(
                "GET", "/api/v1/audit/export",
                headers={"X-Admin-Password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertNotIn(b"events", raw[:200])

    def test_m2_backup_restore_after_eviction_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        name = p["data"]["backup"]["filename"]
        # By-name restore after eviction.
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", f"/api/v1/backup/{name}/restore",
                {"admin_password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        # Upload restore after eviction: the pre-upload proof passes
        # (password unchanged by logout-all) and the body is read,
        # but revalidation under the lock refuses the restore.
        admin = self.login_admin(app)
        s, _, _p, blob = admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        self.assertTrue(blob.startswith(b"PK"))
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/backup/restore", raw=blob,
                headers={"X-Confirm-Restore": "RESTORE",
                         "Content-Type": "application/octet-stream",
                         "X-Admin-Password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        # Live data untouched: a fresh admin login still works.
        self.login_admin(app)

    def test_m2_table_permission_widening_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [{"name": "naam", "type": "text"}]})
        self.assertEqual(s, 201, p)
        actor = app.actor_for_user(app.auth.get_user(1))
        self.assertEqual(
            app.tables.describe_table("grahak", actor)["read_rule"],
            "admin")
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "PATCH", "/api/v1/tables/grahak/permissions",
                {"read_rule": "member",
                 "admin_password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        self.assertEqual(
            app.tables.describe_table("grahak", actor)["read_rule"],
            "admin")

    def test_m2_table_permission_widening_revoked_key_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "grahak",
             "columns": [{"name": "naam", "type": "text"}]})
        self.assertEqual(s, 201, p)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "adm", "scopes": ["admin:*"],
             "ttl_seconds": 86400, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        responder = self.login_admin(app)
        anon = Client(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: anon.request(
                "PATCH", "/api/v1/tables/grahak/permissions",
                {"read_rule": "member",
                 "admin_password": ADMIN_PW},
                use_cookie=False, use_csrf=False,
                headers={"Authorization": f"Bearer {raw_key}"}),
            lambda: responder.request(
                "POST", "/api/v1/auth/change-password",
                {"current_password": ADMIN_PW,
                 "new_password": NEW_PW}),
            app.api_keys, "verify", after=True)
        self.assertEqual(s, 401, p)
        actor = app.actor_for_user(app.auth.get_user(1))
        self.assertEqual(
            app.tables.describe_table("grahak", actor)["read_rule"],
            "admin")

    def test_m2_cross_owner_key_revoke_after_eviction_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.create_member(admin)
        member = self.login(app, "member@example.com", MEMBER_PW)
        s, _, p, _ = member.request(
            "POST", "/api/v1/api-keys",
            {"name": "mk", "scopes": ["read:*"],
             "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "DELETE", f"/api/v1/api-keys/{key_id}",
                {"admin_password": ADMIN_PW}),
            self.logout_all(responder), app, "rate_check")
        self.assertEqual(s, 401, p)
        from gharbase.api_keys import Actor
        info = app.api_keys.get_key(
            Actor(user_id="1", is_admin=True), key_id)
        self.assertIsNone(info.revoked_at)
        # A live admin can still revoke it with step-up.
        admin = self.login_admin(app)
        s, _, p, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)


if __name__ == "__main__":
    unittest.main()
