"""Task 495 -- Audit20 auth Mediums M1 + M2 (Wave 73).

M1: actor_write_guard was held across long acts/sends (export,
backup download, audit export, webhook test, restore), so a
cross-instance eviction waited past busy_timeout and FAILED
locked with the stolen session still live. Long disclosures now
send in bounded chunks with fresh revalidation per chunk and no
lock/guard held; long acts revalidate before/after; eviction
BEGIN IMMEDIATEs retry past brief writers and fail typed
(ServerBusy), never raw locked, never leaking a transaction.

M2: credential eviction was two commits (auth act, then a
separate API-key revoke); a failed revoke left the password
changed / account deactivated with keys live, and
deactivate+reactivate revived them. Keys now revoke inside the
act transaction (same DB file), reactivation kills surviving
keys, and a hook failure rolls the whole act back.

Fake data, offline, placeholder passwords only (runtime-built).
Run: python3 -m unittest tests.test_audit20_auth_task495 -v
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

from gharbase.api_keys import Actor as KeyActor, ApiKeyService  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig, AuthService  # noqa: E402
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
            hdrs["X-CSRF-Token"] = self.csrf
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=data, headers=hdrs)
        r = conn.getresponse()
        try:
            payload = r.read()
            incomplete = False
        except http.client.IncompleteRead as exc:
            payload, incomplete = exc.partial, True
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return r.status, out, parsed, payload, incomplete

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class Base(unittest.TestCase):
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
        s, h, p, _, _ = c.request("POST", "/api/v1/setup", {
            "email": "admin@example.com", "password": ADMIN_PW,
            "setup_token": app.issue_setup_token_if_needed()})
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def make_member(self, app, admin):
        s, _, p, _, _ = admin.request("POST", "/api/v1/auth/users", {
            "email": "member@example.com", "password": MEMBER_PW,
            "role": "user", "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        member_id = p["data"]["user"]["id"]
        mem = Client(app)
        s, h, p, _, _ = mem.request("POST", "/api/v1/auth/login", {
            "email": "member@example.com", "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        mem.adopt(h, p)
        return member_id, mem

    def make_table_with_rows(self, admin, rows=100, width=2000):
        s, _, p, _, _ = admin.request("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertEqual(s, 201, p)
        s, _, p, _, _ = admin.request(
            "PATCH", "/api/v1/tables/notes/permissions", {
                "read_rule": "member", "write_rule": "member",
                "owner_only": False, "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        for i in range(rows):
            s, _, p, _, _ = admin.request(
                "POST", "/api/v1/tables/notes/rows",
                {"title": f"row{i}-" + "x" * width})
            self.assertEqual(s, 201, p)

    def member_key(self, mem):
        s, _, p, _, _ = mem.request("POST", "/api/v1/api-keys", {
            "name": "k", "scopes": ["read:notes"]})
        self.assertEqual(s, 201, p)
        return p["data"]["raw_key"]

    def key_reads(self, app, raw_key):
        c = Client(app)
        s, _, _, _, _ = c.request(
            "GET", "/api/v1/tables/notes/rows",
            headers={"Authorization": "Bearer " + raw_key})
        return s

    def spawn(self, fn):
        box = {}

        def run():
            try:
                box["result"] = fn()
            except BaseException as exc:  # noqa: BLE001
                box["error"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, box

    def finish(self, t, box):
        t.join(20)
        self.assertFalse(t.is_alive(), "thread stuck (deadlock?)")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def evict_cross_instance(self, app, user_id):
        auth2 = AuthService(str(app.db_path), TEST_AUTH)
        try:
            t0 = time.monotonic()
            removed = auth2.revoke_all_sessions(user_id)
            return removed, time.monotonic() - t0
        finally:
            auth2.close()

    def pause_revalidate_on_call(self, app, nth):
        """Pause before the nth revalidate_actor call (mid-send)."""
        entered, release = threading.Event(), threading.Event()
        orig = app.auth.revalidate_actor
        state = {"calls": 0}

        def wrapper(*args, **kwargs):
            state["calls"] += 1
            if state["calls"] == nth:
                entered.set()
                release.wait(15)
            return orig(*args, **kwargs)

        app.auth.revalidate_actor = wrapper
        self.addCleanup(
            lambda: setattr(app.auth, "revalidate_actor", orig))
        return entered, release


class TestM1GuardBlocksEviction(Base):
    def test_eviction_during_slow_export_succeeds_and_aborts(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin)
        # Pause mid-send (pre-header check is call 1, chunk checks
        # follow); the export thread is then a slow reader holding
        # no lock/guard.
        entered, release = self.pause_revalidate_on_call(app, 3)
        t, box = self.spawn(lambda: mem.request(
            "GET", "/api/v1/tables/notes/export"))
        self.assertTrue(entered.wait(10))
        removed, dt = self.evict_cross_instance(app, member_id)
        self.assertGreaterEqual(removed, 1)
        self.assertLess(dt, 4.0, "eviction blocked behind export")
        release.set()
        s, h, p, payload, incomplete = self.finish(t, box)
        # Headers went out, body aborted short of Content-Length:
        # nothing further disclosed after the eviction.
        self.assertTrue(incomplete, (s, len(payload)))
        self.assertLess(len(payload), int(h["content-length"]))
        s, _, _, _, _ = mem.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 401)

    def test_legit_export_completes_and_audits(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=5, width=10)
        s, h, p, payload, incomplete = mem.request(
            "GET", "/api/v1/tables/notes/export")
        self.assertEqual(s, 200, p)
        self.assertFalse(incomplete)
        self.assertEqual(p["data"]["exported_rows"], 5)
        # The success audit is appended after the chunked send
        # returns, so the client can hold the full body a moment
        # before the event lands (merge v70 full-suite race under
        # load). Poll briefly; the assertion is unchanged.
        events = []
        for _ in range(50):
            events = app.audit.query(caller_role="admin",
                                     action="data.export",
                                     limit=10)["events"]
            if any(e["result"] == "success" for e in events):
                break
            time.sleep(0.1)
        self.assertTrue(any(e["result"] == "success"
                            for e in events), events)

    def test_eviction_waits_for_brief_guard_then_succeeds(self):
        # Brief guard acts still serialise: eviction retries past
        # the busy_timeout window instead of failing locked.
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "gharbase.db")
            a = AuthService(db, TEST_AUTH)
            b = AuthService(db, TEST_AUTH)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            tok = a.issue_first_admin_setup_token()
            a.create_first_admin("admin@example.com", ADMIN_PW, tok)
            member = a.create_user("member@example.com", MEMBER_PW)
            sess = a.create_session(member["id"], ip="127.0.0.1")
            entered, release = threading.Event(), threading.Event()

            def brief_act():
                with a.actor_write_guard(
                        member["id"], actor_session_token=sess):
                    entered.set()
                    release.wait(15)

            t, box = self.spawn(brief_act)
            self.assertTrue(entered.wait(5))
            evict_t, evict_box = self.spawn(
                lambda: b.revoke_all_sessions(member["id"]))
            time.sleep(0.5)
            self.assertTrue(evict_t.is_alive(),
                            "eviction interleaved with guard")
            release.set()
            self.finish(t, box)
            removed = self.finish(evict_t, evict_box)
            self.assertEqual(removed, 1)
            self.assertIsNone(b.validate_session(sess))
            # No leaked transaction: next login works at once.
            result = b.authenticate("member@example.com", MEMBER_PW,
                                    ip="127.0.0.1")
            self.assertIn("session_token", result)

    def test_backup_download_eviction_mid_stream_aborts(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        name = p["data"]["backup"]["filename"]
        # Call 1 = pre-stream check, call 2 = first chunk check.
        entered, release = self.pause_revalidate_on_call(app, 2)
        t, box = self.spawn(lambda: admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        removed, dt = self.evict_cross_instance(app, 1)
        self.assertGreaterEqual(removed, 1)
        self.assertLess(dt, 4.0, "eviction blocked behind download")
        release.set()
        s, h, p, payload, incomplete = self.finish(t, box)
        self.assertTrue(incomplete, (s, len(payload)))
        self.assertLess(len(payload), int(h["content-length"]))
        events = app.audit.query(caller_role="admin",
                                 action="backup.download",
                                 limit=10)["events"]
        self.assertTrue(any(e["result"] == "denied"
                            for e in events), events)

    def test_legit_backup_download_completes(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        name = p["data"]["backup"]["filename"]
        s, h, p, payload, incomplete = admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        self.assertFalse(incomplete)
        self.assertEqual(len(payload), int(h["content-length"]))

    def test_webhook_test_delivery_does_not_block_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        endpoint, _secret = app.webhooks.create_endpoint(
            "hook", "https://example.com/hook",
            events=["row.created"], actor="admin@example.com")
        entered, release = threading.Event(), threading.Event()
        orig = app.webhooks.deliver_one

        def slow_deliver(delivery_id):
            entered.set()
            release.wait(15)
            return {"id": delivery_id, "status": "delivered"}

        app.webhooks.deliver_one = slow_deliver
        self.addCleanup(
            lambda: setattr(app.webhooks, "deliver_one", orig))
        t, box = self.spawn(lambda: admin.request(
            "POST", f"/api/v1/webhooks/{endpoint['id']}/test",
            {"admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        removed, dt = self.evict_cross_instance(app, 1)
        self.assertGreaterEqual(removed, 1)
        self.assertLess(dt, 4.0, "eviction blocked behind webhook test")
        release.set()
        s, _, p, _, _ = self.finish(t, box)
        # Result not disclosed to the evicted session.
        self.assertEqual(s, 401, p)

    def test_audit_export_evicted_during_generation_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        entered, release = threading.Event(), threading.Event()
        orig = app.audit.export_json

        def slow_export(**kwargs):
            entered.set()
            release.wait(15)
            return orig(**kwargs)

        app.audit.export_json = slow_export
        self.addCleanup(
            lambda: setattr(app.audit, "export_json", orig))
        t, box = self.spawn(lambda: admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        removed, dt = self.evict_cross_instance(app, 1)
        self.assertGreaterEqual(removed, 1)
        self.assertLess(dt, 4.0, "eviction blocked behind audit export")
        release.set()
        s, _, p, payload, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertNotIn(b'"events"', payload)


class TestM2AtomicKeyEviction(Base):
    def fail_key_hook(self, app):
        orig = app.api_keys.revoke_all_for_owner_on_conn

        def locked(*args, **kwargs):
            raise sqlite3.OperationalError("database is locked")

        app.api_keys.revoke_all_for_owner_on_conn = locked
        self.addCleanup(lambda: setattr(
            app.api_keys, "revoke_all_for_owner_on_conn", orig))
        return orig

    def test_change_password_hook_failure_rolls_back(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=1, width=10)
        raw_key = self.member_key(mem)
        self.assertEqual(self.key_reads(app, raw_key), 200)
        orig = self.fail_key_hook(app)
        s, _, p, _, _ = mem.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": MEMBER_PW, "new_password": NEW_PW})
        self.assertEqual(s, 500, p)
        # Nothing landed: old password + session + key all live,
        # new password does not work.
        self.assertEqual(self.key_reads(app, raw_key), 200)
        s, _, _, _, _ = mem.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)
        c = Client(app)
        s, _, _, _, _ = c.request("POST", "/api/v1/auth/login", {
            "email": "member@example.com", "password": NEW_PW})
        self.assertEqual(s, 401)
        # Retry without the failure: change + key eviction land
        # together, count reported.
        app.api_keys.revoke_all_for_owner_on_conn = orig
        s, h, p, _, _ = mem.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": MEMBER_PW, "new_password": NEW_PW})
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["api_keys_revoked"], 1)
        self.assertEqual(self.key_reads(app, raw_key), 401)
        c = Client(app)
        s, _, _, _, _ = c.request("POST", "/api/v1/auth/login", {
            "email": "member@example.com", "password": NEW_PW})
        self.assertEqual(s, 200)

    def test_deactivate_hook_failure_rolls_back_no_revive(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=1, width=10)
        raw_key = self.member_key(mem)
        orig = self.fail_key_hook(app)
        s, _, p, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 500, p)
        # Deactivation did not land without key revocation.
        self.assertTrue(app.auth.get_user(member_id)["is_active"])
        self.assertEqual(self.key_reads(app, raw_key), 200)
        app.api_keys.revoke_all_for_owner_on_conn = orig
        s, _, p, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/deactivate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["api_keys_revoked"], 1)
        self.assertEqual(self.key_reads(app, raw_key), 401)
        s, _, p, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        # Reactivation never revives the key.
        self.assertEqual(self.key_reads(app, raw_key), 401)

    def test_legacy_half_applied_deactivation_reactivate_kills_key(self):
        # Pre-fix state: user inactive, sessions gone, key still
        # unrevoked in the DB. Reactivation must kill it, not
        # revive it.
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=1, width=10)
        raw_key = self.member_key(mem)
        conn = sqlite3.connect(str(app.db_path))
        try:
            conn.execute(
                "UPDATE users SET is_active = 0 WHERE id = ?",
                (member_id,))
            conn.execute("DELETE FROM sessions WHERE user_id = ?",
                         (member_id,))
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(self.key_reads(app, raw_key), 401)
        s, _, p, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertEqual(self.key_reads(app, raw_key), 401)
        # Member can log in fresh and mint a new key.
        c = Client(app)
        s, h, p, _, _ = c.request("POST", "/api/v1/auth/login", {
            "email": "member@example.com", "password": MEMBER_PW})
        self.assertEqual(s, 200, p)

    def test_activate_already_active_revokes_nothing(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=1, width=10)
        raw_key = self.member_key(mem)
        s, _, p, _, _ = admin.request(
            "POST", f"/api/v1/auth/users/{member_id}/activate",
            {"admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        self.assertEqual(self.key_reads(app, raw_key), 200)

    def test_mfa_confirm_hook_failure_rolls_back(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member_id, mem = self.make_member(app, admin)
        self.make_table_with_rows(admin, rows=1, width=10)
        raw_key = self.member_key(mem)
        s, _, p, _, _ = mem.request("POST", "/api/v1/auth/mfa/enrol",
                                    {"password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        secret_b32 = p["data"]["secret"]
        code = totp_at(decode_secret_b32(secret_b32), time.time())
        orig = self.fail_key_hook(app)
        s, _, p, _, _ = mem.request("POST", "/api/v1/auth/mfa/confirm",
                                    {"password": MEMBER_PW,
                                     "code": code})
        self.assertEqual(s, 500, p)
        # Confirm did not land: MFA still off, key + session live.
        self.assertFalse(app.auth.mfa_status(member_id)["enabled"])
        self.assertEqual(self.key_reads(app, raw_key), 200)
        s, _, _, _, _ = mem.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200)
        app.api_keys.revoke_all_for_owner_on_conn = orig
        code = totp_at(decode_secret_b32(secret_b32), time.time())
        s, h, p, _, _ = mem.request("POST", "/api/v1/auth/mfa/confirm",
                                    {"password": MEMBER_PW,
                                     "code": code})
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["api_keys_revoked"], 1)
        self.assertEqual(self.key_reads(app, raw_key), 401)

    def test_library_acts_revoke_keys_without_hook(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "gharbase.db")
            auth = AuthService(db, TEST_AUTH)
            keys = ApiKeyService(db)
            self.addCleanup(auth.close)
            self.addCleanup(keys.close)
            tok = auth.issue_first_admin_setup_token()
            auth.create_first_admin("admin@example.com", ADMIN_PW, tok)
            member = auth.create_user("member@example.com", MEMBER_PW)
            created = keys.create_key(
                KeyActor(user_id=str(member["id"])), "k",
                ["read:notes"])
            self.assertIsNotNone(keys.verify(created.raw_key))
            auth.change_password(member["id"], MEMBER_PW, NEW_PW)
            with self.assertRaises(Exception):
                keys.verify(created.raw_key)
            created2 = keys.create_key(
                KeyActor(user_id=str(member["id"])), "k2",
                ["read:notes"])
            auth.set_user_active(member["id"], False)
            auth.set_user_active(member["id"], True)
            with self.assertRaises(Exception):
                keys.verify(created2.raw_key)


if __name__ == "__main__":
    unittest.main()
