"""Task 471 -- Audit18 auth Mediums M1 + M2 + M3.

M1: long reads revalidate during/after. Table export (JSON + CSV)
revalidates the session/API key before every page and again after
paging, held across the send; file download revalidates before the
first byte and before every chunk and aborts short on eviction.
M2: cross-instance stale proof. Change-password, user-create and
MFA confirm (plus its enrol/disable/regenerate/admin-reset
siblings) recheck actor/session/is_active/password hash inside
their BEGIN IMMEDIATE, so an eviction on another instance during
the scrypt hash/proof window refuses the act.
M3: rotate_key claim + mint are one BEGIN IMMEDIATE; a revoke-all
or deactivation serialises wholly before or after it, and a mint
failure rolls the claim back atomically (no un-claim update).

Fake data, offline, placeholder passwords only.
Run: python3 -m unittest tests.test_audit18_auth_task471 -v
"""
import http.client
import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, InvalidApiKey, ValidationError)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidCredentials, StepUpFailed)
from gharbase.table_api import Actor as TableActor  # noqa: E402
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "42x"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, use_cookie=True,
                use_csrf=True, headers=None, raw=False):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if body is not None:
            if raw:
                data = body
            else:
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


class Audit18AuthBase(unittest.TestCase):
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

    def login(self, app, email="admin@example.com", pw=ADMIN_PW):
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": pw},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        c.adopt(h, p)
        return c

    def spawn(self, fn):
        box = {}

        def run():
            try:
                box["result"] = fn()
            except BaseException as exc:  # noqa: BLE001 - re-raised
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

    def pause_nth_call(self, obj, name, nth=1):
        """Pause inside the nth call to obj.name, before it runs."""
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"n": 0}

        def wrapper(*args, **kwargs):
            state["n"] += 1
            if state["n"] == nth:
                entered.set()
                release.wait(15)
            return orig(*args, **kwargs)

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: (release.set(),
                                 setattr(obj, name, orig)))
        return entered, release, orig


class M1ExportTest(Audit18AuthBase):
    def make_items(self, app, admin):
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "items",
             "columns": [{"name": "title", "type": "text"}]})
        self.assertEqual(s, 201, p)
        app.tables.insert_many(
            "items", [{"title": f"row-{i:03d}"} for i in range(150)],
            TableActor(user_id="1", role="admin"))

    def export_after_logout_all(self, app, path, headers=None,
                                use_cookie=True):
        victim = self.login(app)
        attacker = self.login(app)
        entered, release, orig = self.pause_nth_call(
            app.tables, "list_rows", nth=2)
        t, box = self.spawn(lambda: attacker.request(
            "GET", path, use_cookie=use_cookie, headers=headers))
        self.assertTrue(entered.wait(10), "export never reached page 2")
        s, _, p, _ = victim.request("POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(s, 200, p)
        s, _, _, _ = attacker.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 401)
        release.set()
        result = self.finish(t, box)
        app.tables.list_rows = orig
        return result

    def test_m1_json_export_aborts_after_logout_all(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_items(app, admin)
        s, _, p, payload = self.export_after_logout_all(
            app, "/api/v1/tables/items/export")
        self.assertEqual(s, 401, p)
        self.assertNotIn(b"row-149", payload)
        self.assertNotIn(b"row-000", payload)
        # Legit export still works whole.
        admin = self.login(app)
        s, _, p, _ = admin.request("GET", "/api/v1/tables/items/export")
        self.assertEqual(s, 200, p)
        self.assertEqual(len(p["data"]["rows"]), 150)
        self.assertEqual(p["data"]["rows"][-1]["title"], "row-149")

    def test_m1_csv_export_aborts_after_logout_all(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_items(app, admin)
        s, _, p, payload = self.export_after_logout_all(
            app, "/api/v1/tables/items/export.csv")
        self.assertEqual(s, 401, p)
        self.assertNotIn(b"row-149", payload)
        admin = self.login(app)
        s, _, _, payload = admin.request(
            "GET", "/api/v1/tables/items/export.csv")
        self.assertEqual(s, 200)
        self.assertIn(b"row-149", payload)

    def test_m1_key_export_aborts_after_key_revocation(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_items(app, admin)
        # A read-scoped key is a member actor: widen read to member
        # (step-up) so the export can page at all.
        s, _, p, _ = admin.request(
            "PATCH", "/api/v1/tables/items/permissions",
            {"read_rule": "member", "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "reader", "scopes": ["read:items"]})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        entered, release, orig = self.pause_nth_call(
            app.tables, "list_rows", nth=2)
        anon = Client(app)
        t, box = self.spawn(lambda: anon.request(
            "GET", "/api/v1/tables/items/export", use_cookie=False,
            headers={"Authorization": f"Bearer {raw_key}"}))
        self.assertTrue(entered.wait(10), "export never reached page 2")
        other = ApiKeyService(str(app.db_path))
        self.addCleanup(other.close)
        self.assertEqual(other.revoke_all_for_owner("1"), 1)
        release.set()
        s, _, p, payload = self.finish(t, box)
        app.tables.list_rows = orig
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "invalid_api_key")
        self.assertNotIn(b"row-149", payload)


class M1FileDownloadTest(Audit18AuthBase):
    def test_m1_download_aborts_after_logout_all(self):
        app = self.make_app()
        victim = self.setup_admin(app)
        body = b"fake-line-0123456789\n" * 430000  # ~9.4 MB, under cap
        s, _, p, _ = victim.request(
            "POST", "/api/v1/files?filename=big.txt", body, raw=True)
        self.assertEqual(s, 201, p)
        fid = p["data"]["file"]["id"]
        # Legit download completes whole (control).
        s, _, _, payload = victim.request("GET", f"/api/v1/files/{fid}")
        self.assertEqual(s, 200)
        self.assertEqual(payload, body)

        attacker = self.login(app)
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
        sock.settimeout(20)
        sock.connect((app.host, app.port))
        sock.sendall(
            (f"GET /api/v1/files/{fid} HTTP/1.1\r\n"
             f"Host: {app.host}:{app.port}\r\n"
             f"Cookie: {attacker.cookie}\r\n"
             "Connection: close\r\n\r\n").encode())
        first = sock.recv(65536)
        self.assertIn(b"200", first.split(b"\r\n", 1)[0])
        s, _, p, _ = victim.request("POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(s, 200, p)
        s, _, _, _ = attacker.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 401)
        total = len(first)
        while True:
            chunk = sock.recv(262144)
            if not chunk:
                break
            total += len(chunk)
        sock.close()
        # Aborted short: the full file never arrives after eviction.
        self.assertLess(total, len(body))


class M2LibraryTest(Audit18AuthBase):
    def auth_pair(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "gharbase.db")
        a, b = AuthService(db, TEST_AUTH), AuthService(db, TEST_AUTH)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def change_password_race(self, interleave, keep_token=True):
        a, b = self.auth_pair()
        user = a.create_user("member@example.com", MEMBER_PW)
        token = a.create_session(user["id"])
        entered, release, _ = self.pause_nth_call(a, "_hash")
        kwargs = {"keep_session_token": token} if keep_token else {}
        t, box = self.spawn(lambda: a.change_password(
            user["id"], MEMBER_PW, NEW_PW, **kwargs))
        self.assertTrue(entered.wait(10), "hash window never reached")
        interleave(b, user)
        release.set()
        t.join(20)
        self.assertFalse(t.is_alive())
        return a, b, user, box

    def assert_old_password_stands(self, auth):
        result = auth.authenticate(
            "member@example.com", MEMBER_PW, ip="198.51.100.7")
        self.assertTrue(result["session_token"])
        with self.assertRaises(InvalidCredentials):
            auth.authenticate(
                "member@example.com", NEW_PW, ip="198.51.100.8")

    def test_m2_change_password_refused_after_deactivation(self):
        a, b, user, box = self.change_password_race(
            lambda b, u: b.set_user_active(u["id"], False))
        self.assertIsInstance(box.get("error"), InvalidCredentials)
        b.set_user_active(user["id"], True)
        self.assert_old_password_stands(b)

    def test_m2_change_password_refused_after_logout_all(self):
        a, b, user, box = self.change_password_race(
            lambda b, u: b.revoke_all_sessions(u["id"]))
        self.assertIsInstance(box.get("error"), InvalidCredentials)
        self.assert_old_password_stands(b)

    def test_m2_change_password_no_token_refused_after_deactivation(self):
        a, b, user, box = self.change_password_race(
            lambda b, u: b.set_user_active(u["id"], False),
            keep_token=False)
        self.assertIsInstance(box.get("error"), InvalidCredentials)
        b.set_user_active(user["id"], True)
        self.assert_old_password_stands(b)

    def test_m2_create_user_refused_after_actor_eviction(self):
        a, b = self.auth_pair()
        admin = a.create_user("admin@example.com", ADMIN_PW, role="admin")
        token = a.create_session(admin["id"])
        entered, release, _ = self.pause_nth_call(a, "_hash")
        t, box = self.spawn(lambda: a.create_user(
            "planted@example.com", NEW_PW, role="admin",
            actor_user_id=admin["id"], actor_session_token=token))
        self.assertTrue(entered.wait(10), "hash window never reached")
        b.revoke_all_sessions(admin["id"])
        release.set()
        t.join(20)
        self.assertFalse(t.is_alive())
        self.assertIsInstance(box.get("error"), StepUpFailed)
        emails = [u["email"] for u in a.list_users()]
        self.assertNotIn("planted@example.com", emails)
        # Legit actor-named create still works.
        token = a.create_session(admin["id"])
        created = a.create_user(
            "planted@example.com", NEW_PW, role="admin",
            actor_user_id=admin["id"], actor_session_token=token)
        self.assertEqual(created["role"], "admin")

    def test_m2_mfa_confirm_and_regenerate_refuse_dead_session(self):
        a, b = self.auth_pair()
        user = a.create_user("member@example.com", MEMBER_PW)
        token = a.create_session(user["id"])
        enrolment = a.begin_mfa_enrolment(
            user["id"], MEMBER_PW, keep_session_token=token)
        secret = enrolment["secret"]
        code = totp_at(decode_secret_b32(secret), time.time())
        b.revoke_all_sessions(user["id"])
        with self.assertRaises(StepUpFailed):
            a.confirm_mfa_enrolment(
                user["id"], code, password=MEMBER_PW,
                keep_session_token=token)
        status = a.mfa_status(user["id"])
        self.assertFalse(status["enabled"])
        # Audit21 auth L2 (Task 519): logout-all also deletes a
        # pending enrolment, so it cannot confirm after a fresh
        # login; the user re-enrols below.
        self.assertFalse(status["pending"])
        # Legit re-enrol + confirm with a live session delivers
        # the codes.
        token = a.create_session(user["id"])
        enrolment = a.begin_mfa_enrolment(
            user["id"], MEMBER_PW, keep_session_token=token)
        secret = enrolment["secret"]
        code = totp_at(decode_secret_b32(secret), time.time())
        confirmed = a.confirm_mfa_enrolment(
            user["id"], code, password=MEMBER_PW,
            keep_session_token=token)
        codes = confirmed["recovery_codes"]
        self.assertEqual(len(codes), 10)
        # Regenerate sibling: dead named session refuses and does
        # not burn the recovery code it was offered.
        b.revoke_all_sessions(user["id"])
        with self.assertRaises(StepUpFailed):
            a.regenerate_recovery_codes(
                user["id"], MEMBER_PW, codes[0],
                keep_session_token=token)
        token = a.create_session(user["id"])
        fresh = a.regenerate_recovery_codes(
            user["id"], MEMBER_PW, codes[0], keep_session_token=token)
        self.assertEqual(len(fresh), 10)


class M2HttpTest(Audit18AuthBase):
    def test_m2_user_create_refused_after_cross_instance_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        other = AuthService(str(app.db_path), TEST_AUTH)
        self.addCleanup(other.close)
        entered, release, orig = self.pause_nth_call(app.auth, "_hash")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "planted@example.com", "password": NEW_PW,
             "role": "admin", "admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10), "hash window never reached")
        other.revoke_all_sessions(1)
        s, _, _, _ = admin.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 401)
        release.set()
        s, _, p, _ = self.finish(t, box)
        app.auth._hash = orig
        self.assertEqual(s, 401, p)
        anon = Client(app)
        s, _, p, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "planted@example.com", "password": NEW_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 401, p)
        # Legit create + planted login still work.
        admin = self.login(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": "planted@example.com", "password": NEW_PW,
             "role": "admin", "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        planted = self.login(app, email="planted@example.com", pw=NEW_PW)
        s, _, p, _ = planted.request("GET", "/api/v1/auth/me")
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["user"]["role"], "admin")

    def test_m2_mfa_confirm_refused_after_cross_instance_eviction(self):
        app = self.make_app()
        victim = self.setup_admin(app)
        s, _, p, _ = victim.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        secret = p["data"]["secret"]
        other = AuthService(str(app.db_path), TEST_AUTH)
        self.addCleanup(other.close)
        entered, release, orig = self.pause_nth_call(app.auth, "_verify")
        code = totp_at(decode_secret_b32(secret), time.time())
        t, box = self.spawn(lambda: victim.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"password": ADMIN_PW, "code": code}))
        self.assertTrue(entered.wait(10), "proof window never reached")
        other.revoke_all_sessions(1)
        release.set()
        s, _, p, payload = self.finish(t, box)
        app.auth._verify = orig
        self.assertEqual(s, 401, p)
        self.assertNotIn(b"recovery_codes", payload)
        victim = self.login(app)
        s, _, p, _ = victim.request("GET", "/api/v1/auth/mfa/status")
        self.assertEqual(s, 200, p)
        self.assertFalse(p["data"]["enabled"])
        # Audit21 auth L2 (Task 519): the pending enrolment died
        # with logout-all; re-enrol, then confirm.
        self.assertFalse(p["data"]["pending"])
        s, _, p, _ = victim.request(
            "POST", "/api/v1/auth/mfa/enrol", {"password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        secret = p["data"]["secret"]
        # Legit confirm still delivers exactly one code set.
        code = totp_at(decode_secret_b32(secret), time.time())
        s, _, p, _ = victim.request(
            "POST", "/api/v1/auth/mfa/confirm",
            {"password": ADMIN_PW, "code": code})
        self.assertEqual(s, 200, p)
        self.assertEqual(len(p["data"]["recovery_codes"]), 10)


class M3RotateTest(Audit18AuthBase):
    def key_pair(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "gharbase.db")
        auth = AuthService(db, TEST_AUTH)
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", MEMBER_PW)
        ka, kb = ApiKeyService(db), ApiKeyService(db)
        self.addCleanup(ka.close)
        self.addCleanup(kb.close)
        actor = KeyActor(user_id=str(user["id"]))
        created = ka.create_key(actor, "k", ["read:items"])
        return db, auth, user, ka, kb, actor, created

    def rotate_paused(self, ka, actor, key_id):
        entered, release, orig = self.pause_nth_call(ka, "_create_key")
        t, box = self.spawn(lambda: ka.rotate_key(actor, key_id))
        self.assertTrue(entered.wait(10), "mint window never reached")
        return t, box, release, orig

    def test_m3_revoke_all_serialises_after_rotate_and_kills_new(self):
        db, auth, user, ka, kb, actor, created = self.key_pair()
        t, box, release, orig = self.rotate_paused(
            ka, actor, created.info.id)
        rt, rbox = self.spawn(
            lambda: kb.revoke_all_for_owner(str(user["id"])))
        time.sleep(0.3)
        # The revocation waits behind the rotation transaction; it
        # cannot land between claim and mint.
        self.assertTrue(rt.is_alive())
        release.set()
        rotated = self.finish(t, box)
        ka._create_key = orig
        self.assertEqual(self.finish(rt, rbox), 1)  # the new key
        with self.assertRaises(InvalidApiKey):
            kb.verify(rotated.raw_key, action="read", table="items")
        with self.assertRaises(InvalidApiKey):
            kb.verify(created.raw_key, action="read", table="items")

    def test_m3_deactivate_revoke_serialises_after_rotate(self):
        db, auth, user, ka, kb, actor, created = self.key_pair()
        auth_b = AuthService(db, TEST_AUTH)
        self.addCleanup(auth_b.close)
        t, box, release, orig = self.rotate_paused(
            ka, actor, created.info.id)

        def evict():
            auth_b.set_user_active(user["id"], False)
            return kb.revoke_all_for_owner(str(user["id"]))

        et, ebox = self.spawn(evict)
        time.sleep(0.3)
        self.assertTrue(et.is_alive())
        release.set()
        rotated = self.finish(t, box)
        ka._create_key = orig
        self.finish(et, ebox)
        auth_b.set_user_active(user["id"], True)
        # Neither key resurrects after reactivation.
        with self.assertRaises(InvalidApiKey):
            kb.verify(created.raw_key, action="read", table="items")
        with self.assertRaises(InvalidApiKey):
            kb.verify(rotated.raw_key, action="read", table="items")
        info = kb.get_key(
            KeyActor(user_id=str(user["id"]), is_admin=True),
            created.info.id)
        self.assertIsNotNone(info.revoked_at)

    def test_m3_mint_failure_rolls_claim_back_atomically(self):
        db, auth, user, ka, kb, actor, created = self.key_pair()
        # Audit20 auth M2 superseded the old premise of this test
        # (library deactivation leaving keys unrevoked for a later
        # reactivation to revive): deactivation now revokes keys
        # in its own transaction. Mint-failure rollback is pinned
        # with an injected mint failure instead: the claim must
        # roll back with it -- old key exactly as before.
        orig_create = ka._create_key

        def failing_create(*args, **kwargs):
            raise ValidationError("injected mint failure")

        ka._create_key = failing_create
        try:
            with self.assertRaises(ValidationError):
                ka.rotate_key(actor, created.info.id)
        finally:
            ka._create_key = orig_create
        info = kb.get_key(
            KeyActor(user_id=str(user["id"]), is_admin=True),
            created.info.id)
        self.assertIsNone(info.revoked_at)
        self.assertEqual(
            kb.verify(created.raw_key, action="read",
                      table="items").id, created.info.id)
        # Legit rotate then works: exactly one live key.
        rotated = ka.rotate_key(actor, created.info.id)
        self.assertEqual(
            kb.verify(rotated.raw_key, action="read",
                      table="items").id, rotated.info.id)
        with self.assertRaises(InvalidApiKey):
            kb.verify(created.raw_key, action="read", table="items")
        # Deactivation revokes the rotated key atomically and
        # reactivation never revives it (Audit20 auth M2).
        auth.set_user_active(user["id"], False)
        auth.set_user_active(user["id"], True)
        with self.assertRaises(InvalidApiKey):
            kb.verify(rotated.raw_key, action="read", table="items")


if __name__ == "__main__":
    unittest.main()
