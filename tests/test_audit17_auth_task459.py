"""Task 459 -- Audit17 auth Mediums M1 + M2.

M1: non-step-up mutating routes authenticated before the body read
and acted after an eviction (logout-all / password change / key
revocation) that completed while the body was in flight. Every such
route now revalidates the session/API key inside ``app._write_lock``
after the body read, across the act (file upload: across the storage
commit via a commit guard). Deterministic pauses after authentication
(the Audit14/15/16 shape) prove the evicted attempt is refused 401
and lands nothing, and that legit flows still work.

M2: cross-instance credential verify. ``ApiKeyService.verify`` now
re-reads the key row under ``BEGIN IMMEDIATE`` through rate-consume +
last_used stamp in one commit, ``busy_timeout=5000`` is set at init,
and contention past the timeout is a typed ``RateLimited``, never a
raw ``sqlite3.OperationalError``. ``AuthService.validate_session``
re-reads the session+user row after the policy check, so a session
revoked on another instance mid-validate returns None.

Fake data, offline, placeholder passwords only.
Run: python3 -m unittest tests.test_audit17_auth_task459 -v
"""
import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, InvalidApiKey,
    RateLimited as KeyRateLimited)
import gharbase.auth as auth_module  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig, AuthService  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"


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


class Audit17AuthBase(unittest.TestCase):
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

    def login_admin(self, app, pw=ADMIN_PW):
        c = Client(app)
        s, h, p, _ = c.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": pw},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 200, p)
        c.adopt(h, p)
        return c

    def logout_all(self, client):
        return lambda: client.request("POST", "/api/v1/auth/logout-all", {})

    def direct_evict(self, app):
        """Evict every session via the same primitive logout-all
        calls, without spending the per-IP login bucket on a fresh
        responder session for every round (limit 10/10min). The
        change-password and first table-create rounds use the real
        HTTP logout-all; the shape under test is identical."""
        def evict():
            app.auth.revoke_all_sessions(1)
            return 200, None, None, None
        return evict

    # -- deterministic race helpers (Audit14/15/16 shape) -------------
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

    def evict_then_attempt(self, attempt, interleave, pause_obj,
                           pause_name, after=False):
        """Pause the attempt after it authenticated (before the body
        read / act), run the eviction to completion, release: the
        attempt must refuse on the fresh state."""
        entered, release, orig = self.pause_once(
            pause_obj, pause_name, after=after)
        t, box = self.spawn(attempt)
        self.assertTrue(entered.wait(10), "attempt never reached pause")
        s, _, p, _ = interleave()
        self.assertEqual(s, 200, p)
        release.set()
        result = self.finish(t, box)
        setattr(pause_obj, pause_name, orig)
        return result

    def make_table(self, admin, name="notes"):
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": name,
             "columns": [{"name": "title", "type": "text",
                          "required": True}]})
        self.assertEqual(s, 201, p)
        return p

    def row_titles(self, client, name="notes"):
        s, _, p, _ = client.request(
            "GET", f"/api/v1/tables/{name}/rows?limit=100")
        self.assertEqual(s, 200, p)
        return [r["title"] for r in p["data"]["rows"]]


class Audit17M1ChangePasswordTest(Audit17AuthBase):
    def test_m1_change_password_after_logout_all_refused(self):
        app = self.make_app()
        self.setup_admin(app)
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        # Pause after _require_user's validate_session returns: the
        # request is authenticated, body not yet read/acted on.
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/auth/change-password",
                {"current_password": ADMIN_PW, "new_password": NEW_PW}),
            self.logout_all(responder),
            app.auth, "validate_session", after=True)
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "unauthenticated")
        # The attacker-chosen password does not log in; the old one
        # still does, and a legit change-password still works.
        anon = Client(app)
        s, _, p, _ = anon.request(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": NEW_PW},
            use_cookie=False, use_csrf=False)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        s, h, p, _ = admin.request(
            "POST", "/api/v1/auth/change-password",
            {"current_password": ADMIN_PW, "new_password": NEW_PW})
        self.assertEqual(s, 200, p)
        self.login_admin(app, pw=NEW_PW)


class Audit17M1TableRowFileTest(Audit17AuthBase):
    def test_m1_table_create_row_insert_patch_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        # Table create after eviction: refused, nothing created.
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/tables",
                {"name": "notes",
                 "columns": [{"name": "title", "type": "text",
                              "required": True}]}),
            self.logout_all(responder), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "unauthenticated")
        admin = self.login_admin(app)
        self.make_table(admin)  # legit create still works

        # Row insert (session) after eviction: refused, no row.
        stolen = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/tables/notes/rows",
                {"title": "planted-after-eviction"}),
            self.direct_evict(app), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        self.assertEqual(self.row_titles(admin), [])
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "asli"})
        self.assertEqual(s, 201, p)
        row_id = p["data"]["row"]["id"]

        # Row patch after eviction: refused, value unchanged.
        stolen = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "PATCH", f"/api/v1/tables/notes/rows/{row_id}",
                {"title": "badla-hua"}),
            self.direct_evict(app), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        self.assertEqual(self.row_titles(admin), ["asli"])

        # Row delete after eviction: refused, row survives; legit
        # delete then works.
        stolen = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "DELETE", f"/api/v1/tables/notes/rows/{row_id}", {}),
            self.direct_evict(app), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        self.assertEqual(self.row_titles(admin), ["asli"])
        s, _, p, _ = admin.request(
            "DELETE", f"/api/v1/tables/notes/rows/{row_id}", {})
        self.assertEqual(s, 200, p)
        self.assertEqual(self.row_titles(admin), [])

    def test_m1_row_insert_revoked_api_key_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/api-keys",
            {"name": "writer", "scopes": ["write:notes", "read:notes"],
             "ttl_seconds": 86400})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        responder = self.login_admin(app)
        anon = Client(app)
        # Pause after verify() succeeded; responder's password change
        # revokes every key; the released insert must refuse.
        s, _, p, _ = self.evict_then_attempt(
            lambda: anon.request(
                "POST", "/api/v1/tables/notes/rows",
                {"title": "key-planted-after-revoke"},
                use_cookie=False, use_csrf=False,
                headers={"Authorization": "Bearer " + raw_key}),
            lambda: responder.request(
                "POST", "/api/v1/auth/change-password",
                {"current_password": ADMIN_PW, "new_password": NEW_PW}),
            app.api_keys, "verify", after=True)
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "invalid_api_key")
        admin = self.login_admin(app, pw=NEW_PW)
        self.assertEqual(self.row_titles(admin), [])
        # Control: a fresh request with the revoked key also refuses.
        s, _, p, _ = anon.request(
            "POST", "/api/v1/tables/notes/rows", {"title": "fresh"},
            use_cookie=False, use_csrf=False,
            headers={"Authorization": "Bearer " + raw_key})
        self.assertEqual(s, 401, p)

    def test_m1_file_upload_and_delete_after_eviction(self):
        app = self.make_app()
        self.setup_admin(app)
        # Upload after eviction: refused at commit, no file left.
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/files?filename=planted.txt",
                b"planted after eviction\n", raw=True,
                headers={"Content-Type": "text/plain"}),
            self.logout_all(responder), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        s, _, p, _ = admin.request("GET", "/api/v1/files")
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["files"], [])
        # Legit upload still works.
        s, _, p, _ = admin.request(
            "POST", "/api/v1/files?filename=asli.txt",
            b"asli file\n", raw=True,
            headers={"Content-Type": "text/plain"})
        self.assertEqual(s, 201, p)
        file_id = p["data"]["file"]["id"]

        # Delete after eviction: refused, file survives; legit
        # delete then works.
        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "DELETE", f"/api/v1/files/{file_id}", {}),
            self.logout_all(responder), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        s, _, p, _ = admin.request("GET", "/api/v1/files")
        self.assertEqual([f["id"] for f in p["data"]["files"]],
                         [file_id])
        s, _, p, _ = admin.request("DELETE", f"/api/v1/files/{file_id}",
                                   {})
        self.assertEqual(s, 200, p)
        s, _, p, _ = admin.request("GET", "/api/v1/files")
        self.assertEqual(p["data"]["files"], [])

    def test_m1_csv_import_preview_and_execute_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/files?filename=data.csv",
            b"Title\nimported-row\n", raw=True,
            headers={"Content-Type": "text/csv"})
        self.assertEqual(s, 201, p)
        file_id = p["data"]["file"]["id"]

        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/tables/notes/import/preview",
                {"file_id": file_id}),
            self.logout_all(responder), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)

        stolen = self.login_admin(app)
        responder = self.login_admin(app)
        s, _, p, _ = self.evict_then_attempt(
            lambda: stolen.request(
                "POST", "/api/v1/tables/notes/import",
                {"file_id": file_id, "mode": "all_or_nothing"}),
            self.logout_all(responder), app, "rate_check", after=True)
        self.assertEqual(s, 401, p)
        admin = self.login_admin(app)
        self.assertEqual(self.row_titles(admin), [])
        # Legit preview + execute still work.
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables/notes/import/preview",
            {"file_id": file_id})
        self.assertEqual(s, 200, p)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables/notes/import",
            {"file_id": file_id, "mode": "all_or_nothing"})
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["import"]["imported"], 1)
        self.assertEqual(self.row_titles(admin), ["imported-row"])


class Audit17M1BackupReportTest(Audit17AuthBase):
    def test_m1_backup_and_report_routes_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        # Legit backup create + verify (GET and POST) first, so the
        # verify routes have a real file to judge.
        s, _, p, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        backup_name = p["data"]["backup"]["filename"]
        s, _, p, _ = admin.request(
            "GET", f"/api/v1/backup/{backup_name}/verify")
        self.assertEqual(s, 200, p)
        s, _, p, _ = admin.request(
            "POST", f"/api/v1/backup/{backup_name}/verify", {})
        self.assertEqual(s, 200, p)
        blob = (app.backups_dir / backup_name).read_bytes()
        s, _, p, _ = admin.request(
            "POST", "/api/v1/backup/restore/verify", blob, raw=True,
            headers={"Content-Type": "application/zip"})
        self.assertEqual(s, 200, p)
        backups_before = sorted(
            q.name for q in app.backups_dir.glob("*.zip"))

        attempts = [
            ("backup create",
             lambda c: c.request("POST", "/api/v1/backup", {})),
            ("encrypted backup create",
             lambda c: c.request(
                 "POST", "/api/v1/backup/encrypted",
                 {"password": "lamba-" + "placeholder-" + "12345"})),
            ("backup schedule run",
             lambda c: c.request(
                 "POST", "/api/v1/backup/schedule/run", {})),
            ("report schedule run",
             lambda c: c.request(
                 "POST", "/api/v1/reports/schedule/run", {})),
            ("backup verify POST",
             lambda c: c.request(
                 "POST", f"/api/v1/backup/{backup_name}/verify", {})),
            ("backup verify GET",
             lambda c: c.request(
                 "GET", f"/api/v1/backup/{backup_name}/verify")),
            ("backup restore verify upload",
             lambda c: c.request(
                 "POST", "/api/v1/backup/restore/verify", blob,
                 raw=True,
                 headers={"Content-Type": "application/zip"})),
        ]
        for label, attempt in attempts:
            with self.subTest(route=label):
                stolen = self.login_admin(app)
                s, _, p, _ = self.evict_then_attempt(
                    lambda attempt=attempt, stolen=stolen:
                        attempt(stolen),
                    self.direct_evict(app),
                    app, "rate_check", after=True)
                self.assertEqual(s, 401, p)
                self.assertEqual(p["error"]["code"], "unauthenticated")
        # No evicted backup create landed a new file.
        self.assertEqual(
            sorted(q.name for q in app.backups_dir.glob("*.zip")),
            backups_before)


    def test_m1_legit_schedule_runs_still_enqueue(self):
        # Separate app: the eviction rounds above spend the
        # report/backup manage buckets before refusing.
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/reports/schedule/run", {})
        self.assertEqual(s, 202, p)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/backup/schedule/run", {})
        self.assertEqual(s, 202, p)


class Audit17M2CrossInstanceTest(Audit17AuthBase):
    def test_m2_key_revoked_on_b_refused_on_a(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "keys.db")
            a, b = ApiKeyService(db), ApiKeyService(db)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            # busy_timeout is set at init, not only by create_key.
            self.assertEqual(
                a._conn.execute("PRAGMA busy_timeout").fetchone()[0],
                5000)
            created = a.create_key(
                KeyActor("1", True), "k", ["read:items"])
            # Legit cross-instance verify works before revocation.
            self.assertEqual(
                b.verify(created.raw_key, action="read",
                         table="items").id,
                created.info.id)
            b.revoke_key(KeyActor("1", True), created.info.id)
            with self.assertRaises(InvalidApiKey):
                a.verify(created.raw_key, action="read", table="items")

    def test_m2_inflight_verify_serialises_before_revoke(self):
        # Verify holds BEGIN IMMEDIATE from re-read through consume:
        # a revoke on B waits (busy_timeout) instead of landing
        # mid-verify or raising raw "database is locked". The verify
        # that serialised first completes; the revoke then lands and
        # every later verify refuses.
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "keys.db")
            a, b = ApiKeyService(db), ApiKeyService(db)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            created = a.create_key(
                KeyActor("1", True), "k", ["read:items"])
            entered, release, orig = self.pause_once(
                a, "_consume_rate_limit")
            t, box = self.spawn(lambda: a.verify(
                created.raw_key, action="read", table="items"))
            self.assertTrue(entered.wait(10))
            rt, rbox = self.spawn(lambda: b.revoke_key(
                KeyActor("1", True), created.info.id))
            rt.join(0.6)
            self.assertTrue(
                rt.is_alive(),
                "revoke completed mid-verify instead of serialising")
            release.set()
            info = self.finish(t, box)
            self.assertEqual(info.id, created.info.id)
            self.assertIsNone(info.revoked_at)
            revoked = self.finish(rt, rbox)
            self.assertIsNotNone(revoked.revoked_at)
            setattr(a, "_consume_rate_limit", orig)
            with self.assertRaises(InvalidApiKey):
                a.verify(created.raw_key, action="read", table="items")

    def test_m2_contended_verify_no_raw_operational_error(self):
        # Two instances, limit 1/min: B's verify contends with A's
        # in-flight consume. It must wait, then refuse typed
        # RateLimited -- never raw sqlite3.OperationalError -- and
        # the window must count exactly one event.
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "keys.db")
            a, b = ApiKeyService(db), ApiKeyService(db)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            created = a.create_key(
                KeyActor("1", True), "k", ["read:items"],
                rate_limit_per_minute=1)
            entered, release, orig = self.pause_once(
                a, "_aggregate_ceilings")
            t, box = self.spawn(lambda: a.verify(
                created.raw_key, action="read", table="items"))
            self.assertTrue(entered.wait(10))
            bt, bbox = self.spawn(lambda: b.verify(
                created.raw_key, action="read", table="items"))
            bt.join(0.6)
            self.assertTrue(
                bt.is_alive(),
                "contended verify finished instead of waiting")
            release.set()
            self.assertEqual(self.finish(t, box).id, created.info.id)
            bt.join(20)
            self.assertFalse(bt.is_alive())
            setattr(a, "_aggregate_ceilings", orig)
            self.assertIn("error", bbox)
            self.assertIsInstance(bbox["error"], KeyRateLimited)
            self.assertNotIsInstance(
                bbox["error"], sqlite3.OperationalError)

    def test_m2_verify_locked_past_timeout_typed_refusal(self):
        # Deterministic past-timeout contention: an external writer
        # holds the DB and this instance's busy_timeout is shrunk so
        # the wait expires inside the test. Typed RateLimited, no
        # raw OperationalError, and the key still verifies once the
        # writer releases.
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "keys.db")
            a = ApiKeyService(db)
            self.addCleanup(a.close)
            created = a.create_key(
                KeyActor("1", True), "k", ["read:items"])
            holder = sqlite3.connect(db)
            self.addCleanup(holder.close)
            holder.execute("BEGIN IMMEDIATE")
            holder.execute(
                "UPDATE api_keys SET name = name WHERE id = ?",
                (created.info.id,))
            a._conn.execute("PRAGMA busy_timeout=100")
            try:
                with self.assertRaises(KeyRateLimited):
                    a.verify(created.raw_key, action="read",
                             table="items")
            finally:
                a._conn.execute("PRAGMA busy_timeout=5000")
                holder.rollback()
            self.assertEqual(
                a.verify(created.raw_key, action="read",
                         table="items").id,
                created.info.id)

    def test_m2_session_revoked_on_b_validate_on_a_none(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "auth.db")
            a = AuthService(db, TEST_AUTH)
            b = AuthService(db, TEST_AUTH)
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            user = a.create_user("m@example.com", ADMIN_PW, role="user")
            token = a.create_session(user["id"])
            # Legit cross-instance validate works before revocation.
            self.assertEqual(b.validate_session(token)["id"], user["id"])
            # Pause A after its policy check; revoke on B; the
            # released validate must re-read and return None, not
            # the pre-revoke snapshot user.
            orig_apply = auth_module.apply_session_policy
            entered, release = threading.Event(), threading.Event()
            state = {"done": False}

            def pausing_apply(*args, **kwargs):
                result = orig_apply(*args, **kwargs)
                if not state["done"]:
                    state["done"] = True
                    entered.set()
                    release.wait(15)
                return result

            auth_module.apply_session_policy = pausing_apply
            try:
                t, box = self.spawn(lambda: a.validate_session(token))
                self.assertTrue(entered.wait(10))
                self.assertTrue(b.revoke_session(token))
                release.set()
                self.assertIsNone(self.finish(t, box))
            finally:
                auth_module.apply_session_policy = orig_apply
            self.assertIsNone(a.validate_session(token))
            # A fresh session still validates on both instances.
            token2 = b.create_session(user["id"])
            self.assertEqual(a.validate_session(token2)["id"],
                             user["id"])


if __name__ == "__main__":
    unittest.main()
