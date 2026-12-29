"""Task 483 -- Audit19 auth Mediums M1 + M2 (cross-instance).

M1: every step-up act rechecks actor session/key + is_active +
proved password hash inside its act transaction (main-DB acts) or
under a BEGIN IMMEDIATE guard held across the act (other-DB/file/
send acts), so an eviction committed by a second instance after
the proof refuses the act. M2: non-step-up mutations recheck
inside the write transaction/guard the same way. Audit19 L1
(last-admin check-then-act) is fixed in the same transaction.

Fake data, offline, placeholder passwords only. Eviction is
committed through a second AuthService/ApiKeyService pair on the
same DB file, landing after the acting request's proof (or
revalidation) but before its act, via pause hooks.
Run: python3 -m unittest tests.test_audit19_auth_task483 -v
"""
import http.client
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    ActorEvicted, AuthConfig, AuthService, LastAdminRefused)
from gharbase.table_api import Actor as TableActor  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_PW = "Kitaab!" + "Ghoda-" + "42x"
NEW_PW = "Naya!" + "Ghoda-" + "99z"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "42x"
PUBLIC_IP = "93.184.216.34"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def request(self, method, path, body=None, headers=None, raw=False):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=20)
        hdrs, data = {}, None
        if body is not None:
            data = body if raw else json.dumps(body).encode()
            if not raw:
                hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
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


class Base(unittest.TestCase):
    def make_app(self, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=TEST_AUTH,
                          heartbeat_seconds=0.3, **kw)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def setup_admin(self, app):
        c = Client(app)
        s, h, p, _ = c.request("POST", "/api/v1/setup", {
            "email": "admin@example.com", "password": ADMIN_PW,
            "setup_token": app.issue_setup_token_if_needed()})
        self.assertEqual(s, 201, p)
        c.adopt(h, p)
        return c

    def create_user(self, admin, email, pw=MEMBER_PW, role="user"):
        s, _, p, _ = admin.request("POST", "/api/v1/auth/users", {
            "email": email, "password": pw, "role": role,
            "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        return p["data"]["user"]["id"]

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

    def pause_after(self, obj, name):
        """Pause after the next obj.name call returns."""
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"done": False}

        def wrapper(*args, **kwargs):
            result = orig(*args, **kwargs)
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(15)
            return result

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: setattr(obj, name, orig))
        return entered, release

    def pause_before(self, obj, name):
        """Pause before the next obj.name call runs."""
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(15)
            return orig(*args, **kwargs)

        setattr(obj, name, wrapper)
        self.addCleanup(lambda: setattr(obj, name, orig))
        return entered, release

    def evict(self, app, user_id=1, change_password=True):
        """Compromise response committed by a second instance pair."""
        auth2 = AuthService(str(app.db_path), TEST_AUTH)
        keys2 = ApiKeyService(str(app.db_path))
        try:
            if change_password:
                auth2.change_password(user_id, ADMIN_PW, NEW_PW)
            else:
                auth2.revoke_all_sessions(user_id)
            keys2.revoke_all_for_owner(
                str(user_id),
                actor=KeyActor(user_id=str(user_id), is_admin=True))
        finally:
            auth2.close()
            keys2.close()

    def make_table(self, admin, name="items"):
        s, _, p, _ = admin.request("POST", "/api/v1/tables", {
            "name": name,
            "columns": [{"name": "title", "type": "text"}]})
        self.assertEqual(s, 201, p)

    def rows(self, app, name="items"):
        return app.tables.list_rows(
            name, TableActor(user_id="1", role="admin"),
            limit=100)["rows"]


class TestStepUpCrossInstance(Base):
    def test_admin_key_mint_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        # Legit sensitive mint works.
        s, _, p, _ = admin.request("POST", "/api/v1/api-keys", {
            "name": "legit", "scopes": ["admin:*"],
            "ttl_seconds": None, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/api-keys", {
                "name": "stale", "scopes": ["admin:*"],
                "ttl_seconds": None, "admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertNotIn("raw_key", json.dumps(p))
        names = [k.name for k in app.api_keys.list_keys(
            KeyActor(user_id="1", is_admin=True))]
        self.assertNotIn("stale", names)

    def test_deactivate_and_activate_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member = self.create_user(admin, "member@example.com")
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", f"/api/v1/auth/users/{member}/deactivate",
            {"admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.auth.get_user(member)["is_active"])

    def test_audit_export_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, _, payload = admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        self.assertGreater(len(payload), 200)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "GET", "/api/v1/audit/export",
            headers={"X-Admin-Password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, payload = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertLess(len(payload), 400)  # error envelope only

    def test_last_admin_cross_instance(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        admin_b = self.create_user(
            admin, "admin2@example.com", ADMIN_PW, role="admin")
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", f"/api/v1/auth/users/{admin_b}/deactivate",
            {"admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        auth2 = AuthService(str(app.db_path), TEST_AUTH)
        try:
            auth2.set_user_active(1, False)
        finally:
            auth2.close()
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(app.auth.count_active_admins(), 1)
        self.assertTrue(app.auth.get_user(admin_b)["is_active"])
        # Library guard: sole remaining admin cannot be deactivated.
        with self.assertRaises(LastAdminRefused):
            app.auth.set_user_active(admin_b, False)

    def test_permission_widening_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        # Legit widening with proof works.
        s, _, p, _ = admin.request(
            "PATCH", "/api/v1/tables/items/permissions",
            {"read_rule": "member", "admin_password": ADMIN_PW})
        self.assertEqual(s, 200, p)
        # Narrow back (session-only), then stale widening refuses.
        s, _, p, _ = admin.request(
            "PATCH", "/api/v1/tables/items/permissions",
            {"read_rule": "admin"})
        self.assertEqual(s, 200, p)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "PATCH", "/api/v1/tables/items/permissions",
            {"read_rule": "public", "owner_only": False,
             "admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        desc = app.tables.describe_table(
            "items", TableActor(user_id="1", role="admin"))
        self.assertEqual(desc["read_rule"], "admin")
        self.assertTrue(desc["owner_only"])

    def test_webhook_create_refused_after_eviction(self):
        app = self.make_app(
            webhook_resolver=lambda host: [PUBLIC_IP])
        admin = self.setup_admin(app)
        body = {"name": "hook",
                "url": "https://hooks.example.com/gb",
                "admin_password": ADMIN_PW}
        s, _, p, _ = admin.request("POST", "/api/v1/webhooks", body)
        self.assertEqual(s, 201, p)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/webhooks",
            {**body, "name": "stale"}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        names = [e["name"] for e in app.webhooks.list_endpoints()]
        self.assertNotIn("stale", names)

    def test_backup_download_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(s, 201, p)
        name = p["data"]["backup"]["filename"]
        s, _, _, payload = admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW})
        self.assertEqual(s, 200)
        self.assertGreater(len(payload), 1000)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, payload = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertLess(len(payload), 400)

    def test_job_enqueue_destructive_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/jobs/webhooks.prune",
            {"admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(
            [j for j in app.jobs.list_jobs(limit=50)
             if j["name"] == "webhooks.prune"], [])

    def test_backup_schedule_disable_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request("POST", "/api/v1/backup/schedule", {
            "enabled": True, "cadence": "daily",
            "daily_at": "02:30", "retention": 7})
        self.assertEqual(s, 200, p)
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/backup/schedule", {
                "enabled": False, "cadence": "daily",
                "daily_at": "02:30", "retention": 7,
                "admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertTrue(app.backup_schedule_status()["enabled"])

    def test_cross_owner_key_revoke_rotate_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        member = self.create_user(admin, "member@example.com")
        s, _, p, _ = admin.request("POST", "/api/v1/api-keys", {
            "name": "member-key", "scopes": ["read:items"],
            "ttl_seconds": 3600, "owner_id": member,
            "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        entered, release = self.pause_after(
            app.auth, "verify_user_password")
        t, box = self.spawn(lambda: admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}",
            {"admin_password": ADMIN_PW}))
        self.assertTrue(entered.wait(10))
        self.evict(app)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        info = app.api_keys.get_key(
            KeyActor(user_id="1", is_admin=True), key_id)
        self.assertIsNone(info.revoked_at)


class TestMutationCrossInstance(Base):
    def test_session_insert_refused_after_logout_all(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables/items/rows", {"title": "legit"})
        self.assertEqual(s, 201, p)
        entered, release = self.pause_before(app.tables, "insert")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/tables/items/rows",
            {"title": "stale-row"}))
        self.assertTrue(entered.wait(10))
        self.evict(app, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(
            [r["title"] for r in self.rows(app)], ["legit"])

    def test_key_insert_refused_after_key_revoke(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request("POST", "/api/v1/api-keys", {
            "name": "writer", "scopes": ["admin:items"],
            "ttl_seconds": 3600, "admin_password": ADMIN_PW})
        self.assertEqual(s, 201, p)
        raw = p["data"]["raw_key"]
        client = Client(app)
        entered, release = self.pause_before(app.tables, "insert")
        t, box = self.spawn(lambda: client.request(
            "POST", "/api/v1/tables/items/rows",
            {"title": "key-row"},
            headers={"Authorization": f"Bearer {raw}"}))
        self.assertTrue(entered.wait(10))
        keys2 = ApiKeyService(str(app.db_path))
        try:
            keys2.revoke_all_for_owner(
                "1", actor=KeyActor(user_id="1", is_admin=True))
        finally:
            keys2.close()
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(p["error"]["code"], "invalid_api_key")
        self.assertEqual(self.rows(app), [])

    def test_update_delete_create_table_refused(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/tables/items/rows", {"title": "orig"})
        self.assertEqual(s, 201, p)
        row_id = p["data"]["row"]["id"]
        entered, release = self.pause_before(app.tables, "update")
        t, box = self.spawn(lambda: admin.request(
            "PATCH", f"/api/v1/tables/items/rows/{row_id}",
            {"title": "stale"}))
        self.assertTrue(entered.wait(10))
        self.evict(app, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(self.rows(app)[0]["title"], "orig")

        app2 = self.make_app()
        admin2 = self.setup_admin(app2)
        entered, release = self.pause_before(
            app2.tables, "create_table")
        t, box = self.spawn(lambda: admin2.request(
            "POST", "/api/v1/tables", {
                "name": "stale_table",
                "columns": [{"name": "title", "type": "text"}]}))
        self.assertTrue(entered.wait(10))
        self.evict(app2, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertNotIn(
            "stale_table",
            app2.tables.list_tables(
                TableActor(user_id="1", role="admin")))

    def test_csv_import_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        self.make_table(admin)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/files?filename=data.csv",
            b"title\nstale-import\n", raw=True)
        self.assertEqual(s, 201, p)
        file_id = p["data"]["file"]["id"]
        entered, release = self.pause_before(
            app.tables, "insert_many")
        t, box = self.spawn(lambda: admin.request(
            "POST", "/api/v1/tables/items/import",
            {"file_id": file_id}))
        self.assertTrue(entered.wait(10))
        self.evict(app, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(self.rows(app), [])

    def test_file_delete_and_upload_refused_after_eviction(self):
        app = self.make_app()
        admin = self.setup_admin(app)
        s, _, p, _ = admin.request(
            "POST", "/api/v1/files?filename=asli.txt",
            b"namaste", raw=True)
        self.assertEqual(s, 201, p)
        file_id = p["data"]["file"]["id"]
        entered, release = self.pause_before(
            app.auth, "actor_write_guard")
        t, box = self.spawn(lambda: admin.request(
            "DELETE", f"/api/v1/files/{file_id}", {}))
        self.assertTrue(entered.wait(10))
        self.evict(app, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(
            len(app.storage.list_files("1")), 1)

        app2 = self.make_app()
        admin2 = self.setup_admin(app2)
        entered, release = self.pause_before(
            app2.auth, "actor_write_guard")
        t, box = self.spawn(lambda: admin2.request(
            "POST", "/api/v1/files?filename=stale.txt",
            b"stale", raw=True))
        self.assertTrue(entered.wait(10))
        self.evict(app2, change_password=False)
        release.set()
        s, _, p, _ = self.finish(t, box)
        self.assertEqual(s, 401, p)
        self.assertEqual(app2.storage.list_files("1"), [])

    def test_guard_blocks_eviction_until_act_completes(self):
        # The other ordering: guard taken first, eviction waits
        # behind it and then completes (never interleaves).
        app = self.make_app()
        admin = self.setup_admin(app)
        token = admin.cookie.split("=", 1)[1]
        order = []
        auth2 = AuthService(str(app.db_path), TEST_AUTH)
        self.addCleanup(auth2.close)

        def evict_thread():
            auth2.revoke_all_sessions(1)
            order.append("evicted")

        with app.auth.actor_write_guard(
                1, actor_session_token=token, require_admin=True):
            t, box = self.spawn(evict_thread)
            t.join(0.5)
            self.assertTrue(t.is_alive(),
                            "eviction interleaved with guard")
            order.append("act-done")
        self.finish(t, box)
        self.assertEqual(order, ["act-done", "evicted"])
        with self.assertRaises(ActorEvicted):
            with app.auth.actor_write_guard(
                    1, actor_session_token=token, require_admin=True):
                pass


if __name__ == "__main__":
    unittest.main()
