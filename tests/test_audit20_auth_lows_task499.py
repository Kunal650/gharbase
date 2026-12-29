"""Task 499 — Audit20 auth Lows L1-L4 regressions.

L1 plain reads disclosed after cross-instance eviction (rows list,
   audit query, users list, MFA status, ... authenticate once,
   compute, disclose); _ok now revalidates the recorded read
   identity on fresh rows before disclosing.
L2 backup-create post-act guard deleted the new file on refusal
   but retention prune + success audit had already landed; both
   are deferred into the guard.
L3 duplicate X-Forwarded-For/-Proto last-wins; HTTP layer refuses
   duplicates (400) and proxy.py distrusts them.
L4 locked revoke_session/revoke_all_sessions/cleanup/prune leaked
   an open transaction; the next login failed once. All roll back.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit20_auth_lows_task499 -v
"""
from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig, AuthService  # noqa: E402
from gharbase.proxy import (  # noqa: E402
    resolve_client_ip, resolve_forwarded_proto)

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True, headers=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=30)
        hdrs, data = dict(headers or {}), None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH"):
            hdrs["X-CSRF-Token"] = self.csrf
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload)
        except ValueError:
            parsed = None
        return resp.status, out, parsed

    def adopt(self, headers, payload):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]

    def login(self):
        status, headers, payload = self.req(
            "POST", "/api/v1/auth/login",
            {"email": "admin@example.com", "password": PW},
            cookie=False)
        assert status == 200, payload
        self.adopt(headers, payload)


class AppCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.app = GharBaseApp(Path(self.td.name) / "data",
                               host="127.0.0.1", port=0, auth_config=CFG)
        self.app.start()
        self.addCleanup(self.app.close)
        self.addCleanup(self.app.stop)
        self.admin = Client(self.app)
        status, headers, payload = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            cookie=False)
        assert status == 201, payload
        self.admin.adopt(headers, payload)

    def other(self):
        svc = AuthService(str(self.app.db_path), CFG)
        self.addCleanup(svc.close)
        return svc

    def paused(self, obj, name):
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
        self.addCleanup(setattr, obj, name, orig)
        return entered, release

    def run_paused(self, entered, release, fn, during):
        box = {}
        thread = threading.Thread(
            target=lambda: box.update(result=fn()))
        thread.start()
        self.assertTrue(entered.wait(10))
        during()
        release.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        return box["result"]


class TestL1PlainReads(AppCase):
    def _seed_table(self):
        self.admin.req("POST", "/api/v1/tables",
                       {"name": "notes",
                        "columns": [{"name": "title", "type": "text"}]})
        self.admin.req("PATCH", "/api/v1/tables/notes/permissions",
                       {"read_rule": "member", "write_rule": "member",
                        "owner_only": False, "admin_password": PW})
        self.admin.req("POST", "/api/v1/tables/notes/rows",
                       {"title": "secret-note"})

    def test_rows_list_after_eviction_refused(self):
        self._seed_table()
        # Normal read still works.
        status, _, payload = self.admin.req(
            "GET", "/api/v1/tables/notes/rows")
        self.assertEqual(status, 200, payload)
        entered, release = self.paused(self.app.tables, "list_rows")
        other = self.other()
        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("GET", "/api/v1/tables/notes/rows"),
            lambda: other.revoke_all_sessions(1))
        self.assertEqual(status, 401, payload)
        self.assertNotIn("secret-note", json.dumps(payload))

    def test_audit_query_after_eviction_refused(self):
        entered, release = self.paused(self.app.audit, "query")
        other = self.other()
        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("GET", "/api/v1/audit?limit=5"),
            lambda: other.revoke_all_sessions(1))
        self.assertEqual(status, 401, payload)

    def test_users_list_and_mfa_status_after_eviction_refused(self):
        other = self.other()
        entered, release = self.paused(self.app.auth, "list_users")
        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("GET", "/api/v1/auth/users"),
            lambda: other.revoke_all_sessions(1))
        self.assertEqual(status, 401, payload)
        self.admin.login()
        entered, release = self.paused(self.app.auth, "mfa_status")
        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("GET", "/api/v1/auth/mfa/status"),
            lambda: other.revoke_all_sessions(1))
        self.assertEqual(status, 401, payload)
        # Fresh login: plain reads work again.
        self.admin.login()
        status, _, payload = self.admin.req("GET", "/api/v1/auth/me")
        self.assertEqual(status, 200, payload)

    def test_role_change_during_read_refused(self):
        self._seed_table()
        entered, release = self.paused(self.app.tables, "list_rows")

        def demote():
            conn = sqlite3.connect(str(self.app.db_path))
            conn.execute("UPDATE users SET role='user' WHERE id=1")
            conn.commit()
            conn.close()

        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("GET", "/api/v1/tables/notes/rows"),
            demote)
        self.assertEqual(status, 401, payload)
        self.assertNotIn("secret-note", json.dumps(payload))


class TestL2BackupCreate(AppCase):
    def _plant(self, count=21):
        self.app.backups_dir.mkdir(parents=True, exist_ok=True)
        planted = []
        for i in range(count):
            name = (f"gharbase-backup-202001{i + 1:02d}"
                    "T000000.000000Z.zip")
            (self.app.backups_dir / name).write_bytes(b"fake-old")
            planted.append(name)
        return planted

    def test_evicted_create_prunes_nothing_and_audits_no_success(self):
        planted = self._plant()
        entered, release = threading.Event(), threading.Event()
        orig = self.app.create_backup_file

        def wrapper(*args, **kwargs):
            result = orig(*args, **kwargs)
            entered.set()
            release.wait(15)
            return result

        self.app.create_backup_file = wrapper
        self.addCleanup(setattr, self.app, "create_backup_file", orig)
        other = self.other()
        status, _, payload = self.run_paused(
            entered, release,
            lambda: self.admin.req("POST", "/api/v1/backup", {}),
            lambda: other.revoke_all_sessions(1))
        self.assertEqual(status, 401, payload)
        remaining = sorted(q.name for q in
                           self.app.backups_dir.glob("*.zip"))
        self.assertEqual(remaining, sorted(planted))
        page = self.app.audit.query(caller_role="admin",
                                    action="backup.create", limit=5)
        self.assertEqual(
            [e for e in page["events"] if e["result"] == "success"],
            [])

    def test_normal_create_still_prunes_and_audits_success(self):
        planted = self._plant()
        status, _, payload = self.admin.req("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, payload)
        self.assertNotIn("_pending_finalize",
                         payload["data"]["backup"])
        remaining = sorted(q.name for q in
                           self.app.backups_dir.glob("*.zip"))
        self.assertEqual(len(remaining), 20)  # newest-20 cap applied
        self.assertNotIn(planted[0], remaining)
        page = self.app.audit.query(caller_role="admin",
                                    action="backup.create", limit=5)
        self.assertTrue(any(e["result"] == "success"
                            for e in page["events"]))


class Headers:
    def __init__(self, mapping):
        self.mapping = mapping

    def get_all(self, name):
        return self.mapping.get(name, [])

    def get(self, name):
        values = self.mapping.get(name, [])
        return values[0] if values else None


class TestL3DuplicateForwarded(AppCase):
    def test_proxy_distrusts_duplicate_instances(self):
        headers = Headers({
            "X-Forwarded-For": ["198.51.100.1, 203.0.113.7",
                                "192.0.2.99"],
            "X-Forwarded-Proto": ["http", "https"]})
        self.assertEqual(
            resolve_client_ip("127.0.0.1", headers,
                              trusted_proxy=True), "127.0.0.1")
        self.assertIsNone(
            resolve_forwarded_proto("127.0.0.1", headers,
                                    trusted_proxy=True))
        # Single comma-joined instance still resolves last entry.
        single = Headers({
            "X-Forwarded-For": ["198.51.100.1, 203.0.113.7"],
            "X-Forwarded-Proto": ["http, https"]})
        self.assertEqual(
            resolve_client_ip("127.0.0.1", single,
                              trusted_proxy=True), "203.0.113.7")
        self.assertEqual(
            resolve_forwarded_proto("127.0.0.1", single,
                                    trusted_proxy=True), "https")

    def test_http_duplicate_forwarded_refused_400(self):
        for name, values in (
                ("X-Forwarded-For", ("203.0.113.7", "192.0.2.99")),
                ("X-Forwarded-Proto", ("http", "https"))):
            conn = http.client.HTTPConnection(
                self.app.host, self.app.port, timeout=10)
            conn.putrequest("GET", "/health")
            for value in values:
                conn.putheader(name, value)
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            conn.close()
            self.assertEqual(resp.status, 400, name)


class TestL4LockedRevokeRollback(unittest.TestCase):
    def test_locked_revoke_family_leaves_no_transaction(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "gharbase.db")
            a, b = AuthService(db, CFG), AuthService(db, CFG)
            try:
                a.create_first_admin(
                    "admin@example.com", PW,
                    a.issue_first_admin_setup_token())
                sess = a.create_session(1)
                # Same locked shape, shorter wait for the test.
                b._conn.execute("PRAGMA busy_timeout = 200")
                entered, release = threading.Event(), threading.Event()

                def hold():
                    with a.actor_write_guard(
                            1, actor_session_token=sess):
                        entered.set()
                        release.wait(20)

                thread = threading.Thread(target=hold)
                thread.start()
                self.assertTrue(entered.wait(5))
                try:
                    for call in (b.cleanup_expired_sessions,
                                 b.prune_login_throttle):
                        with self.assertRaises(
                                sqlite3.OperationalError):
                            call()
                        self.assertFalse(b._conn.in_transaction)
                    # Merge v71: revoke_all/revoke_session carry
                    # Audit20 auth M1 retry (Task 495) -- eviction
                    # waits out the guard and lands, never a raw
                    # locked error and never a leaked transaction.
                    b.revoke_all_sessions(1)
                    self.assertFalse(b._conn.in_transaction)
                    b.revoke_session(sess)
                    self.assertFalse(b._conn.in_transaction)
                finally:
                    release.set()
                    thread.join(5)
                # First login after the guard releases works (the
                # leaked transaction used to fail it once).
                result = b.authenticate("admin@example.com", PW,
                                        ip="127.0.0.1")
                self.assertTrue(result.get("session_token"))
            finally:
                a.close()
                b.close()


if __name__ == "__main__":
    unittest.main()
