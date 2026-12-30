"""Task 539 — Audit23 auth Mediums M1+M2+M3+M4 regressions.

M1: restore fence exempted eviction, but the swap silently
   reverted acknowledged deactivate / password-change / MFA
   disable / MFA reset during staging. Those acts now refuse
   typed 503 at act time during staging -- except against the
   restoring admin, whose eviction still lands and aborts the
   swap. Logout/logout-all always land (swap revokes sessions).
M2: fence was dispatch/write-lock only. Slow-body login and
   MFA-login now refuse typed at act time (and if a restore
   started mid-authenticate); a backup download during staging
   leaves a live audit entry after the swap; the scheduled
   report job defers and re-enqueues instead of failing raw.
M3: backup verify was presence-only for storage metadata.
   Row sha256/size contradicting the archived bytes now fail
   verify, as does a corrupt/non-SQLite metadata.sqlite3 (or
   one without a files table).
M4: wizard/reports SPA state survived logout. clearAllSecrets
   now clears all per-user state + rendered DOM; loadWizard /
   loadReports clear when unauthorised; login as a different
   user drops the previous user's state. (Static checks: no
   browser in this suite; node --check covers syntax.)

Fake data/temp dirs/loopback only; no external calls.
Run: python3 -m unittest tests.test_audit23_auth_task539 -v
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, create_backup, verify_backup)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
PW2 = "Naya-Kitaab!" + "Ghoda-" + "43x"
EMAIL = "admin@example.com"
ADMIN2 = "admin2@example.com"
MEMBER = "member@example.com"
MEMBER2 = "member2@example.com"


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True, headers=None,
            raw=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        hdrs, data = dict(headers or {}), raw
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "DELETE", "PATCH", "PUT"):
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
        return resp.status, out, parsed, payload

    def adopt(self, headers, payload):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]


class AppBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.app = GharBaseApp(Path(self.td.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=CFG)
        self.app.start()
        self.addCleanup(self.app.close)
        self.addCleanup(self.app.stop)
        self.admin = Client(self.app)
        status, headers, payload, _ = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": EMAIL, "password": PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            cookie=False)
        assert status == 201, payload
        self.admin.adopt(headers, payload)

    def login(self, email, password=PW):
        client = Client(self.app)
        status, headers, payload, _ = client.req(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password}, cookie=False)
        if status == 200 and payload["data"].get("csrf_token"):
            client.adopt(headers, payload)
        return status, client, payload

    def make_backup(self):
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, payload)
        name = payload["data"]["backup"]["filename"]
        return name, (self.app.backups_dir / name).read_bytes()

    def start_paused_restore(self, archive):
        entered, release = threading.Event(), threading.Event()
        orig = self.app.verify_uploaded_backup
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(25)
            return orig(*args, **kwargs)

        self.app.verify_uploaded_backup = wrapper
        self.addCleanup(
            setattr, self.app, "verify_uploaded_backup", orig)
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req(
                "POST", "/api/v1/backup/restore", raw=archive,
                headers={"Content-Type": "application/zip",
                         "X-Confirm-Restore": "RESTORE",
                         "X-Admin-Password": PW})))
        thread.start()
        self.assertTrue(entered.wait(10), "restore never staged")
        self.assertTrue(self.app._write_lock.fence_active)
        return thread, release, box

    def finish_restore(self, thread, release, box):
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        return box["r"]

    def audit_rows(self):
        db = self.app.data_dir / "audit.db"
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            return conn.execute(
                "SELECT action, result, target, details_json "
                "FROM audit_events ORDER BY seq").fetchall()
        finally:
            conn.close()

    def assert_refused_restore(self, status, payload):
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"],
                         "restore_in_progress")


class TestM1EvictionDuringStaging(AppBase):
    def test_revertable_eviction_refused_not_reverted(self):
        member = self.app.auth.create_user(MEMBER, PW, role="user")
        _name, archive = self.make_backup()
        status, mem, _ = self.login(MEMBER)
        self.assertEqual(status, 200)

        thread, release, box = self.start_paused_restore(archive)
        # Every revertable eviction act refuses typed 503...
        status, _, payload, _ = mem.req(
            "POST", "/api/v1/auth/change-password",
            {"current_password": PW, "new_password": PW2})
        self.assert_refused_restore(status, payload)
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate",
            {"admin_password": PW})
        self.assert_refused_restore(status, payload)
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/auth/users/{member['id']}/reset-mfa",
            {"password": PW})
        self.assert_refused_restore(status, payload)
        status, _, payload, _ = mem.req(
            "POST", "/api/v1/auth/mfa/disable",
            {"password": PW, "code": "000000"})
        self.assert_refused_restore(status, payload)
        # ...while logout still lands (swap revokes sessions).
        status, _, payload, _ = mem.req(
            "POST", "/api/v1/auth/logout", {})
        self.assertEqual(status, 200, payload)

        status, _, payload, _ = self.finish_restore(
            thread, release, box)
        self.assertEqual(status, 200, payload)
        self.assertFalse(self.app._write_lock.fence_active)
        # Nothing was acknowledged-then-reverted: the refused
        # password change never happened, member still active
        # on the old password, and the acts work now.
        status, _mem2, _ = self.login(MEMBER, PW)
        self.assertEqual(status, 200)
        status, _, _ = self.login(MEMBER, PW2)
        self.assertEqual(status, 401)
        status, admin2, _ = self.login(EMAIL)
        self.assertEqual(status, 200)
        status, _, payload, _ = admin2.req(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate",
            {"admin_password": PW})
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["data"]["user"]["is_active"])

    def test_acting_admin_eviction_aborts_swap(self):
        self.app.auth.create_user(ADMIN2, PW, role="admin")
        member = self.app.auth.create_user(MEMBER, PW, role="user")
        _name, archive = self.make_backup()
        status, admin2, _ = self.login(ADMIN2)
        self.assertEqual(status, 200)
        admin_id = [u for u in self.app.auth.list_users()
                    if u["email"] == EMAIL][0]["id"]

        thread, release, box = self.start_paused_restore(archive)
        # Deactivating the restoring admin still lands...
        status, _, payload, _ = admin2.req(
            "POST", f"/api/v1/auth/users/{admin_id}/deactivate",
            {"admin_password": PW})
        self.assertEqual(status, 200, payload)
        # ...and aborts the swap; the fence lowers.
        status, _, payload, _ = self.finish_restore(
            thread, release, box)
        self.assertEqual(status, 401, payload)
        self.assertFalse(self.app._write_lock.fence_active)
        # No swap happened: acting admin stays deactivated,
        # member login unaffected.
        status, _, _ = self.login(EMAIL)
        self.assertEqual(status, 401)
        status, _, _ = self.login(MEMBER)
        self.assertEqual(status, 200)
        self.assertIsNotNone(member)


class TestM2FenceCoverage(AppBase):
    def slow_body_socket(self, path, body_dict, extra_headers=b""):
        body = json.dumps(body_dict).encode()
        sock = socket.create_connection(
            (self.app.host, self.app.port), timeout=20)
        sock.sendall(
            f"POST {path} HTTP/1.1\r\n".encode()
            + b"Host: 127.0.0.1\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + extra_headers
            + b"Connection: close\r\n\r\n" + body[:10])
        return sock, body

    def finish_socket(self, sock, body):
        sock.sendall(body[10:])
        resp = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            resp += chunk
        sock.close()
        status = int(resp.split(b" ", 2)[1])
        return status, resp

    def test_slow_body_login_and_mfa_login_refused(self):
        member = self.app.auth.create_user(MEMBER, PW, role="user")
        self.app.auth.create_user(MEMBER2, PW, role="user")
        # Enrol MFA for MEMBER directly, then get a challenge.
        enrol = self.app.auth.begin_mfa_enrolment(
            member["id"], PW, keep_session_token=None)
        secret = enrol["secret"]
        self.app.auth.confirm_mfa_enrolment(
            member["id"],
            totp_at(decode_secret_b32(secret), time.time()),
            keep_session_token=None, password=PW)
        _name, archive = self.make_backup()
        status, _c, payload = self.login(MEMBER)
        self.assertEqual(status, 200)
        self.assertTrue(payload["data"]["mfa_required"])
        challenge = payload["data"]["challenge_token"]
        code = totp_at(decode_secret_b32(secret), time.time())

        # Both requests pass dispatch, bodies held incomplete.
        login_sock, login_body = self.slow_body_socket(
            "/api/v1/auth/login",
            {"email": MEMBER2, "password": PW})
        mfa_sock, mfa_body = self.slow_body_socket(
            "/api/v1/auth/login/mfa",
            {"challenge_token": challenge, "code": code})
        time.sleep(0.5)

        thread, release, box = self.start_paused_restore(archive)
        status, resp = self.finish_socket(login_sock, login_body)
        self.assertEqual(status, 503, resp)
        self.assertIn(b"restore_in_progress", resp)
        status, resp = self.finish_socket(mfa_sock, mfa_body)
        self.assertEqual(status, 503, resp)
        self.assertIn(b"restore_in_progress", resp)

        status, _, payload, _ = self.finish_restore(
            thread, release, box)
        self.assertEqual(status, 200, payload)
        # Login works again after the fence lowers.
        status, _, _ = self.login(MEMBER2)
        self.assertEqual(status, 200)

    def test_download_and_logout_audit_survive_swap(self):
        self.app.auth.create_user(MEMBER, PW, role="user")
        name, archive = self.make_backup()
        status, mem, _ = self.login(MEMBER)
        self.assertEqual(status, 200)

        thread, release, box = self.start_paused_restore(archive)
        status, _, _payload, raw = self.admin.req(
            "GET", f"/api/v1/backup/{name}/download",
            headers={"X-Admin-Password": PW})
        self.assertEqual(status, 200)
        self.assertGreater(len(raw), 0)
        status, _, payload, _ = mem.req(
            "POST", "/api/v1/auth/logout", {})
        self.assertEqual(status, 200, payload)

        status, _, payload, _ = self.finish_restore(
            thread, release, box)
        self.assertEqual(status, 200, payload)
        rows = self.audit_rows()
        downloads = [r for r in rows if r[0] == "backup.download"]
        self.assertEqual(len(downloads), 1, rows)
        self.assertEqual(downloads[0][1], "success")
        self.assertEqual(downloads[0][2], name)
        self.assertTrue(
            json.loads(downloads[0][3]).get("during_restore"))
        logouts = [r for r in rows if r[0] == "auth.logout"]
        self.assertEqual(len(logouts), 1, rows)

    def test_scheduled_report_defers_and_requeues(self):
        _name, archive = self.make_backup()
        thread, release, box = self.start_paused_restore(archive)
        result = self.app.run_scheduled_report(
            {"cadence": "daily", "daily_at": "08:00", "weekday": 0,
             "retention": 30, "deliver_outbox": False})
        self.assertEqual(result.get("deferred"), True, result)
        self.assertEqual(result.get("reason"),
                         "restore_in_progress")

        status, _, payload, _ = self.finish_restore(
            thread, release, box)
        self.assertEqual(status, 200, payload)
        # The deferred report was re-enqueued into the live
        # jobs.db and runs (worker) or at least sits queued --
        # never a raw failure / dead-letter.
        deadline = time.time() + 10
        seen = []
        while time.time() < deadline:
            seen = [j for j in self.app.jobs.list_jobs(limit=50)
                    if j["name"] == "report.scheduled"]
            if seen and seen[0]["status"] in ("done", "queued",
                                              "running"):
                break
            time.sleep(0.2)
        self.assertTrue(seen, "deferred report never re-enqueued")
        self.assertNotEqual(seen[0]["status"], "dead", seen)


FID = "ab" * 16


def make_tree(td, *, row_sha="correct", row_size="correct",
              content=b"hello-bytes", metadata_bytes=None,
              metadata_table=True):
    data = Path(td) / "data"
    (data / "storage" / "files" / FID[:2]).mkdir(parents=True)
    conn = sqlite3.connect(data / "gharbase.db")
    conn.execute("CREATE TABLE t (id INTEGER)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit()
    conn.close()
    if metadata_bytes is not None:
        (data / "storage" / "metadata.sqlite3").write_bytes(
            metadata_bytes)
    else:
        conn = sqlite3.connect(data / "storage" / "metadata.sqlite3")
        if metadata_table:
            conn.execute(
                "CREATE TABLE files (id TEXT PRIMARY KEY, "
                "owner_id TEXT, filename TEXT, extension TEXT, "
                "size INTEGER, sha256 TEXT)")
            sha = (hashlib.sha256(content).hexdigest()
                   if row_sha == "correct" else row_sha)
            size = len(content) if row_size == "correct" else row_size
            conn.execute(
                "INSERT INTO files VALUES (?,?,?,?,?,?)",
                (FID, "1", "note.txt", ".txt", size, sha))
        else:
            conn.execute("CREATE TABLE other (id INTEGER)")
        conn.commit()
        conn.close()
    if content is not None:
        (data / "storage" / "files" / FID[:2]
         / (FID + ".txt")).write_bytes(content)
    return data


class TestM3BackupVerifyCrossCheck(unittest.TestCase):
    def create(self, data, td):
        out = Path(td) / "b.zip"
        create_backup(data, data / "gharbase.db", out)
        return out

    def test_matching_row_verifies(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.create(make_tree(td), td)
            self.assertIsNotNone(verify_backup(out))

    def test_uppercase_row_sha_verifies(self):
        content = b"hello-bytes"
        with tempfile.TemporaryDirectory() as td:
            data = make_tree(
                td, content=content,
                row_sha=hashlib.sha256(content).hexdigest().upper())
            out = self.create(data, td)
            self.assertIsNotNone(verify_backup(out))

    def tamper_metadata(self, archive, td, mutate):
        """Rewrite a good archive's metadata entry (manifest
        hashes fixed, aux block dropped) so verify_backup itself
        -- not create's self-verification -- is what refuses."""
        with zipfile.ZipFile(archive) as zf:
            entries = {name: zf.read(name)
                       for name in zf.namelist()}
        manifest = json.loads(entries["manifest.json"])
        meta_name = [e["path"] for e in manifest["files"]
                     if e["restore_path"]
                     == "storage/metadata.sqlite3"][0]
        entries[meta_name] = mutate(entries[meta_name], td)
        for entry in manifest["files"]:
            if entry["path"] == meta_name:
                entry["size"] = len(entries[meta_name])
                entry["sha256"] = hashlib.sha256(
                    entries[meta_name]).hexdigest()
        manifest["total_bytes"] = sum(
            e["size"] for e in manifest["files"])
        manifest["auxiliary_databases"] = [
            a for a in manifest.get("auxiliary_databases", [])
            if a["restore_path"] != "storage/metadata.sqlite3"]
        entries["manifest.json"] = json.dumps(manifest).encode()
        out = Path(td) / "tampered.zip"
        with zipfile.ZipFile(out, "w") as zf:
            for name, blob in entries.items():
                zf.writestr(name, blob)
        return out

    def mutate_row(self, td, **fields):
        def mutate(blob, _td):
            path = Path(td) / "meta-mutate.sqlite3"
            path.write_bytes(blob)
            conn = sqlite3.connect(path)
            for column, value in fields.items():
                conn.execute(
                    f"UPDATE files SET {column} = ?", (value,))
            conn.commit()
            conn.close()
            return path.read_bytes()
        return mutate

    def test_sha_mismatch_fails_verify(self):
        with tempfile.TemporaryDirectory() as td:
            # Create refuses too (self-verification), loudly.
            data = make_tree(td, row_sha="0" * 64,
                             content=b"tampered-content")
            with self.assertRaises(BackupError):
                self.create(data, td)
        with tempfile.TemporaryDirectory() as td:
            good = self.create(make_tree(td), td)
            bad = self.tamper_metadata(
                good, td, self.mutate_row(td, sha256="0" * 64))
            with self.assertRaises(BackupError):
                verify_backup(bad)

    def test_size_mismatch_fails_verify(self):
        with tempfile.TemporaryDirectory() as td:
            data = make_tree(td, row_size=9999)
            with self.assertRaises(BackupError):
                self.create(data, td)
        with tempfile.TemporaryDirectory() as td:
            good = self.create(make_tree(td), td)
            bad = self.tamper_metadata(
                good, td, self.mutate_row(td, size=9999))
            with self.assertRaises(BackupError):
                verify_backup(bad)

    def test_corrupt_metadata_fails_verify(self):
        with tempfile.TemporaryDirectory() as td:
            data = make_tree(td,
                             metadata_bytes=b"not-a-sqlite-db" * 10)
            with self.assertRaises(BackupError):
                self.create(data, td)
        with tempfile.TemporaryDirectory() as td:
            good = self.create(make_tree(td), td)
            bad = self.tamper_metadata(
                good, td,
                lambda _blob, _td: b"not-a-sqlite-db" * 10)
            with self.assertRaises(BackupError):
                verify_backup(bad)

    def test_metadata_without_files_table_fails_verify(self):
        with tempfile.TemporaryDirectory() as td:
            data = make_tree(td, metadata_table=False)
            with self.assertRaises(BackupError):
                self.create(data, td)
        with tempfile.TemporaryDirectory() as td:
            good = self.create(make_tree(td), td)

            def no_files(_blob, _td):
                path = Path(td) / "meta-nofiles.sqlite3"
                conn = sqlite3.connect(path)
                conn.execute("CREATE TABLE other (id INTEGER)")
                conn.commit()
                conn.close()
                return path.read_bytes()

            bad = self.tamper_metadata(good, td, no_files)
            with self.assertRaises(BackupError):
                verify_backup(bad)

    def test_null_row_values_presence_only(self):
        # Poisoned-row shape: nothing well-formed to contradict,
        # presence check still applies and passes here.
        with tempfile.TemporaryDirectory() as td:
            data = make_tree(td, row_sha=None, row_size=None)
            out = self.create(data, td)
            self.assertIsNotNone(verify_backup(out))


class TestM4DashboardStateClear(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = (ROOT / "gharbase" / "dashboard" / "app.js") \
            .read_text(encoding="utf-8")

    def function_body(self, name):
        match = re.search(
            r"function " + name + r"\([^)]*\) \{", self.js)
        self.assertIsNotNone(match, name)
        start = match.end()
        depth = 1
        pos = start
        while depth:
            char = self.js[pos]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            pos += 1
        return self.js[start:pos]

    def test_clear_all_secrets_clears_per_user_state(self):
        body = self.function_body("clearAllSecrets")
        self.assertIn("clearPerUserState()", body)

    def test_per_user_reset_covers_sensitive_state(self):
        body = (self.function_body("clearPerUserState")
                + self.function_body("clearWizardState")
                + self.function_body("clearReportState"))
        for needle in ("state.wizPreview = null",
                       "state.wizFileId = null",
                       "state.wizBackups = []",
                       "state.wizTables = []",
                       "state.reportViewing = null",
                       "state.lastReportSchedule = null",
                       "state.lastRows = []",
                       "state.csvPreview = null",
                       "state.lastBackups = []",
                       "data-sample", "report-history",
                       "renderWizard()", "renderReportViewer(null"):
            self.assertIn(needle, body)

    def test_loaders_clear_when_unauthorised(self):
        wizard = self.function_body("loadWizard")
        self.assertIn("clearWizardState()", wizard)
        self.assertIn("state.wizBackups = []", wizard)
        reports = self.function_body("loadReports")
        self.assertIn("clearReportState()", reports)

    def test_login_as_different_user_clears(self):
        body = self.function_body("afterAuth")
        self.assertIn("clearPerUserState()", body)


if __name__ == "__main__":
    unittest.main()
