"""Task 527 — Audit22 auth Mediums M1+M2+M3 regressions.

M1: in-session password change cleared the MFA attempt lock, so
   password + stolen session could guess TOTP in batches forever.
   No password change clears the lock now; recovery codes during
   lockout (Audit21 M2) remain the escape path.
M2: backup create under _backup_lock only skewed storage
   metadata vs file bytes (row without bytes in a verify-passing
   archive; ordinary delete failed the run). Create reconciles
   metadata against payload, records concurrent-change skips,
   retries bounded on late changes; verify cross-checks rows
   against archived bytes.
M3: restore-from-upload staging accepted writes the swap then
   silently discarded. A restore fence refuses mutating routes
   typed 503 during staging; reads and eviction stay exempt.

Fake data/temp dirs/loopback only; no external calls.
Run: python3 -m unittest tests.test_audit22_auth_task527 -v
"""
from __future__ import annotations

import hashlib
import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import gharbase.backup as backup_mod  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidMfaCode)
from gharbase.backup import (  # noqa: E402
    BackupError, TamperedBackupError, create_backup, verify_backup)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
PW2 = "Naya-Kitaab!" + "Ghoda-" + "43x"
EMAIL = "admin@example.com"


# --------------------------------------------------------------------- M1

class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class TestM1PasswordChangeKeepsMfaLock(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.cfg = AuthConfig(scrypt_n=2 ** 12,
                              allow_test_scrypt_params=True,
                              now_fn=self.clock)
        self.auth = AuthService(":memory:", self.cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(EMAIL, PW, role="admin")
        sess = self.auth.authenticate(EMAIL, PW, ip="192.0.2.1")
        start = self.auth.begin_mfa_enrolment(
            self.user["id"], PW,
            keep_session_token=sess["session_token"], ip="192.0.2.1")
        self.secret = start["secret"]
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], self.code(),
            keep_session_token=sess["session_token"],
            password=PW, ip="192.0.2.1")
        self.session = confirmed["session_token"]
        self.recovery = confirmed["recovery_codes"]
        self.clock.advance(30)

    def code(self):
        return totp_at(decode_secret_b32(self.secret), self.clock.t)

    def wrong(self):
        return "000000" if self.code() != "000000" else "111111"

    def challenge(self, password):
        result = self.auth.authenticate(EMAIL, password,
                                        ip="192.0.2.1")
        self.assertTrue(result["mfa_required"])
        return result["challenge_token"]

    def lock_gate(self, password):
        for _ in range(5):
            ch = self.challenge(password)
            with self.assertRaises(InvalidMfaCode):
                self.auth.complete_mfa_login(ch, self.wrong(),
                                             ip="192.0.2.1")

    def gate_row(self):
        return self.auth._conn.execute(
            "SELECT attempts, attempts_locked_until FROM mfa_totp"
            " WHERE user_id = ?", (self.user["id"],)).fetchone()

    def test_alternating_passwords_never_reset_guess_budget(self):
        self.lock_gate(PW)
        locked_until = self.gate_row()["attempts_locked_until"]
        self.assertGreater(locked_until, self.clock.t)
        # Two in-session alternations (the Audit22 cycle): the
        # lock and attempt count survive both.
        token = self.auth.change_password(
            self.user["id"], PW, PW2,
            keep_session_token=self.session, ip="192.0.2.1")
        self.assertTrue(token)
        row = self.gate_row()
        self.assertEqual((row["attempts"],
                          row["attempts_locked_until"]),
                         (5, locked_until))
        token = self.auth.change_password(
            self.user["id"], PW2, PW,
            keep_session_token=token, ip="192.0.2.1")
        self.assertTrue(token)
        row = self.gate_row()
        self.assertEqual((row["attempts"],
                          row["attempts_locked_until"]),
                         (5, locked_until))
        # Correct TOTP still refused; no fresh guessing batch.
        ch = self.challenge(PW)
        with self.assertRaises(InvalidMfaCode) as ctx:
            self.auth.complete_mfa_login(ch, self.code(),
                                         ip="192.0.2.1")
        self.assertTrue(getattr(ctx.exception, "mfa_locked", False))
        # Recovery during lockout still works (Audit21 escape).
        result = self.auth.complete_mfa_login(
            ch, self.recovery[0], ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "recovery")

    def test_lock_still_expires_and_totp_works(self):
        self.lock_gate(PW)
        self.auth.change_password(
            self.user["id"], PW, PW2,
            keep_session_token=self.session, ip="192.0.2.1")
        self.clock.advance(self.cfg.mfa_code_lockout_seconds + 31)
        ch = self.challenge(PW2)
        result = self.auth.complete_mfa_login(
            ch, self.code(), ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "totp")


# ------------------------------------------------------------------ M2 + M3

class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True, headers=None,
            raw=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=15)
        hdrs, data = dict(headers or {}), raw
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
        status, headers, payload = self.admin.req(
            "POST", "/api/v1/setup",
            {"email": EMAIL, "password": PW,
             "setup_token": self.app.issue_setup_token_if_needed()},
            cookie=False)
        assert status == 201, payload
        self.admin.adopt(headers, payload)

    def paused(self, obj, name):
        entered, release = threading.Event(), threading.Event()
        orig = getattr(obj, name)
        state = {"done": False}

        def wrapper(*args, **kwargs):
            if not state["done"]:
                state["done"] = True
                entered.set()
                release.wait(20)
            return orig(*args, **kwargs)

        setattr(obj, name, wrapper)
        self.addCleanup(setattr, obj, name, orig)
        return entered, release

    def upload(self, name, content):
        status, _, payload = self.admin.req(
            "POST", f"/api/v1/files?filename={name}", raw=content,
            headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 201, payload)
        return payload["data"]["file"]["id"]

    def archive_state(self, filename):
        """(zip names, metadata rows, manifest) of a backup."""
        zpath = self.app.backups_dir / filename
        with zipfile.ZipFile(zpath) as zf:
            names = zf.namelist()
            manifest = json.loads(zf.read("manifest.json"))
            meta = [n for n in names
                    if n.endswith("storage/metadata.sqlite3")]
            meta_bytes = zf.read(meta[0]) if meta else b""
        rows = []
        if meta_bytes:
            with tempfile.NamedTemporaryFile(
                    suffix=".sqlite3", delete=False) as fh:
                fh.write(meta_bytes)
                mpath = fh.name
            try:
                conn = sqlite3.connect(mpath)
                conn.row_factory = sqlite3.Row
                rows = [dict(r) for r in conn.execute(
                    "SELECT id, original_name FROM files")]
                conn.close()
            finally:
                Path(mpath).unlink(missing_ok=True)
        return names, rows, manifest


class TestM2BackupConsistency(AppBase):
    def test_upload_during_backup_ships_row_and_bytes(self):
        self.upload("pehla.txt", b"pehla file content\n")
        entered, release = self.paused(
            backup_mod, "_snapshot_database")
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req("POST", "/api/v1/backup", {})))
        thread.start()
        self.assertTrue(entered.wait(10))
        up_id = self.upload("doosra.txt", b"doosra file content\n")
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        status, _, payload = box["r"]
        self.assertEqual(status, 201, payload)
        name = payload["data"]["backup"]["filename"]
        names, rows, _manifest = self.archive_state(name)
        self.assertIn(up_id, [r["id"] for r in rows])
        self.assertTrue(
            any(up_id in n for n in names),
            f"bytes for {up_id} absent from {names}")
        status, _, payload = self.admin.req(
            "GET", f"/api/v1/backup/{name}/verify")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["data"]["backup"]["ok"])

    def test_delete_during_backup_does_not_fail_run(self):
        fid = self.upload("gupt.txt", b"gupt file content\n")
        entered, release = self.paused(
            backup_mod, "_snapshot_database")
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req("POST", "/api/v1/backup", {})))
        thread.start()
        self.assertTrue(entered.wait(10))
        status, _, payload = self.admin.req(
            "DELETE", f"/api/v1/files/{fid}", {})
        self.assertEqual(status, 200, payload)
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        status, _, payload = box["r"]
        self.assertEqual(status, 201, payload)
        name = payload["data"]["backup"]["filename"]
        names, rows, manifest = self.archive_state(name)
        # Consistent either way, and in fact both are gone (the
        # vanished payload is a recorded skip or a bounded
        # whole-snapshot retry -- never a failed run or a
        # row-without-bytes archive).
        self.assertNotIn(fid, [r["id"] for r in rows])
        self.assertFalse(any(fid in n for n in names))
        self.assertIsInstance(
            manifest.get("skipped_changed_during_backup"), list)
        status, _, payload = self.admin.req(
            "GET", f"/api/v1/backup/{name}/verify")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["data"]["backup"]["ok"])

    def test_scheduled_backup_survives_ordinary_delete(self):
        fid = self.upload("roz.txt", b"roz file content\n")
        entered, release = self.paused(
            backup_mod, "_snapshot_database")
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.app.create_backup_file(
                actor="system:schedule", scheduled=True,
                retention=5)))
        thread.start()
        self.assertTrue(entered.wait(10))
        status, _, payload = self.admin.req(
            "DELETE", f"/api/v1/files/{fid}", {})
        self.assertEqual(status, 200, payload)
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        self.assertTrue(
            (self.app.backups_dir / box["r"]["filename"]).is_file())
        verify_backup(self.app.backups_dir / box["r"]["filename"])

    def test_verify_refuses_row_without_bytes(self):
        fid = self.upload("akela.txt", b"akela file content\n")
        status, _, payload = self.admin.req("POST", "/api/v1/backup",
                                            {})
        self.assertEqual(status, 201, payload)
        good = self.app.backups_dir / \
            payload["data"]["backup"]["filename"]
        # Rebuild the archive without the file's bytes, manifest
        # counts fixed so only the metadata cross-check can catch
        # it (the Audit22 skewed-archive shape).
        bad = Path(self.td.name) / "skewed.zip"
        with zipfile.ZipFile(good) as zin:
            manifest = json.loads(zin.read("manifest.json"))
            removed = [e for e in manifest["files"]
                       if fid in e["restore_path"]]
            self.assertEqual(len(removed), 1)
            manifest["files"] = [
                e for e in manifest["files"] if e not in removed]
            manifest["file_count"] = len(manifest["files"])
            manifest["total_bytes"] = sum(
                e["size"] for e in manifest["files"])
            with zipfile.ZipFile(bad, "w") as zout:
                zout.writestr("manifest.json", json.dumps(manifest))
                for info in zin.infolist():
                    if info.filename == "manifest.json" or \
                            fid in info.filename:
                        continue
                    zout.writestr(info.filename,
                                  zin.read(info.filename))
        with self.assertRaises(TamperedBackupError):
            verify_backup(bad)
        # The untouched archive still verifies.
        verify_backup(good)


class TestM2BackupUnits(unittest.TestCase):
    def test_orphan_storage_bytes_excluded_and_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            orphan_id = "a" * 32
            orphan = data / "storage" / "files" / "aa" / \
                (orphan_id + ".txt")
            orphan.parent.mkdir(parents=True)
            orphan.write_bytes(b"orphan bytes\n")
            meta = sqlite3.connect(
                data / "storage" / "metadata.sqlite3")
            meta.execute(
                "CREATE TABLE files (id TEXT PRIMARY KEY, "
                "owner_id TEXT, original_name TEXT, "
                "extension TEXT, content_type TEXT, size INTEGER, "
                "sha256 TEXT, created_at TEXT)")
            meta.commit()
            meta.close()
            out = Path(td) / "backup.zip"
            manifest = create_backup(data, None, out)
            rel = f"storage/files/aa/{orphan_id}.txt"
            self.assertIn(
                rel, manifest["skipped_changed_during_backup"])
            self.assertNotIn(
                rel, [e["restore_path"] for e in manifest["files"]])
            verify_backup(out)

    def test_row_without_live_bytes_dropped_from_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            (data / "storage" / "files").mkdir(parents=True)
            file_id = "b" * 32
            content = b"missing bytes\n"
            meta = sqlite3.connect(
                data / "storage" / "metadata.sqlite3")
            meta.execute(
                "CREATE TABLE files (id TEXT PRIMARY KEY, "
                "owner_id TEXT, original_name TEXT, "
                "extension TEXT, content_type TEXT, size INTEGER, "
                "sha256 TEXT, created_at TEXT)")
            meta.execute(
                "INSERT INTO files VALUES (?, '1', 'x.txt', '.txt',"
                " 'text/plain', ?, ?, '2026-01-01')",
                (file_id, len(content),
                 hashlib.sha256(content).hexdigest()))
            meta.commit()
            meta.close()
            out = Path(td) / "backup.zip"
            manifest = create_backup(data, None, out)
            self.assertIn(
                f"storage/files/bb/{file_id}.txt",
                manifest["skipped_changed_during_backup"])
            # Live metadata untouched; archive verifies (row gone
            # from the snapshot copy, counts agree).
            verify_backup(out)
            conn = sqlite3.connect(
                data / "storage" / "metadata.sqlite3")
            self.assertEqual(conn.execute(
                "SELECT COUNT(*) FROM files").fetchone()[0], 1)
            conn.close()

    def test_create_retries_bounded_on_change(self):
        calls = {"n": 0}
        orig = backup_mod._create_backup_once

        def flaky(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] < 3:
                raise backup_mod._ChangedDuringBackup("changed")
            return {"file_count": 0}

        backup_mod._create_backup_once = flaky
        try:
            result = create_backup("data", None, "out.zip")
        finally:
            backup_mod._create_backup_once = orig
        self.assertEqual(result, {"file_count": 0})
        self.assertEqual(calls["n"], 3)

        calls["n"] = 0

        def always(*args, **kwargs):
            calls["n"] += 1
            raise backup_mod._ChangedDuringBackup("changed")

        backup_mod._create_backup_once = always
        try:
            with self.assertRaises(BackupError):
                create_backup("data", None, "out.zip")
        finally:
            backup_mod._create_backup_once = orig
        self.assertEqual(calls["n"], 3)


class TestM3RestoreFence(AppBase):
    def make_table_and_backup(self):
        status, _, payload = self.admin.req(
            "POST", "/api/v1/tables",
            {"name": "notes", "columns": [
                {"name": "title", "type": "text", "required": True}]})
        self.assertIn(status, (200, 201), payload)
        status, _, payload = self.admin.req(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "before-backup"})
        self.assertEqual(status, 201, payload)
        status, _, payload = self.admin.req("POST", "/api/v1/backup",
                                            {})
        self.assertEqual(status, 201, payload)
        name = payload["data"]["backup"]["filename"]
        return (self.app.backups_dir / name).read_bytes()

    def test_write_during_staging_refused_not_discarded(self):
        archive = self.make_table_and_backup()
        writer = Client(self.app)
        status, headers, payload = writer.req(
            "POST", "/api/v1/auth/login",
            {"email": EMAIL, "password": PW}, cookie=False)
        self.assertEqual(status, 200, payload)
        writer.adopt(headers, payload)
        entered, release = self.paused(
            self.app, "verify_uploaded_backup")
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req(
                "POST", "/api/v1/backup/restore", raw=archive,
                headers={"Content-Type": "application/zip",
                         "X-Confirm-Restore": "RESTORE",
                         "X-Admin-Password": PW})))
        thread.start()
        self.assertTrue(entered.wait(10))
        # Mutations refuse typed; reads still work.
        status, _, payload = writer.req(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "during-restore"})
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"],
                         "restore_in_progress")
        status, _, payload = writer.req(
            "POST", "/api/v1/files?filename=x.txt", raw=b"x\n",
            headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"],
                         "restore_in_progress")
        fresh = Client(self.app)
        status, _, payload = fresh.req(
            "POST", "/api/v1/auth/login",
            {"email": EMAIL, "password": PW}, cookie=False)
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"],
                         "restore_in_progress")
        status, _, payload = writer.req(
            "GET", "/api/v1/tables/notes/rows")
        self.assertEqual(status, 200, payload)
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        status, _, payload = box["r"]
        self.assertEqual(status, 200, payload)
        # Fence lowered after the swap: login + write work again,
        # and only the pre-backup row is there.
        fresh = Client(self.app)
        status, headers, payload = fresh.req(
            "POST", "/api/v1/auth/login",
            {"email": EMAIL, "password": PW}, cookie=False)
        self.assertEqual(status, 200, payload)
        fresh.adopt(headers, payload)
        status, _, payload = fresh.req(
            "GET", "/api/v1/tables/notes/rows")
        titles = [r["title"] for r in payload["data"]["rows"]]
        self.assertEqual(titles, ["before-backup"])
        status, _, payload = fresh.req(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "after-restore"})
        self.assertEqual(status, 201, payload)

    def test_eviction_during_staging_still_lands(self):
        archive = self.make_table_and_backup()
        entered, release = self.paused(
            self.app, "verify_uploaded_backup")
        box = {}
        thread = threading.Thread(target=lambda: box.update(
            r=self.admin.req(
                "POST", "/api/v1/backup/restore", raw=archive,
                headers={"Content-Type": "application/zip",
                         "X-Confirm-Restore": "RESTORE",
                         "X-Admin-Password": PW})))
        thread.start()
        self.assertTrue(entered.wait(10))
        status, _, payload = self.admin.req(
            "POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(status, 200, payload)
        release.set()
        thread.join(30)
        self.assertFalse(thread.is_alive())
        # Evicted admin's restore aborts before the swap.
        status, _, payload = box["r"]
        self.assertEqual(status, 401, payload)
        self.assertFalse(self.app._write_lock.fence_active)

    def test_failed_restore_lowers_fence(self):
        self.make_table_and_backup()
        status, _, payload = self.admin.req(
            "POST", "/api/v1/backup/restore", raw=b"not a zip",
            headers={"Content-Type": "application/zip",
                     "X-Confirm-Restore": "RESTORE",
                     "X-Admin-Password": PW})
        self.assertEqual(status, 400, payload)
        self.assertFalse(self.app._write_lock.fence_active)
        status, _, payload = self.admin.req(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "still-writable"})
        self.assertEqual(status, 201, payload)


if __name__ == "__main__":
    unittest.main()
