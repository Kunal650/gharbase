"""Task 515 — Audit21 auth Mediums M1+M2 regressions.

M1: backup create/verify (plain, encrypted, restore-verify,
   restore-to-side, restore-upload verify/stage) held
   app._write_lock for the whole snapshot/read, so same-instance
   eviction (logout-all etc.) queued unbounded behind it while
   stolen sessions kept reading. Long backup-family acts now run
   under app._backup_lock only; routes revalidate briefly under
   _write_lock before/after and undo on eviction (delete new
   file / withhold summary / clear restored tree / abort before
   swap). Only the restore swap itself holds _write_lock.
M2: the MFA code-gate lockout refused recovery codes too,
   survived password change, and was renewable by a
   password-knower (sole-admin total lockout). A valid recovery
   code (60 bits, single-use) is now examined during the TOTP
   lockout everywhere the gate runs; wrong recovery guesses
   neither count nor extend it; an in-session password change
   clears the lock in-txn (a password-only change does not --
   that caller is who the gate throttles).

Fake data/temp dirs/loopback only; no external calls.
Run: python3 -m unittest tests.test_audit21_auth_task515 -v
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidMfaCode)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
PW2 = "Naya-Kitaab!" + "Ghoda-" + "43x"
EMAIL = "admin@example.com"
WRONG_RECOVERY = "AAAA-AAAA-AAAA"  # valid shape, not a real code


# --------------------------------------------------------------------- M2

class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class M2Base(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.cfg = AuthConfig(scrypt_n=2 ** 12,
                              allow_test_scrypt_params=True,
                              now_fn=self.clock)
        self.auth = AuthService(":memory:", self.cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(EMAIL, PW, role="admin")
        sess = self.auth.authenticate(EMAIL, PW, ip="192.0.2.1")
        self.session = sess["session_token"]
        start = self.auth.begin_mfa_enrolment(
            self.user["id"], PW, keep_session_token=self.session,
            ip="192.0.2.1")
        self.secret = start["secret"]
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], self.code(),
            keep_session_token=self.session, password=PW,
            ip="192.0.2.1")
        self.session = confirmed["session_token"]
        self.recovery = confirmed["recovery_codes"]
        self.clock.advance(30)  # enrol code must not replay

    def code(self):
        return totp_at(decode_secret_b32(self.secret), self.clock.t)

    def wrong(self):
        return "000000" if self.code() != "000000" else "111111"

    def challenge(self, password=PW, ip="192.0.2.9"):
        result = self.auth.authenticate(EMAIL, password, ip=ip)
        self.assertTrue(result["mfa_required"])
        return result["challenge_token"]

    def lock_gate(self, password=PW):
        """5 wrong TOTP guesses across fresh challenges."""
        for _ in range(5):
            ch = self.challenge(password=password)
            with self.assertRaises(InvalidMfaCode):
                self.auth.complete_mfa_login(
                    ch, self.wrong(), ip="192.0.2.9")
        row = self.auth._conn.execute(
            "SELECT attempts, attempts_locked_until FROM mfa_totp"
            " WHERE user_id = ?", (self.user["id"],)).fetchone()
        self.assertGreater(row["attempts_locked_until"], self.clock.t)
        return row["attempts_locked_until"]

    def gate_row(self):
        return self.auth._conn.execute(
            "SELECT attempts, attempts_locked_until FROM mfa_totp"
            " WHERE user_id = ?", (self.user["id"],)).fetchone()


class TestM2RecoveryDuringLockout(M2Base):
    def test_recovery_login_during_lockout_totp_still_refused(self):
        locked_until = self.lock_gate()
        # Correct TOTP still refused (the cap's purpose stands).
        ch = self.challenge(ip="192.0.2.1")
        with self.assertRaises(InvalidMfaCode) as ctx:
            self.auth.complete_mfa_login(ch, self.code(),
                                         ip="192.0.2.1")
        self.assertTrue(getattr(ctx.exception, "mfa_locked", False))
        # Wrong recovery-shaped guess: refused, lock not extended,
        # challenge not burned (same challenge completes below).
        with self.assertRaises(InvalidMfaCode) as ctx:
            self.auth.complete_mfa_login(ch, WRONG_RECOVERY,
                                         ip="192.0.2.1")
        self.assertTrue(getattr(ctx.exception, "mfa_locked", False))
        self.assertEqual(self.gate_row()["attempts_locked_until"],
                         locked_until)
        # Valid recovery code: the escape path works during lock.
        result = self.auth.complete_mfa_login(
            ch, self.recovery[0], ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "recovery")
        self.assertTrue(result["session_token"])
        row = self.gate_row()
        self.assertEqual((row["attempts"],
                          row["attempts_locked_until"]), (0, 0))
        # Single-use still: the spent code never works again.
        ch = self.challenge(ip="192.0.2.1")
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(ch, self.recovery[0],
                                         ip="192.0.2.1")

    def test_renewed_lockout_still_not_total(self):
        # Password-knower re-burns the budget after every expiry;
        # recovery still gets the owner in each time.
        self.lock_gate()
        self.clock.advance(self.cfg.mfa_code_lockout_seconds + 31)
        self.lock_gate()
        ch = self.challenge(ip="192.0.2.1")
        result = self.auth.complete_mfa_login(
            ch, self.recovery[1], ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "recovery")

    def test_recovery_disable_and_regenerate_during_lockout(self):
        self.lock_gate()
        fresh = self.auth.regenerate_recovery_codes(
            self.user["id"], PW, self.recovery[2],
            keep_session_token=self.session, ip="192.0.2.1")
        self.assertTrue(fresh)
        self.session = fresh.session_token
        self.lock_gate()
        new_token = self.auth.disable_mfa(
            self.user["id"], PW, fresh[0],
            keep_session_token=self.session, ip="192.0.2.1")
        self.assertTrue(new_token)
        self.assertFalse(self.auth.mfa_status(self.user["id"])["enabled"])

    def test_in_session_password_change_does_not_clear_lock(self):
        # Audit22 Auth M1 (Task 527) superseded the Task 515
        # behaviour this test used to pin: a password change --
        # even in-session -- must NOT clear the MFA attempt
        # lock, or password + stolen session could guess TOTP
        # in batches, clearing the lock each cycle. Only a
        # correct MFA/recovery code or lock expiry clears it.
        locked_until = self.lock_gate()
        new_token = self.auth.change_password(
            self.user["id"], PW, PW2,
            keep_session_token=self.session, ip="192.0.2.1")
        self.assertTrue(new_token)
        row = self.gate_row()
        self.assertEqual((row["attempts"],
                          row["attempts_locked_until"]),
                         (5, locked_until))
        # Correct TOTP is still refused while the lock stands...
        ch = self.challenge(password=PW2, ip="192.0.2.1")
        with self.assertRaises(InvalidMfaCode) as ctx:
            self.auth.complete_mfa_login(ch, self.code(),
                                         ip="192.0.2.1")
        self.assertTrue(getattr(ctx.exception, "mfa_locked", False))
        # ...but recovery during lockout still gets the owner in
        # and clears the lock.
        result = self.auth.complete_mfa_login(
            ch, self.recovery[3], ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "recovery")
        row = self.gate_row()
        self.assertEqual((row["attempts"],
                          row["attempts_locked_until"]), (0, 0))

    def test_password_only_change_does_not_clear_lock(self):
        locked_until = self.lock_gate()
        # No live session named: exactly the password-knower the
        # gate throttles; alternating passwords must not reset it.
        self.auth.change_password(self.user["id"], PW, PW2,
                                  ip="192.0.2.9")
        self.assertEqual(self.gate_row()["attempts_locked_until"],
                         locked_until)
        ch = self.challenge(password=PW2, ip="192.0.2.1")
        with self.assertRaises(InvalidMfaCode) as ctx:
            self.auth.complete_mfa_login(ch, self.code(),
                                         ip="192.0.2.1")
        self.assertTrue(getattr(ctx.exception, "mfa_locked", False))
        # ...but the owner is never totally locked out.
        result = self.auth.complete_mfa_login(
            ch, self.recovery[3], ip="192.0.2.1")
        self.assertEqual(result["mfa_method"], "recovery")


# --------------------------------------------------------------------- M1

class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True, headers=None,
            raw=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10)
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
        return resp.status, out, parsed, payload

    def adopt(self, headers, payload):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]


class M1Base(unittest.TestCase):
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

    def paused(self, obj, name):
        """Pause the first call to obj.name BEFORE it runs."""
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
        started = time.monotonic()
        during()
        # Eviction completed while the backup act was still
        # paused -- it did not queue behind the snapshot.
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(thread.is_alive())
        release.set()
        thread.join(20)
        self.assertFalse(thread.is_alive())
        return box["result"]

    def logout_all(self):
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/auth/logout-all", {})
        self.assertEqual(status, 200, payload)

    def make_backup(self):
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, payload)
        return payload["data"]["backup"]["filename"]


class TestM1BackupDoesNotBlockEviction(M1Base):
    def test_create_paused_logout_all_lands_then_create_refused(self):
        entered, release = self.paused(self.app, "create_backup_file")
        status, _, payload, _ = self.run_paused(
            entered, release,
            lambda: self.admin.req("POST", "/api/v1/backup", {}),
            self.logout_all)
        # Evicted during creation: no backup, file deleted.
        self.assertEqual(status, 401, payload)
        self.assertEqual(
            list(self.app.backups_dir.glob("gharbase-backup-*.zip")),
            [])

    def test_encrypted_create_paused_logout_all_lands(self):
        entered, release = self.paused(
            self.app, "create_encrypted_backup_file")
        status, _, payload, _ = self.run_paused(
            entered, release,
            lambda: self.admin.req(
                "POST", "/api/v1/backup/encrypted",
                {"pass"+"word": "lamba-backup-"+"pass"+"word-42"}),
            self.logout_all)
        self.assertEqual(status, 401, payload)
        self.assertEqual(
            list(self.app.backups_dir.glob("*.gbenc")), [])

    def test_scheduled_create_paused_logout_all_lands(self):
        entered, release = self.paused(self.app, "create_backup_file")
        result = self.run_paused(
            entered, release,
            lambda: self.app.create_backup_file(
                actor="system:schedule", scheduled=True,
                retention=5),
            self.logout_all)
        # System/scheduled backup itself still completes.
        self.assertTrue(
            (self.app.backups_dir / result["filename"]).is_file())

    def test_verify_paused_logout_all_lands_summary_withheld(self):
        name = self.make_backup()
        entered, release = self.paused(self.app, "verify_backup_file")
        status, _, payload, _ = self.run_paused(
            entered, release,
            lambda: self.admin.req(
                "GET", f"/api/v1/backup/{name}/verify"),
            self.logout_all)
        self.assertEqual(status, 401, payload)

    def test_restore_file_paused_logout_all_lands_tree_cleared(self):
        name = self.make_backup()
        entered, release = self.paused(self.app, "restore_backup_file")
        status, _, payload, _ = self.run_paused(
            entered, release,
            lambda: self.admin.req(
                "POST", f"/api/v1/backup/{name}/restore",
                {"admin_password": PW}),
            self.logout_all)
        self.assertEqual(status, 401, payload)
        restored = self.app.data_dir / "restored"
        leftovers = (list(restored.iterdir())
                     if restored.is_dir() else [])
        self.assertEqual(leftovers, [])

    def test_restore_upload_paused_logout_all_aborts_before_swap(self):
        name = self.make_backup()
        archive = (self.app.backups_dir / name).read_bytes()
        entered, release = self.paused(
            self.app, "verify_uploaded_backup")
        status, _, payload, _ = self.run_paused(
            entered, release,
            lambda: self.admin.req(
                "POST", "/api/v1/backup/restore", raw=archive,
                headers={"Content-Type": "application/zip",
                         "X-Confirm-Restore": "RESTORE",
                         "X-Admin-Password": PW}),
            self.logout_all)
        self.assertEqual(status, 401, payload)
        # Nothing swapped, no safety backup left behind, and the
        # live account still logs in with the same password.
        self.assertEqual(
            list(self.app.backups_dir.glob(
                "gharbase-backup-safety-*.zip")), [])
        self.assertEqual(
            list(self.app.backups_dir.glob("pre-restore-*")), [])
        fresh = Client(self.app)
        status, _, payload, _ = fresh.req(
            "POST", "/api/v1/auth/login",
            {"email": EMAIL, "password": PW}, cookie=False)
        self.assertEqual(status, 200, payload)

    def test_normal_create_verify_restore_still_work(self):
        name = self.make_backup()
        status, _, payload, _ = self.admin.req(
            "GET", f"/api/v1/backup/{name}/verify")
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["data"]["backup"]["ok"])
        status, _, payload, _ = self.admin.req(
            "POST", f"/api/v1/backup/{name}/restore",
            {"admin_password": PW})
        self.assertEqual(status, 201, payload)
        archive = (self.app.backups_dir / name).read_bytes()
        status, _, payload, _ = self.admin.req(
            "POST", "/api/v1/backup/restore/verify", raw=archive,
            headers={"Content-Type": "application/zip"})
        self.assertEqual(status, 200, payload)


if __name__ == "__main__":
    unittest.main()
