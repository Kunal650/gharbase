#!/usr/bin/env python3
"""Task 543 (auth slice) — Audit23 auth Lows L1-L4 regressions.

L1 poisoned MFA attempts counters (confirm + challenge) raised raw
   TypeError and leaked BEGIN IMMEDIATE.
L2 skipped_changed_during_backup never surfaced in create result,
   audit details, or dashboard/wizard.
L3 API-key mint/rotate/revoke retry held the service lock, queueing
   verify for up to 30 s behind a locked DB.
L4 wizard mapping/mode changes rode a stale dry-run preview.

Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit23_auth_lows_task543 -v
"""
from __future__ import annotations

import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor, ApiKeyService, InvalidApiKey, KeyNotLive, RateLimited)
from gharbase.app import GharBaseApp, _backup_skipped_summary  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidMfaCode)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


def enrol(auth, uid):
    begin = auth.begin_mfa_enrolment(uid, PW)
    secret = decode_secret_b32(begin["secret"])
    code = totp_at(secret, time.time())
    auth.confirm_mfa_enrolment(uid, code, password=PW)
    return secret


class TestL1PoisonedMfaAttempts(unittest.TestCase):
    def test_confirm_poisoned_attempts_burns_and_recovers(self):
        for poison in ("x", -3, b"\x01\x02"):
            with self.subTest(poison=repr(poison)), \
                    tempfile.TemporaryDirectory() as td:
                db = str(Path(td) / "auth.db")
                auth = AuthService(db, CFG)
                uid = auth.create_user(
                    "a@example.com", PW, role="user")["id"]
                auth.begin_mfa_enrolment(uid, PW)
                conn = sqlite3.connect(db)
                conn.execute(
                    "UPDATE mfa_totp SET attempts = ?"
                    " WHERE user_id = ?", (poison, uid))
                conn.commit()
                conn.close()
                with self.assertRaises(InvalidMfaCode):
                    auth.confirm_mfa_enrolment(
                        uid, "000000", password=PW)
                self.assertFalse(auth._conn.in_transaction)
                # Full-budget shape: pending enrolment burned.
                self.assertFalse(auth.mfa_status(uid)["pending"])
                # Subsequent auth acts work (no leaked transaction).
                auth.create_user("b@example.com", PW, role="user")
                auth.authenticate("b@example.com", PW)

    def test_confirm_correct_code_with_poisoned_attempts(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "auth.db")
            auth = AuthService(db, CFG)
            uid = auth.create_user(
                "a@example.com", PW, role="user")["id"]
            begin = auth.begin_mfa_enrolment(uid, PW)
            secret = decode_secret_b32(begin["secret"])
            conn = sqlite3.connect(db)
            conn.execute(
                "UPDATE mfa_totp SET attempts = 'x'"
                " WHERE user_id = ?", (uid,))
            conn.commit()
            conn.close()
            result = auth.confirm_mfa_enrolment(
                uid, totp_at(secret, time.time()), password=PW)
            self.assertTrue(result["enabled"])
            self.assertFalse(auth._conn.in_transaction)

    def test_challenge_poisoned_attempts_burns_and_recovers(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "auth.db")
            auth = AuthService(db, CFG)
            uid = auth.create_user(
                "a@example.com", PW, role="user")["id"]
            enrol(auth, uid)
            login = auth.authenticate("a@example.com", PW)
            self.assertTrue(login["mfa_required"])
            conn = sqlite3.connect(db)
            conn.execute(
                "UPDATE mfa_challenges SET attempts = 'x'")
            conn.commit()
            conn.close()
            with self.assertRaises(InvalidMfaCode):
                auth.complete_mfa_login(
                    login["challenge_token"], "000000")
            self.assertFalse(auth._conn.in_transaction)
            # Challenge burned (full budget); fresh login still works.
            login2 = auth.authenticate("a@example.com", PW)
            self.assertTrue(login2["mfa_required"])


class TestL2SkippedSurfaces(unittest.TestCase):
    def test_summary_bounded_and_shape_safe(self):
        summary = _backup_skipped_summary({
            "skipped_changed_during_backup":
                [f"storage/files/{i}.txt" for i in range(25)]
                + [123, None],
            "skipped_non_regular": ["x" * 500],
        })
        self.assertEqual(summary["skipped_changed_count"], 25)
        self.assertEqual(
            len(summary["skipped_changed_during_backup"]), 20)
        self.assertTrue(summary["skipped_changed_truncated"])
        self.assertEqual(summary["skipped_non_regular_count"], 1)
        self.assertEqual(len(summary["skipped_non_regular"][0]), 200)
        empty = _backup_skipped_summary({"skipped_changed_during_backup":
                                         "nope"})
        self.assertEqual(empty["skipped_changed_count"], 0)

    def test_create_result_and_audit_carry_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            app = GharBaseApp(Path(td) / "data", host="127.0.0.1",
                              port=0, auth_config=CFG)
            orphan_id = "a" * 32
            orphan = (app.data_dir / "storage" / "files" / "aa"
                      / (orphan_id + ".txt"))
            orphan.parent.mkdir(parents=True, exist_ok=True)
            orphan.write_bytes(b"orphan bytes\n")
            result = app.create_backup_file(actor="admin@example.com")
            rel = f"storage/files/aa/{orphan_id}.txt"
            self.assertGreaterEqual(result["skipped_changed_count"], 1)
            self.assertIn(rel, result["skipped_changed_during_backup"])
            self.assertIn("skipped_non_regular_count", result)
            events = app.audit.query(
                caller_role="admin", action="backup.create",
                limit=10)["events"]
            success = [e for e in events
                       if e["result"] == "success"]
            self.assertTrue(success)
            details = success[-1]["details"]
            self.assertGreaterEqual(details["skipped_changed_count"], 1)
            self.assertIn(rel, details["skipped_changed_during_backup"])

    def test_dashboard_warns_trilingual_textcontent(self):
        for key in ("backup_skipped_warn", "csv_preview_stale"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn("function backupSkippedWarning(data)", JS)
        self.assertIn("flashBackupDone(data", JS)
        # All four create surfaces warn (start, backup page,
        # encrypted, wizard).
        self.assertGreaterEqual(JS.count("flashBackupDone("), 5)
        self.assertIn('el("data-backup-status").textContent = warn', JS)
        self.assertNotIn("inner" + "HTML", JS)


class TestL3ApiKeyLock(unittest.TestCase):
    def _locked_db(self, td):
        db = str(Path(td) / "keys.db")
        svc = ApiKeyService(db)
        actor = Actor(user_id="1", is_admin=True)
        created = svc.create_key(actor, "k1", ["read:notes"])
        other = sqlite3.connect(db)
        other.execute("BEGIN IMMEDIATE")
        other.execute("UPDATE api_keys SET name = name WHERE 1 = 0")
        return svc, actor, created, other

    def test_verify_not_queued_behind_mint_retry(self):
        with tempfile.TemporaryDirectory() as td:
            svc, actor, created, other = self._locked_db(td)
            outcome = {}

            def mint():
                try:
                    outcome["mint"] = svc.create_key(
                        actor, "k2", ["read:notes"])
                except BaseException as exc:  # noqa: BLE001
                    outcome["mint_err"] = exc

            thread = threading.Thread(target=mint, daemon=True)
            thread.start()
            time.sleep(0.5)
            # Reads are not queued behind the retrying mint.
            t0 = time.monotonic()
            self.assertEqual(len(svc.list_keys(actor)), 1)
            self.assertLess(time.monotonic() - t0, 2.0)
            # Verify answers bounded (typed RateLimited while the
            # cross-instance writer holds the DB), never 30 s.
            t0 = time.monotonic()
            with self.assertRaises(RateLimited):
                svc.verify(created.raw_key)
            self.assertLess(time.monotonic() - t0, 2.5)
            other.rollback()
            other.close()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertNotIn("mint_err", outcome)
            # Exactly one new key; verify works again.
            self.assertEqual(len(svc.list_keys(actor)), 2)
            svc.verify(created.raw_key)
            svc.verify(outcome["mint"].raw_key)

    def test_revoke_retry_does_not_queue_verify(self):
        with tempfile.TemporaryDirectory() as td:
            svc, actor, created, other = self._locked_db(td)
            second = None
            other.rollback()
            other.close()
            second = svc.create_key(actor, "k2", ["read:notes"])
            other = sqlite3.connect(str(Path(td) / "keys.db"))
            other.execute("BEGIN IMMEDIATE")
            other.execute("UPDATE api_keys SET name = name WHERE 1 = 0")
            outcome = {}

            def revoke():
                try:
                    outcome["revoked"] = svc.revoke_key(
                        actor, created.info.id)
                except BaseException as exc:  # noqa: BLE001
                    outcome["err"] = exc

            thread = threading.Thread(target=revoke, daemon=True)
            thread.start()
            time.sleep(0.5)
            t0 = time.monotonic()
            with self.assertRaises(RateLimited):
                svc.verify(second.raw_key)
            self.assertLess(time.monotonic() - t0, 2.5)
            other.rollback()
            other.close()
            thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertNotIn("err", outcome)
            with self.assertRaises(InvalidApiKey):
                svc.verify(created.raw_key)
            svc.verify(second.raw_key)

    def test_concurrent_rotates_mint_exactly_one(self):
        with tempfile.TemporaryDirectory() as td:
            svc = ApiKeyService(str(Path(td) / "keys.db"))
            actor = Actor(user_id="1", is_admin=True)
            created = svc.create_key(actor, "k1", ["read:notes"])
            results, errors = [], []

            def rotate():
                try:
                    results.append(svc.rotate_key(
                        actor, created.info.id))
                except KeyNotLive as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=rotate)
                       for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            self.assertEqual(len(results), 1)
            self.assertEqual(len(errors), 1)
            live = [k for k in svc.list_keys(actor)
                    if k.revoked_at is None]
            self.assertEqual(len(live), 1)
            svc.verify(results[0].raw_key)
            with self.assertRaises(InvalidApiKey):
                svc.verify(created.raw_key)


class TestL4StalePreview(unittest.TestCase):
    def test_mapping_and_mode_drop_wizard_preview(self):
        self.assertIn("function wizDropStalePreview()", JS)
        self.assertIn(
            'select.addEventListener("change", wizDropStalePreview)',
            JS)
        self.assertIn(
            'el("data-mode").addEventListener('
            '"change", wizDropStalePreview)', JS)
        drop = JS.split("function wizDropStalePreview()", 1)[1] \
            .split("\n}", 1)[0]
        self.assertIn("state.wizPreview = null", drop)
        self.assertIn(
            'el("data-import-btn").disabled = true', drop)
        # File id kept so re-preview with the new mapping works.
        self.assertNotIn("wizFileId", drop)

    def test_mapping_and_mode_drop_csv_preview(self):
        self.assertIn(
            'select.addEventListener("change", csvDropStalePreview)',
            JS)
        self.assertIn(
            'el("csv-mode").addEventListener('
            '"change", csvDropStalePreview)', JS)


if __name__ == "__main__":
    unittest.main()
