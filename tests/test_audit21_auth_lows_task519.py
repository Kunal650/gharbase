"""Task 519 -- Audit21 auth Lows L1-L8 regressions.

L1 MFA disable revokes API keys in-txn (hook, like confirm).
L2 logout-all deletes a pending MFA enrolment (active untouched).
L3 NFD login against a canonical hash does not rotate
   password_hash; legacy raw hash migrates once; outdated params
   still upgrade.
L4 poisoned sibling expires_at='never' neither lifts aggregate
   ceilings nor consumes the active-key cap.
L5 api-key create/rotate retry past a >5 s writer, then typed
   ServerBusy (503 family), never raw OperationalError.
L6 mid-send role change aborts the chunked send cleanly; no
   second HTTP response appended to the truncated body.
L7 poisoned rows: (a) MFA attempts_locked_until text fails
   closed typed, no transaction leak; (b) huge login_throttle
   failure_count cannot blow up the backoff exponent;
   (c) rotate judgement on expires_at='never' fails closed
   typed, never 500.
L8 JSON Content-Type is case-insensitive; DELETE with
   Content-Length: 0 and no Content-Type is the no-body shape.

Mediums M1/M2 are Task 515's parallel branch -- not fixed here.
Fake data/temp dirs only; no external calls.
Run: python3 -m unittest tests.test_audit21_auth_lows_task519 -v
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unicodedata
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.api_keys import (  # noqa: E402
    Actor as KeyActor, ApiKeyService, InvalidApiKey, RateLimited,
    ServerBusy as KeyServerBusy, ValidationError as KeyValidation)
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import (  # noqa: E402
    AuthConfig, AuthService, InvalidMfaCode, MfaNotEnabled)
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

CFG = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
PW = "Kitaab!" + "Ghoda-" + "42x"
MEMBER_PW = "Sadasya!" + "Ghoda-" + "42x"
IP = "192.0.2.1"


class LibraryCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.db = str(Path(self.td.name) / "gharbase.db")
        self.auth = AuthService(self.db, CFG)
        self.keys = ApiKeyService(self.db)
        self.addCleanup(self.auth.close)
        self.addCleanup(self.keys.close)
        self.admin = self.auth.create_first_admin(
            "admin@example.com", PW,
            self.auth.issue_first_admin_setup_token())
        sess = self.auth.authenticate("admin@example.com", PW, ip=IP)
        self.token = sess["session_token"]
        self.uid = self.admin["id"]

    def enrol(self):
        e = self.auth.begin_mfa_enrolment(
            self.uid, PW, keep_session_token=self.token, ip=IP)
        code = totp_at(decode_secret_b32(e["secret"]), time.time())
        conf = self.auth.confirm_mfa_enrolment(
            self.uid, code, keep_session_token=self.token,
            password=PW, ip=IP)
        self.token = conf["session_token"]
        return conf

    def sql(self, query, params=()):
        conn = sqlite3.connect(self.db)
        try:
            cur = conn.execute(query, params)
            rows = cur.fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()


class TestL1DisableRevokesKeys(LibraryCase):
    def test_disable_revokes_keys_library(self):
        conf = self.enrol()
        k = self.keys.create_key(
            KeyActor(str(self.uid), True), "k1", ["read"])
        self.keys.verify(k.raw_key, action="read")
        new_tok = self.auth.disable_mfa(
            self.uid, PW, conf["recovery_codes"][0],
            keep_session_token=self.token, ip=IP)
        self.assertTrue(new_tok)
        self.assertFalse(self.auth.mfa_status(self.uid)["enabled"])
        with self.assertRaises(InvalidApiKey):
            self.keys.verify(k.raw_key, action="read")

    def test_disable_hook_failure_rolls_back(self):
        conf = self.enrol()
        k = self.keys.create_key(
            KeyActor(str(self.uid), True), "k1", ["read"])

        def bad_hook(conn):
            raise RuntimeError("hook fail")

        with self.assertRaises(RuntimeError):
            self.auth.disable_mfa(
                self.uid, PW, conf["recovery_codes"][0],
                keep_session_token=self.token, ip=IP,
                key_eviction_hook=bad_hook)
        # Whole disable rolled back: MFA still on, key still live,
        # no leaked transaction.
        self.assertTrue(self.auth.mfa_status(self.uid)["enabled"])
        self.keys.verify(k.raw_key, action="read")
        self.assertFalse(self.auth._conn.in_transaction)


class TestL2LogoutAllPending(LibraryCase):
    def test_pending_deleted_active_kept(self):
        e = self.auth.begin_mfa_enrolment(
            self.uid, PW, keep_session_token=self.token, ip=IP)
        self.assertTrue(self.auth.mfa_status(self.uid)["pending"])
        self.auth.revoke_all_sessions(self.uid)
        st = self.auth.mfa_status(self.uid)
        self.assertFalse(st["pending"])
        sess = self.auth.authenticate("admin@example.com", PW, ip=IP)
        code = totp_at(decode_secret_b32(e["secret"]), time.time())
        with self.assertRaises(MfaNotEnabled):
            self.auth.confirm_mfa_enrolment(
                self.uid, code,
                keep_session_token=sess["session_token"],
                password=PW, ip=IP)
        # Active enrolment survives logout-all (sessions only).
        self.token = sess["session_token"]
        self.enrol()
        self.auth.revoke_all_sessions(self.uid)
        self.assertTrue(self.auth.mfa_status(self.uid)["enabled"])

    def test_cutoff_keeps_fresh_pending(self):
        self.auth.begin_mfa_enrolment(
            self.uid, PW, keep_session_token=self.token, ip=IP)
        # Pending begun after the cutoff is the responder's fresh
        # act (mirrors fresh sessions); at/before it dies.
        self.auth.revoke_all_sessions(
            self.uid, created_before=time.time() - 100)
        self.assertTrue(self.auth.mfa_status(self.uid)["pending"])
        self.auth.revoke_all_sessions(
            self.uid, created_before=time.time() + 100)
        self.assertFalse(self.auth.mfa_status(self.uid)["pending"])


class TestL3NfdRehash(LibraryCase):
    def _stored_hash(self):
        return self.sql(
            "SELECT password_hash FROM users WHERE id = ?",
            (self.uid,))[0][0]

    def test_nfd_login_does_not_rotate_canonical_hash(self):
        nfc_pw = "Café-Dukaan-2026-Hisaab!"
        nfd_pw = unicodedata.normalize("NFD", nfc_pw)
        self.assertNotEqual(nfc_pw, nfd_pw)
        self.auth.change_password(
            self.uid, PW, nfc_pw, keep_session_token=self.token,
            ip=IP)
        sess = self.auth.authenticate(
            "admin@example.com", nfc_pw, ip=IP)
        proof = self.auth.verify_user_password(
            self.uid, nfc_pw, ip=IP)
        h1 = self._stored_hash()
        for _ in range(2):
            self.auth.authenticate(
                "admin@example.com", nfd_pw, ip=IP)
            self.assertEqual(self._stored_hash(), h1)
        # In-flight step-up proof still revalidates.
        fresh = self.auth.revalidate_actor(
            self.uid, actor_session_token=sess["session_token"],
            actor_password_hash=proof["password_hash"],
            require_admin=True)
        self.assertEqual(fresh["id"], self.uid)

    def test_legacy_raw_hash_migrates_once(self):
        nfc_pw = "Café-Dukaan-2026-Hisaab!"
        nfd_pw = unicodedata.normalize("NFD", nfc_pw)
        # Pre-Audit12-L6 hash: scrypt over the raw NFD bytes.
        salt = bytes(range(16))
        derived = hashlib.scrypt(
            nfd_pw.encode("utf-8"), salt=salt, n=2 ** 12, r=8, p=1,
            dklen=32, maxmem=128 * 1024 * 1024)
        legacy = "scrypt$n=4096,r=8,p=1${}${}".format(
            base64.b64encode(salt).decode(),
            base64.b64encode(derived).decode())
        self.sql("UPDATE users SET password_hash = ? WHERE id = ?",
                 (legacy, self.uid))
        self.auth.authenticate("admin@example.com", nfd_pw, ip=IP)
        migrated = self._stored_hash()
        self.assertNotEqual(migrated, legacy)
        # Now canonical: NFC spelling works, NFD rotates nothing.
        self.auth.authenticate("admin@example.com", nfc_pw, ip=IP)
        self.auth.authenticate("admin@example.com", nfd_pw, ip=IP)
        self.assertEqual(self._stored_hash(), migrated)

    def test_outdated_params_still_upgrade(self):
        from gharbase.auth import hash_password
        weak = hash_password(PW, n=2 ** 11)
        self.sql("UPDATE users SET password_hash = ? WHERE id = ?",
                 (weak, self.uid))
        self.auth.authenticate("admin@example.com", PW, ip=IP)
        self.assertIn("n=4096", self._stored_hash())


class TestL4PoisonedSibling(LibraryCase):
    def _plant_poison(self, key_id, rate=10000):
        self.sql(
            "INSERT INTO api_keys (id, owner_id, name, prefix,"
            " key_hash, scopes, created_at, expires_at, revoked_at,"
            " last_used_at, rate_limit_per_minute) VALUES"
            " (?, ?, 'p', ?, 'x', '[\"read:*\"]', 0, 'never',"
            " NULL, NULL, ?)",
            (key_id, str(self.uid),
             "gb_live_" + key_id.rjust(16, "0")[-16:], rate))

    def _verify_total(self, raw_keys, tries=8):
        ok = 0
        for i in range(tries):
            try:
                self.keys.verify(
                    raw_keys[i % len(raw_keys)], action="read")
                ok += 1
            except RateLimited:
                pass
        return ok

    def test_poisoned_sibling_does_not_lift_ceiling(self):
        # Two 2/min keys: per-key caps allow 4 total, the owner
        # aggregate ceiling is 2 -- a poisoned 10000/min sibling
        # must not lift it (probe shape).
        ks = [self.keys.create_key(
            KeyActor(str(self.uid), True), f"low{i}", ["read"],
            rate_limit_per_minute=2) for i in range(2)]
        self._plant_poison("poison1")
        self.assertEqual(
            self._verify_total([k.raw_key for k in ks]), 2)

    def test_legit_sibling_still_lifts_ceiling(self):
        ks = [self.keys.create_key(
            KeyActor(str(self.uid), True), f"low{i}", ["read"],
            rate_limit_per_minute=2) for i in range(2)]
        self.keys.create_key(
            KeyActor(str(self.uid), True), "high", ["read"],
            rate_limit_per_minute=5)
        # Aggregate ceiling 5 now; per-key caps bound total at 4.
        self.assertEqual(
            self._verify_total([k.raw_key for k in ks]), 4)

    def test_poisoned_rows_do_not_consume_cap(self):
        member = self.auth.create_user("member@example.com",
                                       MEMBER_PW)
        actor = KeyActor(str(member["id"]), False)
        for i in range(10):  # member cap is 10 live keys
            self.sql(
                "INSERT INTO api_keys (id, owner_id, name, prefix,"
                " key_hash, scopes, created_at, expires_at,"
                " revoked_at, last_used_at, rate_limit_per_minute)"
                " VALUES (?, ?, 'p', ?, 'x', '[\"read:*\"]', 0,"
                " 'never', NULL, NULL, 2)",
                (f"cap{i}", str(member["id"]),
                 "gb_live_" + f"{i:016x}"))
        made = [self.keys.create_key(actor, f"k{i}", ["read"])
                for i in range(10)]
        self.assertEqual(len(made), 10)
        with self.assertRaises(KeyValidation):
            self.keys.create_key(actor, "one-too-many", ["read"])


class TestL5CreateRotateBusy(LibraryCase):
    def _hold_lock(self, seconds):
        holder = sqlite3.connect(self.db, check_same_thread=False)
        holder.execute("BEGIN IMMEDIATE")
        holder.execute(
            "UPDATE users SET updated_at = updated_at WHERE id = ?",
            (self.uid,))

        def release():
            time.sleep(seconds)
            holder.rollback()
            holder.close()

        t = threading.Thread(target=release, daemon=True)
        t.start()
        return t

    def test_create_retries_past_five_second_writer(self):
        k = self.keys.create_key(
            KeyActor(str(self.uid), True), "k", ["read"])
        t = self._hold_lock(6.0)
        t0 = time.monotonic()
        made = self.keys.create_key(
            KeyActor(str(self.uid), True), "k2", ["read"])
        self.assertGreaterEqual(time.monotonic() - t0, 5.0)
        self.keys.verify(made.raw_key, action="read")
        t.join(5)
        self.assertTrue(k.info.id)

    def test_create_and_rotate_typed_server_busy(self):
        k = self.keys.create_key(
            KeyActor(str(self.uid), True), "k", ["read"])
        orig = self.keys._begin_immediate_retry
        # Task 543 L3: retry takes the writer connection.
        self.keys._begin_immediate_retry = (
            lambda conn=None: orig(conn, deadline_seconds=0.3))
        t = self._hold_lock(4.0)
        try:
            with self.assertRaises(KeyServerBusy):
                self.keys.create_key(
                    KeyActor(str(self.uid), True), "k2", ["read"])
            with self.assertRaises(KeyServerBusy):
                self.keys.rotate_key(
                    KeyActor(str(self.uid), True), k.info.id)
        finally:
            self.keys._begin_immediate_retry = orig
        self.assertFalse(self.keys._conn.in_transaction)
        t.join(5)
        # After the writer releases, both work; old key rotated.
        made = self.keys.rotate_key(
            KeyActor(str(self.uid), True), k.info.id)
        self.keys.verify(made.raw_key, action="read")


class TestL7PoisonedRows(LibraryCase):
    def test_mfa_text_lock_fails_closed_no_leak(self):
        conf = self.enrol()
        self.sql(
            "UPDATE mfa_totp SET attempts_locked_until = 'soon'"
            " WHERE user_id = ?", (self.uid,))
        with self.assertRaises(InvalidMfaCode) as cm:
            self.auth.disable_mfa(
                self.uid, PW, conf["recovery_codes"][0],
                keep_session_token=self.token, ip=IP)
        self.assertTrue(getattr(cm.exception, "mfa_locked", False))
        self.assertFalse(self.auth._conn.in_transaction)
        # Next login works (reaches the MFA challenge) and its
        # second step refuses typed, still no leak.
        ch = self.auth.authenticate("admin@example.com", PW, ip=IP)
        self.assertTrue(ch.get("mfa_required"))
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(
                ch["challenge_token"], conf["recovery_codes"][0],
                ip=IP)
        self.assertFalse(self.auth._conn.in_transaction)
        # Recovery code was not consumed by the poisoned lock:
        # repair the row and disable succeeds with it.
        self.sql(
            "UPDATE mfa_totp SET attempts_locked_until = 0"
            " WHERE user_id = ?", (self.uid,))
        self.auth.disable_mfa(
            self.uid, PW, conf["recovery_codes"][0],
            keep_session_token=self.token, ip=IP)
        self.assertFalse(self.auth.mfa_status(self.uid)["enabled"])

    def test_huge_failure_count_backoff_capped(self):
        now = time.time()
        keys = self.auth._throttle_keys("admin@example.com", IP)
        for key_hash, _t in keys:
            self.sql(
                "INSERT INTO login_throttle (key_hash,"
                " failure_count, first_failure_at, locked_until,"
                " updated_at) VALUES (?, 100000000, ?, 0, ?)",
                (key_hash, now, now))
        t0 = time.monotonic()
        with self.auth._lock:
            self.auth._record_login_failure(
                "admin@example.com", IP, now)
        self.assertLess(time.monotonic() - t0, 1.0)
        rows = self.sql(
            "SELECT locked_until FROM login_throttle")
        for (locked_until,) in rows:
            self.assertAlmostEqual(
                locked_until, now + CFG.max_lockout_seconds,
                delta=2)
        # Step-up recording path, same shape.
        skeys = self.auth._stepup_keys(
            self.uid, "admin@example.com", IP)
        for key_hash, _t in skeys:
            self.sql(
                "INSERT INTO login_throttle (key_hash,"
                " failure_count, first_failure_at, locked_until,"
                " updated_at) VALUES (?, 100000000, ?, 0, ?)"
                " ON CONFLICT(key_hash) DO UPDATE SET"
                " failure_count = 100000000, locked_until = 0",
                (key_hash, now, now))
        t0 = time.monotonic()
        with self.auth._lock:
            self.auth._finish_stepup(
                self.uid, "admin@example.com", IP, "resv",
                success=False, now=now)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_legit_backoff_unchanged(self):
        cfg = CFG
        self.assertEqual(
            self.auth._throttle_backoff(10, 10),
            cfg.base_lockout_seconds)
        self.assertEqual(
            self.auth._throttle_backoff(11, 10),
            cfg.base_lockout_seconds * 2)
        self.assertEqual(
            self.auth._throttle_backoff(100, 10),
            cfg.max_lockout_seconds)


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, headers=None,
            raw_headers=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        if raw_headers is not None:
            conn.putrequest(method, path)
            for name, value in raw_headers:
                conn.putheader(name, value)
            conn.endheaders()
        else:
            hdrs, data = dict(headers or {}), None
            if body is not None:
                data = json.dumps(body).encode()
                hdrs.setdefault("Content-Type", "application/json")
            if self.cookie:
                hdrs["Cookie"] = self.cookie
            if self.csrf and method in ("POST", "DELETE", "PATCH"):
                hdrs["X-CSRF-Token"] = self.csrf
            conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        try:
            payload, incomplete = resp.read(), False
        except http.client.IncompleteRead as exc:
            payload, incomplete = exc.partial, True
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(payload) if payload else None
        except ValueError:
            parsed = None
        return resp.status, out, parsed, payload, incomplete

    def adopt(self, headers, payload):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = payload["data"]["csrf_token"]


class AppCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.app = GharBaseApp(Path(self.td.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=CFG)
        self.app.start()
        self.addCleanup(lambda: (self.app.stop(), self.app.close()))
        self.admin = Client(self.app)
        s, h, p, _, _ = self.admin.req("POST", "/api/v1/setup", {
            "email": "admin@example.com", "password": PW,
            "setup_token": self.app.issue_setup_token_if_needed()})
        assert s == 201, p
        self.admin.adopt(h, p)

    def sql(self, query, params=()):
        conn = sqlite3.connect(str(self.app.db_path))
        try:
            cur = conn.execute(query, params)
            rows = cur.fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()


class TestHttpLows(AppCase):
    def test_l1_disable_route_reports_keys_revoked(self):
        s, _, p, _, _ = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read"]})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        token = self.admin.cookie.split("=", 1)[1]
        e = self.app.auth.begin_mfa_enrolment(
            1, PW, keep_session_token=token, ip=IP)
        code = totp_at(decode_secret_b32(e["secret"]), time.time())
        conf = self.app.auth.confirm_mfa_enrolment(
            1, code, keep_session_token=token, password=PW, ip=IP)
        # Confirm already revoked that key; mint a fresh one.
        self.admin.cookie = (
            self.admin.cookie.split("=")[0] + "="
            + conf["session_token"])
        self.admin.csrf = self.app.csrf_token(conf["session_token"])
        s, _, p, _, _ = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "k2", "scopes": ["read"]})
        self.assertEqual(s, 201, p)
        raw_key = p["data"]["raw_key"]
        s, h, p, _, _ = self.admin.req(
            "POST", "/api/v1/auth/mfa/disable",
            {"password": PW, "code": conf["recovery_codes"][0]})
        self.assertEqual(s, 200, p)
        self.assertEqual(p["data"]["api_keys_revoked"], 1)
        with self.assertRaises(InvalidApiKey):
            self.app.api_keys.verify(raw_key, action="read")

    def test_l7c_rotate_poisoned_expiry_typed(self):
        s, _, p, _, _ = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read"]})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        self.sql("UPDATE api_keys SET expires_at = 'never'"
                 " WHERE id = ?", (key_id,))
        # No step-up password: fail-closed step-up refusal, no 500.
        s, _, p, _, _ = self.admin.req(
            "POST", f"/api/v1/api-keys/{key_id}/rotate", {})
        self.assertEqual(s, 401, p)
        # With step-up: typed KeyNotLive refusal, still no 500.
        s, _, p, _, _ = self.admin.req(
            "POST", f"/api/v1/api-keys/{key_id}/rotate",
            {"admin_password": PW})
        self.assertEqual(s, 409, p)
        self.assertEqual(p["error"]["code"], "api_key_expired")

    def test_l8_content_type_case_and_cl0_delete(self):
        # Case-insensitive media type on login.
        body = json.dumps(
            {"email": "admin@example.com", "password": PW}).encode()
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        conn.request("POST", "/api/v1/auth/login", body=body,
                     headers={"Content-Type":
                              "Application/JSON; Charset=UTF-8"})
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        self.assertEqual(resp.status, 200, payload)
        conn.close()
        # Wrong media type still refused.
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=20)
        conn.request("POST", "/api/v1/auth/login", body=body,
                     headers={"Content-Type": "text/plain"})
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 415)
        conn.close()
        # DELETE Content-Length: 0, no Content-Type: no-body path.
        s, _, p, _, _ = self.admin.req(
            "POST", "/api/v1/api-keys",
            {"name": "k", "scopes": ["read"]})
        self.assertEqual(s, 201, p)
        key_id = p["data"]["api_key"]["id"]
        s, _, p, _, _ = self.admin.req(
            "DELETE", f"/api/v1/api-keys/{key_id}",
            raw_headers=[
                ("Cookie", self.admin.cookie),
                ("X-CSRF-Token", self.admin.csrf),
                ("Content-Length", "0")])
        self.assertEqual(s, 200, p)
        self.assertIsNotNone(p["data"]["api_key"]["revoked_at"])

    def test_l6_role_change_mid_send_aborts_cleanly(self):
        # Member + member-readable table with a >64KiB export.
        s, _, p, _, _ = self.admin.req(
            "POST", "/api/v1/auth/users", {
                "email": "member@example.com",
                "password": MEMBER_PW, "role": "user",
                "admin_password": PW})
        self.assertEqual(s, 201, p)
        member_id = p["data"]["user"]["id"]
        mem = Client(self.app)
        s, h, p, _, _ = mem.req("POST", "/api/v1/auth/login", {
            "email": "member@example.com", "password": MEMBER_PW})
        self.assertEqual(s, 200, p)
        mem.adopt(h, p)
        s, _, p, _, _ = self.admin.req("POST", "/api/v1/tables", {
            "name": "notes",
            "columns": [{"name": "title", "type": "text"}]})
        self.assertEqual(s, 201, p)
        s, _, p, _, _ = self.admin.req(
            "PATCH", "/api/v1/tables/notes/permissions", {
                "read_rule": "member", "write_rule": "member",
                "owner_only": False, "admin_password": PW})
        self.assertEqual(s, 200, p)
        for i in range(60):
            s, _, p, _, _ = self.admin.req(
                "POST", "/api/v1/tables/notes/rows",
                {"title": f"row{i}-" + "x" * 2000})
            self.assertEqual(s, 201, p)
        # Legit export completes whole.
        s, h, p, payload, incomplete = mem.req(
            "GET", "/api/v1/tables/notes/export")
        self.assertEqual(s, 200, p)
        self.assertFalse(incomplete)
        self.assertEqual(len(payload), int(h["content-length"]))
        # Role flips mid-send: pause before the 3rd revalidation
        # (pre-header + chunk checks), flip in DB, release.
        entered, release = threading.Event(), threading.Event()
        orig = self.app.auth.revalidate_actor
        state = {"calls": 0}

        def wrapper(*args, **kwargs):
            state["calls"] += 1
            if state["calls"] == 3:
                entered.set()
                release.wait(15)
            return orig(*args, **kwargs)

        self.app.auth.revalidate_actor = wrapper
        self.addCleanup(
            lambda: setattr(self.app.auth, "revalidate_actor", orig))
        box = {}

        def run():
            box["r"] = mem.req("GET", "/api/v1/tables/notes/export")

        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.assertTrue(entered.wait(10))
        self.sql("UPDATE users SET role = 'admin' WHERE id = ?",
                 (member_id,))
        release.set()
        t.join(20)
        self.assertFalse(t.is_alive())
        s, h, p, payload, incomplete = box["r"]
        self.assertEqual(s, 200)
        self.assertTrue(incomplete, (s, len(payload)))
        self.assertLess(len(payload), int(h["content-length"]))
        # No second response / error tail appended to the body.
        self.assertNotIn(b"role changed", payload)
        self.assertNotIn(b"HTTP/1.1", payload)
        self.assertNotIn(b'"message_en"', payload)


if __name__ == "__main__":
    unittest.main()
