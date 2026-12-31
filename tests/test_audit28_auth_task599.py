#!/usr/bin/env python3
"""Task 599 (auth slice): Audit28 auth M1 -- keep-alive
``_key_scopes``/``_key_id`` carry-over poisoned session API-key acts.

A handler instance is reused across keep-alive requests on one
connection (and a reverse proxy may pool one backend connection
across clients). ``_actor`` set ``_key_scopes``/``_key_id`` on a
successful API-key verify and only its session branch cleared them;
``_dispatch`` reset ``_read_identity`` and the restore-fence
exemption per request but not the key identity. ``_api_keys_route``
authenticates by session (``_require_user``, never ``_actor``), so
``_guard_identity`` read the *previous* request's key as this
request's credential: member key read, then admin session mint on
the same connection -> 401 ``invalid_api_key`` (fresh-connection
control 201); cross-owner revoke with correct step-up likewise
401 and the member key stayed live.

Fix: reset both fields per request in ``_dispatch`` beside the
``_read_identity`` reset, and defensively at ``_actor`` entry so a
failed/junk Bearer attempt cannot leave a stale identity either.
Guard identity is then always this request's credential.

Other per-request handler state audited for the same class (no
further carry-over found, static test below pins the resets):
``_read_identity`` (reset in ``_dispatch``, consumed in ``_ok``),
``_rid`` (re-minted in ``_dispatch``; ``send_error`` creates one
if absent), ``_pending_body`` (recomputed from Content-Length in
``_dispatch``), the restore-fence exemption (thread-local, reset
in ``_dispatch``), ``_AUDIT_CTX`` (contextvar, re-set in
``_dispatch`` before routing), ``close_connection`` /
``_headers_buffer`` / ``request_version`` (stdlib per-request
parse state; ``send_error`` forces close). App-level restore
state is intentional global state behind the fence, not handler
state.

Not claimed here: Audit28 auth Low L1 (clipboard-copy and
reference-picker debounce epoch guards in dashboard/app.js) --
Mediums only in this slice.

Fake data, loopback/temp only, no external network.
"""
from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_PY = (ROOT / "gharbase" / "app.py").read_text(encoding="utf-8")

PW = "Kitaab!Ghoda-42x"
PW2 = "Nadi!Kitaab-43x"


class StaticResetTest(unittest.TestCase):
    def test_dispatch_resets_key_identity_per_request(self):
        seg = APP_PY.split("def _dispatch(self, head_only=False):", 1)[1]
        seg = seg.split("started = time.monotonic()", 1)[0]
        self.assertIn("self._key_scopes = None", seg)
        self.assertIn("self._key_id = None", seg)
        # The neighbouring per-request resets stay in place.
        self.assertIn("self._read_identity = None", seg)
        self.assertIn("app._write_lock.set_exempt(False)", seg)

    def test_actor_entry_clears_before_authorization_branch(self):
        seg = APP_PY.split("def _actor(self, mutating: bool", 1)[1]
        seg = seg.split("auth_header = self.headers.get", 1)[0]
        self.assertIn("self._key_scopes = None", seg)
        self.assertIn("self._key_id = None", seg)


class KeepAliveKeyIdentityTest(unittest.TestCase):
    """Live loopback sequences on ONE HTTPConnection (keep-alive),
    mirroring Audit28 probes-auth/probe1. Pre-fix, the same-
    connection session mint/revoke/rotate below refused 401
    ``invalid_api_key``; the fresh-connection control was 201."""

    @classmethod
    def setUpClass(cls):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        cls._td = tempfile.TemporaryDirectory()
        cls.app = GharBaseApp(
            Path(cls._td.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True))
        cls.app.start()
        tok = cls.app.issue_setup_token_if_needed()
        status, code, headers, payload = cls._fresh(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": PW,
             "setup_token": tok})
        assert status == 201, (status, code)
        cls.admin = {
            "Cookie": headers["set-cookie"].split(";")[0],
            "X-CSRF-Token": payload["data"]["csrf_token"]}
        status, code, _, _ = cls._fresh(
            "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": PW2,
             "role": "user", "admin_password": PW}, cls.admin)
        assert status == 201, (status, code)
        status, code, headers, payload = cls._fresh(
            "POST", "/api/v1/auth/login",
            {"email": "member@example.com", "password": PW2})
        assert status == 200, (status, code)
        cls.member = {
            "Cookie": headers["set-cookie"].split(";")[0],
            "X-CSRF-Token": payload["data"]["csrf_token"]}
        status, code, _, _ = cls._fresh(
            "POST", "/api/v1/tables",
            {"name": "dukaan",
             "columns": [{"name": "naam", "type": "text"}]},
            cls.admin)
        assert status == 201, (status, code)
        cls._seq = 0

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()
        cls.app.close()
        cls._td.cleanup()

    # -- helpers ------------------------------------------------------
    @classmethod
    def _req(cls, conn, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = None
        code = None
        if payload and isinstance(payload.get("error"), dict):
            code = payload["error"].get("code")
        return resp.status, code, out, payload

    @classmethod
    def _fresh(cls, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.app.port,
                                          timeout=15)
        try:
            return cls._req(conn, method, path, body, headers)
        finally:
            conn.close()

    def _conn(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port,
                                          timeout=15)
        self.addCleanup(conn.close)
        return conn

    def _name(self, prefix):
        type(self)._seq += 1
        return f"{prefix}-{type(self)._seq}"

    def _member_key(self):
        status, code, _, payload = self._fresh(
            "POST", "/api/v1/api-keys",
            {"name": self._name("member"), "scopes": ["read"]},
            self.member)
        self.assertEqual((status, code), (201, None))
        return (payload["data"]["raw_key"],
                payload["data"]["api_key"]["id"])

    def _admin_mint(self, conn, prefix="admin"):
        return self._req(
            conn, "POST", "/api/v1/api-keys",
            {"name": self._name(prefix), "scopes": ["read:dukaan"]},
            self.admin)

    def _key_read(self, conn, raw_key):
        return self._req(conn, "GET", "/api/v1/tables",
                         headers={"Authorization": "Bearer " + raw_key})

    # -- the Audit28 M1 sequences --------------------------------------
    def test_fresh_connection_control_admin_mint(self):
        conn = self._conn()
        status, code, _, _ = self._admin_mint(conn, "control")
        self.assertEqual((status, code), (201, None))

    def test_member_key_then_admin_session_mint_same_connection(self):
        raw_member, _ = self._member_key()
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_member)
        self.assertEqual((status, code), (200, None))
        # Pre-fix: 401 invalid_api_key, and again on retry.
        for _ in range(2):
            status, code, _, payload = self._admin_mint(conn, "poisoned")
            self.assertEqual((status, code), (201, None))
            self.assertIn("raw_key", payload["data"])

    def test_cross_owner_revoke_same_connection_kills_key(self):
        raw_member, member_key_id = self._member_key()
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_member)
        self.assertEqual((status, code), (200, None))
        # Pre-fix: 401 invalid_api_key despite correct step-up, and
        # the member key stayed live.
        status, code, _, _ = self._req(
            conn, "DELETE", "/api/v1/api-keys/" + member_key_id,
            {"admin_password": PW}, self.admin)
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._fresh(
            "GET", "/api/v1/tables",
            headers={"Authorization": "Bearer " + raw_member})
        self.assertEqual((status, code), (401, "invalid_api_key"))

    def test_cross_owner_rotate_same_connection(self):
        raw_member, member_key_id = self._member_key()
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_member)
        self.assertEqual((status, code), (200, None))
        status, code, _, payload = self._req(
            conn, "POST",
            "/api/v1/api-keys/" + member_key_id + "/rotate",
            {"admin_password": PW}, self.admin)
        self.assertEqual((status, code), (201, None))
        self.assertIn("raw_key", payload["data"])
        status, code, _, _ = self._fresh(
            "GET", "/api/v1/tables",
            headers={"Authorization": "Bearer " + raw_member})
        self.assertEqual((status, code), (401, "invalid_api_key"))

    def test_junk_bearer_after_key_then_admin_mint_same_connection(self):
        raw_member, _ = self._member_key()
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_member)
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._req(
            conn, "GET", "/api/v1/tables",
            headers={"Authorization": "Bearer " + "junk-not-a-key"})
        self.assertEqual((status, code), (401, "invalid_api_key"))
        status, code, _, _ = self._admin_mint(conn, "after-fail")
        self.assertEqual((status, code), (201, None))

    def test_revoked_own_key_then_session_mint_same_connection(self):
        # Same-owner variant: admin's own key is used on the
        # connection, then revoked on a fresh connection; the
        # session mint on the pooled connection must judge the
        # session, not the now-dead stale key.
        status, code, _, payload = self._fresh(
            "POST", "/api/v1/api-keys",
            {"name": self._name("own"), "scopes": ["read"]},
            self.admin)
        self.assertEqual((status, code), (201, None))
        raw_admin = payload["data"]["raw_key"]
        admin_key_id = payload["data"]["api_key"]["id"]
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_admin)
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._fresh(
            "DELETE", "/api/v1/api-keys/" + admin_key_id, {},
            self.admin)
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._admin_mint(conn, "after-revoke")
        self.assertEqual((status, code), (201, None))

    def test_alternating_key_and_session_on_one_connection(self):
        raw_member, _ = self._member_key()
        conn = self._conn()
        for _ in range(2):
            status, code, _, _ = self._key_read(conn, raw_member)
            self.assertEqual((status, code), (200, None))
            status, code, _, _ = self._admin_mint(conn, "alternating")
            self.assertEqual((status, code), (201, None))
            status, code, _, _ = self._req(
                conn, "GET", "/api/v1/tables",
                headers={"Cookie": self.admin["Cookie"]})
            self.assertEqual((status, code), (200, None))

    def test_admin_key_then_member_session_mint_same_connection(self):
        status, code, _, payload = self._fresh(
            "POST", "/api/v1/api-keys",
            {"name": self._name("admin-key"),
             "scopes": ["read"]}, self.admin)
        self.assertEqual((status, code), (201, None))
        conn = self._conn()
        status, code, _, _ = self._key_read(
            conn, payload["data"]["raw_key"])
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._req(
            conn, "POST", "/api/v1/api-keys",
            {"name": self._name("member-after-admin"),
             "scopes": ["read"]}, self.member)
        self.assertEqual((status, code), (201, None))

    def test_key_scope_still_enforced_after_session_act(self):
        # The reset must not widen keys: a read-only member key
        # still cannot create a table, before or after a session
        # mint on the same connection.
        raw_member, _ = self._member_key()
        conn = self._conn()
        status, code, _, _ = self._key_read(conn, raw_member)
        self.assertEqual((status, code), (200, None))
        status, code, _, _ = self._admin_mint(conn, "before-scope")
        self.assertEqual((status, code), (201, None))
        status, code, _, _ = self._req(
            conn, "POST", "/api/v1/tables",
            {"name": self._name("nope").replace("-", "_"),
             "columns": [{"name": "naam", "type": "text"}]},
            {"Authorization": "Bearer " + raw_member})
        self.assertEqual(status, 403)
        self.assertEqual(code, "scope_denied")


if __name__ == "__main__":
    unittest.main()
