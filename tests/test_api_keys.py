"""Tests for Task 21 API-keys module. Run:
    python3 -m unittest test_api_keys -v
from this directory. Stdlib only, no network.
"""

import hashlib
import os
import re
import sqlite3
import tempfile
import threading
import unittest

from gharbase.api_keys import (
    Actor,
    ApiKeyService,
    InvalidApiKey,
    NotFound,
    PermissionDenied,
    RateLimited,
    ScopeDenied,
    ValidationError,
    has_scope,
    normalize_scopes,
)

ALICE = Actor("alice")
BOB = Actor("bob")
ADMIN = Actor("root-admin", is_admin=True)


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class ApiKeyTestBase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.svc = ApiKeyService(":memory:", now_fn=self.clock)

    def tearDown(self):
        self.svc.close()

    def make(self, actor=ALICE, scopes=("read",), **kw):
        return self.svc.create_key(actor, kw.pop("name", "test key"),
                                   scopes, **kw)


class TestCreateAndVerify(ApiKeyTestBase):
    def test_create_format_and_shown_once_metadata(self):
        created = self.make()
        self.assertRegex(created.raw_key,
                         r"^gb_live_[0-9a-f]{16}\.[A-Za-z0-9_\-]{32,}$")
        self.assertTrue(created.raw_key.startswith(created.info.prefix + "."))
        # Metadata returned later never contains the raw key or its secret.
        fetched = self.svc.get_key(ALICE, created.info.id)
        secret = created.raw_key.split(".", 1)[1]
        self.assertNotIn(secret, repr(fetched))
        self.assertNotIn(created.raw_key, repr(created))  # repr must not leak
        self.assertEqual(fetched.prefix, created.info.prefix)

    def test_test_env_prefix(self):
        created = self.make(env="test")
        self.assertTrue(created.raw_key.startswith("gb_test_"))
        # Audit2 Low 5: gb_test_ keys never authenticate live routes.
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)
        self.assertEqual(
            self.svc.verify(created.raw_key, allow_test_keys=True).id,
            created.info.id)

    def test_verify_ok_returns_owner_and_scopes(self):
        created = self.make(scopes=["read:customers", "write:orders"])
        info = self.svc.verify(created.raw_key)
        self.assertEqual(info.owner_id, "alice")
        self.assertEqual(info.scopes, ("read:customers", "write:orders"))

    def test_wrong_secret_rejected(self):
        created = self.make()
        prefix, _ = created.raw_key.split(".", 1)
        forged = prefix + "." + "A" * 43
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(forged)

    def test_unknown_and_malformed_keys_rejected_generically(self):
        for bad in ["", "hello", "gb_live_xyz.short",
                    "gb_live_" + "0" * 16 + "." + "A" * 43,
                    "nc_live_" + "0" * 16 + "." + "A" * 43,
                    None, 12345]:
            with self.assertRaises(InvalidApiKey, msg=repr(bad)):
                self.svc.verify(bad)

    def test_many_keys_have_unique_prefixes(self):
        # Admin actor: Audit2 M1 caps a member at 10 active keys.
        prefixes = {self.make(actor=ADMIN, name=f"k{i}").info.prefix
                    for i in range(50)}
        self.assertEqual(len(prefixes), 50)

    def test_last_used_tracked_only_on_success(self):
        created = self.make()
        self.assertIsNone(created.info.last_used_at)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.info.prefix + "." + "B" * 43)
        self.assertIsNone(
            self.svc.get_key(ALICE, created.info.id).last_used_at)
        self.clock.advance(10)
        info = self.svc.verify(created.raw_key)
        self.assertEqual(info.last_used_at, self.clock.t)

    def test_name_and_env_validation(self):
        for bad_name in ["", "   ", "x" * 101, None]:
            with self.assertRaises(ValidationError):
                self.svc.create_key(ALICE, bad_name, ["read"])
        with self.assertRaises(ValidationError):
            self.make(env="prod")


class TestRevokeExpireRotate(ApiKeyTestBase):
    def test_revoke_then_verify_fails(self):
        created = self.make()
        self.svc.verify(created.raw_key)
        info = self.svc.revoke_key(ALICE, created.info.id)
        self.assertTrue(info.is_revoked)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)

    def test_revoke_is_idempotent(self):
        created = self.make()
        first = self.svc.revoke_key(ALICE, created.info.id)
        self.clock.advance(5)
        second = self.svc.revoke_key(ALICE, created.info.id)
        self.assertEqual(first.revoked_at, second.revoked_at)

    def test_expiry_via_ttl(self):
        created = self.make(ttl_seconds=3600)
        self.svc.verify(created.raw_key)
        self.clock.advance(3599)
        self.svc.verify(created.raw_key)
        self.clock.advance(1)  # exactly at expiry
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)

    def test_no_expiry_when_ttl_none(self):
        # Admin actor: Audit2 M1 makes never-expiring keys admin-only.
        created = self.make(actor=ADMIN, ttl_seconds=None)
        self.assertIsNone(created.info.expires_at)
        self.clock.advance(10 * 365 * 24 * 3600)
        self.svc.verify(created.raw_key)

    def test_default_expiry_is_set(self):
        created = self.make()
        self.assertIsNotNone(created.info.expires_at)
        self.assertGreater(created.info.expires_at, self.clock.t)

    def test_past_or_bad_expiry_rejected(self):
        with self.assertRaises(ValidationError):
            self.make(ttl_seconds=0)
        with self.assertRaises(ValidationError):
            self.make(ttl_seconds=-5)
        with self.assertRaises(ValidationError):
            self.make(expires_at=self.clock.t - 1)
        with self.assertRaises(ValidationError):
            self.make(ttl_seconds=60, expires_at=self.clock.t + 60)

    def test_rotate_revokes_old_and_preserves_scopes(self):
        created = self.make(scopes=["write:orders"],
                            rate_limit_per_minute=42)
        rotated = self.svc.rotate_key(ALICE, created.info.id)
        self.assertNotEqual(rotated.raw_key, created.raw_key)
        self.assertEqual(rotated.info.scopes, ("write:orders",))
        self.assertEqual(rotated.info.rate_limit_per_minute, 42)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)
        self.svc.verify(rotated.raw_key, action="write", table="orders")


class TestScopes(ApiKeyTestBase):
    def test_global_hierarchy(self):
        self.assertTrue(has_scope(["read"], "read", "customers"))
        self.assertFalse(has_scope(["read"], "write", "customers"))
        self.assertTrue(has_scope(["write"], "read", "customers"))
        self.assertTrue(has_scope(["write"], "write", "anything"))
        self.assertFalse(has_scope(["write"], "admin", "customers"))
        self.assertTrue(has_scope(["admin"], "admin"))
        self.assertTrue(has_scope(["admin"], "write", "customers"))

    def test_per_table_scope_is_confined(self):
        self.assertTrue(has_scope(["write:orders"], "read", "orders"))
        self.assertTrue(has_scope(["write:orders"], "write", "orders"))
        self.assertFalse(has_scope(["write:orders"], "write", "customers"))
        self.assertFalse(has_scope(["read:orders"], "write", "orders"))

    def test_table_admin_never_implies_global_admin(self):
        self.assertTrue(has_scope(["admin:orders"], "admin", "orders"))
        self.assertFalse(has_scope(["admin:orders"], "admin"))  # global
        self.assertFalse(has_scope(["admin:orders"], "read", "customers"))

    def test_scope_normalization_and_validation(self):
        # Audit27 auth L5: action AND reach are case-insensitive;
        # reach lowercases to the real (lowercase-only) table name,
        # so Write:Orders is the live write:orders, not a dead key.
        self.assertEqual(normalize_scopes(["READ", "read:*", "Write:Orders"]),
                         ("read:*", "write:orders"))
        self.assertTrue(has_scope(["write:Orders"], "write", "orders"))
        with self.assertRaises(ValidationError):
            has_scope(["write:orders"], "write", "Orders")
        for bad in [[], ["delete"], ["read:bad-table!"], ["read:"],
                    [""], "read", [123],
                    [f"read:table_{i}" for i in range(60)]]:  # >50 distinct
            with self.assertRaises(ValidationError, msg=repr(bad)):
                normalize_scopes(bad)

    def test_verify_enforces_scope(self):
        created = self.make(scopes=["read:customers"])
        self.svc.verify(created.raw_key, action="read", table="customers")
        with self.assertRaises(ScopeDenied):
            self.svc.verify(created.raw_key, action="write", table="customers")
        with self.assertRaises(ScopeDenied):
            self.svc.verify(created.raw_key, action="read", table="orders")

    def test_authorize_static(self):
        created = self.make(scopes=["read"])
        info = self.svc.verify(created.raw_key)
        ApiKeyService.authorize(info, "read", "customers")  # no raise
        with self.assertRaises(ScopeDenied):
            ApiKeyService.authorize(info, "admin")

    def test_non_admin_cannot_mint_admin_key(self):
        for scopes in [["admin"], ["admin:orders"], ["read", "admin"]]:
            with self.assertRaises(PermissionDenied):
                self.make(scopes=scopes)
        # Admin can, for self or for another owner.
        self.svc.create_key(ADMIN, "root key", ["admin"])
        created = self.svc.create_key(ADMIN, "alice admin", ["admin:orders"],
                                      owner_id="alice")
        self.svc.verify(created.raw_key, action="admin", table="orders")


class TestRateLimit(ApiKeyTestBase):
    def test_rate_limit_enforced_with_retry_after(self):
        created = self.make(rate_limit_per_minute=3)
        for _ in range(3):
            self.svc.verify(created.raw_key)
        with self.assertRaises(RateLimited) as ctx:
            self.svc.verify(created.raw_key)
        self.assertGreater(ctx.exception.retry_after, 0)
        self.assertLessEqual(ctx.exception.retry_after, 60)

    def test_rate_window_slides(self):
        created = self.make(rate_limit_per_minute=2)
        self.svc.verify(created.raw_key)
        self.clock.advance(30)
        self.svc.verify(created.raw_key)
        with self.assertRaises(RateLimited):
            self.svc.verify(created.raw_key)
        self.clock.advance(31)  # first event now outside the 60s window
        self.svc.verify(created.raw_key)

    def test_rate_limit_is_per_key_and_owner_aggregate(self):
        # Audit12 M1: per-key cap AND per-owner aggregate ceiling
        # (highest live rate) -- a second key for the same owner
        # does not multiply throughput; another owner is unaffected.
        a = self.make(name="a", rate_limit_per_minute=1)
        b = self.make(name="b", rate_limit_per_minute=1)
        self.svc.verify(a.raw_key)
        with self.assertRaises(RateLimited):
            self.svc.verify(a.raw_key)
        with self.assertRaises(RateLimited):
            self.svc.verify(b.raw_key)  # same owner: aggregate full
        c = self.make(actor=BOB, name="c", rate_limit_per_minute=1)
        self.svc.verify(c.raw_key)  # different owner: unaffected

    def test_scope_denied_consumes_rate_limit(self):
        # Audit6 L2: scope-oracle probes are not free.
        created = self.make(scopes=["read"], rate_limit_per_minute=1)
        with self.assertRaises(ScopeDenied):
            self.svc.verify(created.raw_key, action="write", table="x")
        with self.assertRaises(RateLimited):
            self.svc.verify(created.raw_key, action="read", table="x")

    def test_rate_limit_validation_no_unlimited(self):
        for bad in [0, -1, None, "600", 1.5, True, 10 ** 9]:
            with self.assertRaises(ValidationError, msg=repr(bad)):
                self.make(rate_limit_per_minute=bad)

    def test_concurrent_verify_never_exceeds_limit(self):
        created = self.make(rate_limit_per_minute=10)
        results = []

        def hit():
            try:
                self.svc.verify(created.raw_key)
                results.append("ok")
            except RateLimited:
                results.append("limited")

        threads = [threading.Thread(target=hit) for _ in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(results.count("ok"), 10)
        self.assertEqual(results.count("limited"), 20)


class TestOwnerIsolation(ApiKeyTestBase):
    def test_cross_owner_get_revoke_rotate_denied_as_not_found(self):
        created = self.make()
        for op in (lambda: self.svc.get_key(BOB, created.info.id),
                   lambda: self.svc.revoke_key(BOB, created.info.id),
                   lambda: self.svc.rotate_key(BOB, created.info.id),
                   lambda: self.svc.get_key(BOB, "nonexistent-id")):
            with self.assertRaises(NotFound):
                op()
        # Key still works — Bob's attempts changed nothing.
        self.svc.verify(created.raw_key)

    def test_list_only_own_keys(self):
        self.make(name="alice-1")
        self.make(name="alice-2")
        self.svc.create_key(BOB, "bob-1", ["read"])
        self.assertEqual([k.name for k in self.svc.list_keys(ALICE)],
                         ["alice-1", "alice-2"])
        with self.assertRaises(PermissionDenied):
            self.svc.list_keys(ALICE, owner_id="bob")

    def test_non_admin_cannot_create_for_another_owner(self):
        with self.assertRaises(PermissionDenied):
            self.svc.create_key(ALICE, "for bob", ["read"], owner_id="bob")

    def test_admin_manages_all_keys(self):
        created = self.make()
        self.svc.create_key(BOB, "bob-1", ["read"])
        self.assertEqual(len(self.svc.list_keys(ADMIN)), 2)
        self.assertEqual(len(self.svc.list_keys(ADMIN, owner_id="alice")), 1)
        self.assertEqual(self.svc.get_key(ADMIN, created.info.id).owner_id,
                         "alice")
        self.svc.revoke_key(ADMIN, created.info.id)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)


class TestStorageSafety(unittest.TestCase):
    def test_no_raw_key_in_db_bytes_and_hash_is_sha256(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "keys.db")
            svc = ApiKeyService(path, now_fn=clock)
            created = svc.create_key(ALICE, "disk key", ["read:customers"])
            svc.verify(created.raw_key)
            svc.close()
            blob = b""
            for suffix in ("", "-wal", "-shm"):
                if os.path.exists(path + suffix):
                    with open(path + suffix, "rb") as fh:
                        blob += fh.read()
            secret = created.raw_key.split(".", 1)[1]
            self.assertNotIn(created.raw_key.encode(), blob)
            self.assertNotIn(secret.encode(), blob)
            # Public prefix IS stored (lookup); hash is plain SHA-256 of key.
            self.assertIn(created.info.prefix.encode(), blob)
            conn = sqlite3.connect(path)
            stored_hash, = conn.execute(
                "SELECT key_hash FROM api_keys").fetchone()
            conn.close()
            self.assertEqual(
                stored_hash,
                hashlib.sha256(created.raw_key.encode()).hexdigest())

    def test_persistence_across_reopen_and_rate_window_survives(self):
        clock = FakeClock()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "keys.db")
            svc = ApiKeyService(path, now_fn=clock)
            created = svc.create_key(ALICE, "persist", ["read"],
                                     rate_limit_per_minute=1)
            svc.verify(created.raw_key)
            svc.close()
            svc2 = ApiKeyService(path, now_fn=clock)
            with self.assertRaises(RateLimited):  # window survived restart
                svc2.verify(created.raw_key)
            clock.advance(61)
            svc2.verify(created.raw_key)
            svc2.close()

    def test_audit_events_never_contain_secret(self):
        events = []
        svc = ApiKeyService(":memory:", now_fn=FakeClock(),
                            audit_fn=events.append)
        created = svc.create_key(ALICE, "audited", ["read"])
        svc.revoke_key(ALICE, created.info.id)
        svc.close()
        self.assertEqual([e["event"] for e in events],
                         ["api_key.created", "api_key.revoked"])
        secret = created.raw_key.split(".", 1)[1]
        self.assertNotIn(secret, repr(events))
        self.assertNotIn(created.raw_key, repr(events))


if __name__ == "__main__":
    unittest.main()
