"""Task 404 — Audit13 auth Medium M1: scope-blind aggregate ceiling.

An unused high-rate read key lifted the per-owner aggregate ceiling
for writes (5 write keys at 2/min + unused read key at 10/min gave
10 write verifies/min instead of 2; member shape ~6,000 write/min
with no step-up). The aggregate windows are now scope-aware: class
(read/write/admin) and table-reach ceilings come only from live
same-environment keys authorised for that class/reach. Hierarchy
(admin > write > read, same reach) means a write/admin key's rate
legitimately counts toward the read ceiling, and an admin key's
toward write; a read key's never counts toward write/admin.
Fake data, offline.
Run: python3 -m unittest tests.test_audit13_auth_task404 -v
"""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (  # noqa: E402
    Actor, ApiKeyService, RateLimited, ScopeDenied)

ADMIN = Actor("1", is_admin=True)
MEMBER = Actor("2")


class Audit13AuthM1Test(unittest.TestCase):
    def make_svc(self):
        clock = [1_700_000_000.0]
        svc = ApiKeyService(":memory:", now_fn=lambda: clock[0])
        self.addCleanup(svc.close)
        return svc, clock

    def attempts(self, svc, keys, action, table, n):
        """n verifies rotating over keys; returns (ok, rate_limited)."""
        ok = limited = 0
        for i in range(n):
            try:
                svc.verify(keys[i % len(keys)].raw_key,
                           action=action, table=table)
                ok += 1
            except RateLimited:
                limited += 1
        return ok, limited

    def write_keys(self, svc, n=5, rate=2, scopes=("write",)):
        return [svc.create_key(MEMBER, f"w{i}", scopes,
                               rate_limit_per_minute=rate)
                for i in range(n)]

    # -- the probe shape ------------------------------------------------
    def test_unused_high_rate_read_key_does_not_lift_write_ceiling(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        svc.create_key(ADMIN, "fast read", ("read",), owner_id="2",
                       rate_limit_per_minute=10)  # never used
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 10), (2, 8))

    def test_control_without_read_key_same_write_ceiling(self):
        svc, clock = self.make_svc()
        writes = self.write_keys(svc)
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 10), (2, 8))
        clock[0] += 61  # window slides: writes work again
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 2), (2, 0))

    def test_member_600_shape_capped_at_600_not_6000(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc, n=10, rate=600)
        # Admin-minted high-rate read key on top (admin active cap).
        svc.create_key(ADMIN, "fast read", ("read",), owner_id="2",
                       rate_limit_per_minute=10_000)
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 1200),
            (600, 600))

    def test_read_path_still_works_at_its_own_ceiling(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        reads = [svc.create_key(MEMBER, f"r{i}", ("read",),
                                rate_limit_per_minute=10)
                 for i in range(2)]
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 4), (2, 2))
        # Audit19 auth L2 (Task 487) supersedes the original
        # expectation here: the owner-TOTAL window (highest live
        # rate, 10/min) now caps all classes together, so the 2
        # writes already spent leave 8 of the read ceiling -- the
        # aggregate no longer multiplies by scope class. The read
        # class ceiling itself (10, not 2x10) is unchanged.
        self.assertEqual(
            self.attempts(svc, reads, "read", "items", 12), (8, 4))

    # -- hierarchy: stronger scope legitimately lifts weaker class -----
    def test_write_key_rate_counts_toward_read_ceiling(self):
        # write implies read (has_scope), so an unused write:10 key
        # authorises 10 reads/min in aggregate -- deliberately.
        svc, _ = self.make_svc()
        reads = [svc.create_key(MEMBER, f"r{i}", ("read",),
                                rate_limit_per_minute=2)
                 for i in range(5)]
        svc.create_key(MEMBER, "fast write", ("write",),
                       rate_limit_per_minute=10)  # never used
        self.assertEqual(
            self.attempts(svc, reads, "read", "items", 12), (10, 2))

    def test_admin_key_counts_for_write_and_read_but_not_vice_versa(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        svc.create_key(ADMIN, "admin key", ("admin",), owner_id="2",
                       rate_limit_per_minute=10)  # never used
        # admin implies write: 10/min write aggregate is authorised.
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 12), (10, 2))

        svc2, _ = self.make_svc()
        admins = [svc2.create_key(ADMIN, f"a{i}", ("admin",),
                                  owner_id="2", rate_limit_per_minute=2)
                  for i in range(5)]
        svc2.create_key(MEMBER, "fast write", ("write",),
                        rate_limit_per_minute=10)  # never used
        svc2.create_key(ADMIN, "fast read", ("read",), owner_id="2",
                        rate_limit_per_minute=10)  # never used
        # Neither write nor read lifts the admin ceiling.
        self.assertEqual(
            self.attempts(svc2, admins, "admin", "items", 10), (2, 8))

    # -- table reach ------------------------------------------------------
    def test_other_table_key_does_not_lift_this_reach(self):
        svc, _ = self.make_svc()
        customers = self.write_keys(svc, scopes=("write:customers",))
        orders = svc.create_key(MEMBER, "orders", ("write:orders",),
                                rate_limit_per_minute=10)
        self.assertEqual(
            self.attempts(svc, customers, "write", "customers", 10),
            (2, 8))
        # The orders reach keeps its own authorised ceiling (class
        # window total is 10, of which customers already used 2).
        self.assertEqual(
            self.attempts(svc, [orders], "write", "orders", 9), (8, 1))

    def test_splitting_across_tables_does_not_multiply_class(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)  # global write, 2/min each
        ok = limited = 0
        for i, table in enumerate(
                ["items", "orders", "items", "orders", "stock"]):
            try:
                svc.verify(writes[i].raw_key, action="write",
                           table=table)
                ok += 1
            except RateLimited:
                limited += 1
        self.assertEqual((ok, limited), (2, 3))

    # -- denied probes / authenticate-only --------------------------------
    def test_denied_probe_charges_own_class_not_target_class(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        probe = svc.create_key(MEMBER, "reader", ("read",),
                               rate_limit_per_minute=10)
        other_reader = svc.create_key(MEMBER, "reader2", ("read",),
                                      rate_limit_per_minute=10)
        for _ in range(5):  # stolen read key probing write
            with self.assertRaises(ScopeDenied):
                svc.verify(probe.raw_key, action="write", table="items")
        # Write window untouched by the denied probes...
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 3), (2, 1))
        # ...but the probes consumed the read aggregate (Audit6 L2).
        # Audit19 auth L2 (Task 487): they also consumed the
        # owner-total window (5 probes + 2 writes of the 10/min
        # total), so only 3 reads remain for a fresh key.
        self.assertEqual(
            self.attempts(svc, [other_reader], "read", "items", 7),
            (3, 4))

    def test_authenticate_only_verify_charges_strongest_scope(self):
        # verify() with no action, then authorize() separately, must
        # not route write throughput around the write window.
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        svc.create_key(ADMIN, "fast read", ("read",), owner_id="2",
                       rate_limit_per_minute=10)
        ok = limited = 0
        for i in range(10):
            try:
                info = svc.verify(writes[i % len(writes)].raw_key)
                ApiKeyService.authorize(info, "write", "items")
                ok += 1
            except RateLimited:
                limited += 1
        self.assertEqual((ok, limited), (2, 8))

    # -- environment / liveness -------------------------------------------
    def test_test_env_key_does_not_lift_live_ceiling(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        svc.create_key(ADMIN, "test write", ("write",), owner_id="2",
                       env="test", rate_limit_per_minute=10)
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 10), (2, 8))

    def test_revoked_high_rate_write_key_does_not_lift_ceiling(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        fast = svc.create_key(MEMBER, "fast write", ("write",),
                              rate_limit_per_minute=10)
        svc.revoke_key(MEMBER, fast.info.id)
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 10), (2, 8))

    def test_poisoned_sibling_row_neither_lifts_nor_locks_out(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        bad = svc.create_key(MEMBER, "bad", ("read",),
                             rate_limit_per_minute=10)
        # Hand-poisoned sibling: unknown scope action, huge rate.
        svc._conn.execute(
            "UPDATE api_keys SET scopes = ?,"
            " rate_limit_per_minute = 9999 WHERE id = ?",
            ('["delete:*"]', bad.info.id))
        svc._conn.commit()
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 10), (2, 8))

    def test_other_owner_unaffected(self):
        svc, _ = self.make_svc()
        writes = self.write_keys(svc)
        svc.create_key(ADMIN, "fast read", ("read",), owner_id="2",
                       rate_limit_per_minute=10)
        self.assertEqual(
            self.attempts(svc, writes, "write", "items", 4), (2, 2))
        other = svc.create_key(Actor("3"), "other", ("write",),
                               rate_limit_per_minute=2)
        svc.verify(other.raw_key, action="write", table="items")

    # -- legacy DB migration ----------------------------------------------
    def test_legacy_rate_rows_count_until_they_age_out(self):
        clock = [1_700_000_000.0]
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "keys.db")
            svc = ApiKeyService(db, now_fn=lambda: clock[0])
            writes = self.write_keys(svc)
            reader = svc.create_key(MEMBER, "reader", ("read",),
                                    rate_limit_per_minute=10)
            svc.close()
            # Recreate the pre-Task-404 two-column table with two
            # in-window legacy events charged to the read key.
            conn = sqlite3.connect(db)
            conn.execute("DROP TABLE api_key_rate_events")
            conn.execute(
                "CREATE TABLE api_key_rate_events"
                " (key_id TEXT NOT NULL, ts REAL NOT NULL)")
            conn.executemany(
                "INSERT INTO api_key_rate_events VALUES (?, ?)",
                [(reader.info.id, clock[0])] * 2)
            conn.commit()
            conn.close()
            svc = ApiKeyService(db, now_fn=lambda: clock[0])
            self.addCleanup(svc.close)
            cols = {r[1] for r in svc._conn.execute(
                "PRAGMA table_info(api_key_rate_events)")}
            self.assertTrue({"scope_class", "scope_table"} <= cols)
            # Legacy rows are scope-unknown: fail-closed against the
            # write window (ceiling 2) for their remaining <=60s.
            with self.assertRaises(RateLimited):
                svc.verify(writes[0].raw_key, action="write",
                           table="items")
            clock[0] += 61
            svc.verify(writes[0].raw_key, action="write", table="items")
            # And the scope-aware ceiling applies after migration.
            self.assertEqual(
                self.attempts(svc, writes, "write", "items", 4),
                (1, 3))


if __name__ == "__main__":
    unittest.main()
