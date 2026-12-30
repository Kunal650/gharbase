"""Task 73 regression: Audit2 H1 + M17 — revocation means revocation.

H1: rotating a revoked/expired API key resurrected it (admin revoke ->
member rotate -> 201, new live key, repeatable). Now rotate refuses
dead keys with KeyNotLive / HTTP 409 + Hindi message, mints nothing,
and the denied attempt is audit-logged as denied. A rotated-away key
is revoked, so it can never mint again; concurrent rotates of one
live key mint exactly one replacement.

M17: restoring a backup taken before a key was revoked made the raw
key validate again. Now every restore path revokes all restored API
keys (and sessions), reports the count, and audit-logs it. Owners
create fresh keys afterwards.
"""

from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import (Actor, ApiKeyService, InvalidApiKey,
                               KeyNotLive, NotFound,
                               revoke_all_api_keys_in_db)
from gharbase.app import GharBaseApp, restore_with_session_revoke
from test_backup_ui import ADMIN_EMAIL, ADMIN_PASSWORD, TEST_AUTH, Client

ALICE = Actor("alice")
BOB = Actor("bob")
ADMIN = Actor("root-admin", is_admin=True)
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Neeli-Kita" + "ab-42-Zebra"


class FakeClock:
    def __init__(self, start=1_700_000_000.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


class RotateDeadKeyUnitTest(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.events = []
        self.svc = ApiKeyService(":memory:", now_fn=self.clock,
                                 audit_fn=self.events.append)
        self.addCleanup(self.svc.close)

    def test_admin_revoke_then_member_rotate_refused(self):
        # Finite TTL: member never-expiring keys are admin-only (M1).
        created = self.svc.create_key(ALICE, "leaked", ["write:notes"])
        self.svc.revoke_key(ADMIN, created.info.id)
        for _ in range(3):  # repeatable resurrection was the bug
            with self.assertRaises(KeyNotLive) as ctx:
                self.svc.rotate_key(ALICE, created.info.id)
            self.assertEqual(ctx.exception.reason, "revoked")
        # Nothing minted: still exactly one key, still dead.
        self.assertEqual(len(self.svc.list_keys(ALICE)), 1)
        with self.assertRaises(InvalidApiKey):
            self.svc.verify(created.raw_key)
        denied = [e for e in self.events
                  if e["event"] == "api_key.rotate_denied"]
        self.assertEqual(len(denied), 3)
        self.assertTrue(all(e["result"] == "denied" for e in denied))

    def test_expired_key_rotate_refused_no_fresh_ttl(self):
        created = self.svc.create_key(ALICE, "old", ["read"],
                                      ttl_seconds=60)
        self.clock.advance(61)
        with self.assertRaises(KeyNotLive) as ctx:
            self.svc.rotate_key(ALICE, created.info.id)
        self.assertEqual(ctx.exception.reason, "expired")
        self.assertEqual(len(self.svc.list_keys(ALICE)), 1)

    def test_rotated_away_key_can_never_mint_again(self):
        created = self.svc.create_key(ALICE, "k", ["read:notes"])
        rotated = self.svc.rotate_key(ALICE, created.info.id)
        self.svc.verify(rotated.raw_key, action="read", table="notes")
        with self.assertRaises(KeyNotLive):
            self.svc.rotate_key(ALICE, created.info.id)
        # The replacement is live and rotates normally, expiry carried.
        again = self.svc.rotate_key(ALICE, rotated.info.id)
        self.assertEqual(again.info.expires_at, rotated.info.expires_at)

    def test_never_expiring_live_key_rotate_keeps_no_expiry(self):
        # Never-expiring is admin-only (Audit2 M1): an admin mints and
        # rotates it, and no-expiry survives. A member rotating the
        # same legacy key gets a clamped finite TTL instead.
        created = self.svc.create_key(ADMIN, "k", ["read"],
                                      owner_id=ALICE.user_id,
                                      ttl_seconds=None)
        rotated = self.svc.rotate_key(ADMIN, created.info.id)
        self.assertIsNone(rotated.info.expires_at)
        clamped = self.svc.rotate_key(ALICE, rotated.info.id)
        self.assertIsNotNone(clamped.info.expires_at)

    def test_cross_owner_dead_key_still_not_found(self):
        created = self.svc.create_key(ALICE, "k", ["read"])
        self.svc.revoke_key(ALICE, created.info.id)
        with self.assertRaises(NotFound):  # no status leak to others
            self.svc.rotate_key(BOB, created.info.id)

    def test_concurrent_rotates_mint_exactly_one(self):
        created = self.svc.create_key(ALICE, "k", ["read"])
        results, errors = [], []

        def rotate():
            try:
                results.append(self.svc.rotate_key(ALICE, created.info.id))
            except KeyNotLive:
                errors.append(1)

        threads = [threading.Thread(target=rotate) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(errors), 7)
        self.assertEqual(len(self.svc.list_keys(ALICE)), 2)


class RevokeAllInDbTest(unittest.TestCase):
    def test_revoke_all_counts_and_clears_rate_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "gharbase.db"
            svc = ApiKeyService(str(db))
            live = svc.create_key(ALICE, "live", ["read"])
            dead = svc.create_key(ALICE, "dead", ["read"])
            svc.revoke_key(ALICE, dead.info.id)
            svc.verify(live.raw_key)
            svc.close()
            self.assertEqual(revoke_all_api_keys_in_db(db), 1)
            self.assertEqual(revoke_all_api_keys_in_db(db), 0)
            svc2 = ApiKeyService(str(db))
            self.addCleanup(svc2.close)
            with self.assertRaises(InvalidApiKey):
                svc2.verify(live.raw_key)


class RevocationHttpTest(unittest.TestCase):
    """Audit2 repros over real HTTP, exactly as reported."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gharbase-task73-")
        self.data_dir = Path(self.tmp.name) / "data"
        self.app = GharBaseApp(self.data_dir, host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def setup_admin(self):
        client = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token}, use_cookie=False, use_csrf=False)
        self.assertEqual(status, 201, parsed)
        client.adopt_session(headers, parsed)
        return client

    def login(self, email, password):
        client = Client(self.app)
        status, headers, parsed, _ = client.request(
            "POST", "/api/v1/auth/login",
            {"email": email, "password": password},
            use_cookie=False, use_csrf=False)
        self.assertEqual(status, 200, parsed)
        client.adopt_session(headers, parsed)
        return client

    def make_member(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        return self.login(MEMBER_EMAIL, MEMBER_PASSWORD)

    def make_notes_table(self, admin):
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/tables",
            {"name": "notes",
             "columns": [{"name": "title", "type": "text",
                          "required": True}]})
        self.assertEqual(status, 201, parsed)
        status, _, parsed, _ = admin.request(
            "PATCH", "/api/v1/tables/notes/permissions",
            {"read_rule": "member", "write_rule": "member",
             "owner_only": False, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)

    def make_key(self, client, name="k"):
        status, _, parsed, _ = client.request(
            "POST", "/api/v1/api-keys",
            {"name": name, "scopes": ["write:notes"]})
        self.assertEqual(status, 201, parsed)
        return parsed["data"]["api_key"]["id"], parsed["data"]["raw_key"]

    def key_write_status(self, raw_key):
        anon = Client(self.app)
        status, _, parsed, _ = anon.request(
            "POST", "/api/v1/tables/notes/rows",
            {"title": "key se row"},
            headers={"Authorization": f"Bearer {raw_key}"},
            use_cookie=False, use_csrf=False)
        return status, parsed

    def test_h1_admin_revoke_member_rotate_409_hindi(self):
        admin = self.setup_admin()
        member = self.make_member(admin)
        self.make_notes_table(admin)
        key_id, raw_key = self.make_key(member)
        self.assertEqual(self.key_write_status(raw_key)[0], 201)

        # Audit7 M1: cross-owner revoke needs admin step-up
        status, _, parsed, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}",
            {"admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(self.key_write_status(raw_key)[0], 401)

        for _ in range(2):
            status, _, parsed, _ = member.request(
                "POST", f"/api/v1/api-keys/{key_id}/rotate", {})
            self.assertEqual(status, 409, parsed)
            self.assertEqual(parsed["error"]["code"], "api_key_revoked")
            self.assertIn("बंद", parsed["error"]["message_hi"])
            self.assertNotIn("raw_key", str(parsed))

        # Denied rotates are in the audit log as denied, not success.
        status, _, parsed, _ = admin.request(
            "GET", "/api/v1/audit?action=api_key.rotate&limit=10")
        self.assertEqual(status, 200, parsed)
        denied = [e for e in parsed["data"]["events"]
                  if e["result"] == "denied"]
        self.assertEqual(len(denied), 2, parsed["data"]["events"])

    def test_m17_restore_old_backup_does_not_resurrect_revoked_key(self):
        admin = self.setup_admin()
        self.make_notes_table(admin)
        key_id, raw_key = self.make_key(admin)
        self.assertEqual(self.key_write_status(raw_key)[0], 201)

        # Backup taken while the key is live...
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        filename = parsed["data"]["backup"]["filename"]
        status, _, _, payload = admin.request(
            "GET", f"/api/v1/backup/{filename}/download", headers={"X-Admin-Password": ADMIN_PASSWORD})
        self.assertEqual(status, 200)

        # ...then the key leaks and is revoked...
        # Audit7 M1: cross-owner revoke needs admin step-up
        status, _, parsed, _ = admin.request(
            "DELETE", f"/api/v1/api-keys/{key_id}",
            {"admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        self.assertEqual(self.key_write_status(raw_key)[0], 401)

        # Verify summary warns before restore.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/restore/verify", payload,
            headers={"Content-Type": "application/zip"}, raw=True)
        self.assertEqual(status, 200, parsed)
        self.assertTrue(
            parsed["data"]["backup"]["api_keys_revoked_on_restore"])

        # ...and restoring the old backup must NOT bring it back.
        status, _, parsed, _ = admin.request(
            "POST", "/api/v1/backup/restore", payload,
            headers={"Content-Type": "application/zip",
                     "X-Confirm-Restore": "RESTORE",
                     "X-Admin-Password": ADMIN_PASSWORD}, raw=True)
        self.assertEqual(status, 200, parsed)
        restore = parsed["data"]["restore"]
        self.assertGreaterEqual(restore["api_keys_revoked"], 1)
        self.assertEqual(self.key_write_status(raw_key)[0], 401)

        # Fresh login + fresh key works: deliberate re-issue path.
        fresh = self.login(ADMIN_EMAIL, ADMIN_PASSWORD)
        _, new_raw = self.make_key(fresh, name="restore ke baad")
        self.assertEqual(self.key_write_status(new_raw)[0], 201)

        # Restore audit entry carries the revocation count.
        status, _, parsed, _ = fresh.request(
            "GET", "/api/v1/audit?action=backup.restore&limit=10")
        self.assertEqual(status, 200, parsed)
        self.assertTrue(any(
            int((e.get("details") or {}).get("keys_revoked", 0)) >= 1
            for e in parsed["data"]["events"]),
            parsed["data"]["events"])

    def test_restore_beside_live_data_also_revokes_keys(self):
        admin = self.setup_admin()
        self.make_notes_table(admin)
        _, raw_key = self.make_key(admin)
        status, _, parsed, _ = admin.request("POST", "/api/v1/backup", {})
        self.assertEqual(status, 201, parsed)
        filename = parsed["data"]["backup"]["filename"]

        status, _, parsed, _ = admin.request(
            "POST", f"/api/v1/backup/{filename}/restore",
            {"admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        restore = parsed["data"]["restore"]
        self.assertGreaterEqual(restore["api_keys_revoked"], 1)
        restored_db = (self.data_dir / restore["restored_to"]
                       / "gharbase.db")
        svc = ApiKeyService(str(restored_db))
        self.addCleanup(svc.close)
        with self.assertRaises(InvalidApiKey):
            svc.verify(raw_key)
        # Live key is untouched by a beside-restore.
        self.assertEqual(self.key_write_status(raw_key)[0], 201)


if __name__ == "__main__":
    unittest.main()
