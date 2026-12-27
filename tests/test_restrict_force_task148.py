"""Task 148: Audit3 M10 restrict oracle/DoS.

Member refusal stays generic (no table/row/owner/count oracle);
admin force-delete nullifies nullable restrict references audited,
refuses required ones with admin-only counts, never cascade-deletes.
"""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

from gharbase.table_api import (Actor, ConflictError, NotFound,
                                PermissionDenied, TableAPI)

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
BOB = Actor("3", "member")


class ForceDeleteUnitTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        # nullable restrict reference
        self.api.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"},
            {"name": "text", "type": "text"}], ADMIN)
        self.api.set_permissions("note", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        # required restrict reference
        self.api.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True},
            {"name": "rakam", "type": "int"}], ADMIN)
        self.api.set_permissions("udhaar", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.alice_g = self.api.insert("grahak", {"naam": "A"}, ALICE)

    def tearDown(self):
        self.api.close()

    def test_member_refusal_generic_cross_owner(self):
        # Bob cannot reference Alice's owner-only row; admin plants a
        # child owned by Bob pointing at Alice's row (shared-table
        # shape). Alice's refusal must name no table/owner/count.
        self.api.insert("note", {"grahak_id": self.alice_g["id"],
                                 "text": "x"}, ADMIN)
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("grahak", self.alice_g["id"], ALICE)
        msg = str(ctx.exception)
        for leak in ("note", "owner", "1", "admin"):
            self.assertNotIn(leak, msg)

    def test_member_force_denied_before_probe(self):
        with self.assertRaises(PermissionDenied):
            self.api.delete("grahak", self.alice_g["id"], ALICE,
                            force=True)
        with self.assertRaises(PermissionDenied):
            self.api.delete("grahak", 99999, ALICE, force=True)

    def test_admin_force_nullifies_nullable(self):
        child = self.api.insert(
            "note", {"grahak_id": self.alice_g["id"], "text": "x"},
            ADMIN)
        effects = []
        self.assertTrue(self.api.delete(
            "grahak", self.alice_g["id"], ADMIN,
            effects_out=effects, force=True))
        got = self.api.get("note", child["id"], ADMIN)
        self.assertIsNone(got["grahak_id"])
        self.assertEqual(
            [(e["table"], e["action"]) for e in effects],
            [("note", "force_nullified")])
        with self.assertRaises(NotFound):
            self.api.get("grahak", self.alice_g["id"], ADMIN)

    def test_admin_force_refuses_required_no_mutation(self):
        child = self.api.insert(
            "udhaar", {"grahak_id": self.alice_g["id"], "rakam": 5},
            ADMIN)
        note = self.api.insert(
            "note", {"grahak_id": self.alice_g["id"], "text": "x"},
            ADMIN)
        with self.assertRaises(ConflictError) as ctx:
            self.api.delete("grahak", self.alice_g["id"], ADMIN,
                            force=True)
        self.assertIn("udhaar: 1", str(ctx.exception))
        # nothing mutated: row, required child, nullable child intact
        self.assertEqual(
            self.api.get("udhaar", child["id"], ADMIN)["grahak_id"],
            self.alice_g["id"])
        self.assertEqual(
            self.api.get("note", note["id"], ADMIN)["grahak_id"],
            self.alice_g["id"])
        self.assertEqual(
            self.api.get("grahak", self.alice_g["id"], ADMIN)["naam"],
            "A")
        # admin recourse: delete required child, force then works
        self.api.delete("udhaar", child["id"], ADMIN)
        self.assertTrue(self.api.delete(
            "grahak", self.alice_g["id"], ADMIN, force=True))

    def test_admin_force_missing_row_notfound(self):
        with self.assertRaises(NotFound):
            self.api.delete("grahak", 99999, ADMIN, force=True)


class ForceDeleteHttpTest(unittest.TestCase):
    def test_http_force_admin_only_and_audited(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        token = app.issue_setup_token_if_needed()
        pw = "Kitaab-" + "Mohalla-7391-Chai"

        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection(app.host, app.port,
                                              timeout=10)
            h = {"Content-Type": "application/json"}
            h.update(headers or {})
            conn.request(method, path,
                         body=json.dumps(body).encode() if body else None,
                         headers=h)
            resp = conn.getresponse()
            payload = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, hdrs, \
                json.loads(payload) if payload else None

        status, hdrs, parsed = req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": pw,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        cookie = hdrs["set-cookie"].split(";")[0]
        csrf = parsed["data"]["csrf_token"]
        auth = {"Cookie": cookie, "X-CSRF-Token": csrf}

        admin = Actor("1", "admin")
        app.tables.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], admin)
        app.tables.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"}], admin)
        g = app.tables.insert("grahak", {"naam": "Ram"}, admin)
        app.tables.insert("note", {"grahak_id": g["id"]}, admin)

        # plain delete refused (generic), force succeeds
        status, _, _ = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}",
            headers=auth)
        self.assertEqual(status, 409)
        # API key can never force, even admin-scoped
        from gharbase.api_keys import Actor as KeyActor
        key = app.api_keys.create_key(
            KeyActor("1", "admin"), "k", ["admin:grahak", "write:grahak"])
        status, _, _ = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}?force=1",
            headers={"Authorization": f"Bearer {key.raw_key}"})
        self.assertEqual(status, 403)
        status, _, parsed = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}?force=1",
            headers=auth)
        self.assertEqual(status, 200, parsed)

        actions = [e["action"] for e in app.audit.query(caller_role="admin", limit=50)["events"]]
        self.assertIn("row.delete_refused", actions)
        self.assertIn("row.force_delete", actions)


if __name__ == "__main__":
    unittest.main()
