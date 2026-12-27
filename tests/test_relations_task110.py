"""Task 110: relations / foreign keys between tables."""
import os
import sqlite3
import tempfile
import unittest

from gharbase.table_api import (Actor, Column, ConflictError, NotFound,
                                PermissionDenied, TableAPI, ValidationError)

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
BOB = Actor("3", "member")


class RelationsTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.api.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True},
            {"name": "gupt", "type": "text", "hidden": True}], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.api.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True},
            {"name": "rakam", "type": "int", "required": True}], ADMIN)
        self.api.set_permissions("udhaar", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        self.alice_g = self.api.insert(
            "grahak", {"naam": "Alice Grahak"}, ALICE)
        self.bob_g = self.api.insert(
            "grahak", {"naam": "Bob Grahak"}, BOB)

    def tearDown(self):
        self.api.close()

    def test_insert_own_reference_ok(self):
        row = self.api.insert("udhaar", {
            "grahak_id": self.alice_g["id"], "rakam": 500}, ALICE)
        self.assertEqual(row["grahak_id"], self.alice_g["id"])

    def test_insert_other_owner_reference_same_error_as_missing(self):
        with self.assertRaises(ValidationError) as other:
            self.api.insert("udhaar", {
                "grahak_id": self.bob_g["id"], "rakam": 1}, ALICE)
        with self.assertRaises(ValidationError) as missing:
            self.api.insert("udhaar", {
                "grahak_id": 99999, "rakam": 1}, ALICE)
        self.assertEqual(str(other.exception), str(missing.exception))

    def test_update_to_other_owner_refused(self):
        row = self.api.insert("udhaar", {
            "grahak_id": self.alice_g["id"], "rakam": 5}, ALICE)
        with self.assertRaises(ValidationError):
            self.api.update("udhaar", row["id"],
                            {"grahak_id": self.bob_g["id"]}, ALICE)

    def test_admin_can_reference_any(self):
        row = self.api.insert("udhaar", {
            "grahak_id": self.bob_g["id"], "rakam": 7}, ADMIN)
        self.assertEqual(row["grahak_id"], self.bob_g["id"])

    def test_restrict_delete_refused_then_allowed(self):
        row = self.api.insert("udhaar", {
            "grahak_id": self.alice_g["id"], "rakam": 5}, ALICE)
        with self.assertRaises(ConflictError):
            self.api.delete("grahak", self.alice_g["id"], ALICE)
        self.api.delete("udhaar", row["id"], ALICE)
        self.assertTrue(self.api.delete(
            "grahak", self.alice_g["id"], ALICE))

    def test_delete_others_referenced_row_is_notfound(self):
        self.api.insert("udhaar", {
            "grahak_id": self.bob_g["id"], "rakam": 5}, BOB)
        with self.assertRaises(NotFound):
            self.api.delete("grahak", self.bob_g["id"], ALICE)

    def test_set_null_on_delete(self):
        self.api.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "on_delete": "set_null"},
            {"name": "text", "type": "text"}], ADMIN)
        self.api.set_permissions("note", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        row = self.api.insert("note", {
            "grahak_id": self.alice_g["id"], "text": "hi"}, ALICE)
        self.assertTrue(self.api.delete(
            "grahak", self.alice_g["id"], ALICE))
        self.assertIsNone(self.api.get("note", row["id"], ALICE)
                          ["grahak_id"])

    def test_reference_options_only_visible_no_hidden(self):
        out = self.api.reference_options("udhaar", "grahak_id", ALICE)
        self.assertEqual([o["id"] for o in out["options"]],
                         [self.alice_g["id"]])
        self.assertEqual(out["options"][0]["label"], "Alice Grahak")
        self.assertNotIn("gupt", str(out))

    def test_schema_validation(self):
        with self.assertRaises(ValidationError):  # no target
            self.api.create_table("x1", [
                {"name": "r", "type": "reference"}], ADMIN)
        with self.assertRaises(NotFound):  # missing target
            self.api.create_table("x2", [
                {"name": "r", "type": "reference",
                 "references": "nope"}], ADMIN)
        with self.assertRaises(ValidationError):  # set_null + required
            self.api.create_table("x3", [
                {"name": "r", "type": "reference",
                 "references": "grahak", "required": True,
                 "on_delete": "set_null"}], ADMIN)
        with self.assertRaises(ValidationError):  # bad on_delete
            self.api.create_table("x4", [
                {"name": "r", "type": "reference",
                 "references": "grahak", "on_delete": "cascade"}], ADMIN)
        with self.assertRaises(ValidationError):  # references on text
            self.api.create_table("x5", [
                {"name": "r", "type": "text",
                 "references": "grahak"}], ADMIN)

    def test_self_reference(self):
        self.api.create_table("shreni", [
            {"name": "naam", "type": "text"},
            {"name": "parent_id", "type": "reference",
             "references": "shreni", "on_delete": "set_null"}], ADMIN)
        self.api.set_permissions("shreni", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=True)
        parent = self.api.insert("shreni", {"naam": "root"}, ALICE)
        child = self.api.insert("shreni", {
            "naam": "child", "parent_id": parent["id"]}, ALICE)
        self.assertEqual(child["parent_id"], parent["id"])

    def test_describe_shows_relation(self):
        desc = self.api.describe_table("udhaar", ADMIN)
        col = [c for c in desc["columns"]
               if c["name"] == "grahak_id"][0]
        self.assertEqual(col["references"], "grahak")
        self.assertEqual(col["on_delete"], "restrict")

    def test_insert_many_atomic_reference(self):
        with self.assertRaises(ValidationError):
            self.api.insert_many("udhaar", [
                {"grahak_id": self.alice_g["id"], "rakam": 1},
                {"grahak_id": self.bob_g["id"], "rakam": 2}], ALICE)
        self.assertEqual(
            self.api.list_rows("udhaar", ALICE)["total"], 0)

    def test_migration_old_db_opens(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "old.db")
            conn = sqlite3.connect(path)
            conn.executescript("""
                CREATE TABLE gb_tables (name TEXT PRIMARY KEY,
                    read_rule TEXT NOT NULL, write_rule TEXT NOT NULL,
                    owner_only INTEGER NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE gb_columns (table_name TEXT NOT NULL,
                    name TEXT NOT NULL, type TEXT NOT NULL,
                    required INTEGER NOT NULL, unique_flag INTEGER NOT NULL,
                    writable INTEGER NOT NULL, hidden INTEGER NOT NULL,
                    default_json TEXT, position INTEGER NOT NULL,
                    PRIMARY KEY (table_name, name));
                CREATE TABLE purani (id INTEGER PRIMARY KEY,
                    owner_id TEXT NOT NULL, naam TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                INSERT INTO gb_tables VALUES
                    ('purani','admin','admin',1,'2026-01-01');
                INSERT INTO gb_columns VALUES
                    ('purani','naam','text',0,0,1,0,NULL,0);
            """)
            conn.commit(); conn.close()
            api = TableAPI(path)
            try:
                desc = api.describe_table("purani", ADMIN)
                self.assertIsNone(desc["columns"][0]["references"])
                api.create_table("nayi", [
                    {"name": "purani_id", "type": "reference",
                     "references": "purani"}], ADMIN)
            finally:
                api.close()


if __name__ == "__main__":
    unittest.main()
