"""Task 116: reference picker search (permission-safe)."""
import unittest

from gharbase.table_api import Actor, TableAPI, ValidationError

ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")
BOB = Actor("3", "member")


class ReferencePickerTest(unittest.TestCase):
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
        self.alice_a = self.api.insert(
            "grahak", {"naam": "Alice Grahak"}, ALICE)
        self.alice_b = self.api.insert(
            "grahak", {"naam": "Asha Devi"}, ALICE)
        self.bob_g = self.api.insert(
            "grahak", {"naam": "Bob Grahak"}, BOB)

    def tearDown(self):
        self.api.close()

    def options(self, actor=ALICE, **kw):
        return self.api.reference_options(
            "udhaar", "grahak_id", actor, **kw)

    def test_search_matches_visible_label_only(self):
        out = self.options(query="asha")
        self.assertEqual([o["id"] for o in out["options"]],
                         [self.alice_b["id"]])
        self.assertEqual(out["options"][0]["label"], "Asha Devi")
        # Bob's row matches the word but is not Alice's to see.
        out = self.options(query="grahak")
        self.assertEqual([o["id"] for o in out["options"]],
                         [self.alice_a["id"]])
        self.assertNotIn("Bob", str(out))

    def test_search_by_id_and_wildcards_are_literal(self):
        out = self.options(query=str(self.alice_b["id"]))
        self.assertIn(self.alice_b["id"],
                      [o["id"] for o in out["options"]])
        # % and _ must not widen the search to every visible row.
        self.assertEqual(self.options(query="%")["options"], [])
        self.assertEqual(self.options(query="_")["options"], [])

    def test_hidden_column_is_never_searched_or_shown(self):
        # Hidden values are not settable via insert; search text that
        # only a hidden column name could match still finds nothing
        # beyond visible labels, and the name never appears.
        out = self.options(query="gupt")
        self.assertEqual(out["options"], [])
        self.assertNotIn("gupt", str(self.options()))

    def test_selected_pins_visible_with_label(self):
        out = self.options(query="asha", selected=self.alice_a["id"])
        self.assertEqual(out["options"][0],
                         {"id": self.alice_a["id"],
                          "label": "Alice Grahak"})
        self.assertEqual(out["options"][1]["id"], self.alice_b["id"])

    def test_selected_other_owner_is_silently_absent(self):
        out = self.options(query="asha", selected=self.bob_g["id"])
        self.assertEqual([o["id"] for o in out["options"]],
                         [self.alice_b["id"]])
        self.assertNotIn("Bob", str(out))

    def test_bad_query_and_selected_refused(self):
        with self.assertRaises(ValidationError):
            self.options(query="x" * 201)
        with self.assertRaises(ValidationError):
            self.options(selected=0)
        with self.assertRaises(ValidationError):
            self.options(selected=True)

    def test_admin_search_sees_all(self):
        out = self.options(actor=ADMIN, query="grahak")
        self.assertEqual({o["id"] for o in out["options"]},
                         {self.alice_a["id"], self.bob_g["id"]})


if __name__ == "__main__":
    unittest.main()
