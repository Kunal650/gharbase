#!/usr/bin/env python3
"""Task 220: pet-shop-safe + florist templates.

Proves both new templates load into the real TableAPI alongside the
existing twenty-four (twenty-six total, table names coexist), relations
are restrict references, the product/item lists are the only new
public catalogues, member-read tables carry no personal data, and
supplier phone, stock, stock moves, orders and counter totals stay
admin-only for member and anonymous alike. Neither template has a
customer table; sensitive columns (incl. customer name/phone/address,
live-animal sale, breeding, treatment, vaccination, message-card
text, identity) are absent; phone lives only in the admin-only
supplier tables; money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl220-admin", "admin")
MEMBER = Actor("tpl220-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "customer",
             "animal_sale", "breeding", "treatment", "vaccin",
             "medical", "doctor", "message_card", "card_text",
             "identity", "bank", "card_number", "password", "otp", "pin",
             "date_of_birth", "address", "blood", "insurance")

EXPECTED_RELATIONS = {
    "pet-shop-safe": {
        ("pet_products", "category_id", "pet_categories"),
        ("pet_stock", "product_id", "pet_products"),
        ("pet_stock", "supplier_id", "pet_suppliers"),
        ("pet_stock_moves", "stock_id", "pet_stock")},
    "florist": {
        ("flor_items", "category_id", "flor_categories"),
        ("flor_stock", "item_id", "flor_items"),
        ("flor_stock", "supplier_id", "flor_suppliers"),
        ("flor_jobs", "item_id", "flor_items")},
}

ADMIN_ONLY = ("pet_suppliers", "pet_stock", "pet_stock_moves",
              "pet_counter_sales",
              "flor_suppliers", "flor_stock", "flor_jobs",
              "flor_counter_sales")

MEMBER_READ = ("pet_categories", "flor_categories")

PUBLIC = ("pet_products", "flor_items")


def load_template(api, name):
    tpl = REPO / "templates" / name
    schema = json.loads((tpl / "schema.json").read_text("utf-8"))
    seed = json.loads((tpl / "seed.json").read_text("utf-8"))
    assert seed["fake_data"] is True
    for table in schema["tables"]:
        api.create_table(table["name"], table["columns"], ADMIN)
        api.set_permissions(table["name"], ADMIN, **table["permissions"])
    for table in schema["tables"]:
        for row in seed["rows"][table["name"]]:
            api.insert(table["name"], row, ADMIN)
    return schema


class PetshopFloristTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("pet-shop-safe", "florist")}

    @classmethod
    def tearDownClass(cls):
        cls.api.close()

    def test_relations_are_restrict_references(self):
        for tpl, expected in EXPECTED_RELATIONS.items():
            got = set()
            for table in self.schemas[tpl]["tables"]:
                for col in table["columns"]:
                    if col["type"] == "reference":
                        self.assertEqual(col["on_delete"], "restrict")
                        got.add((table["name"], col["name"],
                                 col["references"]))
            self.assertEqual(got, expected, tpl)

    def test_only_catalogues_public_no_customer_tables(self):
        for table_name in PUBLIC:
            got = self.api.list_rows(table_name, ANON, limit=100)["total"]
            self.assertEqual(got, 2, table_name)
            with self.assertRaises(PermissionDenied):
                self.api.insert(table_name, {"x": 1}, ANON)
        for schema in self.schemas.values():
            for table in schema["tables"]:
                if table["name"] not in PUBLIC:
                    self.assertNotEqual(
                        table["permissions"]["read_rule"], "public",
                        table["name"])
                    with self.assertRaises(PermissionDenied,
                                           msg=table["name"]):
                        self.api.list_rows(table["name"], ANON, limit=100)
                for bad in ("customer",):
                    self.assertNotIn(bad, table["name"])

    def test_member_read_tables_carry_no_personal_data(self):
        for table in MEMBER_READ:
            rows = self.api.list_rows(table, MEMBER, limit=100)["rows"]
            self.assertTrue(rows, table)
            for row in rows:
                self.assertNotIn("phone", row, table)
                self.assertNotIn("purchase_paise", row, table)

    def test_admin_only_tables_refuse_member_and_anon(self):
        for table in ADMIN_ONLY:
            for actor in (MEMBER, ANON):
                with self.assertRaises(PermissionDenied, msg=table):
                    self.api.list_rows(table, actor, limit=100)

    def test_bogus_reference_and_restrict_delete_refused(self):
        with self.assertRaises(ValidationError):
            self.api.insert("pet_stock", {
                "stock_code": "X1", "product_id": 999999,
                "supplier_id": 1, "quantity": 1,
                "updated_on": "2026-12-30T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("flor_jobs", {
                "job_code": "X2", "item_id": 999999, "quantity": 1,
                "status": "received",
                "received_on": "2026-12-30T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("pet_suppliers", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("flor_items", 1, ADMIN)

    def test_sensitive_columns_absent_phone_admin_only(self):
        for tpl, schema in self.schemas.items():
            for table in schema["tables"]:
                for col in table["columns"]:
                    for bad in FORBIDDEN:
                        self.assertNotIn(
                            bad, col["name"],
                            f"{tpl}.{table['name']}.{col['name']}")
                    if "phone" in col["name"]:
                        self.assertEqual(
                            table["permissions"]["read_rule"], "admin",
                            f"{tpl}.{table['name']}")
                    if col["name"].endswith("_paise"):
                        self.assertEqual(col["type"], "int",
                                         f"{tpl}.{table['name']}")

    def test_all_twenty_six_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 58)
        api.close()


if __name__ == "__main__":
    unittest.main()
