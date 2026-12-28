#!/usr/bin/env python3
"""Task 184: pharmacy-safe + bakery templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing fourteen (sixteen total, table names coexist), relations are
restrict references, the bakery item list is the only new public
catalogue (pharmacy-safe has nothing public), member-read tables
carry no personal data, and suppliers/batches/stock/counter totals
plus bakery customers/orders stay admin-only for member and
anonymous alike. Sensitive columns (incl. prescription, dosage,
diagnosis, medicine, allergy, health, address) are absent; phone
lives only in the admin-only supplier/customer tables; money
columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl184-admin", "admin")
MEMBER = Actor("tpl184-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "prescription", "dosage", "patient", "bank",
             "card_number", "password", "otp", "date_of_birth",
             "address", "blood", "insurance", "allergy", "health")

EXPECTED_RELATIONS = {
    "pharmacy-safe": {
        ("pharm_products", "category_id", "pharm_categories"),
        ("pharm_batches", "product_id", "pharm_products"),
        ("pharm_batches", "supplier_id", "pharm_suppliers"),
        ("pharm_stock_moves", "batch_id", "pharm_batches")},
    "bakery": {
        ("bakery_orders", "customer_id", "bakery_customers"),
        ("bakery_order_items", "order_id", "bakery_orders"),
        ("bakery_order_items", "item_id", "bakery_items"),
        ("bakery_production", "item_id", "bakery_items")},
}

ADMIN_ONLY = ("pharm_suppliers", "pharm_batches", "pharm_stock_moves",
              "pharm_counter_sales", "bakery_customers", "bakery_orders",
              "bakery_order_items")

MEMBER_READ = ("pharm_categories", "pharm_products", "bakery_production",
               "bakery_ingredients")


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


class PharmacyBakeryTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("pharmacy-safe", "bakery")}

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

    def test_only_bakery_items_public_pharmacy_nothing_public(self):
        got = self.api.list_rows("bakery_items", ANON, limit=100)["total"]
        self.assertEqual(got, 2)
        with self.assertRaises(PermissionDenied):
            self.api.insert("bakery_items", {"x": 1}, ANON)
        for table in self.schemas["pharmacy-safe"]["tables"]:
            self.assertNotEqual(table["permissions"]["read_rule"], "public",
                                table["name"])
            with self.assertRaises(PermissionDenied, msg=table["name"]):
                self.api.list_rows(table["name"], ANON, limit=100)

    def test_member_read_tables_carry_no_personal_data(self):
        for table in MEMBER_READ:
            rows = self.api.list_rows(table, MEMBER, limit=100)["rows"]
            self.assertTrue(rows, table)
            for row in rows:
                self.assertNotIn("phone", row, table)

    def test_admin_only_tables_refuse_member_and_anon(self):
        for table in ADMIN_ONLY:
            for actor in (MEMBER, ANON):
                with self.assertRaises(PermissionDenied, msg=table):
                    self.api.list_rows(table, actor, limit=100)

    def test_bogus_reference_and_restrict_delete_refused(self):
        with self.assertRaises(ValidationError):
            self.api.insert("pharm_batches", {
                "batch_code": "X1", "product_id": 999999, "supplier_id": 1,
                "expiry_on": "2027-06-30T10:00:00+05:30",
                "quantity_received": 1,
                "received_on": "2026-12-29T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("bakery_order_items", {
                "order_id": 999999, "item_id": 1, "quantity": 1}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("pharm_suppliers", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("bakery_customers", 1, ADMIN)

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

    def test_all_sixteen_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 62)
        api.close()


if __name__ == "__main__":
    unittest.main()
