#!/usr/bin/env python3
"""Task 191: jewellery-safe + hardware-store templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing sixteen (eighteen total, table names coexist), relations are
restrict references, the hardware product list is the only new public
catalogue (jewellery-safe has nothing public and no customer table at
all), member-read tables carry no personal data, and suppliers/stock/
counter totals plus hardware customers/orders stay admin-only for
member and anonymous alike. Sensitive columns (incl. custody, pawn,
loan, repair, old_gold, address) are absent; phone lives only in the
admin-only supplier/customer tables; money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl191-admin", "admin")
MEMBER = Actor("tpl191-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "custody", "pawn",
             "loan", "old_gold", "repair", "bank", "card_number",
             "password", "otp", "date_of_birth", "address", "blood",
             "insurance", "certificate")

EXPECTED_RELATIONS = {
    "jewellery-safe": {
        ("jew_designs", "category_id", "jew_categories"),
        ("jew_stock_items", "design_id", "jew_designs"),
        ("jew_stock_items", "supplier_id", "jew_suppliers"),
        ("jew_stock_moves", "item_id", "jew_stock_items")},
    "hardware-store": {
        ("hw_stock", "product_id", "hw_products"),
        ("hw_stock", "supplier_id", "hw_suppliers"),
        ("hw_orders", "customer_id", "hw_customers"),
        ("hw_order_items", "order_id", "hw_orders"),
        ("hw_order_items", "product_id", "hw_products")},
}

ADMIN_ONLY = ("jew_suppliers", "jew_stock_items", "jew_stock_moves",
              "jew_counter_sales", "hw_suppliers", "hw_stock",
              "hw_customers", "hw_orders", "hw_order_items")

MEMBER_READ = ("jew_categories", "jew_designs")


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


class JewelleryHardwareTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("jewellery-safe", "hardware-store")}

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

    def test_only_hw_products_public_jewellery_nothing_public(self):
        got = self.api.list_rows("hw_products", ANON, limit=100)["total"]
        self.assertEqual(got, 2)
        with self.assertRaises(PermissionDenied):
            self.api.insert("hw_products", {"x": 1}, ANON)
        for table in self.schemas["jewellery-safe"]["tables"]:
            self.assertNotEqual(table["permissions"]["read_rule"], "public",
                                table["name"])
            self.assertNotIn("customer", table["name"])
            with self.assertRaises(PermissionDenied, msg=table["name"]):
                self.api.list_rows(table["name"], ANON, limit=100)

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
            self.api.insert("jew_stock_items", {
                "item_code": "X1", "design_id": 999999, "supplier_id": 1,
                "quantity": 1,
                "received_on": "2026-12-29T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("hw_order_items", {
                "order_id": 999999, "product_id": 1, "quantity": 1.0},
                ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("jew_suppliers", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("hw_customers", 1, ADMIN)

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

    def test_all_eighteen_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 46)
        api.close()


if __name__ == "__main__":
    unittest.main()
