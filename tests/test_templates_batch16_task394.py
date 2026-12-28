#!/usr/bin/env python3
"""Task 394: kite-shop + soap-shop-safe + towel-shop + rope-shop.

Proves the four new templates load into the real TableAPI alongside the
existing seventy-four (seventy-eight total, table names coexist), relations are
restrict references, the item lists are the only new public catalogues,
member-read tables carry no personal data, and supplier phone, stock,
orders and counter totals stay admin-only. None has a customer table;
sensitive columns (customer name, health/allergy,
child/event/guest, health/allergy/skin,
household/body-measurement) are absent; phone lives only in admin-only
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

ADMIN = Actor("tpl394-admin", "admin")
MEMBER = Actor("tpl394-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "customer", "child",
             "age", "school", "home_layout", "measurement", "serial", "medical",
             "identity", "health", "vehicle", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance", "event", "guest", "face", "photo_file", "biometric", "imei", "lock", "key_identity", "wrist", "religion", "belief",
             "whereabouts", "household", "allergy", "dietary", "skin")

TEMPLATES = {"kite-shop": "patang", "soap-shop-safe": "sabun",
             "towel-shop": "gamchha",
             "rope-shop": "rassi"}

EXPECTED_RELATIONS = {
    slug: {(f"{p}_items", "category_id", f"{p}_categories"),
           (f"{p}_stock", "item_id", f"{p}_items"),
           (f"{p}_stock", "supplier_id", f"{p}_suppliers"),
           (f"{p}_jobs", "item_id", f"{p}_items")}
    for slug, p in TEMPLATES.items()}

ADMIN_ONLY = tuple(f"{p}_{t}" for p in TEMPLATES.values()
                   for t in ("suppliers", "stock", "jobs", "counter_sales"))
MEMBER_READ = tuple(f"{p}_categories" for p in TEMPLATES.values())
PUBLIC = tuple(f"{p}_items" for p in TEMPLATES.values())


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


class Batch16TemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in TEMPLATES}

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
                self.assertNotIn("customer", table["name"])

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
        for p in TEMPLATES.values():
            with self.assertRaises(ValidationError):
                self.api.insert(f"{p}_jobs", {
                    "job_code": "X1", "item_id": 999999, "quantity": 1,
                    "status": "received",
                    "received_on": "2026-12-30T10:00:00+05:30"}, ADMIN)
            with self.assertRaises(ConflictError):
                self.api.delete(f"{p}_items", 1, ADMIN)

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

    def test_all_seventy_eight_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 78)
        api.close()


if __name__ == "__main__":
    unittest.main()
