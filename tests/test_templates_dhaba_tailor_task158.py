#!/usr/bin/env python3
"""Task 158: restaurant-dhaba + tailor templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing eight (table names coexist), relations are restrict
references, the public catalogues (menu, stitching price list) are
readable anonymously, member-read tables carry no personal data
(dhaba_tables), and customers/orders/items/measurements stay
admin-only for member and anonymous alike. Highly sensitive columns
(incl. allergy/health) are absent; phone lives only in the
admin-only customer tables; money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl158-admin", "admin")
MEMBER = Actor("tpl158-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance",
             "allergy", "health")

EXPECTED_RELATIONS = {
    "restaurant-dhaba": {
        ("dhaba_orders", "customer_id", "dhaba_customers"),
        ("dhaba_orders", "table_id", "dhaba_tables"),
        ("dhaba_order_items", "order_id", "dhaba_orders"),
        ("dhaba_order_items", "dish_id", "dhaba_menu")},
    "tailor": {
        ("tailor_orders", "customer_id", "tailor_customers"),
        ("tailor_orders", "service_id", "tailor_services"),
        ("tailor_measurements", "customer_id", "tailor_customers")},
}

ADMIN_ONLY = ("dhaba_customers", "dhaba_orders", "dhaba_order_items",
              "tailor_customers", "tailor_orders", "tailor_measurements")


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


class DhabaTailorTemplatesTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.dhaba = load_template(self.api, "restaurant-dhaba")
        self.tailor = load_template(self.api, "tailor")

    def tearDown(self):
        self.api.close()

    def test_relations_present_and_restrict(self):
        for schema in (self.dhaba, self.tailor):
            found = set()
            for table in schema["tables"]:
                for c in table["columns"]:
                    if c["type"] == "reference":
                        self.assertEqual(c["on_delete"], "restrict")
                        found.add((table["name"], c["name"],
                                   c["references"]))
            self.assertEqual(found, EXPECTED_RELATIONS[schema["template"]])

    def test_sensitive_columns_absent_and_phone_admin_only(self):
        for schema in (self.dhaba, self.tailor):
            for table in schema["tables"]:
                for c in table["columns"]:
                    for bad in FORBIDDEN:
                        self.assertNotIn(bad, c["name"],
                                         f"{table['name']}.{c['name']}")
                    if "phone" in c["name"]:
                        self.assertEqual(table["sensitivity"], "sensitive")
                        self.assertEqual(
                            table["permissions"]["read_rule"], "admin")
                    if c["name"].endswith("_paise"):
                        self.assertEqual(c["type"], "int",
                                         f"{table['name']}.{c['name']}")

    def test_public_catalogues_anon_readable_private_refused(self):
        self.assertEqual(self.api.list_rows("dhaba_menu", ANON)["total"], 4)
        self.assertEqual(
            self.api.list_rows("tailor_services", ANON)["total"], 3)
        for private in ADMIN_ONLY:
            with self.assertRaises(PermissionDenied, msg=private):
                self.api.list_rows(private, ANON)
            with self.assertRaises(PermissionDenied, msg=private):
                self.api.list_rows(private, MEMBER)

    def test_member_reads_tables_without_personal_data(self):
        # dhaba_tables is member-read (no personal data) but not public.
        self.assertEqual(
            self.api.list_rows("dhaba_tables", MEMBER)["total"], 3)
        with self.assertRaises(PermissionDenied):
            self.api.list_rows("dhaba_tables", ANON)

    def test_seed_totals_match_order_items(self):
        items = self.api.list_rows(
            "dhaba_order_items", ADMIN, limit=100)["rows"]
        for order in self.api.list_rows(
                "dhaba_orders", ADMIN, limit=100)["rows"]:
            total = sum(i["qty"] * i["price_paise"] for i in items
                        if i["order_id"] == order["id"])
            self.assertEqual(total, order["total_paise"], order["order_code"])

    def test_parcel_order_without_table_and_bogus_reference(self):
        row = self.api.insert("dhaba_orders", {
            "order_code": "DEMO-O900", "customer_id": 1,
            "ordered_at": "2026-12-29T13:00:00+05:30",
            "status": "placed", "total_paise": 25000}, ADMIN)
        self.assertIsNone(row.get("table_id"))
        with self.assertRaises(ValidationError):
            self.api.insert("dhaba_order_items", {
                "order_id": row["id"], "dish_id": 999999, "qty": 1,
                "price_paise": 100}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("tailor_measurements", {
                "measurement_code": "DEMO-M900", "customer_id": 999999,
                "chest": "38"}, ADMIN)

    def test_restrict_delete_refused(self):
        for target, row_id in (("dhaba_customers", 1), ("dhaba_tables", 1),
                               ("dhaba_menu", 1), ("dhaba_orders", 1),
                               ("tailor_customers", 1),
                               ("tailor_services", 1)):
            with self.assertRaises(ConflictError, msg=target):
                self.api.delete(target, row_id, ADMIN)

    def test_all_ten_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 46)  # +184 pharmacy-safe/bakery  # +166 gym/repair, +173 library/tuition
        api.close()


if __name__ == "__main__":
    unittest.main()
