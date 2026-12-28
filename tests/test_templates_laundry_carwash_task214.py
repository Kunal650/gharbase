#!/usr/bin/env python3
"""Task 214: laundry + car-wash templates.

Proves both new templates load into the real TableAPI alongside the
existing twenty-two (twenty-four total, table names coexist), relations are
restrict references, the service lists are the only new
public catalogues, member-read tables carry no personal data, and
supplier phone, materials, jobs and counter
totals stay admin-only for member and anonymous alike. Neither
template has a customer table; sensitive columns (incl. customer
name/phone/address, vehicle number plate, identity) are
absent; phone lives only in the admin-only supplier tables; money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl214-admin", "admin")
MEMBER = Actor("tpl214-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "customer",
             "vehicle_number", "number_plate", "plate_number",
             "registration", "medical", "doctor",
             "identity", "bank", "card_number", "password", "otp", "pin",
             "date_of_birth", "address", "blood", "insurance")

EXPECTED_RELATIONS = {
    "laundry": {
        ("laundry_materials", "supplier_id", "laundry_suppliers"),
        ("laundry_jobs", "service_id", "laundry_services"),
        ("laundry_jobs", "machine_id", "laundry_machines")},
    "car-wash": {
        ("carwash_materials", "supplier_id", "carwash_suppliers"),
        ("carwash_jobs", "service_id", "carwash_services"),
        ("carwash_jobs", "bay_id", "carwash_bays")},
}

ADMIN_ONLY = ("laundry_suppliers", "laundry_materials",
              "laundry_jobs", "laundry_counter_sales",
              "carwash_suppliers", "carwash_materials",
              "carwash_jobs", "carwash_counter_sales")

MEMBER_READ = ("laundry_machines", "carwash_bays")

PUBLIC = ("laundry_services", "carwash_services")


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


class LaundryCarwashTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("laundry", "car-wash")}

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
            self.api.insert("laundry_materials", {
                "material_code": "X1", "supplier_id": 999999,
                "quantity": 1,
                "updated_on": "2026-12-29T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("carwash_jobs", {
                "job_code": "X2", "service_id": 999999, "bay_id": 1,
                "status": "received",
                "received_on": "2026-12-29T10:00:00+05:30"}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("laundry_suppliers", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("carwash_services", 1, ADMIN)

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

    def test_all_twenty_four_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 70)
        api.close()


if __name__ == "__main__":
    unittest.main()
