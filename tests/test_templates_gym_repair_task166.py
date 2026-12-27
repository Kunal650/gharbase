#!/usr/bin/env python3
"""Task 166: gym + repair-shop templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing ten (fourteen total after Task 173, table names coexist), relations are
restrict references, the public catalogues (gym plans, repair price
list) are readable anonymously, member-read tables carry no personal
data (trainers, technicians), and members/customers/memberships/
jobs/payments/visits stay admin-only for member and anonymous alike.
Highly sensitive columns (incl. health/weight, device password/PIN,
IMEI) are absent; phone lives only in the admin-only member/customer
tables; money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl166-admin", "admin")
MEMBER = Actor("tpl166-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance",
             "allergy", "health", "weight", "imei", "serial", "pin")

EXPECTED_RELATIONS = {
    "gym": {
        ("gym_memberships", "member_id", "gym_members"),
        ("gym_memberships", "plan_id", "gym_plans"),
        ("gym_payments", "membership_id", "gym_memberships"),
        ("gym_visits", "member_id", "gym_members")},
    "repair-shop": {
        ("repair_jobs", "customer_id", "repair_customers"),
        ("repair_jobs", "service_id", "repair_services"),
        ("repair_jobs", "technician_id", "repair_technicians"),
        ("repair_payments", "job_id", "repair_jobs")},
}

ADMIN_ONLY = ("gym_members", "gym_memberships", "gym_payments",
              "gym_visits", "repair_customers", "repair_jobs",
              "repair_payments")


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


class GymRepairTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("gym", "repair-shop")}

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

    def test_public_catalogues_anonymous_readable(self):
        for table, total in (("gym_plans", 3), ("repair_services", 3)):
            got = self.api.list_rows(table, ANON, limit=100)["total"]
            self.assertEqual(got, total, table)
            with self.assertRaises(PermissionDenied, msg=table):
                self.api.insert(table, {"x": 1}, ANON)

    def test_member_read_tables_carry_no_personal_data(self):
        for table in ("gym_trainers", "repair_technicians"):
            rows = self.api.list_rows(table, MEMBER, limit=100)["rows"]
            self.assertEqual(len(rows), 2, table)
            for row in rows:
                self.assertNotIn("phone", row)

    def test_admin_only_tables_refuse_member_and_anon(self):
        for table in ADMIN_ONLY:
            for actor in (MEMBER, ANON):
                with self.assertRaises(PermissionDenied, msg=table):
                    self.api.list_rows(table, actor, limit=100)

    def test_bogus_reference_and_restrict_delete_refused(self):
        with self.assertRaises(ValidationError):
            self.api.insert("gym_memberships", {
                "membership_code": "X1", "member_id": 999999,
                "plan_id": 1,
                "starts_on": "2026-12-29T00:00:00+05:30",
                "ends_on": "2027-01-28T00:00:00+05:30",
                "status": "active"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("repair_jobs", {
                "job_code": "X2", "customer_id": 999999,
                "service_id": 1, "technician_id": 1,
                "device_type": "Phone",
                "received_on": "2026-12-29T11:00:00+05:30",
                "status": "received"}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("gym_members", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("repair_customers", 1, ADMIN)

    def test_sensitive_columns_absent_phone_admin_only(self):
        for tpl, schema in self.schemas.items():
            for table in schema["tables"]:
                for col in table["columns"]:
                    for bad in FORBIDDEN:
                        self.assertNotIn(
                            bad, col["name"],
                            f"{tpl}.{table['name']}.{col['name']}")
                    if col["name"] == "phone":
                        self.assertEqual(
                            table["permissions"]["read_rule"], "admin",
                            f"{tpl}.{table['name']}")
                    if col["name"].endswith("_paise"):
                        self.assertEqual(col["type"], "int",
                                         f"{tpl}.{table['name']}")

    def test_all_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 30)  # +184 pharmacy-safe/bakery  # +173 library/tuition-home
        api.close()


if __name__ == "__main__":
    unittest.main()
