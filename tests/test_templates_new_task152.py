#!/usr/bin/env python3
"""Task 152: coaching-institute + salon templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing six (table names coexist), relations are restrict references,
member flows work without leaking private master lists (guardian
contact, fees, customers, bills stay admin-only), the public
catalogues are readable anonymously, and highly sensitive columns
are absent.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl152-admin", "admin")
MEMBER = Actor("tpl152-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance")

EXPECTED_RELATIONS = {
    "coaching-institute": {
        ("coaching_batches", "course_id", "coaching_courses"),
        ("coaching_student_sampark", "student_id", "coaching_students"),
        ("coaching_enrolments", "student_id", "coaching_students"),
        ("coaching_enrolments", "batch_id", "coaching_batches"),
        ("coaching_fee_payments", "enrolment_id", "coaching_enrolments"),
        ("coaching_attendance", "student_id", "coaching_students"),
        ("coaching_attendance", "batch_id", "coaching_batches")},
    "salon": {
        ("salon_appointments", "customer_id", "salon_customers"),
        ("salon_appointments", "service_id", "salon_services"),
        ("salon_appointments", "staff_id", "salon_staff"),
        ("salon_bills", "appointment_id", "salon_appointments")},
}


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


class NewTemplatesTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.coaching = load_template(self.api, "coaching-institute")
        self.salon = load_template(self.api, "salon")

    def test_relations_present_and_restrict(self):
        for schema in (self.coaching, self.salon):
            found = set()
            for table in schema["tables"]:
                for c in table["columns"]:
                    if c["type"] == "reference":
                        self.assertEqual(c["on_delete"], "restrict")
                        found.add((table["name"], c["name"], c["references"]))
            self.assertEqual(found, EXPECTED_RELATIONS[schema["template"]])

    def test_sensitive_columns_absent(self):
        for schema in (self.coaching, self.salon):
            for table in schema["tables"]:
                for c in table["columns"]:
                    for bad in FORBIDDEN:
                        self.assertNotIn(bad, c["name"],
                                         f"{table['name']}.{c['name']}")

    def test_public_catalogues_anon_readable_private_refused(self):
        self.assertEqual(self.api.list_rows("coaching_courses", ANON)["total"], 2)
        self.assertEqual(self.api.list_rows("salon_services", ANON)["total"], 3)
        for private in ("coaching_student_sampark", "coaching_enrolments",
                        "coaching_fee_payments", "salon_customers",
                        "salon_appointments", "salon_bills"):
            with self.assertRaises(PermissionDenied, msg=private):
                self.api.list_rows(private, ANON)
            with self.assertRaises(PermissionDenied, msg=private):
                self.api.list_rows(private, MEMBER)

    def test_teacher_attendance_without_contact_leak(self):
        # Member reads directory + batches, marks own attendance.
        self.assertEqual(self.api.list_rows("coaching_students", MEMBER)["total"], 3)
        self.assertEqual(self.api.list_rows("coaching_batches", MEMBER)["total"], 2)
        row = self.api.insert("coaching_attendance", {
            "student_id": 1, "batch_id": 1,
            "attendance_date": "2026-12-28T07:00:00+05:30",
            "status": "present"}, MEMBER)
        mine = self.api.list_rows("coaching_attendance", MEMBER)["rows"]
        self.assertEqual([r["id"] for r in mine], [row["id"]])

    def test_bogus_reference_and_restrict_delete_refused(self):
        with self.assertRaises(ValidationError):
            self.api.insert("salon_appointments", {
                "appointment_code": "X1", "customer_id": 999999,
                "service_id": 1, "staff_id": 1,
                "appointment_at": "2026-12-29T11:00:00+05:30",
                "status": "booked"}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("coaching_students", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("salon_customers", 3, ADMIN)

    def test_all_eight_templates_coexist(self):
        api = TableAPI(":memory:")
        names = []
        for tpl in sorted((REPO / "templates").iterdir()):
            if (tpl / "schema.json").is_file():
                load_template(api, tpl.name)
                names.append(tpl.name)
        self.assertEqual(len(names), 42)  # +184 pharmacy-safe/bakery  # +158, +166, +173 library/tuition


if __name__ == "__main__":
    unittest.main()
