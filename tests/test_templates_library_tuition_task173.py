#!/usr/bin/env python3
"""Task 173: library + tuition-home templates with relations.

Proves both new templates load into the real TableAPI alongside the
existing twelve (sixteen total after Task 184, table names coexist), relations are
restrict references, the public catalogues (book list, subject/fee
list) are readable anonymously, the member-read table carries no
personal data (book categories), and members/loans/fines plus all
student data stay admin-only for member and anonymous alike.
Sensitive columns (incl. date-of-birth, address, marks, health) are
absent; phone lives only in the admin-only member/student tables;
money columns are integer paise.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl173-admin", "admin")
MEMBER = Actor("tpl173-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance",
             "allergy", "health", "marks", "photo")

EXPECTED_RELATIONS = {
    "library": {
        ("lib_books", "category_id", "lib_categories"),
        ("lib_loans", "member_id", "lib_members"),
        ("lib_loans", "book_id", "lib_books"),
        ("lib_fines", "loan_id", "lib_loans")},
    "tuition-home": {
        ("tuition_enrolments", "student_id", "tuition_students"),
        ("tuition_enrolments", "subject_id", "tuition_subjects"),
        ("tuition_fees", "enrolment_id", "tuition_enrolments"),
        ("tuition_attendance", "enrolment_id", "tuition_enrolments")},
}

ADMIN_ONLY = ("lib_members", "lib_loans", "lib_fines",
              "tuition_students", "tuition_enrolments", "tuition_fees",
              "tuition_attendance")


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


class LibraryTuitionTemplateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TableAPI(":memory:")
        cls.schemas = {name: load_template(cls.api, name)
                       for name in ("library", "tuition-home")}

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
        for table, total in (("lib_books", 3), ("tuition_subjects", 2)):
            got = self.api.list_rows(table, ANON, limit=100)["total"]
            self.assertEqual(got, total, table)
            with self.assertRaises(PermissionDenied, msg=table):
                self.api.insert(table, {"x": 1}, ANON)

    def test_member_read_table_carries_no_personal_data(self):
        rows = self.api.list_rows(
            "lib_categories", MEMBER, limit=100)["rows"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertNotIn("phone", row)

    def test_admin_only_tables_refuse_member_and_anon(self):
        for table in ADMIN_ONLY:
            for actor in (MEMBER, ANON):
                with self.assertRaises(PermissionDenied, msg=table):
                    self.api.list_rows(table, actor, limit=100)

    def test_bogus_reference_and_restrict_delete_refused(self):
        with self.assertRaises(ValidationError):
            self.api.insert("lib_loans", {
                "loan_code": "X1", "member_id": 999999, "book_id": 1,
                "issued_on": "2026-12-29T10:00:00+05:30",
                "due_on": "2027-01-12T10:00:00+05:30",
                "status": "issued"}, ADMIN)
        with self.assertRaises(ValidationError):
            self.api.insert("tuition_fees", {
                "fee_code": "X2", "enrolment_id": 999999,
                "amount_paise": 50000, "for_month": "2027-01",
                "paid_on": "2026-12-29T16:00:00+05:30",
                "method": "cash"}, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("lib_members", 1, ADMIN)
        with self.assertRaises(ConflictError):
            self.api.delete("tuition_students", 1, ADMIN)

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
        self.assertEqual(len(names), 24)  # +184 pharmacy-safe/bakery
        api.close()


if __name__ == "__main__":
    unittest.main()
