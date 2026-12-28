#!/usr/bin/env python3
"""Task 133: templates v2 relations, permission-shaped.

Proves the three named relations (kirana orders->grahak, school
attendance->student, clinic appointment->patient) plus the same pattern
in the other templates, that member flows still work without leaking a
private master list, and that highly sensitive columns are absent.
"""
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from gharbase.table_api import (Actor, ConflictError, PermissionDenied,  # noqa: E402
                                TableAPI, ValidationError)

ADMIN = Actor("tpl-admin", "admin")
MEMBER = Actor("tpl-member", "member")
ANON = Actor()

FORBIDDEN = ("aadhaar", "aadhar", "pan_", "_pan", "diagnosis", "disease",
             "medicine", "bank", "card_number", "password", "otp",
             "date_of_birth", "address", "blood", "insurance")

EXPECTED_RELATIONS = {
    "kirana-dukaan": {("stock", "product_id", "products"),
                      ("udhaar_khata", "grahak_id", "grahak"),
                      ("orders", "grahak_id", "grahak")},
    "school": {("school_students", "class_group_id", "school_classes"),
               ("school_student_sampark", "student_id", "school_students"),
               ("attendance", "student_id", "school_students"),
               ("fees", "student_id", "school_students")},
    "school-attendance": {("students", "class_group_id", "class_groups"),
                          ("attendance_register", "student_id", "students"),
                          ("leave_requests", "student_id", "students")},
    "clinic-appointment": {("appointments", "patient_id", "patients"),
                           ("appointments", "service_id", "clinic_services"),
                           ("appointments", "doctor_session_id",
                            "doctor_sessions"),
                           ("followup_reminders", "appointment_id",
                            "appointments")},
    "ngo": {("donations", "donor_id", "donors")},
    "ngo-donor-register": {
        ("donation_receipts", "donor_id", "donor_register"),
        ("donor_followups", "donor_id", "donor_register")},
    # Task 152 additions (version 1 there; relations still restrict).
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
    # Task 158 additions (version 1 there; relations still restrict).
    "restaurant-dhaba": {
        ("dhaba_orders", "customer_id", "dhaba_customers"),
        ("dhaba_orders", "table_id", "dhaba_tables"),
        ("dhaba_order_items", "order_id", "dhaba_orders"),
        ("dhaba_order_items", "dish_id", "dhaba_menu")},
    "tailor": {
        ("tailor_orders", "customer_id", "tailor_customers"),
        ("tailor_orders", "service_id", "tailor_services"),
        ("tailor_measurements", "customer_id", "tailor_customers")},
    # Task 166 additions (version 1 there; relations still restrict).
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
    # Task 173 additions (version 1 there; relations still restrict).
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
    # Task 184 additions (version 1 there; relations still restrict).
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
    # Task 191 additions (version 1 there; relations still restrict).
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
    # Task 197 additions (version 1 there; relations still restrict).
    "mobile-recharge-shop": {
        ("rch_balances", "operator_id", "rch_operators"),
        ("rch_balances", "distributor_id", "rch_distributors"),
        ("rch_counter_sales", "service_id", "rch_services"),
        ("rch_accessory_stock", "distributor_id", "rch_distributors")},
    "courier-safe": {
        ("cour_bookings", "service_id", "cour_services"),
        ("cour_bookings", "from_branch_id", "cour_branches"),
        ("cour_tracking_moves", "booking_id", "cour_bookings"),
        ("cour_tracking_moves", "branch_id", "cour_branches")},
    # Task 207 additions (version 1 there; relations still restrict).
    "optical-safe": {
        ("opt_frames", "category_id", "opt_categories"),
        ("opt_stock", "frame_id", "opt_frames"),
        ("opt_stock", "supplier_id", "opt_suppliers"),
        ("opt_lab_jobs", "frame_id", "opt_frames")},
    "printing-press": {
        ("print_materials", "supplier_id", "print_suppliers"),
        ("print_jobs", "service_id", "print_services"),
        ("print_jobs", "machine_id", "print_machines")},
    # Task 214 additions (version 1 there; relations still restrict).
    "laundry": {
        ("laundry_materials", "supplier_id", "laundry_suppliers"),
        ("laundry_jobs", "service_id", "laundry_services"),
        ("laundry_jobs", "machine_id", "laundry_machines")},
    "car-wash": {
        ("carwash_materials", "supplier_id", "carwash_suppliers"),
        ("carwash_jobs", "service_id", "carwash_services"),
        ("carwash_jobs", "bay_id", "carwash_bays")},
    # Task 220 additions (version 1 there; relations still restrict).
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
    # Task 238 additions.
    "stationery-shop": {
        ("stat_items", "category_id", "stat_categories"),
        ("stat_stock", "item_id", "stat_items"),
        ("stat_stock", "supplier_id", "stat_suppliers"),
        ("stat_jobs", "item_id", "stat_items")},
    "furniture-shop": {
        ("furn_items", "category_id", "furn_categories"),
        ("furn_stock", "item_id", "furn_items"),
        ("furn_stock", "supplier_id", "furn_suppliers"),
        ("furn_jobs", "item_id", "furn_items")},
    "toy-shop-safe": {
        ("toy_items", "category_id", "toy_categories"),
        ("toy_stock", "item_id", "toy_items"),
        ("toy_stock", "supplier_id", "toy_suppliers"),
        ("toy_jobs", "item_id", "toy_items")},
    "shoe-store": {
        ("shoe_items", "category_id", "shoe_categories"),
        ("shoe_stock", "item_id", "shoe_items"),
        ("shoe_stock", "supplier_id", "shoe_suppliers"),
        ("shoe_jobs", "item_id", "shoe_items")},
    "clothing-store": {
        ("cloth_items", "category_id", "cloth_categories"),
        ("cloth_stock", "item_id", "cloth_items"),
        ("cloth_stock", "supplier_id", "cloth_suppliers"),
        ("cloth_jobs", "item_id", "cloth_items")},
    "sports-shop": {
        ("sport_items", "category_id", "sport_categories"),
        ("sport_stock", "item_id", "sport_items"),
        ("sport_stock", "supplier_id", "sport_suppliers"),
        ("sport_jobs", "item_id", "sport_items")},
    "gift-shop": {
        ("gift_items", "category_id", "gift_categories"),
        ("gift_stock", "item_id", "gift_items"),
        ("gift_stock", "supplier_id", "gift_suppliers"),
        ("gift_jobs", "item_id", "gift_items")},
    "electronics-safe": {
        ("elec_items", "category_id", "elec_categories"),
        ("elec_stock", "item_id", "elec_items"),
        ("elec_stock", "supplier_id", "elec_suppliers"),
        ("elec_jobs", "item_id", "elec_items")},
    "cycle-shop": {
        ("cycle_items", "category_id", "cycle_categories"),
        ("cycle_stock", "item_id", "cycle_items"),
        ("cycle_stock", "supplier_id", "cycle_suppliers"),
        ("cycle_jobs", "item_id", "cycle_items")},
    "book-shop": {
        ("bkshop_items", "category_id", "bkshop_categories"),
        ("bkshop_stock", "item_id", "bkshop_items"),
        ("bkshop_stock", "supplier_id", "bkshop_suppliers"),
        ("bkshop_jobs", "item_id", "bkshop_items")},
    "utensils-shop": {
        ("utensil_items", "category_id", "utensil_categories"),
        ("utensil_stock", "item_id", "utensil_items"),
        ("utensil_stock", "supplier_id", "utensil_suppliers"),
        ("utensil_jobs", "item_id", "utensil_items")},
    "paint-shop": {
        ("paint_items", "category_id", "paint_categories"),
        ("paint_stock", "item_id", "paint_items"),
        ("paint_stock", "supplier_id", "paint_suppliers"),
        ("paint_jobs", "item_id", "paint_items")},
    # Task 268 additions.
    "bag-shop": {
        ("bag_items", "category_id", "bag_categories"),
        ("bag_stock", "item_id", "bag_items"),
        ("bag_stock", "supplier_id", "bag_suppliers"),
        ("bag_jobs", "item_id", "bag_items")},
    "watch-shop-safe": {
        ("watch_items", "category_id", "watch_categories"),
        ("watch_stock", "item_id", "watch_items"),
        ("watch_stock", "supplier_id", "watch_suppliers"),
        ("watch_jobs", "item_id", "watch_items")},
    "bedding-shop": {
        ("bedshop_items", "category_id", "bedshop_categories"),
        ("bedshop_stock", "item_id", "bedshop_items"),
        ("bedshop_stock", "supplier_id", "bedshop_suppliers"),
        ("bedshop_jobs", "item_id", "bedshop_items")},
    "pooja-samagri-shop": {
        ("pooja_items", "category_id", "pooja_categories"),
        ("pooja_stock", "item_id", "pooja_items"),
        ("pooja_stock", "supplier_id", "pooja_suppliers"),
        ("pooja_jobs", "item_id", "pooja_items")},
    # Task 279 additions.
    "curtain-shop": {
        ("curt_items", "category_id", "curt_categories"),
        ("curt_stock", "item_id", "curt_items"),
        ("curt_stock", "supplier_id", "curt_suppliers"),
        ("curt_jobs", "item_id", "curt_items")},
    "carpet-shop": {
        ("carpet_items", "category_id", "carpet_categories"),
        ("carpet_stock", "item_id", "carpet_items"),
        ("carpet_stock", "supplier_id", "carpet_suppliers"),
        ("carpet_jobs", "item_id", "carpet_items")},
    "helmet-shop-safe": {
        ("helmet_items", "category_id", "helmet_categories"),
        ("helmet_stock", "item_id", "helmet_items"),
        ("helmet_stock", "supplier_id", "helmet_suppliers"),
        ("helmet_jobs", "item_id", "helmet_items")},
    "musical-shop-safe": {
        ("music_items", "category_id", "music_categories"),
        ("music_stock", "item_id", "music_items"),
        ("music_stock", "supplier_id", "music_suppliers"),
        ("music_jobs", "item_id", "music_items")},
    # Task 286 additions.
    "tile-shop": {
        ("tile_items", "category_id", "tile_categories"),
        ("tile_stock", "item_id", "tile_items"),
        ("tile_stock", "supplier_id", "tile_suppliers"),
        ("tile_jobs", "item_id", "tile_items")},
    "plywood-shop": {
        ("ply_items", "category_id", "ply_categories"),
        ("ply_stock", "item_id", "ply_items"),
        ("ply_stock", "supplier_id", "ply_suppliers"),
        ("ply_jobs", "item_id", "ply_items")},
    "glass-shop-safe": {
        ("glass_items", "category_id", "glass_categories"),
        ("glass_stock", "item_id", "glass_items"),
        ("glass_stock", "supplier_id", "glass_suppliers"),
        ("glass_jobs", "item_id", "glass_items")},
    "crockery-shop": {
        ("crock_items", "category_id", "crock_categories"),
        ("crock_stock", "item_id", "crock_items"),
        ("crock_stock", "supplier_id", "crock_suppliers"),
        ("crock_jobs", "item_id", "crock_items")},
    # Task 292 additions.
    "mithai-shop": {
        ("mithai_items", "category_id", "mithai_categories"),
        ("mithai_stock", "item_id", "mithai_items"),
        ("mithai_stock", "supplier_id", "mithai_suppliers"),
        ("mithai_jobs", "item_id", "mithai_items")},
    "dairy-shop-safe": {
        ("dairy_items", "category_id", "dairy_categories"),
        ("dairy_stock", "item_id", "dairy_items"),
        ("dairy_stock", "supplier_id", "dairy_suppliers"),
        ("dairy_jobs", "item_id", "dairy_items")},
    "tent-shop": {
        ("tent_items", "category_id", "tent_categories"),
        ("tent_stock", "item_id", "tent_items"),
        ("tent_stock", "supplier_id", "tent_suppliers"),
        ("tent_jobs", "item_id", "tent_items")},
    "sanitary-shop": {
        ("sanitary_items", "category_id", "sanitary_categories"),
        ("sanitary_stock", "item_id", "sanitary_items"),
        ("sanitary_stock", "supplier_id", "sanitary_suppliers"),
        ("sanitary_jobs", "item_id", "sanitary_items")},
    # Task 303 additions.
    "chai-stall": {
        ("chai_items", "category_id", "chai_categories"),
        ("chai_stock", "item_id", "chai_items"),
        ("chai_stock", "supplier_id", "chai_suppliers"),
        ("chai_jobs", "item_id", "chai_items")},
    "juice-shop-safe": {
        ("juice_items", "category_id", "juice_categories"),
        ("juice_stock", "item_id", "juice_items"),
        ("juice_stock", "supplier_id", "juice_suppliers"),
        ("juice_jobs", "item_id", "juice_items")},
    "photo-studio-safe": {
        ("photo_items", "category_id", "photo_categories"),
        ("photo_stock", "item_id", "photo_items"),
        ("photo_stock", "supplier_id", "photo_suppliers"),
        ("photo_jobs", "item_id", "photo_items")},
    "computer-shop-safe": {
        ("comp_items", "category_id", "comp_categories"),
        ("comp_stock", "item_id", "comp_items"),
        ("comp_stock", "supplier_id", "comp_suppliers"),
        ("comp_jobs", "item_id", "comp_items")},
    # Task 334 additions.
    "dry-fruit-shop": {
        ("dryfruit_items", "category_id", "dryfruit_categories"),
        ("dryfruit_stock", "item_id", "dryfruit_items"),
        ("dryfruit_stock", "supplier_id", "dryfruit_suppliers"),
        ("dryfruit_jobs", "item_id", "dryfruit_items")},
    "namkeen-shop": {
        ("namkeen_items", "category_id", "namkeen_categories"),
        ("namkeen_stock", "item_id", "namkeen_items"),
        ("namkeen_stock", "supplier_id", "namkeen_suppliers"),
        ("namkeen_jobs", "item_id", "namkeen_items")},
    "icecream-shop-safe": {
        ("icecream_items", "category_id", "icecream_categories"),
        ("icecream_stock", "item_id", "icecream_items"),
        ("icecream_stock", "supplier_id", "icecream_suppliers"),
        ("icecream_jobs", "item_id", "icecream_items")},
    "key-making-shop-safe": {
        ("keymake_items", "category_id", "keymake_categories"),
        ("keymake_stock", "item_id", "keymake_items"),
        ("keymake_stock", "supplier_id", "keymake_suppliers"),
        ("keymake_jobs", "item_id", "keymake_items")},
    # Task 353 additions.
    "bangle-shop": {
        ("bangle_items", "category_id", "bangle_categories"),
        ("bangle_stock", "item_id", "bangle_items"),
        ("bangle_stock", "supplier_id", "bangle_suppliers"),
        ("bangle_jobs", "item_id", "bangle_items")},
    "agarbatti-shop": {
        ("agarbatti_items", "category_id", "agarbatti_categories"),
        ("agarbatti_stock", "item_id", "agarbatti_items"),
        ("agarbatti_stock", "supplier_id", "agarbatti_suppliers"),
        ("agarbatti_jobs", "item_id", "agarbatti_items")},
    "plastic-goods-shop": {
        ("plasticgoods_items", "category_id", "plasticgoods_categories"),
        ("plasticgoods_stock", "item_id", "plasticgoods_items"),
        ("plasticgoods_stock", "supplier_id", "plasticgoods_suppliers"),
        ("plasticgoods_jobs", "item_id", "plasticgoods_items")},
    "umbrella-shop-safe": {
        ("umbrella_items", "category_id", "umbrella_categories"),
        ("umbrella_stock", "item_id", "umbrella_items"),
        ("umbrella_stock", "supplier_id", "umbrella_suppliers"),
        ("umbrella_jobs", "item_id", "umbrella_items")},
    # Task 369 additions.
    "masala-shop": {
        ("masala_items", "category_id", "masala_categories"),
        ("masala_stock", "item_id", "masala_items"),
        ("masala_stock", "supplier_id", "masala_suppliers"),
        ("masala_jobs", "item_id", "masala_items")},
    "candle-shop-safe": {
        ("candle_items", "category_id", "candle_categories"),
        ("candle_stock", "item_id", "candle_items"),
        ("candle_stock", "supplier_id", "candle_suppliers"),
        ("candle_jobs", "item_id", "candle_items")},
    "yarn-shop": {
        ("yarn_items", "category_id", "yarn_categories"),
        ("yarn_stock", "item_id", "yarn_items"),
        ("yarn_stock", "supplier_id", "yarn_suppliers"),
        ("yarn_jobs", "item_id", "yarn_items")},
    "earthen-pot-shop": {
        ("mitti_items", "category_id", "mitti_categories"),
        ("mitti_stock", "item_id", "mitti_items"),
        ("mitti_stock", "supplier_id", "mitti_suppliers"),
        ("mitti_jobs", "item_id", "mitti_items")},
    # Task 378 additions.
    "papad-shop": {
        ("papad_items", "category_id", "papad_categories"),
        ("papad_stock", "item_id", "papad_items"),
        ("papad_stock", "supplier_id", "papad_suppliers"),
        ("papad_jobs", "item_id", "papad_items")},
    "pickle-shop-safe": {
        ("achaar_items", "category_id", "achaar_categories"),
        ("achaar_stock", "item_id", "achaar_items"),
        ("achaar_stock", "supplier_id", "achaar_suppliers"),
        ("achaar_jobs", "item_id", "achaar_items")},
    "balloon-shop": {
        ("balloon_items", "category_id", "balloon_categories"),
        ("balloon_stock", "item_id", "balloon_items"),
        ("balloon_stock", "supplier_id", "balloon_suppliers"),
        ("balloon_jobs", "item_id", "balloon_items")},
    "basket-shop": {
        ("tokri_items", "category_id", "tokri_categories"),
        ("tokri_stock", "item_id", "tokri_items"),
        ("tokri_stock", "supplier_id", "tokri_suppliers"),
        ("tokri_jobs", "item_id", "tokri_items")},
    # Task 394 additions.
    "kite-shop": {
        ("patang_items", "category_id", "patang_categories"),
        ("patang_stock", "item_id", "patang_items"),
        ("patang_stock", "supplier_id", "patang_suppliers"),
        ("patang_jobs", "item_id", "patang_items")},
    "soap-shop-safe": {
        ("sabun_items", "category_id", "sabun_categories"),
        ("sabun_stock", "item_id", "sabun_items"),
        ("sabun_stock", "supplier_id", "sabun_suppliers"),
        ("sabun_jobs", "item_id", "sabun_items")},
    "towel-shop": {
        ("gamchha_items", "category_id", "gamchha_categories"),
        ("gamchha_stock", "item_id", "gamchha_items"),
        ("gamchha_stock", "supplier_id", "gamchha_suppliers"),
        ("gamchha_jobs", "item_id", "gamchha_items")},
    "rope-shop": {
        ("rassi_items", "category_id", "rassi_categories"),
        ("rassi_stock", "item_id", "rassi_items"),
        ("rassi_stock", "supplier_id", "rassi_suppliers"),
        ("rassi_jobs", "item_id", "rassi_items")},
}


def load_all(api):
    schemas = {}
    for tpl in sorted((REPO / "templates").iterdir()):
        if not (tpl / "schema.json").is_file():
            continue
        schema = json.loads((tpl / "schema.json").read_text("utf-8"))
        seed = json.loads((tpl / "seed.json").read_text("utf-8"))
        assert seed["fake_data"] is True
        schemas[tpl.name] = schema
        for table in schema["tables"]:  # master before child
            api.create_table(table["name"], table["columns"], ADMIN)
            p = table["permissions"]
            api.set_permissions(table["name"], ADMIN,
                                read_rule=p["read_rule"],
                                write_rule=p["write_rule"],
                                owner_only=p["owner_only"])
            for row in seed["rows"][table["name"]]:
                api.insert(table["name"], dict(row), ADMIN)
    return schemas


class TemplatesV2Test(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.schemas = load_all(self.api)

    def tearDown(self):
        self.api.close()

    def test_version2_and_expected_relations(self):
        for name, schema in self.schemas.items():
            self.assertIn(schema["version"], (1, 2), name)  # 152: v1
            found = {(t["name"], c["name"], c["references"])
                     for t in schema["tables"] for c in t["columns"]
                     if c["type"] == "reference"}
            self.assertEqual(found, EXPECTED_RELATIONS[name], name)
            for t in schema["tables"]:
                for c in t["columns"]:
                    if c["type"] == "reference":
                        self.assertEqual(c.get("on_delete"), "restrict")

    def test_sensitive_columns_absent(self):
        for name, schema in self.schemas.items():
            for t in schema["tables"]:
                for c in t["columns"]:
                    for part in FORBIDDEN:
                        self.assertNotIn(part, c["name"],
                                         f"{name}.{t['name']}.{c['name']}")

    def test_kirana_member_own_grahak_order_only(self):
        # Admin-seeded grahak profiles are invisible to a member...
        self.assertEqual(self.api.list_rows("grahak", MEMBER)["total"], 0)
        opts = self.api.reference_options("orders", "grahak_id", MEMBER)
        self.assertEqual(opts["options"], [])
        # ...so a member cannot order against someone else's profile.
        with self.assertRaises(ValidationError):
            self.api.insert("orders", {
                "grahak_id": 1, "fulfilment": "pickup", "items": [],
                "total_paise": 100, "status": "naya",
                "payment_method": "cash",
                "ordered_on": "2026-12-27T10:00:00+05:30"}, MEMBER)
        # Own profile first, then the order referencing it works.
        mine = self.api.insert("grahak", {
            "full_name": "Member Grahak (Demo)", "grahak_code": "DEMO-G900",
            "phone": "9000000001", "is_active": True}, MEMBER)
        order = self.api.insert("orders", {
            "grahak_id": mine["id"], "fulfilment": "pickup", "items": [],
            "total_paise": 100, "status": "naya", "payment_method": "cash",
            "ordered_on": "2026-12-27T10:00:00+05:30"}, MEMBER)
        self.assertEqual(order["grahak_id"], mine["id"])
        opts = self.api.reference_options("orders", "grahak_id", MEMBER)
        self.assertEqual([o["id"] for o in opts["options"]], [mine["id"]])

    def test_school_teacher_attendance_without_contact_leak(self):
        # Teacher can pick a student by name and mark attendance.
        opts = self.api.reference_options("attendance", "student_id", MEMBER)
        self.assertEqual(len(opts["options"]), 3)
        self.assertIn("Aarav", opts["options"][0]["label"])
        row = self.api.insert("attendance", {
            "student_id": opts["options"][0]["id"],
            "attendance_date": "2026-12-27T08:00:00+05:30",
            "status": "present", "marked_by": "Demo Teacher (nakli)"}, MEMBER)
        self.assertEqual(row["student_id"], opts["options"][0]["id"])
        # Guardian contact and fees stay admin-only for the teacher.
        for tname in ("school_student_sampark", "fees"):
            with self.assertRaises(PermissionDenied, msg=tname):
                self.api.list_rows(tname, MEMBER)
        # Attendance-register template: same shape.
        opts = self.api.reference_options(
            "attendance_register", "student_id", MEMBER)
        self.assertEqual(len(opts["options"]), 4)
        with self.assertRaises(PermissionDenied):
            self.api.list_rows("leave_requests", MEMBER)

    def test_clinic_patient_relation_admin_only(self):
        appt = self.api.list_rows("appointments", ADMIN)["rows"][0]
        self.assertEqual(appt["patient_id"], 1)
        self.assertEqual(appt["service_id"], 1)
        self.assertEqual(appt["doctor_session_id"], 1)
        for tname in ("patients", "appointments", "followup_reminders"):
            with self.assertRaises(PermissionDenied, msg=tname):
                self.api.list_rows(tname, MEMBER)
            with self.assertRaises(PermissionDenied, msg=tname):
                self.api.list_rows(tname, ANON)

    def test_restrict_delete_and_bogus_reference(self):
        # Referenced master rows cannot be deleted.
        for target, row_id in (("grahak", 1), ("school_students", 1),
                               ("students", 1), ("patients", 1),
                               ("donors", 1), ("donor_register", 1),
                               ("products", 1)):
            with self.assertRaises(ConflictError, msg=target):
                self.api.delete(target, row_id, ADMIN)
        # Bogus references are refused, not stored.
        with self.assertRaises(ValidationError):
            self.api.insert("fees", {
                "student_id": 999999, "receipt_no": "DEMO-BOGUS",
                "amount_paise": 100, "fee_month": "2026-12",
                "method": "cash", "status": "pending"}, ADMIN)


if __name__ == "__main__":
    unittest.main()
