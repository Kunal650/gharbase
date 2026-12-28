#!/usr/bin/env python3
"""Task 71 demo-load test: load the 3 new templates into the real TableAPI.

Also loads the 3 existing canonical templates into the SAME TableAPI to
prove the new table names coexist with the old ones, then probes
permissions: anonymous refused on every non-public table, anonymous can
read the two public catalogues, a member sees zero admin-owned rows on
owner-only member tables, and a member cannot read admin-only tables
(appointments, donor_register, leave_requests) at all.

Stdlib only. Run from the task folder:
    python3 -m unittest discover -s tests -v
"""
import json
import os
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEW_TEMPLATES = REPO / "templates"
EXISTING_TEMPLATES = REPO / "templates"
sys.path.insert(0, str(REPO))

from gharbase.table_api import Actor, PermissionDenied, TableAPI  # noqa: E402


def load_template(api, tpl_dir, admin):
    schema = json.loads((tpl_dir / "schema.json").read_text(encoding="utf-8"))
    seed = json.loads((tpl_dir / "seed.json").read_text(encoding="utf-8"))
    assert seed["fake_data"] is True, f"{tpl_dir.name}: seed not labelled fake"
    for table in schema["tables"]:
        api.create_table(table["name"], table["columns"], admin)
        p = table["permissions"]
        api.set_permissions(table["name"], admin, read_rule=p["read_rule"],
                            write_rule=p["write_rule"],
                            owner_only=p["owner_only"])
        for row in seed["rows"][table["name"]]:
            api.insert(table["name"], row, admin)
    return schema, seed


class DemoLoadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin = Actor("demo-admin", "admin")
        cls.member = Actor("demo-member", "member")
        cls.anon = Actor()
        cls.api = TableAPI(":memory:")
        cls.loaded = {}
        for tpl_dir in sorted(d for d in NEW_TEMPLATES.iterdir()
                              if d.is_dir() and (d / "schema.json").is_file()):
            cls.loaded[tpl_dir.name] = load_template(
                cls.api, tpl_dir, cls.admin)

    @classmethod
    def tearDownClass(cls):
        cls.api.close()

    def test_all_six_templates_coexist(self):
        # Task 152 coaching+salon, 158 dhaba+tailor, 166 gym+repair,
        # 173 library+tuition-home, 184 pharmacy-safe+bakery,
        # 191 jewellery-safe+hardware-store,
        # 197 mobile-recharge-shop+courier-safe,
        # 207 optical-safe+printing-press, 214 laundry+car-wash,
        # 220 pet-shop-safe+florist, 238 stationery+furniture+toy+shoe,
        # 244 clothing+sports+gift+electronics-safe,
        # 262 cycle+book+utensils+paint,
        # 268 bag+watch+bedding+pooja-samagri,
        # 279 curtain+carpet+helmet-safe+musical-safe,
        # 286 tile+plywood+glass-safe+crockery,
        # 292 mithai+dairy-safe+tent+sanitary,
        # 303 chai+juice-safe+photo-safe+computer-safe,
        # 334 dry-fruit+namkeen+icecream-safe+key-making-safe,
        # 353 bangle+agarbatti+plastic-goods+umbrella-safe,
        # 369 masala+candle-safe+yarn+earthen-pot,
        # 378 papad+pickle-safe+balloon+basket,
        # 394 kite+soap-safe+towel+rope.
        self.assertEqual(
            sorted(self.loaded),
            ["agarbatti-shop", "bag-shop", "bakery", "balloon-shop", "bangle-shop", "basket-shop", "bedding-shop", "book-shop", "candle-shop-safe", "car-wash", "carpet-shop", "chai-stall", "clinic-appointment", "clothing-store", "coaching-institute", "computer-shop-safe", "courier-safe", "crockery-shop", "curtain-shop", "cycle-shop", "dairy-shop-safe", "dry-fruit-shop", "earthen-pot-shop", "electronics-safe", "florist", "furniture-shop", "gift-shop", "glass-shop-safe", "gym",
             "hardware-store", "helmet-shop-safe", "icecream-shop-safe", "jewellery-safe", "juice-shop-safe", "key-making-shop-safe",
             "kirana-dukaan", "kite-shop", "laundry", "library", "masala-shop", "mithai-shop", "mobile-recharge-shop", "musical-shop-safe", "namkeen-shop", "ngo",
             "ngo-donor-register", "optical-safe", "paint-shop", "papad-shop", "pet-shop-safe", "pharmacy-safe", "photo-studio-safe", "pickle-shop-safe", "plastic-goods-shop", "plywood-shop", "pooja-samagri-shop", "printing-press", "repair-shop", "restaurant-dhaba", "rope-shop", "salon",
             "sanitary-shop", "school",
             "school-attendance", "shoe-store", "soap-shop-safe", "sports-shop", "stationery-shop", "tailor", "tent-shop", "tile-shop", "towel-shop", "toy-shop-safe", "tuition-home", "umbrella-shop-safe", "utensils-shop", "watch-shop-safe", "yarn-shop"])

    def test_seed_counts_visible_to_admin(self):
        for name, (schema, seed) in self.loaded.items():
            for table in schema["tables"]:
                got = self.api.list_rows(
                    table["name"], self.admin, limit=100)["total"]
                self.assertEqual(got, len(seed["rows"][table["name"]]),
                                 f"{name}.{table['name']}")

    def test_anonymous_refused_except_public_catalogues(self):
        public = {"products", "clinic_services", "coaching_courses",
                  "salon_services", "dhaba_menu", "tailor_services",
                  "gym_plans", "repair_services", "lib_books",
                  "tuition_subjects", "bakery_items", "hw_products",
                  "rch_services", "cour_services",
                  "opt_frames", "print_services",
                  "laundry_services", "carwash_services",
                  "pet_products", "flor_items",
                  "stat_items", "furn_items", "toy_items", "shoe_items",
                  "cloth_items", "sport_items", "gift_items", "elec_items",
                  "cycle_items", "bkshop_items", "utensil_items", "paint_items",
                  "bag_items", "watch_items", "bedshop_items", "pooja_items",
                  "curt_items", "carpet_items", "helmet_items", "music_items",
                  "tile_items", "ply_items", "glass_items", "crock_items",
                  "mithai_items", "dairy_items", "tent_items", "sanitary_items",
                  "chai_items", "juice_items", "photo_items", "comp_items",
                  "dryfruit_items", "namkeen_items", "icecream_items", "keymake_items",
                  "bangle_items", "agarbatti_items", "plasticgoods_items",
                  "umbrella_items", "masala_items", "candle_items",
                  "yarn_items", "mitti_items", "papad_items", "achaar_items",
                  "balloon_items", "tokri_items", "patang_items",
                  "sabun_items", "gamchha_items", "rassi_items"}
        for name, (schema, seed) in self.loaded.items():
            for table in schema["tables"]:
                if table["name"] in public:
                    got = self.api.list_rows(
                        table["name"], self.anon, limit=100)["total"]
                    self.assertEqual(got, len(seed["rows"][table["name"]]))
                else:
                    with self.assertRaises(PermissionDenied,
                                           msg=f"{name}.{table['name']}"):
                        self.api.list_rows(table["name"], self.anon, limit=100)

    def test_member_sees_zero_admin_rows_on_owner_only_tables(self):
        for name, (schema, _seed) in self.loaded.items():
            for table in schema["tables"]:
                p = table["permissions"]
                if p["read_rule"] == "member" and p["owner_only"]:
                    got = self.api.list_rows(
                        table["name"], self.member, limit=100)["total"]
                    self.assertEqual(got, 0, f"{name}.{table['name']}")

    def test_member_cannot_read_admin_only_sensitive_tables(self):
        for tname in ("appointments", "donor_register", "donation_receipts",
                      "leave_requests"):
            with self.assertRaises(PermissionDenied, msg=tname):
                self.api.list_rows(tname, self.member, limit=100)

    def test_member_can_read_non_personal_member_tables(self):
        # class list + doctor sessions carry no personal data: member-read
        # is deliberate and must actually work.
        self.assertEqual(self.api.list_rows(
            "class_groups", self.member, limit=100)["total"], 2)
        self.assertEqual(self.api.list_rows(
            "doctor_sessions", self.member, limit=100)["total"], 2)


if __name__ == "__main__":
    unittest.main()
