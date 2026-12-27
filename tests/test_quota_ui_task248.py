"""Task 248: table-data quota surfacing (usage_summary + dashboard).

Fake data only. Member sees only own counts; admin additionally
sees per-table totals (counts only, no other owner ids).
"""
import unittest
from pathlib import Path

from gharbase.table_api import Actor, Column, TableAPI

ADMIN = Actor("1", "admin")
RAM = Actor("2", "member")
SITA = Actor("3", "member")
ROOT = Path(__file__).resolve().parent.parent


def make_api(**kw):
    api = TableAPI(":memory:", **kw)
    api.create_table("samaan", [Column("name", "text", required=True,
                                       searchable=True)], ADMIN)
    api.set_permissions("samaan", ADMIN, read_rule="member",
                        write_rule="member")
    api.create_table("gupt", [Column("name", "text", required=True)],
                     ADMIN)  # stays private (admin-only)
    return api


class UsageSummary(unittest.TestCase):
    def test_own_counts_and_caps(self):
        api = make_api()
        try:
            api.insert("samaan", {"name": "aalu"}, RAM)
            api.insert("samaan", {"name": "pyaaz"}, RAM)
            api.insert("samaan", {"name": "tamatar"}, SITA)
            q = api.usage_summary(RAM)
            self.assertEqual(q["own"]["rows"], 2)
            self.assertGreater(q["own"]["bytes"], 0)
            self.assertEqual(q["caps"]["max_owner_rows"], 200_000)
            self.assertEqual(q["caps"]["max_table_bytes"],
                             1024 * 1024 * 1024)
            self.assertEqual([t["name"] for t in q["own_tables"]],
                             ["samaan"])
            self.assertEqual(q["own_tables"][0]["rows"], 2)
            self.assertNotIn("table_totals", q)
            self.assertNotIn("all", q)
        finally:
            api.close()

    def test_member_never_sees_private_table_name_or_others(self):
        api = make_api()
        try:
            api.insert("gupt", {"name": "raaz"}, ADMIN)
            api.insert("samaan", {"name": "aalu"}, SITA)
            q = api.usage_summary(RAM)
            self.assertEqual(q["own"], {"rows": 0, "bytes": 0})
            self.assertEqual(q["own_tables"], [])
            self.assertNotIn("gupt", str(q))
        finally:
            api.close()

    def test_admin_totals_counts_only(self):
        api = make_api()
        try:
            api.insert("samaan", {"name": "aalu"}, RAM)
            api.insert("samaan", {"name": "pyaaz"}, SITA)
            api.insert("gupt", {"name": "raaz"}, ADMIN)
            q = api.usage_summary(ADMIN)
            self.assertEqual(q["all"]["rows"], 3)
            totals = {t["name"]: t["rows"] for t in q["table_totals"]}
            self.assertEqual(totals, {"gupt": 1, "samaan": 2})
            self.assertNotIn("owner", str(q["table_totals"]))
        finally:
            api.close()

    def test_none_cap_reported_null_not_invented(self):
        api = make_api(max_owner_rows=None, max_owner_bytes=None)
        try:
            q = api.usage_summary(RAM)
            self.assertIsNone(q["caps"]["max_owner_rows"])
            self.assertIsNone(q["caps"]["max_owner_bytes"])
        finally:
            api.close()

    def test_delete_frees_usage(self):
        api = make_api()
        try:
            row = api.insert("samaan", {"name": "aalu"}, RAM)
            before = api.usage_summary(RAM)["own"]
            api.delete("samaan", row["id"], RAM)
            after = api.usage_summary(RAM)["own"]
            self.assertEqual(after["rows"], before["rows"] - 1)
            self.assertLess(after["bytes"], before["bytes"])
        finally:
            api.close()


class DashboardSurface(unittest.TestCase):
    def test_card_route_and_i18n_present(self):
        html = (ROOT / "gharbase/dashboard/index.html").read_text()
        js = (ROOT / "gharbase/dashboard/app.js").read_text()
        app = (ROOT / "gharbase/app.py").read_text()
        self.assertIn('id="quota-card"', html)
        self.assertIn('id="quota-refresh"', html)
        self.assertIn('"/api/v1/quota"', js)
        self.assertIn('rest == ["quota"]', app)
        for key in ("quota_title", "quota_note", "quota_own_rows",
                    "quota_unavailable"):
            self.assertGreaterEqual(js.count('"%s"' % key), 3, key)
        # Hindi-first default text in the static HTML.
        self.assertIn("जगह की सीमा", html)


if __name__ == "__main__":
    unittest.main()
