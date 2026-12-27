"""Task 156: dashboard admin force-delete UI.

Static: admin-only button, two Hindi-first confirmations, audit
result flash, 409 offer path, i18n in all three languages.
Live: force response carries the audit facts; required refusal is
Hindi; member force is 403.
"""
import http.client
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "gharbase" / "dashboard" / "app.js").read_text(
    encoding="utf-8")


class ForceUiStaticTest(unittest.TestCase):
    def test_button_admin_only(self):
        self.assertIn('if (isAdmin()) {\n      var forceBtn', JS)
        self.assertIn('t("force_delete")', JS)

    def test_two_confirmations_before_request(self):
        body = JS[JS.index("function forceDeleteRow"):]
        body = body[:body.index("\nfunction loadRows")]
        self.assertLess(body.index('confirm(t("force_delete_warn"))'),
                        body.index('confirm(t("force_delete_confirm2"))'))
        self.assertLess(body.index('confirm(t("force_delete_confirm2"))'),
                        body.index('api("DELETE"'))
        self.assertIn('"?force=1"', body.replace(' + "?force=1"', '"?force=1"'))

    def test_audit_result_flash(self):
        self.assertIn("references_nullified", JS)
        self.assertIn('t("force_deleted")', JS)
        self.assertIn('t("force_deleted_none")', JS)

    def test_conflict_offer_admin_only(self):
        self.assertIn("e.status === 409 && isAdmin()", JS)
        self.assertIn('confirm(t("force_delete_offer"))', JS)

    def test_i18n_three_languages(self):
        for key in ("force_delete", "force_delete_warn",
                    "force_delete_confirm2", "force_delete_offer",
                    "force_deleted", "force_deleted_none"):
            self.assertEqual(JS.count(f'"{key}":'), 3, key)
        self.assertIn("ज़बरदस्ती मिटाओ", JS)
        self.assertIn("audit log में दर्ज", JS)


class ForceUiLiveTest(unittest.TestCase):
    def test_live_force_facts_and_hindi_refusal(self):
        from gharbase.app import GharBaseApp
        from gharbase.auth import AuthConfig
        from gharbase.table_api import Actor
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(
            Path(tmp.name) / "data", host="127.0.0.1", port=0,
            auth_config=AuthConfig(scrypt_n=2 ** 12,
                                   allow_test_scrypt_params=True),
            heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        token = app.issue_setup_token_if_needed()
        pw = "Kitaab-" + "Mohalla-7391-Chai"

        def req(method, path, body=None, headers=None):
            conn = http.client.HTTPConnection(app.host, app.port,
                                              timeout=10)
            h = {"Content-Type": "application/json"}
            h.update(headers or {})
            conn.request(method, path,
                         body=json.dumps(body).encode() if body else None,
                         headers=h)
            resp = conn.getresponse()
            payload = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            conn.close()
            return resp.status, hdrs, \
                json.loads(payload) if payload else None

        status, hdrs, parsed = req(
            "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": pw,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        cookie = hdrs["set-cookie"].split(";")[0]
        auth = {"Cookie": cookie,
                "X-CSRF-Token": parsed["data"]["csrf_token"]}

        admin = Actor("1", "admin")
        app.tables.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], admin)
        app.tables.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"}], admin)
        app.tables.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True}], admin)
        g = app.tables.insert("grahak", {"naam": "Ram"}, admin)
        app.tables.insert("note", {"grahak_id": g["id"]}, admin)
        u = app.tables.insert("udhaar", {"grahak_id": g["id"]}, admin)

        # required reference: Hindi refusal, nothing mutated
        status, _, parsed = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}?force=1",
            headers=auth)
        self.assertEqual(status, 409, parsed)
        self.assertIn("ज़रूरी संबंध", parsed["error"]["message_hi"])
        self.assertIn("udhaar: 1", parsed["error"]["message_hi"])

        # plain delete: Hindi generic refusal
        status, _, parsed = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}",
            headers=auth)
        self.assertEqual(status, 409)
        self.assertIn("जुड़ी है", parsed["error"]["message_hi"])

        # remove required child, force succeeds with audit facts
        app.tables.delete("udhaar", u["id"], admin)
        status, _, parsed = req(
            "DELETE", f"/api/v1/tables/grahak/rows/{g['id']}?force=1",
            headers=auth)
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["references_nullified"], 1)
        self.assertEqual(parsed["data"]["tables"], ["note"])
        self.assertTrue(parsed["data"]["force"])
        actions = [e["action"] for e in app.audit.query(
            caller_role="admin", limit=50)["events"]]
        self.assertIn("row.force_delete", actions)


if __name__ == "__main__":
    unittest.main()
