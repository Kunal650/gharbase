"""Task 187: Audit4 Lows batch 1 (webhook/reports/force slice L1-L9).

Fake data only, loopback, no external webhook call:
L1 unicode-dot host, L2 masked URL PATCH, L3 create-disabled,
L4 denied-attempt audit, L5 report run-now dedupe + outbox prune,
L6 picker label cap, L7 bidi/zero-width names, L8 force preview,
L9 stored report schema rebuild.
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.api_keys import Actor as KeyActor  # noqa: E402
from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.reports import (build_report, prune_report_outbox,  # noqa: E402
                              read_report, write_report)
from gharbase.table_api import Actor, PermissionDenied, TableAPI  # noqa: E402
from gharbase.webhooks import (WebhookError, WebhookResponse,  # noqa: E402
                              WebhookService, is_public_ip,
                              validate_webhook_url)

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Kesar-" + "Bazaar-98765!"
MEMBER_EMAIL = "member@example.com"
MEMBER_PASSWORD = "Neem-" + "Chai-98765!"
ADMIN = Actor("1", "admin")
ALICE = Actor("2", "member")


class WebhookLowsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.transport_calls = []

        def transport(req):
            self.transport_calls.append(req)
            return WebhookResponse(200, {})

        self.svc = WebhookService(
            Path(self.tmp.name) / "webhooks.db",
            server_secret="test-se" + "cret-187", transport=transport,
            resolver=lambda host: ["93.184.216.34"],
            jitter=lambda d: d)
        self.addCleanup(self.svc.close)

    def test_l1_unicode_dot_hosts_rejected(self):
        for url in ("https://foo.localhost。/gb",
                    "https://db.internal。/gb",
                    "https://printer.local／/gb",
                    "https://hooks.example.com。/gb",
                    "https://hooks.example.com｡/gb"):
            with self.assertRaises(WebhookError, msg=url):
                validate_webhook_url(url)
        self.assertFalse(is_public_ip("3fff::1"))
        with self.assertRaises(WebhookError):
            validate_webhook_url("https://[3fff::1]/gb")

    def test_l2_masked_url_patch_refused_token_kept(self):
        ep, _ = self.svc.create_endpoint(
            "hook", "https://hooks.example.com/gb?token=SECRETQ",
            fields=["title"])
        self.assertEqual(ep["url"], "https://hooks.example.com/gb?…")
        with self.assertRaises(WebhookError):
            self.svc.update_endpoint(ep["id"], url=ep["url"])
        # stored URL unchanged: a test delivery still carries token
        self.svc.enqueue_test(ep["id"])
        self.svc.deliver_due()
        self.assertEqual(len(self.transport_calls), 1)
        self.assertIn("token=SECRETQ",
                      self.transport_calls[0].path_query)

    def test_l3_create_disabled_never_enabled(self):
        ep, _ = self.svc.create_endpoint(
            "off-hook", "https://hooks.example.com/gb",
            fields=["title"], enabled=False)
        self.assertFalse(ep["enabled"])
        self.assertFalse(self.svc.get_endpoint(ep["id"])["enabled"])
        self.svc.enqueue_event("dukaan", "row.created",
                               {"id": 1, "title": "x"}, hidden_fields=set())
        self.assertEqual(self.svc.counts()["deliveries"], {})
        with self.assertRaises(WebhookError):
            self.svc.create_endpoint(
                "bad", "https://hooks.example.com/gb", enabled="no")

    def test_l7_bidi_zero_width_names_rejected(self):
        for name in ("evil\u202egnp.exe", "a\u200bb", "x\u2066y",
                     "x\ufeffy"):
            with self.assertRaises(WebhookError, msg=repr(name)):
                self.svc.create_endpoint(
                    name, "https://hooks.example.com/gb")
        ep, _ = self.svc.create_endpoint(
            "दुकान hook", "https://hooks.example.com/gb")
        self.assertEqual(ep["name"], "दुकान hook")


class PickerAndPreviewTest(unittest.TestCase):
    def setUp(self):
        self.api = TableAPI(":memory:")
        self.addCleanup(self.api.close)
        self.api.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}], ADMIN)
        self.api.set_permissions("grahak", ADMIN, read_rule="member",
                                 write_rule="member", owner_only=False)
        self.api.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"},
            {"name": "text", "type": "text"}], ADMIN)
        self.api.create_table("udhaar", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak", "required": True},
            {"name": "rakam", "type": "int"}], ADMIN)
        self.g = self.api.insert("grahak", {"naam": "x" * 9997}, ADMIN)

    def test_l6_picker_label_capped_selected_pin_ok(self):
        result = self.api.reference_options(
            "note", "grahak_id", ADMIN, limit=500,
            selected=self.g["id"])
        label = result["options"][0]["label"]
        self.assertLessEqual(len(label), 201)
        self.assertTrue(label.endswith("…"))

    def test_l8_preview_counts_match_force_outcome(self):
        self.api.insert("note", {"grahak_id": self.g["id"],
                                 "text": "a"}, ADMIN)
        self.api.insert("note", {"grahak_id": self.g["id"],
                                 "text": "b"}, ADMIN)
        preview = self.api.force_delete_preview(
            "grahak", self.g["id"], ADMIN)
        self.assertTrue(preview["can_force"])
        self.assertEqual(preview["references_nullified"], 2)
        self.assertEqual(preview["tables"], ["note"])
        # preview mutates nothing
        self.assertEqual(
            self.api.get("grahak", self.g["id"], ADMIN)["id"],
            self.g["id"])
        effects = []
        self.api.delete("grahak", self.g["id"], ADMIN,
                        effects_out=effects, force=True)
        self.assertEqual(
            len([e for e in effects
                 if e["action"] == "force_nullified"]), 2)

    def test_l8_preview_required_and_member_denied(self):
        self.api.insert("udhaar", {"grahak_id": self.g["id"],
                                   "rakam": 5}, ADMIN)
        preview = self.api.force_delete_preview(
            "grahak", self.g["id"], ADMIN)
        self.assertFalse(preview["can_force"])
        self.assertEqual(preview["required_counts"], {"udhaar": 1})
        with self.assertRaises(PermissionDenied):
            self.api.force_delete_preview("grahak", self.g["id"], ALICE)
        with self.assertRaises(PermissionDenied):
            self.api.force_delete_preview("grahak", 99999, ALICE)


class ReportLowsTest(unittest.TestCase):
    def test_l9_planted_report_rebuilt_legit_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            rep = build_report(data_dir=d, db_path=d / "x.db",
                               cadence="daily", backup_status={})
            written = write_report(d / "reports", rep, retention=5)
            self.assertEqual(
                read_report(d / "reports", written["filename"]), rep)
            planted = dict(rep)
            planted["extra_pii"] = "victim@example.com"
            planted["text_hi"] = "<script>alert(1)</script>"
            (d / "reports" / written["filename"]).write_text(
                json.dumps(planted), encoding="utf-8")
            back = read_report(d / "reports", written["filename"])
            self.assertNotIn("extra_pii", back)
            self.assertNotIn("<script>", back["text_hi"])
            self.assertEqual(back["totals"], rep["totals"])

    def test_l5_outbox_prune_keeps_otp_mail(self):
        with tempfile.TemporaryDirectory() as td:
            outbox = Path(td)
            for i in range(6):
                (outbox / f"{1000 + i}-r{i}.eml").write_text(
                    "From: gharbase" + "@localhost\n"
                    "Subject: GharBase report\n"
                    "X-GharBase-Report: 1\n\ncounts\n",
                    encoding="utf-8")
            (outbox / "2000-otp.eml").write_text(
                "From: gharbase" + "@localhost\nSubject: code\n\n123456\n",
                encoding="utf-8")
            pruned = prune_report_outbox(outbox, 2)
            self.assertEqual(len(pruned), 4)
            self.assertTrue((outbox / "2000-otp.eml").exists())
            self.assertEqual(len(list(outbox.glob("*.eml"))), 3)


class Client:
    def __init__(self, app):
        self.app = app
        self.cookie = None
        self.csrf = None

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=15)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        parsed = json.loads(payload) if payload and \
            "application/json" in resp_headers.get("content-type", "") \
            else None
        return resp.status, resp_headers, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


class HttpLowsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = GharBaseApp(Path(self.tmp.name) / "data",
                               host="127.0.0.1", port=0,
                               auth_config=TEST_AUTH,
                               heartbeat_seconds=0.3)
        self.app.start()
        self.addCleanup(self._shutdown)
        admin = Client(self.app)
        token = self.app.issue_setup_token_if_needed()
        status, headers, parsed = admin.request(
            "POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        admin.adopt(headers, parsed)
        self.admin = admin
        status, _, parsed = admin.request(
            "POST", "/api/v1/auth/users",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        member = Client(self.app)
        status, headers, parsed = member.request(
            "POST", "/api/v1/auth/login",
            {"email": MEMBER_EMAIL, "password": MEMBER_PASSWORD,
             "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 200, parsed)
        member.adopt(headers, parsed)
        self.member = member

    def _shutdown(self):
        try:
            self.app.stop()
            self.app.close()
        except Exception:
            pass
        self.tmp.cleanup()

    def denied(self, action):
        return self.app.audit.query(
            caller_role="admin", action=action, result="denied",
            limit=100)["events"]

    def test_l4_denied_attempts_audited_no_secrets(self):
        # member webhook + reports access
        self.assertEqual(
            self.member.request("GET", "/api/v1/webhooks")[0], 403)
        self.assertEqual(
            self.member.request("GET", "/api/v1/reports")[0], 403)
        # admin SSRF URL create (query token must not reach audit)
        status, _, _ = self.admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "x", "admin_password": ADMIN_PASSWORD,
             "url": "https://127.0.0.1/gb?token=SECRETQ"})
        self.assertEqual(status, 400)
        webhook_denied = self.denied("webhook.access")
        self.assertEqual(len(webhook_denied), 2)
        self.assertEqual(len(self.denied("report.access")), 1)
        blob = json.dumps(webhook_denied)
        self.assertNotIn("SECRETQ", blob)
        self.assertNotIn("token=", blob)
        actors = {e["actor"] for e in webhook_denied}
        self.assertEqual(actors, {MEMBER_EMAIL, ADMIN_EMAIL})

    def test_l3_create_disabled_via_http(self):
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/webhooks",
            {"name": "off", "url": "https://hooks.example.com/gb",
             "enabled": False, "admin_password": ADMIN_PASSWORD})
        self.assertEqual(status, 201, parsed)
        self.assertFalse(parsed["data"]["webhook"]["enabled"])

    def test_l5_run_now_deduped(self):
        ids = set()
        for _ in range(5):
            status, _, parsed = self.admin.request(
                "POST", "/api/v1/reports/schedule/run", {})
            self.assertEqual(status, 202, parsed)
            ids.add(parsed["data"]["job_id"])
        self.assertEqual(len(ids), 1)
        queued = [j for j in self.app.jobs.list_jobs(limit=50)
                  if j["name"] == "report.scheduled"
                  and j["status"] in ("queued", "running")]
        self.assertEqual(len(queued), 1)

    def test_l8_preview_route_admin_only(self):
        for name, columns in (
                ("grahak", [{"name": "naam", "type": "text",
                             "required": True}]),
                ("note", [{"name": "grahak_id", "type": "reference",
                           "references": "grahak"}])):
            status, _, parsed = self.admin.request(
                "POST", "/api/v1/tables",
                {"name": name, "columns": columns})
            self.assertEqual(status, 201, parsed)
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables/grahak/rows", {"naam": "Ram"})
        row_id = parsed["data"]["row"]["id"]
        status, _, parsed = self.admin.request(
            "POST", "/api/v1/tables/note/rows",
            {"grahak_id": row_id})
        self.assertEqual(status, 201, parsed)
        path = f"/api/v1/tables/grahak/rows/{row_id}/force-preview"
        status, _, parsed = self.admin.request("GET", path)
        self.assertEqual(status, 200, parsed)
        self.assertEqual(
            parsed["data"]["preview"]["references_nullified"], 1)
        # member preview + member force both denied and audited
        self.assertEqual(self.member.request("GET", path)[0], 403)
        self.assertEqual(self.member.request(
            "DELETE",
            f"/api/v1/tables/grahak/rows/{row_id}?force=1")[0], 403)
        self.assertEqual(len(self.denied("row.force_preview")), 1)
        self.assertEqual(len(self.denied("row.force_delete")), 1)

    def test_l4_api_key_denials_audited(self):
        admin_actor = Actor("1", "admin")
        self.app.tables.create_table("grahak", [
            {"name": "naam", "type": "text", "required": True}],
            admin_actor)
        self.app.tables.create_table("note", [
            {"name": "grahak_id", "type": "reference",
             "references": "grahak"}], admin_actor)
        row = self.app.tables.insert("grahak", {"naam": "Ram"},
                                     admin_actor)
        # picker key without target-table read scope
        picker_key = self.app.api_keys.create_key(
            KeyActor("1", True), "picker", ["read:note"])
        anon = Client(self.app)
        status, _, _ = anon.request(
            "GET", "/api/v1/tables/note/reference-options/grahak_id",
            headers={"Authorization": f"Bearer {picker_key.raw_key}"})
        self.assertEqual(status, 403)
        self.assertEqual(len(self.denied("reference.options")), 1)
        # API-key force-delete
        force_key = self.app.api_keys.create_key(
            KeyActor("1", True), "force",
            ["admin:grahak", "write:grahak"])
        status, _, _ = anon.request(
            "DELETE",
            f"/api/v1/tables/grahak/rows/{row['id']}?force=1",
            headers={"Authorization": f"Bearer {force_key.raw_key}"})
        self.assertEqual(status, 403)
        denied = self.denied("row.force_delete")
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["details"]["reason"], "api_key")


if __name__ == "__main__":
    unittest.main()
