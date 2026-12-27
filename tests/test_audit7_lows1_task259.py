"""Task 259: Audit7 Lows batch 1 (auth L1-L7 + data L1-L7).

Fake data, temp/memory DBs only.
Run: python3 -m unittest tests.test_audit7_lows1_task259 -v
"""
from __future__ import annotations

import http.client
import io
import json
import os
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

from gharbase.api_keys import (Actor as KeyActor, ApiKeyService,
                               InvalidApiKey)
from gharbase.audit_log import AuditLog
from gharbase.auth import AuthConfig, AuthService, InvalidCredentials
from gharbase.email_otp import EmailOtpService, OtpRateLimited
from gharbase.preview import preview_metadata
from gharbase.realtime import Event
from gharbase.storage import UnsafeArchiveError, UploadJail
from gharbase.table_api import Actor, Column, QuotaExceededError, TableAPI
from gharbase.app import GharBaseApp
from gharbase.totp import decode_secret_b32, totp_at

PW = "subah-ki-chai-259-line"
ADMIN_PW = "subah-ki-chai-259-line-x9"
_OTP_KEY = "-".join(["task259", "otp", "key", "0123456789abcdef"])


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_auth(clock=None):
    clock = clock or FakeClock()
    cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                     now_fn=clock)
    return AuthService(":memory:", cfg), clock


class TestAuthLows(unittest.TestCase):
    def test_l2_gmail_variants_share_bucket(self):
        class Transport:
            def __init__(self):
                self.sent = []

            def send(self, message):
                self.sent.append(message)

        with tempfile.TemporaryDirectory() as tmp:
            transport = Transport()
            svc = EmailOtpService(Path(tmp) / "email.db", transport,
                                  secret=_OTP_KEY)
            self.addCleanup(svc.close)
            gmail = "gmail" + ".com"
            googlemail = "googlemail" + ".com"
            for i, email in enumerate(
                    (f"a.b@{gmail}", f"ab@{gmail}",
                     f"a.b@{googlemail}")):
                svc.issue_otp("login", email, ip=f"198.51.100.{i + 1}")
            with self.assertRaises(OtpRateLimited):
                svc.issue_otp("login", f"ab+tag@{gmail}",
                              ip="198.51.100.9")
            # Non-Gmail dots are NOT folded.
            svc.issue_otp("login", "a.b@example.com", ip="198.51.100.10")
            svc.issue_otp("login", "ab@example.com", ip="198.51.100.11")

    def test_l4_revoked_prune_and_pagination(self):
        svc = ApiKeyService(":memory:")
        self.addCleanup(svc.close)
        actor = KeyActor(user_id="7", is_admin=False)
        created = [svc.create_key(actor, f"k{i}", ["read"])
                   for i in range(5)]
        for item in created:
            svc.revoke_key(actor, item.info.id)
        self.assertEqual(len(svc.list_keys(actor, limit=2)), 2)
        self.assertEqual(len(svc.list_keys(actor, limit=2, offset=4)), 1)
        self.assertEqual(len(svc.list_keys(actor, limit=99999)), 5)
        future = time.time() + svc.REVOKED_RETENTION_SECONDS + 10
        self.assertEqual(svc.prune_revoked_keys(now=future), 5)
        self.assertEqual(svc.list_keys(actor), [])

    def test_l5_future_totp_code_works_in_own_period(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        user = auth.create_user("member@example.com", PW)
        start = auth.begin_mfa_enrolment(user["id"], PW)
        secret = decode_secret_b32(start["secret"])
        auth.confirm_mfa_enrolment(
            user["id"], totp_at(secret, clock.t), password=PW)
        future_code = totp_at(secret, clock.t + 30)
        # Refused now (future), not burned: own period OK below.
        self.assertIsNone(
            auth._check_mfa_code_locked(user["id"], future_code, clock.t))
        auth._conn.commit()
        clock.advance(30)
        self.assertEqual(
            auth._check_mfa_code_locked(user["id"], future_code, clock.t),
            "totp")

    def test_l6_pre_lock_cleared_at_creation(self):
        auth, clock = make_auth()
        self.addCleanup(auth.close)
        email = "incoming@example.com"
        for i in range(30):
            try:
                auth.authenticate(email, "galat-password-259",
                                  ip=f"198.51.100.{i % 3 + 1}")
            except Exception:
                pass
        auth.create_user(email, PW)
        result = auth.authenticate(email, PW, ip="203.0.113.7")
        self.assertEqual(result["user"]["email"], email)

    def test_l7_audit_actor_control_chars_flattened(self):
        log = AuditLog(":memory:")
        self.addCleanup(log.close)
        event = log.append(actor="a\nFAKE auth.login success",
                           action="auth.login", result="failure",
                           target="x\r\ny")
        self.assertNotIn("\n", event["actor"])
        self.assertNotIn("\r", event["target"])
        self.assertIn("FAKE", event["actor"])

    def test_l3_dashboard_secrets_static(self):
        js = (Path(__file__).parent.parent / "gharbase" / "dashboard"
              / "app.js").read_text()
        self.assertIn("function clearAllSecrets()", js)
        self.assertIn("function askSecret(", js)
        self.assertIn('input.type = "password"', js)
        self.assertNotIn("= window.prompt(", js)
        # logout + logout-all + setup clearing wired
        self.assertGreaterEqual(js.count("clearAllSecrets()"), 5)
        self.assertIn('el("setup-password").value = ""', js)


class TestDataLows(unittest.TestCase):
    def test_l1_table_quota_message_has_no_totals(self):
        api = TableAPI(":memory:", max_owner_bytes=10 ** 9,
                       max_table_bytes=1000)
        self.addCleanup(api.close)
        admin, ram = Actor("1", "admin"), Actor("2", "member")
        api.create_table("grahak", [Column("naam", "text",
                                           required=True)], admin)
        api.set_permissions("grahak", admin, read_rule="member",
                            write_rule="member")
        api.insert("grahak", {"naam": "x" * 30}, admin)
        with self.assertRaises(QuotaExceededError) as ctx:
            api.insert("grahak", {"naam": "y" * 30}, ram)
        self.assertIn("per-table", str(ctx.exception))
        self.assertNotRegex(str(ctx.exception), r"\(\d+ bytes")

    def test_l2_unsupported_method_and_long_path_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "jail")
            self.addCleanup(jail.close)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as archive:
                archive.writestr("a.txt", "hello")
            data = bytearray(buf.getvalue())
            # Patch compression method (local + central) to 99.
            data[8:10] = (99).to_bytes(2, "little")
            central = data.find(b"PK\x01\x02")
            data[central + 10:central + 12] = (99).to_bytes(2, "little")
            with self.assertRaises(UnsafeArchiveError):
                jail.store("2", "bad.zip", io.BytesIO(bytes(data)))
            buf2 = io.BytesIO()
            long_name = "/".join(["d" * 100] * 12) + "/a.txt"
            with zipfile.ZipFile(buf2, "w") as archive:
                archive.writestr(long_name, "hello")
            with self.assertRaises(UnsafeArchiveError):
                jail.store("2", "long.zip", io.BytesIO(buf2.getvalue()))

    def test_l3_huge_csv_cell_message_not_formula(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail = UploadJail(Path(tmp) / "jail")
            self.addCleanup(jail.close)
            csv_data = ("name,note\nRam," + "x" * 200_000 + "\n").encode()
            with self.assertRaises(Exception) as ctx:
                jail.store("2", "big.csv", io.BytesIO(csv_data))
            self.assertIn("too long", str(ctx.exception))
            self.assertNotIn("formula", str(ctx.exception))

    def test_l4_tmp_orphans_swept_at_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            jail_dir = Path(tmp) / "jail"
            jail = UploadJail(jail_dir)
            orphan = jail_dir / "tmp" / "stale.tmp"
            orphan.write_bytes(b"x" * 100)
            fresh = jail_dir / "tmp" / "fresh.tmp"
            fresh.write_bytes(b"y")
            old = time.time() - 7200
            os.utime(orphan, (old, old))
            jail.close()
            jail2 = UploadJail(jail_dir)
            self.addCleanup(jail2.close)
            self.assertFalse(orphan.exists())
            self.assertTrue(fresh.exists())

    def test_l6_set_null_credits_child_usage(self):
        api = TableAPI(":memory:")
        self.addCleanup(api.close)
        admin, ram = Actor("1", "admin"), Actor("2", "member")
        api.create_table("parent", [Column("naam", "text",
                                           required=True)], admin)
        api.create_table("child", [
            Column("parent_id", "reference", references="parent",
                   on_delete="set_null"),
            Column("note", "text", searchable=False)], admin)
        for table in ("parent", "child"):
            api.set_permissions(table, admin, read_rule="member",
                                write_rule="member")
        parent = api.insert("parent", {"naam": "P"}, ram)
        for _ in range(5):
            api.insert("child", {"parent_id": parent["id"],
                                 "note": "n"}, ram)
        before = api.usage_summary(ram)["own"]["bytes"]
        api.delete("parent", parent["id"], ram)
        after = api.usage_summary(ram)["own"]["bytes"]
        # Parent row freed; references carry no scalar charge
        # (data-M2), so no per-child credit and no drift.
        self.assertLessEqual(after, before - 80)

    def test_l7_pdf_preview_bounded_window(self):
        pdf = (b"%PDF-1.7\n1 0 obj<</Type/Pages/Count 3>>endobj\n"
               + b"%" + b"x" * (2 * 1024 * 1024)
               + b"\n%%EOF")
        record = SimpleNamespace(
            id="f1", original_name="a.pdf", extension=".pdf",
            content_type="application/pdf", size=len(pdf),
            created_at="2026-12-28")
        preview = preview_metadata(record, io.BytesIO(pdf))
        self.assertEqual(preview["page_count"], 3)

class TestHttpL1AndSseL5(unittest.TestCase):
    def make_app(self):
        clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12,
                         allow_test_scrypt_params=True, now_fn=clock)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1",
                          port=0, auth_config=cfg,
                          heartbeat_seconds=0.3)
        app.start()
        self.addCleanup(lambda: (app.stop(), app.close()))
        return app

    def request(self, app, method, path, body=None, cookie=None,
                csrf=None):
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-CSRF-Token"] = csrf
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, hdrs, json.loads(payload) if payload else None

    def test_l1_admin_mfa_reset_revokes_api_keys(self):
        app = self.make_app()
        token = app.issue_setup_token_if_needed()
        status, hdrs, parsed = self.request(
            app, "POST", "/api/v1/setup",
            {"email": "admin@example.com", "password": ADMIN_PW,
             "setup_token": token})
        self.assertEqual(status, 201, parsed)
        cookie = hdrs["set-cookie"].split(";")[0]
        csrf = parsed["data"]["csrf_token"]
        status, _, parsed = self.request(
            app, "POST", "/api/v1/auth/users",
            {"email": "member@example.com", "password": PW,
             "admin_password": ADMIN_PW},
            cookie, csrf)
        self.assertEqual(status, 201, parsed)
        member_id = parsed["data"]["user"]["id"]
        created = app.api_keys.create_key(
            KeyActor(user_id=str(member_id), is_admin=False),
            "planted", ["read"])
        self.assertIsNotNone(app.api_keys.verify(created.raw_key))
        status, _, parsed = self.request(
            app, "POST",
            f"/api/v1/auth/users/{member_id}/reset-mfa",
            {"password": ADMIN_PW}, cookie, csrf)
        self.assertEqual(status, 200, parsed)
        self.assertEqual(parsed["data"]["api_keys_revoked"], 1)
        with self.assertRaises(InvalidApiKey):
            app.api_keys.verify(created.raw_key)

    def test_l5_sse_filter_describes_once_per_event_class(self):
        app = self.make_app()
        admin = app.auth.create_user("admin@example.com", ADMIN_PW,
                                     role="admin")
        members = [app.auth.create_user(f"m{i}@example.com", PW)
                   for i in range(5)]
        app.tables.create_table(
            "grahak", [Column("naam", "text", required=True)],
            Actor(str(admin["id"]), "admin"))
        app.tables.set_permissions(
            "grahak", Actor(str(admin["id"]), "admin"),
            read_rule="member", write_rule="member", owner_only=False)
        calls = []
        original = app.tables.describe_table

        def counting(name, actor):
            calls.append(actor.role)
            return original(name, actor)

        app.tables.describe_table = counting
        event = Event(id=1, topic="table.grahak", type="row.created",
                      data={"table": "grahak",
                            "row": {"id": 1, "naam": "Ram",
                                    "owner_id": str(members[0]["id"])}},
                      published_at=0.0)
        for member in members:
            result = app.sse_event_filter("grahak", member["id"])(event)
            self.assertIsNotNone(result)
        self.assertEqual(calls, ["member"])
        # New event re-describes (permission changes apply).
        event2 = Event(id=2, topic=event.topic, type=event.type,
                       data=dict(event.data), published_at=0.0)
        app.sse_event_filter("grahak", members[0]["id"])(event2)
        self.assertEqual(calls, ["member", "member"])


if __name__ == "__main__":
    unittest.main()
