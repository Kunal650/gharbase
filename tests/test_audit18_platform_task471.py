"""Audit18 platform Mediums (Task 471): M1 audit-log redaction
residual + M2 claimed webhook delivery re-read before transport.

M1: dict keys csrf/xsrf/2fa_code/authenticator_code/
security_answer/seed/private/jwt/refresh/magic_link/key_material/
backup_phrase/invite_code/one_time_code and free text session_id=,
Cookie:/Set-Cookie:, Authorization Digest response=/Negotiate,
private_key:, aws_secret_access_key= and PEM bodies were stored
verbatim in details_json and exports. Legit lookalikes (author,
monkey, key_id, auth_method, status, metadata flags) stay visible.

M2: a claimed delivery still in DNS sent row data to the old host
signed with the old secret after disable/rotate/delete/URL-change.
It must re-read the endpoint immediately before transport and drop
typed (count no attempt). Fake resolver/transport only; no external
network. Secret-like values are built at runtime so the scanner
sees no credential literals.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.webhooks import (  # noqa: E402
    WebhookResponse, WebhookService, verify_signature)

REDACTED = "[REDACTED]"
SENTINEL = "sentinel" + "Value1234567890"
PHRASE = " ".join(["alpha", "bravo", "charlie", "delta"])
SERVER_SECRET = "test-" + "server-" + "secret-" + "x" * 32
PUBLIC_IP = "93.184.216.34"
# PEM markers built at runtime (scanner-clean source).
PEM_BEGIN = "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5
PEM_END = "-" * 5 + "END PRIVATE KEY" + "-" * 5
PEM_RSA_BEGIN = "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5
PEM_RSA_END = "-" * 5 + "END RSA PRIVATE KEY" + "-" * 5


class M1RedactionKeysTest(unittest.TestCase):
    def test_audit18_credential_keys_redacted_whole(self):
        keys = ["csrf", "xsrf", "2fa_code", "authenticator_code",
                "security_answer", "seed", "private", "jwt",
                "refresh", "magic_link", "key_material",
                "backup_phrase", "invite_code", "one_time_code"]
        details = {k: SENTINEL for k in keys}
        details["nested"] = {"csrf": SENTINEL,
                             "list": [{"invite_code": SENTINEL}],
                             "jwt": 731_905}
        out = redact(details)
        for k in keys:
            self.assertEqual(out[k], REDACTED, k)
        self.assertEqual(out["nested"]["csrf"], REDACTED)
        self.assertEqual(out["nested"]["list"][0]["invite_code"],
                         REDACTED)
        self.assertEqual(out["nested"]["jwt"], REDACTED)

    def test_separator_and_segment_variants_redacted(self):
        keys = ["csrfToken", "x-csrf-value", "xsrf_value", "2fa",
                "two_factor_code", "authenticatorValue",
                "securityAnswer", "wallet_seed", "is_private",
                "jwt_value", "user_refresh", "magicLink",
                "keyMaterial", "backupPhrase", "inviteCode",
                "invite_url", "oneTimeCode"]
        out = redact({k: SENTINEL for k in keys})
        for k in keys:
            self.assertEqual(out[k], REDACTED, k)

    def test_legit_keys_stay_visible(self):
        details = {"author": "kunal", "monkey": "bandar",
                   "key_id": "k-1", "auth_method": "otp",
                   "status": "ok", "status_code": "200",
                   "country_code": "IN", "error_code": "E42",
                   "keyboard": "hindi", "authority": "owner",
                   "csrf_enabled": True, "seed_count": 3,
                   "private_mode": True, "refresh_interval": 30,
                   "invite_count": 2, "jwt_expires": "tomorrow",
                   "authenticator_enabled": True,
                   "2fa_enabled": True, "magic_link_enabled": True,
                   "seedling": "plant", "refreshed_at": "now",
                   "invited_count": 5}
        # Audit22 M1 supersedes: security_question is a
        # sensitive dict key now (its value may carry the
        # answer), so it no longer stays visible.
        self.assertEqual(redact(details), details)


class M1RedactionFreeTextTest(unittest.TestCase):
    def note(self, text):
        return redact({"note": text})["note"]

    def test_listed_free_text_shapes_scrubbed(self):
        texts = [
            "session_id=" + SENTINEL + " page=2",
            "sessionId: " + SENTINEL,
            "Cookie: session=" + SENTINEL,
            "Set-Cookie: session=" + SENTINEL + "; Path=/",
            "Authorization: Digest username=u, response="
            + SENTINEL,
            "Authorization: Negotiate " + SENTINEL,
            "private_key: " + SENTINEL,
            "aws_secret_access_key=" + SENTINEL,
            PEM_BEGIN + " " + SENTINEL + " " + PEM_END,
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text)
            self.assertIn(REDACTED, out, text)

    def test_cookie_pairs_scrubbed_attributes_kept(self):
        out = self.note("Cookie: session=" + SENTINEL
                        + "; theme=dark page=2")
        self.assertNotIn(SENTINEL, out)
        self.assertNotIn("dark", out)
        self.assertIn("page=2", out)
        out = self.note("Set-Cookie: session=" + SENTINEL
                        + "; Path=/; HttpOnly; SameSite=Lax done")
        self.assertNotIn(SENTINEL, out)
        self.assertIn("Path=/", out)
        self.assertIn("HttpOnly", out)
        self.assertIn("SameSite=Lax", out)
        self.assertIn("done", out)

    def test_digest_and_negotiate_keep_diagnosis(self):
        out = self.note("Authorization: Digest username=u, "
                        "realm=r, nonce=n, response=" + SENTINEL
                        + ", opaque=o")
        self.assertNotIn(SENTINEL, out)
        self.assertIn("username=u", out)
        self.assertIn("response=" + REDACTED, out)
        out = self.note('Authorization: Digest username="u", '
                        'response="' + SENTINEL + '"')
        self.assertNotIn(SENTINEL, out)
        prose = "Negotiate contract with vendor"
        self.assertEqual(self.note(prose), prose)

    def test_pem_terminated_unterminated_and_orphan(self):
        out = self.note("key " + PEM_RSA_BEGIN + " "
                        + SENTINEL
                        + " " + PEM_RSA_END + " tail")
        self.assertNotIn(SENTINEL, out)
        self.assertIn(PEM_RSA_BEGIN, out)
        self.assertIn(PEM_RSA_END, out)
        self.assertIn("tail", out)
        # Truncated at MAX_STR_LEN in real logs: no END marker.
        out = self.note(PEM_BEGIN + " " + SENTINEL)
        self.assertNotIn(SENTINEL, out)
        out = self.note(SENTINEL + " " + PEM_END)
        self.assertNotIn(SENTINEL, out)

    def test_assignment_and_quoted_variants_scrubbed(self):
        texts = [
            "csrf=" + SENTINEL, "xsrf: " + SENTINEL,
            "jwt=" + SENTINEL, "seed=" + SENTINEL,
            "refresh=" + SENTINEL,
            "magic_link=https://x.example/cb?t=" + SENTINEL,
            "key_material=" + SENTINEL,
            "invite_code: " + SENTINEL,
            "one_time_code=" + SENTINEL,
            "2fa_code=" + SENTINEL,
            "authenticator_code=" + SENTINEL,
            "privateKey=" + SENTINEL,
            "backup_" + "phrase: " + PHRASE + "; page=2",
            "security_answer: blue moon; page=2",
            '{"csrf": "' + SENTINEL + '", "author": "kunal"}',
            "https://x.example/cb?session_id=" + SENTINEL
            + "&page=2",
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text)
        self.assertIn("page=2",
                      self.note("backup_phrase: " + PHRASE
                                + "; page=2"))
        self.assertIn("kunal", self.note(
            '{"csrf": "' + SENTINEL + '", "author": "kunal"}'))
        self.assertIn("page=2", self.note(
            "https://x.example/cb?session_id=" + SENTINEL
            + "&page=2"))

    def test_stored_details_and_export_have_no_sentinel(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin", action="auth.login",
                result="failure",
                target="https://x.example/cb?session_id="
                       + SENTINEL + "&page=2",
                details={
                    "csrf": SENTINEL, "seed": SENTINEL,
                    "magic_link": SENTINEL,
                    "note_cookie": "Cookie: session=" + SENTINEL,
                    "note_pem": PEM_BEGIN + " " + SENTINEL
                                + " " + PEM_END,
                    "author": "kunal", "status": "ok",
                })
            exported = log.export_json(caller_role="admin")
            log.close()
            conn = sqlite3.connect(db)
            stored = conn.execute(
                "SELECT target, details_json FROM audit_events"
            ).fetchone()
            conn.close()
        self.assertNotIn(SENTINEL, stored[0])
        self.assertNotIn(SENTINEL, stored[1])
        self.assertNotIn(SENTINEL, exported)
        self.assertIn("kunal", exported)
        self.assertIn('"status": "ok"', exported)


class _BlockingResolver:
    """Resolver that blocks in DNS until released (fake, offline)."""

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def __call__(self, host):
        self.entered.set()
        self.release.wait(10)
        return [PUBLIC_IP]


class M2ClaimedWebhookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "webhooks.db")
        self.audit = []
        self.requests = []
        self.resolver = _BlockingResolver()

    def make(self, resolver=None, hidden_fields_fn=None):
        def transport(request):
            self.requests.append(request)
            return WebhookResponse(200, {})
        svc = WebhookService(
            self.db, server_secret=SERVER_SECRET,
            audit_fn=self.audit.append, transport=transport,
            resolver=resolver or self.resolver,
            jitter=lambda d: 0,
            hidden_fields_fn=hidden_fields_fn)
        self.addCleanup(svc.close)
        return svc

    def create_and_enqueue(self, svc, rows=1):
        ep, secret = svc.create_endpoint(
            "hook", "https://hooks.example.com/x",
            events=["row.created"], tables=["t1"],
            fields=["name"])
        for i in range(rows):
            svc.enqueue_event("t1", "row.created",
                              {"id": i + 1, "name": "row"})
        return ep, secret

    def deliver_in_thread(self, svc):
        out = {}
        thread = threading.Thread(
            target=lambda: out.update(svc.deliver_due()),
            daemon=True)
        thread.start()
        self.assertTrue(self.resolver.entered.wait(10),
                        "attempt never reached DNS")
        return thread, out

    def finish(self, thread, out):
        self.resolver.release.set()
        thread.join(10)
        self.assertFalse(thread.is_alive())
        return out

    def dropped_reasons(self):
        return [e.get("reason") for e in self.audit
                if e.get("outcome") == "dropped"]

    def test_admin_action_during_dns_never_sends(self):
        actions = {
            "disable": lambda svc, ep: svc.update_endpoint(
                ep["id"], enabled=False),
            "rotate": lambda svc, ep: svc.rotate_secret(ep["id"]),
            "delete": lambda svc, ep: svc.delete_endpoint(ep["id"]),
            "narrow_url": lambda svc, ep: svc.update_endpoint(
                ep["id"], url="https://other.example.com/y"),
            "narrow_fields": lambda svc, ep: svc.update_endpoint(
                ep["id"], fields=[]),
        }
        for name, act in actions.items():
            with self.subTest(action=name):
                self.requests = []
                self.audit = []
                self.resolver = _BlockingResolver()
                self.db = str(Path(self.tmp.name)
                              / f"wh-{name}.db")
                svc = self.make()
                ep, _secret = self.create_and_enqueue(svc)
                thread, out = self.deliver_in_thread(svc)
                act(svc, ep)
                summary = self.finish(thread, out)
                self.assertEqual(self.requests, [])
                self.assertEqual(summary["dropped"], 1)
                self.assertEqual(summary["delivered"], 0)
                self.assertTrue(self.dropped_reasons())

    def test_disable_and_rotate_mark_claimed_dropped(self):
        for name, act, reason in (
                ("disable",
                 lambda svc, ep: svc.update_endpoint(
                     ep["id"], enabled=False),
                 "endpoint_disabled"),
                ("rotate",
                 lambda svc, ep: svc.rotate_secret(ep["id"]),
                 "endpoint_secret_rotated")):
            with self.subTest(action=name):
                self.requests = []
                self.audit = []
                self.resolver = _BlockingResolver()
                self.db = str(Path(self.tmp.name)
                              / f"mark-{name}.db")
                svc = self.make()
                ep, _secret = self.create_and_enqueue(svc, rows=2)
                thread, out = self.deliver_in_thread(svc)
                result = act(svc, ep)
                if name == "disable":
                    self.assertEqual(result["sending_dropped"], 1)
                else:
                    self.assertEqual(result[0]["sending_dropped"], 1)
                summary = self.finish(thread, out)
                # Claimed row dropped typed, attempt count
                # unchanged; the pending row is untouched by a
                # disable (visible) and, after a rotate, is the
                # one delivery that may still go out.
                deliveries = svc.list_deliveries(ep["id"], limit=10)
                dropped = [d for d in deliveries
                           if d["status"] == "dropped"]
                self.assertEqual(len(dropped), 1)
                self.assertEqual(dropped[0]["attempts"], 0)
                self.assertEqual(dropped[0]["last_error"], reason)
                if name == "disable":
                    self.assertEqual(self.requests, [])
                    self.assertEqual(summary["dropped"], 1)
                    pending = [d for d in deliveries
                               if d["status"] == "pending"]
                    self.assertEqual(len(pending), 1)
                else:
                    self.assertEqual(len(self.requests), 1)
                    self.assertEqual(summary["dropped"], 1)
                    self.assertEqual(summary["delivered"], 1)

    def test_direct_db_edit_during_dns_never_sends(self):
        # Bypasses the admin API entirely (another instance /
        # older writer): only the pre-transport re-read can
        # catch these.
        edits = {
            "disable": "UPDATE webhook_endpoints SET enabled=0",
            "rotate": "UPDATE webhook_endpoints SET "
                      "secret_salt='rotated-salt-value'",
            "url": "UPDATE webhook_endpoints SET "
                   "url='https://other.example.com/y',"
                   "host='other.example.com'",
            "delete": "DELETE FROM webhook_endpoints",
        }
        for name, sql in edits.items():
            with self.subTest(edit=name):
                self.requests = []
                self.audit = []
                self.resolver = _BlockingResolver()
                self.db = str(Path(self.tmp.name)
                              / f"db-{name}.db")
                svc = self.make()
                ep, _secret = self.create_and_enqueue(svc)
                thread, out = self.deliver_in_thread(svc)
                conn = sqlite3.connect(self.db)
                conn.execute("PRAGMA foreign_keys=ON")
                conn.execute(sql + " WHERE id=?", (ep["id"],))
                conn.commit()
                conn.close()
                summary = self.finish(thread, out)
                self.assertEqual(self.requests, [])
                self.assertEqual(summary["dropped"], 1)
                self.assertTrue(self.dropped_reasons())

    def test_cross_instance_rotate_during_dns_never_sends(self):
        svc = self.make()
        ep, _secret = self.create_and_enqueue(svc)
        other = self.make(resolver=lambda host: [PUBLIC_IP])
        thread, out = self.deliver_in_thread(svc)
        other.rotate_secret(ep["id"])
        summary = self.finish(thread, out)
        self.assertEqual(self.requests, [])
        self.assertEqual(summary["dropped"], 1)
        self.assertIn("endpoint_secret_rotated",
                      self.dropped_reasons())

    def test_rename_and_widen_during_dns_still_deliver(self):
        for name, act in (
                ("rename", lambda svc, ep: svc.update_endpoint(
                    ep["id"], name="renamed")),
                ("widen", lambda svc, ep: svc.update_endpoint(
                    ep["id"], fields=["name", "extra"]))):
            with self.subTest(action=name):
                self.requests = []
                self.audit = []
                self.resolver = _BlockingResolver()
                self.db = str(Path(self.tmp.name)
                              / f"ok-{name}.db")
                svc = self.make()
                ep, _secret = self.create_and_enqueue(svc)
                thread, out = self.deliver_in_thread(svc)
                act(svc, ep)
                summary = self.finish(thread, out)
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(self.requests[0].host,
                                 "hooks.example.com")
                self.assertEqual(summary["delivered"], 1)

    def test_column_hidden_during_dns_not_sent(self):
        hidden = []
        svc = self.make(hidden_fields_fn=lambda table: hidden)
        ep, _secret = self.create_and_enqueue(svc)
        thread, out = self.deliver_in_thread(svc)
        hidden.append("name")
        summary = self.finish(thread, out)
        self.assertEqual(summary["delivered"], 1)
        body = json.loads(self.requests[0].body)
        self.assertNotIn("name", body["data"])

    def test_pending_after_rotate_signed_with_new_secret(self):
        svc = self.make(resolver=lambda host: [PUBLIC_IP])
        ep, old_secret = self.create_and_enqueue(svc)
        _ep, new_secret = svc.rotate_secret(ep["id"])
        summary = svc.deliver_due()
        self.assertEqual(summary["delivered"], 1)
        request = self.requests[0]
        header = request.headers["X-GharBase-Signature"]
        timestamp = int(header.split(",")[0].split("=")[1])
        self.assertTrue(verify_signature(
            new_secret, request.body, header, now=timestamp))
        self.assertFalse(verify_signature(
            old_secret, request.body, header, now=timestamp))

    def test_claim_then_disable_then_attempt_drops(self):
        svc = self.make(resolver=lambda host: [PUBLIC_IP])
        ep, _secret = self.create_and_enqueue(svc)
        claim = svc._claim(None, svc._now())
        self.assertIsNotNone(claim)
        svc.update_endpoint(ep["id"], enabled=False)
        result = svc._attempt(claim)
        self.assertEqual(result["status"], "dropped")
        self.assertEqual(result["error"], "endpoint_disabled")
        self.assertEqual(result["attempt"], 0)
        self.assertEqual(self.requests, [])


if __name__ == "__main__":
    unittest.main()
