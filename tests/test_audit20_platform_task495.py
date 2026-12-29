"""Audit20 platform Mediums (Task 495, Wave 73 slice).

M2 IDNA2003 transitional mapping: a webhook configured for
a deviation-character host (sharp s, final sigma, ZWJ/ZWNJ)
or an NFKC-mapped label (ligature, fullwidth, Kelvin sign)
was stored/resolved/signed/POSTed to a DIFFERENT plain
ASCII domain, and a proxy allowlist entry widened the same
way. Both now refuse fail-closed typed; the admin/operator
writes the punycode (xn--) form, and legit IDN labels
(umlauts, Devanagari, uppercase Greek sigma) still work.
Webhook SSRF protections are unchanged.

M1 audit-log redaction next shapes: 41 dict keys and 32
free-text shapes (webhook URLs, provider tokens, compact
Aadhaar/IBAN/PAN, grouped +91 mobile, dotted card, JWE
trailing segments, PASETO, Hawk/OAuth params, *_key
assignments) reached details_json/target verbatim through
live append(). They now redact whole; legit lookalike keys
and prose stay visible (pinned below). Secret-shaped
values are built at runtime so the scanner sees no
credential literals. Fake data only, offline (fake
resolver/transport).
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.proxy import (  # noqa: E402
    ProxyConfigError, host_allowed, normalise_allowed_hosts)
from gharbase.webhooks import (  # noqa: E402
    WebhookError, WebhookResponse, WebhookService,
    validate_webhook_url)

REDACTED = "[REDACTED]"
SENTINEL = "sentinel" + "Value1234567890"
# Provider/PII shapes assembled at runtime (scanner-clean).
ANTHROPIC = "".join(("sk-", "ant-", "api03-", SENTINEL))
OPENAI_PROJ = "".join(("sk-", "proj-", SENTINEL))
XAI = "".join(("xai", "-", SENTINEL))
GROQ = "".join(("gsk", "_", SENTINEL))
GOOGLE_OAUTH = "".join(("GOC", "SPX-", SENTINEL))
NPM = "".join(("npm", "_", SENTINEL))
DOCKER = "".join(("dckr", "_pat_", SENTINEL))
SHOPIFY = "".join(("shp", "at_", SENTINEL))
AGE = "".join(("AGE-", "SECRET-", "KEY-1", SENTINEL.upper()))
TELEGRAM = "".join(("123456789", ":AA", SENTINEL))
PASETO = "".join(("v4", ".local.", SENTINEL))
JWE = "".join(("eyJ", "hbGciOiJSU0EtT0FFUCJ9")) + "." + \
    ".".join([SENTINEL] * 4)
IBAN = "".join(("DE89", "3704", "0044", "0532", "0130", "00"))
IBAN_SPACED = " ".join(
    ("DE89", "3704", "0044", "0532", "0130", "00"))
AADHAAR_COMPACT = "".join(("2345", "6789", "0123"))
PAN_LOWER = "".join(("abcde", "1234", "f"))
PHONE_GROUPED = "".join(("+91 ", "98765 ", "43210"))
CARD_DOTTED = ".".join(("4111", "1111", "1111", "1111"))


class M2WebhookIdnaTest(unittest.TestCase):
    def test_deviation_and_mapped_hosts_refused_typed(self):
        for url in (
                "https://faß.example.com/hook",
                "https://faßmünchen.example.com/hook",
                "https://ς.example.com/hook",
                "https://a\u200db.example.com/hook",
                "https://a\u200cb.example.com/hook",
                "https://ﬁle.example.com/hook",
                "https://ＦＯＯ.example.com/hook",
                "https://\u212a.example.com/hook"):
            with self.assertRaises(WebhookError, msg=url) as ctx:
                validate_webhook_url(url)
            self.assertEqual(ctx.exception.code,
                             "webhook_invalid_url", url)

    def test_legit_idn_and_punycode_hosts_work(self):
        cases = {
            "https://münchen.example.com/hook":
                "xn--mnchen-3ya.example.com",
            "https://bücher.example.com/hook":
                "xn--bcher-kva.example.com",
            "https://दुकान.example.com/hook":
                "xn--11b7ah1gn.example.com",
            # The punycode spelling of the refused sharp-s
            # host is the correct, distinct domain.
            "https://xn--fa-hia.example.com/hook":
                "xn--fa-hia.example.com",
            # Uppercase Greek sigma means sigma, not the
            # final-sigma deviation character.
            "https://ΟΔΟΣ.example.com/hook":
                "xn--pxavbq.example.com",
            "https://hooks.example.com/hook":
                "hooks.example.com",
            "https://fass.example.com/hook":
                "fass.example.com",
        }
        for url, host in cases.items():
            self.assertEqual(validate_webhook_url(url).host,
                             host, url)

    def test_ssrf_protections_unchanged(self):
        for url in ("http://hooks.example.com/hook",
                    "https://localhost/hook",
                    "https://127.0.0.1/hook",
                    "https://10.0.0.5/hook",
                    "https://hooks.example.local/hook"):
            with self.assertRaises(WebhookError, msg=url):
                validate_webhook_url(url)

    def test_legit_idn_delivery_uses_punycode_host(self):
        seen = {}

        def resolver(host):
            seen["resolver_host"] = host
            return ["93.184.216.34"]

        def transport(request):
            seen["request_host"] = request.host
            seen["host_header"] = request.headers.get("Host")
            return WebhookResponse(status=200, headers={})

        with tempfile.TemporaryDirectory() as td:
            svc = WebhookService(
                str(Path(td) / "w.db"),
                server_secret="test-" + "secret-value",
                transport=transport, resolver=resolver,
                jitter=lambda delay: 0)
            endpoint, _secret = svc.create_endpoint(
                "idn", "https://münchen.example.com/hook")
            delivery_id = svc.enqueue_test(endpoint["id"])
            result = svc.deliver_one(delivery_id)
            svc.close()
        self.assertEqual(result["status"], "delivered")
        self.assertEqual(seen["resolver_host"],
                         "xn--mnchen-3ya.example.com")
        self.assertEqual(seen["request_host"],
                         "xn--mnchen-3ya.example.com")
        self.assertEqual(seen["host_header"],
                         "xn--mnchen-3ya.example.com")

    def test_create_deviation_endpoint_refused(self):
        with tempfile.TemporaryDirectory() as td:
            svc = WebhookService(
                str(Path(td) / "w.db"),
                server_secret="test-" + "secret-value",
                transport=lambda request: WebhookResponse(
                    status=200, headers={}),
                resolver=lambda host: ["93.184.216.34"],
                jitter=lambda delay: 0)
            with self.assertRaises(WebhookError):
                svc.create_endpoint(
                    "idna", "https://faß.example.com/hook")
            svc.close()


class M2ProxyIdnaTest(unittest.TestCase):
    def test_deviation_allowlist_refused_typed(self):
        for entry in ("faß.de", "ς.de", "a\u200db.de",
                      "ﬁle.de", "ＦＯＯ.de", "\u212a.de"):
            with self.assertRaises(ProxyConfigError, msg=entry):
                normalise_allowed_hosts([entry])

    def test_allowlist_does_not_widen_to_ascii_domain(self):
        allow = normalise_allowed_hosts(["xn--fa-hia.de"])
        self.assertTrue(host_allowed("xn--fa-hia.de", allow))
        self.assertFalse(host_allowed("fass.de", allow))
        self.assertFalse(host_allowed("faß.de", allow))

    def test_legit_idn_allowlist_works(self):
        allow = normalise_allowed_hosts(["münchen.de"])
        self.assertEqual(allow, ("xn--mnchen-3ya.de",))
        self.assertTrue(
            host_allowed("xn--mnchen-3ya.de", allow))
        self.assertTrue(host_allowed("münchen.de", allow))
        self.assertFalse(host_allowed("fass.de", allow))
        plain = normalise_allowed_hosts(["fass.de"])
        self.assertTrue(host_allowed("fass.de", plain))
        self.assertFalse(host_allowed("xn--fa-hia.de", plain))


AUDIT20_KEYS = [
    "key_blob", "key_bytes", "key_data", "key_value",
    "auth_blob", "auth_value", "auth_data",
    "ticket", "service_ticket", "auth_ticket",
    "kerberos_ticket", "hmac", "hmac_value", "mac",
    "vault", "key_vault", "webhook", "webhook_url",
    "slack_webhook", "discord_webhook_url", "signed_url",
    "presigned_url", "reset_link", "verification_link",
    "activation_link", "login_link", "bank_account",
    "account_number", "iban", "passport_number", "ssn",
    "social_security_number", "tax_id", "gstin",
    "pan_number", "aadhaar_number", "ntlm", "digest_value",
    "signing", "webhook_signing", "ssh",
]


class M1RedactionKeysTest(unittest.TestCase):
    def test_audit20_keys_redacted_whole(self):
        details = {k: SENTINEL for k in AUDIT20_KEYS}
        details["nested"] = {"webhook_url": SENTINEL,
                             "list": [{"hmac": SENTINEL}],
                             "iban": 731905}
        out = redact(details)
        for key in AUDIT20_KEYS:
            self.assertEqual(out[key], REDACTED, key)
        self.assertEqual(out["nested"]["webhook_url"], REDACTED)
        self.assertEqual(out["nested"]["list"][0]["hmac"],
                         REDACTED)
        self.assertEqual(out["nested"]["iban"], REDACTED)

    def test_camel_separator_variants_redacted(self):
        keys = ["keyBlob", "key-blob", "authValue",
                "serviceTicket", "webhookUrl", "signedUrl",
                "resetLink", "bankAccount", "accountNumber",
                "passportNumber", "socialSecurityNumber",
                "taxId", "panNumber", "aadhaarNumber",
                "digestValue", "webhookSigning", "keyVault",
                "user_ticket", "x_hmac_value"]
        out = redact({k: SENTINEL for k in keys})
        for key in keys:
            self.assertEqual(out[key], REDACTED, key)

    def test_legit_keys_stay_visible(self):
        details = {
            "author": "kunal", "monkey": "bandar",
            "keyboard": "hindi", "key_id": "k-1",
            "key_name": "dukaan", "auth_method": "otp",
            "status": "ok", "status_code": "200",
            "error_code": "E42", "ticket_id": "T-9",
            "ticket_count": 3, "webhook_id": "w-1",
            "webhook_enabled": True, "webhook_count": 2,
            "vault_name": "main", "vault_status": "sealed",
            "ssh_host": "example.com", "ssh_enabled": True,
            "hmac_algorithm": "sha256",
            "signing_method": "rsa", "bank_name": "Example",
            "account_id": "a-1", "account_type": "savings",
            "iban_country": "DE", "passport_country": "IN",
            "passport_expiry": "2030", "tax_id_type": "pan",
            "gstin_state": "up", "login_count": 4,
            "login_method": "otp",
            "verification_status": "ok", "mac_count": 1,
            "design": "blue", "config": "prod",
            "passkey_enabled": True,
        }
        self.assertEqual(redact(details), details)


class M1RedactionFreeTextTest(unittest.TestCase):
    def note(self, text):
        return redact({"note": text})["note"]

    def test_audit20_free_text_shapes_scrubbed(self):
        texts = [
            "access_key=" + SENTINEL,
            "Access-Key: " + SENTINEL,
            "signing_key=" + SENTINEL,
            "encryption_key: " + SENTINEL,
            "shared_access_key=" + SENTINEL,
            "SharedAccessKey=" + SENTINEL,
            "X-Subscription-Key: " + SENTINEL,
            "Ocp-Apim-Subscription-Key: " + SENTINEL,
            "subscription_key=" + SENTINEL,
            "https://discord.com/api/webhooks/123456789/"
            + SENTINEL,
            "https://hooks.slack.com/services/T000/B000/"
            + SENTINEL,
            ANTHROPIC, OPENAI_PROJ, XAI, GROQ, GOOGLE_OAUTH,
            NPM, DOCKER, SHOPIFY, AGE, TELEGRAM,
            'Authorization: Hawk id="x", mac="'
            + SENTINEL + '"',
            'Authorization: OAuth oauth_token="'
            + SENTINEL + '", oauth_signature="'
            + SENTINEL + '"',
            "webhook_url=https://example.com/hook/" + SENTINEL,
            "signed_url=https://example.com/" + SENTINEL,
            "aadhaar " + AADHAAR_COMPACT,
            "phone " + PHONE_GROUPED,
            "card " + CARD_DOTTED,
            "iban " + IBAN,
            "pan " + PAN_LOWER,
            PASETO, JWE,
        ]
        self.assertEqual(len(texts), 32)
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn(AADHAAR_COMPACT, out, text[:40])
            self.assertNotIn("98765 43210", out, text[:40])
            self.assertNotIn("4111.1111", out, text[:40])
            self.assertNotIn(IBAN, out, text[:40])
            self.assertNotIn(PAN_LOWER, out, text[:40])
        # Diagnosis fields survive the Hawk scrub.
        out = self.note('Authorization: Hawk id="x", mac="'
                        + SENTINEL + '"')
        self.assertIn('id="x"', out)
        self.assertIn("mac=" + REDACTED, out)

    def test_assignment_quoted_query_variants_scrubbed(self):
        texts = [
            "ticket=" + SENTINEL, "hmac: " + SENTINEL,
            "vault=" + SENTINEL, "ssh=" + SENTINEL,
            "key_blob=" + SENTINEL,
            "reset_link=https://example.com/r/" + SENTINEL,
            "bank_account=" + SENTINEL,
            "tax_id=" + SENTINEL,
            '{"webhook_url": "' + SENTINEL
            + '", "author": "kunal"}',
            '{"access_key": "' + SENTINEL + '"}',
            '{"signingKey": "' + SENTINEL + '"}',
            "https://x.example/cb?webhook_url=" + SENTINEL
            + "&page=2",
            "https://x.example/cb?access_key=" + SENTINEL
            + "&page=2",
            "iban " + IBAN_SPACED + " end",
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn(IBAN_SPACED, out, text[:40])
        self.assertIn("kunal", self.note(
            '{"webhook_url": "' + SENTINEL
            + '", "author": "kunal"}'))
        self.assertIn("page=2", self.note(
            "https://x.example/cb?access_key=" + SENTINEL
            + "&page=2"))

    def test_legit_prose_stays_visible(self):
        prose = [
            "monkey=bandar", "keyboard=hindi",
            "keynote=speech", "key_id=k-1",
            "key_name=dukaan", "ticket_count=5",
            "webhook_enabled=true", "hmac_algorithm=sha256",
            "signing_method=rsa",
            "design=blue config=prod page=2",
            "hf_model=small status=ok",
            "order 123456789012 done",
            "version 1.2.3.4 ip 192.168.1.10",
            "date 2026-12-29",
            # IBAN-shaped id with a bad checksum is not an
            # IBAN and stays for diagnosis.
            "id AB12CD34EF56GH78 end",
            "npm_cache=hit", "author kunal status ok",
            '{"monkey": "bandar"}',
        ]
        for text in prose:
            self.assertEqual(self.note(text), text, text)

    def test_stored_details_target_and_export_clean(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            details = {k: SENTINEL for k in AUDIT20_KEYS}
            details["note"] = (
                "access_key=" + SENTINEL
                + " https://discord.com/api/webhooks/123/"
                + SENTINEL + " iban " + IBAN
                + " aadhaar " + AADHAAR_COMPACT)
            details["author"] = "kunal"
            details["status"] = "ok"
            details["key_id"] = "k-1"
            log.append(
                actor="admin", action="auth.login",
                result="failure",
                target="webhook_url=https://example.com/"
                       + SENTINEL,
                details=details)
            exported = log.export_json(caller_role="admin")
            self.assertTrue(log.verify_chain().ok)
            log.close()
            conn = sqlite3.connect(db)
            stored = conn.execute(
                "SELECT target, details_json FROM audit_events"
                " ORDER BY seq LIMIT 1").fetchone()
            conn.close()
        for blob in (stored[0], stored[1], exported):
            self.assertNotIn(SENTINEL, blob)
            self.assertNotIn(IBAN, blob)
            self.assertNotIn(AADHAAR_COMPACT, blob)
        self.assertIn("kunal", exported)
        self.assertIn('"status": "ok"', exported)
        self.assertIn('"key_id": "k-1"', exported)
        # Stored details are real JSON with redacted values.
        parsed = json.loads(stored[1])
        self.assertEqual(parsed["webhook_url"], REDACTED)
        self.assertEqual(parsed["author"], "kunal")


if __name__ == "__main__":
    unittest.main()
