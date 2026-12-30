"""Audit21 platform Mediums (Task 515, Wave 78 slice).

M1 audit-log redaction core shapes: JSON-quoted core names
(password/secret/token/access_token/session/authorization/
passwd/pwd/client_secret/refresh_token/otp/pin/cvv/
signature/salt/hash/whsec/bearer), XML element text,
"otp is <digits>" prose, and provider tokens the scanner
already knew (pypi-/rzp_live_/rk_live_/SG./dop_v1_) reached
details verbatim through live redact(). They now redact
whole; legit lookalike keys/prose stay visible (pinned).

M2 IDNA2003 transitional mapping in the Python SDK base
URL and the SMTP host (Audit20 M2 fixed webhooks/proxy):
faß.example.com silently became fass.example.com, final
sigma collapsed to sigma, Kelvin sign to "k", ligature/
fullwidth labels onto plain ASCII -- credentials/API key
and SMTP credentials/OTP mail to a different domain. Both
now refuse fail-closed typed; the operator writes the
punycode (xn--) form, and legit IDN labels (umlauts,
Devanagari, uppercase Greek sigma) still work.

Secret-shaped values are built at runtime so the scanner
sees no credential literals. Fake data only, offline.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
from gharbase.email_otp import (  # noqa: E402
    EmailConfigError, SmtpConfig, _validate_smtp_host)
from gharbase_sdk import GharBaseClient  # noqa: E402
from gharbase_sdk.errors import ValidationError  # noqa: E402

REDACTED = "[REDACTED]"
SENTINEL = "sentinel" + "Value1234567890"
OTP_DIGITS = "".join(("482", "913"))
PYPI = "".join(("pypi", "-", SENTINEL, SENTINEL))
RAZORPAY = "".join(("rzp", "_live_", SENTINEL))
STRIPE_RK = "".join(("rk", "_live_", SENTINEL))
SENDGRID = "".join(("SG", ".", SENTINEL, ".", SENTINEL, "abcd"))
DIGITALOCEAN = "".join(("dop", "_v1_", "a1" * 32))

CORE_QUOTED_NAMES = [
    "password", "secret", "token", "access_token", "session",
    "authorization", "passwd", "pwd", "client_secret",
    "refresh_token", "otp", "pin", "cvv", "signature",
    "salt", "hash", "whsec", "bearer",
    # Neighbouring segment/camel forms of the same core.
    "api_secret", "db_password", "card_cvv", "upi_pin",
    "otp_code", "salt_value", "set-cookie", "PASSWORD",
    "pass_word", "accessToken", "clientSecret",
    "passwordHash", "bearerToken",
]

DEVIATION_HOSTS = [
    "faß.example.com", "faßmünchen.example.com",
    "ς.example.com", "a\u200db.example.com",
    "a\u200cb.example.com", "ﬁle.example.com",
    "ＦＯＯ.example.com", "\u212a.example.com",
    "ﬀ.example.com", "ｋ.example.com",
]

LEGIT_HOSTS = {
    "münchen.de": "xn--mnchen-3ya.de",
    "bücher.example.com": "xn--bcher-kva.example.com",
    "दुकान.example.com": "xn--11b7ah1gn.example.com",
    # Punycode spelling of the refused sharp-s host: the
    # correct, distinct domain.
    "xn--fa-hia.example.com": "xn--fa-hia.example.com",
    # Uppercase Greek sigma means sigma, not final sigma.
    "ΟΔΟΣ.example.com": "xn--pxavbq.example.com",
    "Σ.example.com": "xn--4xa.example.com",
    "example.com": "example.com",
    "fass.example.com": "fass.example.com",
}


class M1QuotedCoreNamesTest(unittest.TestCase):
    def note(self, text):
        return redact({"note": text})["note"]

    def test_core_quoted_names_scrubbed(self):
        for name in CORE_QUOTED_NAMES:
            for text in (
                    '{"%s": "%s", "author": "kunal"}'
                    % (name, SENTINEL),
                    "{'%s': '%s'}" % (name, SENTINEL)):
                out = self.note(text)
                self.assertNotIn(SENTINEL, out, text[:40])
                self.assertIn(REDACTED, out, text[:40])
        # Innocent neighbour field survives.
        out = self.note('{"password": "%s", "author": "kunal"}'
                        % SENTINEL)
        self.assertIn('"author": "kunal"', out)

    def test_quoted_unquoted_and_numeric_values_scrubbed(self):
        for text in ('"otp": ' + OTP_DIGITS,
                     '"password": ' + '123456',
                     "'password': " + SENTINEL,
                     '"accessToken": ' + SENTINEL):
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn(OTP_DIGITS, out, text[:40])
            self.assertIn(REDACTED, out, text[:40])

    def test_xml_and_otp_prose_scrubbed(self):
        texts = [
            "<password>" + SENTINEL + "</password>",
            "<token>" + SENTINEL + "</token>",
            "<user><password>" + SENTINEL
            + "</password></user>",
            "<ns:token>" + SENTINEL + "</ns:token>",
            "<user_password>" + SENTINEL
            + " extra words</user_password>",
            "<password><b>" + SENTINEL + "</b></password>",
            '<password value="' + SENTINEL + '"/>',
            '<input name="password" value="' + SENTINEL + '">',
            '<input value="' + SENTINEL
            + '" name="password">',
            "otp is " + OTP_DIGITS,
            "your otp is " + OTP_DIGITS + ".",
            "otp hai " + OTP_DIGITS,
            "OTP " + OTP_DIGITS,
            "pin is " + "1234",
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn(OTP_DIGITS, out, text[:40])
            self.assertIn(REDACTED, out, text[:40])
        self.assertEqual(
            self.note("<password>" + SENTINEL + "</password>"),
            "<password>" + REDACTED + "</password>")

    def test_provider_tokens_and_bare_core_scrubbed(self):
        texts = [
            PYPI, RAZORPAY, STRIPE_RK, SENDGRID, DIGITALOCEAN,
            "session=" + SENTINEL,
            "salt: " + SENTINEL,
            "hash=" + SENTINEL,
            "bearer=" + SENTINEL,
        ]
        for text in texts:
            out = self.note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn("a1" * 32, out, text[:40])
        # Query form keeps following innocent params.
        out = self.note("https://x.example/cb?session="
                        + SENTINEL + "&page=2")
        self.assertNotIn(SENTINEL, out)
        self.assertIn("&page=2", out)

    def test_legit_lookalikes_stay_visible(self):
        prose = [
            '"author": "Kunal Kumar"',
            '"monkey": "banana12345"',
            '"password_enabled": "true"',
            '"token_count": "42"',
            '"hash_algorithm": "sha256"',
            '"session_count": "3"',
            '"status": "ok"',
            "password policy is strict",
            "otp is required",
            "pin is set",
            "<name>Kunal</name>",
            "<password_enabled>true</password_enabled>",
            "<token_count>42</token_count>",
            "<hash_algorithm>sha256</hash_algorithm>",
            "<status>ok</status>",
            "pypi package name",
            "pypi-package",
            "rzp_live_short",
            "SG.short.short",
            "dop_v1_short",
            "session_count=3",
            "hash_algorithm=sha256",
            "monkey=bandar",
            '{"monkey": "bandar"}',
            "order 123456 done",
            "otp attempts 3",
        ]
        for text in prose:
            self.assertEqual(self.note(text), text, text)

    def test_stored_details_and_export_clean(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin", action="auth.login",
                result="failure",
                target="note " + PYPI,
                details={
                    "note": '{"password": "%s"} <token>%s'
                            "</token> otp is %s %s"
                            % (SENTINEL, SENTINEL, OTP_DIGITS,
                               RAZORPAY),
                    "author": "kunal",
                    "status": "ok",
                })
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
            self.assertNotIn(OTP_DIGITS, blob)
        self.assertIn("kunal", exported)
        parsed = json.loads(stored[1])
        self.assertEqual(parsed["author"], "kunal")
        self.assertEqual(parsed["status"], "ok")


class M2SdkIdnaTest(unittest.TestCase):
    def test_deviation_hosts_refused_typed(self):
        for host in DEVIATION_HOSTS:
            with self.assertRaises(ValidationError, msg=host):
                GharBaseClient("https://" + host)

    def test_legit_idn_and_punycode_hosts_work(self):
        for host, ascii_host in LEGIT_HOSTS.items():
            client = GharBaseClient("https://" + host)
            self.assertEqual(client.base_url,
                             "https://" + ascii_host, host)
        # Trailing-dot FQDN keeps working, IDN included.
        self.assertEqual(
            GharBaseClient("https://münchen.de.").base_url,
            "https://xn--mnchen-3ya.de.")


class M2SmtpIdnaTest(unittest.TestCase):
    def test_deviation_hosts_refused_typed(self):
        for host in DEVIATION_HOSTS:
            with self.assertRaises(EmailConfigError, msg=host):
                _validate_smtp_host(host)
            with self.assertRaises(EmailConfigError, msg=host):
                SmtpConfig(host=host).validate()

    def test_legit_idn_and_punycode_hosts_work(self):
        for host, ascii_host in LEGIT_HOSTS.items():
            self.assertEqual(_validate_smtp_host(host),
                             ascii_host, host)
        cfg = SmtpConfig(host="münchen.de")
        cfg.validate()
        self.assertEqual(cfg.host, "xn--mnchen-3ya.de")
        # Single-label intranet + trailing dot keep working.
        self.assertEqual(_validate_smtp_host("localhost"),
                         "localhost")
        self.assertEqual(
            _validate_smtp_host("mail.example.com."),
            "mail.example.com")


if __name__ == "__main__":
    unittest.main()
