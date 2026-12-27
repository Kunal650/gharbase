"""Task 93: email/OTP abstraction — outbox default, SMTP env-gated,
hashed expiring rate-limited OTPs, Hindi templates. No network."""

import os
import re
import sqlite3
import stat
import tempfile
from email import policy
from email.parser import BytesParser
import unittest
from pathlib import Path

from gharbase.email_otp import (
    EmailConfigError, EmailError, EmailOtpService, OtpRateLimited,
    OutboxTransport, SmtpConfig, SmtpTransport, render_template,
    transport_from_env)

SECRET = "-".join(["test", "server", "value", "not", "real", "x" * 16])  # >=32 (Audit5 L7)
USER = "user@example.com"


class FakeClock:
    def __init__(self):
        self.now = 1_700_000_000.0

    def __call__(self):
        return self.now


class EmailOtpBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.clock = FakeClock()
        self.audit_events = []
        self.transport = OutboxTransport(self.root / "outbox")
        self.svc = EmailOtpService(
            self.root / "email.db", self.transport, secret=SECRET,
            audit_fn=self.audit_events.append, clock=self.clock)
        self.addCleanup(self.svc.close)

    def outbox_bodies(self):
        bodies = []
        for path in sorted((self.root / "outbox").glob("*.eml")):
            msg = BytesParser(policy=policy.default).parsebytes(
                path.read_bytes())
            bodies.append(str(msg["Subject"]) + "\n"
                          + msg.get_content())
        return bodies

    def issued_code(self):
        match = re.search(r"कोड है: (\d{6})", self.outbox_bodies()[-1])
        self.assertIsNotNone(match)
        return match.group(1)


class TestOutboxDefault(EmailOtpBase):
    def test_default_transport_is_outbox_and_writes_eml_0600(self):
        transport = transport_from_env({}, self.root / "o2")
        self.assertIsInstance(transport, OutboxTransport)
        mid = self.svc.send_template(USER, "test")
        self.assertTrue(mid)
        files = list((self.root / "outbox").glob("*.eml"))
        self.assertEqual(len(files), 1)
        self.assertEqual(stat.S_IMODE(files[0].stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE((self.root / "outbox").stat().st_mode), 0o700)
        body = self.outbox_bodies()[0]
        self.assertIn("टेस्ट संदेश", body)
        self.assertEqual(self.svc.status()["transport"], "outbox")
        self.assertEqual(self.svc.status()["outbox_pending"], 1)

    def test_header_injection_and_bad_address_refused(self):
        with self.assertRaises(EmailError):
            self.svc.send_email(USER, "hi\r\nBcc: x@example.com", "body")
        with self.assertRaises(EmailError):
            self.svc.send_email("not-an-email", "hi", "body")
        with self.assertRaises(EmailError):
            self.svc.send_email("a@example.com\nBcc: b@example.com",
                                "hi", "body")
        self.assertEqual(self.transport.pending_count(), 0)


class TestOtpLifecycle(EmailOtpBase):
    def test_issue_verify_once_code_never_stored_plain(self):
        self.svc.issue_otp("login", USER, ip="127.0.0.1")
        code = self.issued_code()
        conn = sqlite3.connect(self.root / "email.db")
        rows = conn.execute("SELECT code_hash FROM otp_codes").fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        self.assertNotIn(code, rows[0][0])
        self.assertEqual(len(rows[0][0]), 64)
        self.assertFalse(self.svc.verify_otp("login", USER, "000000")
                         if code != "000000" else
                         self.svc.verify_otp("login", USER, "111111"))
        self.assertTrue(self.svc.verify_otp("login", USER, code))
        self.assertFalse(self.svc.verify_otp("login", USER, code))  # reuse
        for event in self.audit_events:
            self.assertNotIn(code, str(event))
            self.assertNotIn(USER, str(event))

    def test_expiry_attempts_supersede_and_purpose_isolation(self):
        self.svc.issue_otp("login", USER)
        first = self.issued_code()
        self.clock.now += 601
        self.assertFalse(self.svc.verify_otp("login", USER, first))

        self.svc.issue_otp("login", USER)
        second = self.issued_code()
        self.svc.issue_otp("login", USER)
        third = self.issued_code()
        if second != third:
            self.assertFalse(self.svc.verify_otp("login", USER, second))
        self.assertFalse(self.svc.verify_otp("password_reset", USER, third))
        for _ in range(5):
            wrong = "999999" if third != "999999" else "888888"
            self.assertFalse(self.svc.verify_otp("login", USER, wrong))
        self.assertFalse(self.svc.verify_otp("login", USER, third))  # dead

    def test_issue_rate_limit_per_email_and_ip(self):
        for _ in range(3):
            self.svc.issue_otp("login", USER, ip="10.0.0.9")
        with self.assertRaises(OtpRateLimited) as ctx:
            self.svc.issue_otp("login", USER, ip="10.0.0.9")
        self.assertGreater(ctx.exception.retry_after_seconds, 0)
        # Different purpose has its own email bucket, but IP bucket bites.
        with self.assertRaises(OtpRateLimited):
            self.svc.issue_otp("signup", "other@example.com", ip="10.0.0.9")
        self.clock.now += 3601
        self.svc.issue_otp("login", USER, ip="10.0.0.9")  # window passed

    def test_unknown_purpose_and_prune(self):
        with self.assertRaises(EmailError):
            self.svc.issue_otp("marketing", USER)
        self.svc.issue_otp("login", USER)
        code = self.issued_code()
        self.assertTrue(self.svc.verify_otp("login", USER, code))
        result = self.svc.prune()
        self.assertEqual(result["otp_codes"], 1)
        old = self.root / "outbox" / "old.eml"
        old.write_text("x")
        os.utime(old, (self.clock.now - 8 * 86400,) * 2)
        self.assertGreaterEqual(self.svc.prune()["outbox_files"], 1)


class FakeSmtp:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.context = host, port, context
        self.calls = []
        FakeSmtp.instances.append(self)

    def starttls(self, context=None):
        self.calls.append(("starttls", context))

    def login(self, user, password):
        self.calls.append(("login", user))

    def send_message(self, msg):
        self.calls.append(("send", msg["To"], msg["Subject"]))

    def quit(self):
        self.calls.append("quit")


class TestSmtpGating(unittest.TestCase):
    def test_smtp_requires_host_and_known_transport(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EmailConfigError):
                transport_from_env({"GHARBASE_EMAIL_TRANSPORT": "smtp"}, tmp)
            with self.assertRaises(EmailConfigError):
                transport_from_env({"GHARBASE_EMAIL_TRANSPORT": "sendgrid"},
                                   tmp)
            with self.assertRaises(EmailConfigError):
                transport_from_env(
                    {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                     "GHARBASE_SMTP_HOST": "mail.example.com",
                     "GHARBASE_SMTP_USERNAME": "u@example.com"}, tmp)

    def test_smtp_send_via_fake_factory_password_redacted(self):
        FakeSmtp.instances.clear()
        config = SmtpConfig(host="mail.example.com", port=587,
                            sender="noreply@example.com",
                            username="u@example.com",
                            password="-".join(["fake", "value", "for", "test"]))
        self.assertNotIn("fake-value-for-test", repr(config))
        with tempfile.TemporaryDirectory() as tmp:
            svc = EmailOtpService(Path(tmp) / "email.db",
                                  SmtpTransport(config,
                                                smtp_factory=FakeSmtp),
                                  secret=SECRET)
            svc.issue_otp("password_reset", USER)
            svc.close()
        client = FakeSmtp.instances[0]
        self.assertTrue(any(c[0] == "starttls" and c[1] is not None
                            for c in client.calls))
        self.assertIn(("login", "u@example.com"), client.calls)
        sent = [c for c in client.calls if c[0] == "send"][0]
        self.assertEqual(sent[1], USER)
        self.assertIn("पासवर्ड", sent[2])


class TestTemplatesAndAppWiring(unittest.TestCase):
    def test_hindi_templates(self):
        subject, body = render_template("otp", code="123456", minutes=10)
        self.assertIn("OTP", subject)
        self.assertIn("123456", body)
        self.assertIn("किसी को मत बताइए", body)
        with self.assertRaises(EmailError):
            render_template("nope")

    def test_app_defaults_outbox_and_backup_excludes(self):
        from gharbase.app import BACKUP_EXCLUDES, GharBaseApp
        self.assertIn("outbox", BACKUP_EXCLUDES)
        self.assertIn("email.db", BACKUP_EXCLUDES)
        with tempfile.TemporaryDirectory() as tmp:
            app = GharBaseApp(Path(tmp) / "data", port=0, email_env={})
            try:
                self.assertEqual(app.email_otp.status()["transport"],
                                 "outbox")
                app.email_otp.issue_otp("login", USER)
                self.assertEqual(app.email_otp.status()["live_otps"], 1)
                self.assertEqual(app.email_otp.status()["outbox_pending"], 1)
            finally:
                app.close()

    def test_app_smtp_misconfig_fails_closed(self):
        from gharbase.app import GharBaseApp
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(EmailConfigError):
                GharBaseApp(Path(tmp) / "data", port=0,
                            email_env={"GHARBASE_EMAIL_TRANSPORT": "smtp"})


if __name__ == "__main__":
    unittest.main()
