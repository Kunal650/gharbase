"""Audit3 M1+M4 regression tests (Task 124).

M1: SMTP TLS authenticated (verifying context to STARTTLS and SSL),
    TLS env flags strict/fail-closed, credentials never plaintext.
M4: OTP issue must not hold the service lock across the network send;
    failed send preserves previous code (Audit6 L8: budget is spent).
Fake transport only — no network.
"""
import ssl
import tempfile
import threading
import time
import unittest
from pathlib import Path

from gharbase.email_otp import (
    EmailConfigError, EmailError, EmailOtpService, SmtpConfig,
    SmtpTransport, transport_from_env)

USER = "user@example.com"
SECRET = "-".join(["task124", "test", "value", "x" * 16])  # >=32 (Audit5 L7)


class RecordingSmtp:
    instances = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host, self.port, self.context = host, port, context
        self.starttls_context = "not-called"
        RecordingSmtp.instances.append(self)

    def starttls(self, context=None):
        self.starttls_context = context

    def login(self, user, password):
        pass

    def send_message(self, msg):
        pass

    def quit(self):
        pass


def assert_verifying(case, ctx):
    case.assertIsInstance(ctx, ssl.SSLContext)
    case.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
    case.assertTrue(ctx.check_hostname)


class TestSmtpTlsAuthenticated(unittest.TestCase):
    def setUp(self):
        RecordingSmtp.instances.clear()

    def test_starttls_gets_verifying_context(self):
        cfg = SmtpConfig(host="mail.example.com", sender="noreply@example.com")
        SmtpTransport(cfg, smtp_factory=RecordingSmtp).send(_msg())
        assert_verifying(self, RecordingSmtp.instances[0].starttls_context)

    def test_ssl_gets_verifying_context(self):
        cfg = SmtpConfig(host="mail.example.com", port=465,
                         sender="noreply@example.com",
                         use_starttls=False, use_ssl=True)
        SmtpTransport(cfg, smtp_factory=RecordingSmtp).send(_msg())
        assert_verifying(self, RecordingSmtp.instances[0].context)

    def test_unknown_tls_flag_fails_closed(self):
        for env in (
                {"GHARBASE_SMTP_STARTTLS": "required"},
                {"GHARBASE_SMTP_SSL": "maybe"},
                {"GHARBASE_SMTP_STARTTLS": "sometimes",
                 "GHARBASE_SMTP_SSL": "0"}):
            full = {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                    "GHARBASE_SMTP_HOST": "mail.example.com", **env}
            with tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(EmailConfigError):
                    transport_from_env(full, tmp)

    def test_explicit_false_flags_still_parse(self):
        env = {"GHARBASE_EMAIL_TRANSPORT": "smtp",
               "GHARBASE_SMTP_HOST": "mail.example.com",
               "GHARBASE_SMTP_STARTTLS": "off",
               "GHARBASE_SMTP_SSL": "false"}
        with tempfile.TemporaryDirectory() as tmp:
            transport = transport_from_env(env, tmp)
        self.assertFalse(transport.config.use_starttls)
        self.assertFalse(transport.config.use_ssl)

    def test_credentials_refused_without_tls(self):
        cfg = SmtpConfig(host="mail.example.com",
                         sender="noreply@example.com",
                         username="u@example.com", password="-".join(["fake", "value"]),
                         use_starttls=False, use_ssl=False)
        with self.assertRaises(EmailConfigError):
            SmtpTransport(cfg, smtp_factory=RecordingSmtp)


def _msg():
    from gharbase.email_otp import _build_message
    return _build_message(sender="noreply@example.com", to=USER,
                          subject="test", body="test")


class SlowTransport:
    name = "smtp"

    def __init__(self, delay=1.2, fail=False):
        self.delay, self.fail = delay, fail
        self.sent = []
        # Task 163: event proof instead of sleep-guessing that the
        # send is in flight. When ``block`` is set by the test, send
        # parks until ``release``; ``started``/``done`` bracket it.
        self.started = threading.Event()
        self.done = threading.Event()
        self.release = threading.Event()
        self.block = False

    def send(self, msg):
        self.started.set()
        try:
            if self.block:
                self.release.wait(timeout=30)
            elif self.delay:
                time.sleep(self.delay)
            if self.fail:
                raise EmailError("fake send failure")
            self.sent.append(msg)
            return "slow-id"
        finally:
            self.done.set()


class FastTransport:
    name = "outbox"

    def __init__(self):
        self.bodies = []

    def send(self, msg):
        self.bodies.append(msg.get_content())
        return "fast-id"


def code_from(body):
    import re
    return re.search(r"\b(\d{6})\b", body).group(1)


class TestOtpLockAcrossSend(unittest.TestCase):
    def test_verify_not_blocked_by_slow_send(self):
        with tempfile.TemporaryDirectory() as tmp:
            fast = FastTransport()
            svc = EmailOtpService(Path(tmp) / "email.db", fast,
                                  secret=SECRET)
            svc.issue_otp("login", USER)
            code = code_from(fast.bodies[-1])
            slow = SlowTransport(delay=0)
            slow.block = True  # send parks until released below
            svc.transport = slow
            errors = []
            t = threading.Thread(
                target=lambda: _issue(svc, errors), daemon=True)
            t.start()
            # Deterministic: send is provably in flight (parked),
            # no sleep-guessing, no elapsed threshold. If issue
            # held the lock across the send, verify would block
            # until the 30s park expires instead of returning here.
            self.assertTrue(slow.started.wait(timeout=30))
            ok = svc.verify_otp("login", USER, code)
            self.assertTrue(ok)          # previous code still live
            self.assertFalse(slow.done.is_set())  # send still parked
            slow.release.set()
            t.join(timeout=30)
            self.assertFalse(t.is_alive())
            svc.close()
            self.assertEqual(errors, [])

    def test_failed_send_preserves_code_but_spends_budget(self):
        # Audit6 L8: budget is NOT refunded (mail-relay guard);
        # the previous code still survives a failed send.
        with tempfile.TemporaryDirectory() as tmp:
            fast = FastTransport()
            svc = EmailOtpService(Path(tmp) / "email.db", fast,
                                  secret=SECRET, issue_limit=2)
            svc.issue_otp("login", USER)
            code = code_from(fast.bodies[-1])
            svc.transport = SlowTransport(delay=0, fail=True)
            with self.assertRaises(EmailError):
                svc.issue_otp("login", USER)
            # Previous code untouched; budget spent (limit 2: the
            # success + the failed attempt), so no third issue.
            self.assertTrue(svc.verify_otp("login", USER, code))
            svc.transport = fast
            from gharbase.email_otp import OtpRateLimited
            with self.assertRaises(OtpRateLimited):
                svc.issue_otp("login", USER)
            svc.close()


def _issue(svc, errors):
    try:
        svc.issue_otp("login", "other@example.com")
    except Exception as exc:  # pragma: no cover
        errors.append(exc)


if __name__ == "__main__":
    unittest.main()
