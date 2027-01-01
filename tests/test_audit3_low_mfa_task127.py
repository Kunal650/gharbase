"""Task 127: Audit3 MFA/OTP Lows L1-L9 (L10 is backup.py, out of scope).

Run: python3 -m unittest tests.test_audit3_low_mfa_task127 -v
"""

from __future__ import annotations

import os
import pickle
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase.auth import (AuthConfig, AuthService, InvalidCredentials,
                           InvalidMfaCode, MfaNotEnabled)
from gharbase.email_otp import (EmailConfigError, EmailError,
                               EmailOtpService, OtpRateLimited,
                               OutboxTransport, SmtpConfig)
from gharbase.totp import decode_secret_b32, totp_at

PW = "subah-ki-chai-127-line"
EMAIL = "member@example.com"
KEY = "test-" + "key-127-" + "x" * 24  # >=32 (Audit5 L7)


class FakeClock:
    def __init__(self, start=1_700_000_100.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def code_for(secret_b32, clock, offset=0):
    return totp_at(decode_secret_b32(secret_b32), clock.t + offset)


class AuthBase(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        cfg = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True,
                         now_fn=self.clock)
        self.auth = AuthService(":memory:", cfg)
        self.addCleanup(self.auth.close)
        self.user = self.auth.create_user(EMAIL, PW)

    def enrol(self):
        start = self.auth.begin_mfa_enrolment(self.user["id"], PW)
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], code_for(start["secret"], self.clock),
            password=PW)
        return start["secret"], confirmed["recovery_codes"]


class TestL1PendingTtl(AuthBase):
    def test_confirm_after_ttl_refused_and_pending_gone(self):
        start = self.auth.begin_mfa_enrolment(self.user["id"], PW)
        self.assertIn("expires_at", start)
        self.assertTrue(self.auth.mfa_status(self.user["id"])["pending"])
        self.clock.advance(901)  # past 900 s pending TTL
        status = self.auth.mfa_status(self.user["id"])
        self.assertFalse(status["pending"])
        self.assertIsNone(status["pending_expires_at"])
        with self.assertRaises(MfaNotEnabled):
            self.auth.confirm_mfa_enrolment(
                self.user["id"], code_for(start["secret"], self.clock),
                password=PW)  # Audit6 L4

    def test_confirm_with_wrong_password_refused_pending_kept(self):
        start = self.auth.begin_mfa_enrolment(self.user["id"], PW)
        with self.assertRaises(InvalidCredentials):
            self.auth.confirm_mfa_enrolment(
                self.user["id"], code_for(start["secret"], self.clock),
                password=PW + "-galat")
        self.assertTrue(self.auth.mfa_status(self.user["id"])["pending"])
        confirmed = self.auth.confirm_mfa_enrolment(
            self.user["id"], code_for(start["secret"], self.clock),
            password=PW)
        self.assertTrue(confirmed["enabled"])


class TestL3ChallengeIpBind(AuthBase):
    def test_other_ip_refused_code_not_consumed_same_ip_works(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        challenge = self.auth.authenticate(
            EMAIL, PW, ip="1.2.3.4")["challenge_token"]
        code = code_for(secret, self.clock)
        with self.assertRaises(InvalidMfaCode):
            self.auth.complete_mfa_login(challenge, code, ip="9.9.9.9")
        result = self.auth.complete_mfa_login(challenge, code,
                                              ip="1.2.3.4")
        self.assertIn("session_token", result)

    def test_opt_out_and_unknown_ip_skip_bind(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        challenge = self.auth.authenticate(
            EMAIL, PW, ip="1.2.3.4")["challenge_token"]
        result = self.auth.complete_mfa_login(
            challenge, code_for(secret, self.clock), ip="9.9.9.9",
            require_same_ip=False)
        self.assertIn("session_token", result)
        self.clock.advance(30)
        challenge = self.auth.authenticate(
            EMAIL, PW, ip="1.2.3.4")["challenge_token"]
        result = self.auth.complete_mfa_login(
            challenge, code_for(secret, self.clock))  # ip unknown
        self.assertIn("session_token", result)


class TestL4AttemptCaps(AuthBase):
    def test_disable_regenerate_lockout_then_window_resets(self):
        secret, codes = self.enrol()
        self.clock.advance(30)
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                self.auth.disable_mfa(self.user["id"], PW, "000000")
        # Correct TOTP refused during lockout. Audit21 auth M2
        # (Task 515) overturned the old "even a recovery code"
        # refusal: recovery is the designed escape path and now
        # succeeds during the TOTP lockout, resetting it.
        with self.assertRaises(InvalidMfaCode):
            self.auth.regenerate_recovery_codes(
                self.user["id"], PW, code_for(secret, self.clock))
        new_codes = self.auth.regenerate_recovery_codes(
            self.user["id"], PW, codes[0])
        self.assertEqual(len(new_codes), 10)
        # Window reset still holds for TOTP: re-lock, wait out
        # the 900 s lockout, correct TOTP works again.
        self.clock.advance(30)
        for _ in range(5):
            with self.assertRaises(InvalidMfaCode):
                self.auth.disable_mfa(self.user["id"], PW, "000000")
        with self.assertRaises(InvalidMfaCode):
            self.auth.disable_mfa(
                self.user["id"], PW, code_for(secret, self.clock))
        self.clock.advance(901)
        self.auth.disable_mfa(
            self.user["id"], PW, code_for(secret, self.clock))
        self.assertFalse(
            self.auth.mfa_status(self.user["id"])["enabled"])

    def test_success_resets_counter(self):
        secret, _ = self.enrol()
        self.clock.advance(30)
        for _ in range(4):
            with self.assertRaises(InvalidMfaCode):
                self.auth.disable_mfa(self.user["id"], PW, "000000")
        self.auth.regenerate_recovery_codes(
            self.user["id"], PW, code_for(secret, self.clock))
        self.clock.advance(30)
        for _ in range(4):  # fresh budget, not 4+4
            with self.assertRaises(InvalidMfaCode):
                self.auth.disable_mfa(self.user["id"], PW, "000000")
        self.auth.disable_mfa(self.user["id"], PW,
                              code_for(secret, self.clock))
        self.assertFalse(self.auth.mfa_status(self.user["id"])["enabled"])


class TestL2SdkFailedLoginClears(unittest.TestCase):
    def test_python_sdk_failed_switch_clears_state(self):
        from gharbase_sdk import GharBaseClient
        from gharbase_sdk.errors import AuthError
        gb = GharBaseClient("http://127.0.0.1:9")
        gb._cookies["gb_session"] = "old-token"
        gb._csrf_token = "old-csrf"
        gb.user = {"id": "old"}

        def boom(*a, **k):
            raise AuthError("galat password")

        gb._request_json = boom
        with self.assertRaises(AuthError):
            gb.login("other@example.com", "galat-password")
        self.assertEqual(gb._cookies, {})
        self.assertIsNone(gb._csrf_token)
        self.assertIsNone(gb.user)
        with self.assertRaises(AuthError):
            gb.me()  # unauthenticated, never the old user

    def test_js_sdk_failed_switch_clears_state(self):
        script = """
import GharBaseClient from "./sdk/js/src/index.js";
const ok = (data) => new Response(JSON.stringify({ok:true,data}),
  {status:200, headers:{"content-type":"application/json"}});
const err = () => new Response(JSON.stringify({ok:false,
  error:{code:"unauthenticated", message_hi:"x"}}),
  {status:401, headers:{"content-type":"application/json"}});
let mode = "ok";
const client = new GharBaseClient({baseUrl:"http://127.0.0.1:8765",
  fetch: async (url) => mode === "ok"
    ? ok({user:{id:"u1"}, session_token:"tok-1", csrf_token:"c1"})
    : err()});
await client.login("a@example.com", "password-" + "1234");
if (!client.token || !client.user) throw new Error("setup failed");
mode = "err";
let threw = false;
try { await client.login("b@example.com", "galat-password"); }
catch { threw = true; }
if (!threw) throw new Error("failed login did not throw");
if (client.token !== null || client.user !== null)
  throw new Error("stale auth survived failed switch");
let meThrew = false;
try { await client.me(); } catch { meThrew = true; }
if (!meThrew) throw new Error("me() still authenticated");
console.log("js-sdk-l2-ok");
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-sdk-l2-ok", proc.stdout)


class EmailBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.audit = []
        self.transport = OutboxTransport(self.root / "outbox")

    def service(self, **kw):
        svc = EmailOtpService(self.root / "email.db", self.transport,
                              secret=KEY,
                              audit_fn=self.audit.append, **kw)
        self.addCleanup(svc.close)
        return svc


class TestL5Outbox(EmailBase):
    def test_loose_preexisting_file_tightened(self):
        outbox = self.root / "o2"
        outbox.mkdir()
        old = outbox / "old.eml"
        old.write_text("live code era")
        os.chmod(old, 0o644)
        os.chmod(outbox, 0o755)
        OutboxTransport(outbox)
        self.assertEqual(stat.S_IMODE(old.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(outbox.stat().st_mode), 0o700)

    def test_symlinked_outbox_refused(self):
        target = self.root / "target"
        target.mkdir()
        link = self.root / "link-outbox"
        link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(EmailConfigError):
            OutboxTransport(link)


class TestL6SmtpPassword(unittest.TestCase):
    def test_asdict_vars_pickle_never_carry_password(self):
        cfg = SmtpConfig(host="mail.example.com",
                         sender="noreply@example.com",
                         username="u@example.com",
                         password="fake-" + "value-for-test")
        cfg.validate()
        self.assertEqual(cfg.password, "fake-value-for-test")
        self.assertNotIn("fake-value-for-test", str(asdict(cfg)))
        self.assertNotIn("password", asdict(cfg))
        with self.assertRaises(TypeError):
            vars(cfg)
        clone = pickle.loads(pickle.dumps(cfg))
        self.assertEqual(clone.password, "")


class TestL7Sender(EmailBase):
    def test_multi_address_sender_refused_at_construction(self):
        with self.assertRaises(EmailConfigError):
            self.service(
                sender="Bank Support <bank@example.com>, "
                       "attacker@example.com")
        with self.assertRaises(EmailConfigError):
            SmtpConfig(host="mail.example.com",
                       sender="bank@example.com, attacker@example.com"
                       ).validate()

    def test_bare_sender_accepted(self):
        svc = self.service(sender="noreply@example.com")
        self.assertEqual(svc.sender, "noreply@example.com")


class FailingTransport:
    name = "smtp"

    def send(self, msg):
        raise EmailError("Email nahi bheja gaya (SMTPException).")


class TestL8AuditFailure(EmailBase):
    def test_failed_otp_and_email_each_one_failure_event(self):
        svc = EmailOtpService(self.root / "email.db", FailingTransport(),
                              secret=KEY,
                              audit_fn=self.audit.append)
        self.addCleanup(svc.close)
        with self.assertRaises(EmailError):
            svc.issue_otp("login", "user@example.com", ip="10.0.0.1")
        failures = [e for e in self.audit if e["result"] == "failure"]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["event"], "otp.issued")
        self.assertEqual(failures[0]["purpose"], "login")
        self.assertNotIn("user@example.com", str(failures))
        with self.assertRaises(EmailError):
            svc.send_email("user@example.com", "hi", "body")
        failures = [e for e in self.audit if e["result"] == "failure"]
        self.assertEqual(len(failures), 2)
        self.assertEqual(failures[1]["event"], "email.sent")


class TestL9OtpBuckets(EmailBase):
    def test_plus_tags_share_bucket(self):
        svc = self.service()
        for tag in range(3):
            svc.issue_otp("login", f"victim+{tag}@example.com",
                          ip=f"10.0.0.{tag}")
        with self.assertRaises(OtpRateLimited):
            svc.issue_otp("login", "victim+99@example.com",
                          ip="10.0.0.99")

    def test_missing_ip_shares_one_bucket(self):
        svc = self.service()
        for i in range(3):
            svc.issue_otp("login", f"user{i}@example.com")  # no ip
        with self.assertRaises(OtpRateLimited):
            svc.issue_otp("login", "another@example.com")  # still no ip

    def test_loose_address_shapes_refused(self):
        svc = self.service()
        for bad in ("../../etc/passwd@example.com", "a/b@example.com",
                    "उपयोगकर्ता@example.com", ".a@example.com",
                    "a..b@example.com", "a@" + "-example.com"):
            with self.assertRaises(EmailError, msg=bad):
                svc.issue_otp("login", bad, ip="10.0.0.1")


class TestL10DocsWarning(unittest.TestCase):
    """L10 retention lives in backup.py (out of scope here); the
    Hindi docs must at least warn about pre-restore copies."""

    def test_docs_warn_about_pre_restore_trash(self):
        for name in ("18-mfa.md", "19-email-otp.md"):
            text = (ROOT / "docs" / "hi" / name).read_text(
                encoding="utf-8")
            self.assertIn("pre-restore", text, name)


if __name__ == "__main__":
    unittest.main()
