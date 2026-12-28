"""Fuzz round 9 (Wave 46, Task 368): TOTP URI/HOTP, SMTP config,
session policy, scope parsing, audit query, CSV render.

Each test pins a finding class the seeded harness found on
canonical v41 (seed 368 x200/target: 1,200 runs, 740 crashes).
"""
import tempfile
import unittest
from pathlib import Path

from gharbase.api_keys import ValidationError, has_scope, normalize_scopes
from gharbase.audit_log import AuditLog
from gharbase.csv_export import export_columns, render_csv
from gharbase.email_otp import (EmailConfigError, SmtpConfig,
                                transport_from_env)
from gharbase.rate_limit import SessionPolicy
from gharbase.totp import (counter_at, decode_secret_b32, hotp,
                           match_totp_counter, otpauth_uri)

SECRET = b"12345678901234567890"


class TotpUriHotpTest(unittest.TestCase):
    def test_legit_shapes(self):
        self.assertEqual(len(hotp(SECRET, 1)), 6)
        self.assertEqual(len(hotp(SECRET, 1, digits=8,
                                  digest="sha256")), 8)
        self.assertEqual(counter_at(1000.0), 33)
        uri = otpauth_uri("JBSWY3DPEHPK3PXP", "a@example.com")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        uri.encode("ascii")

    def test_absurd_hotp_refused(self):
        for kwargs in ({"digits": 0}, {"digits": -1},
                       {"digits": 100000}, {"digits": True},
                       {"digest": "nope"}, {"digest": 123}):
            with self.assertRaises(ValueError):
                hotp(SECRET, 1, **kwargs)
        for counter in (-1, 1.5, True, 2 ** 64, "1", None):
            with self.assertRaises(ValueError):
                hotp(SECRET, counter)
        for secret in ("secretsecret", None, 123, b"", b"short"):
            with self.assertRaises(ValueError):
                hotp(secret, 1)

    def test_absurd_counter_and_window(self):
        for at_time, period in ((100, 0), (100, -30),
                                (float("nan"), 30), (float("inf"), 30),
                                ("100", 30), (True, 30), (-5, 30)):
            with self.assertRaises(ValueError):
                counter_at(at_time, period=period)
        # Absurd window answers None, never hangs/raises.
        self.assertIsNone(match_totp_counter(
            SECRET, "123456", 1000.0, window=10 ** 9))
        self.assertIsNone(match_totp_counter(
            SECRET, "123456", float("nan")))

    def test_absurd_otpauth_and_decode_refused(self):
        for account, issuer in ((None, "GharBase"), ("", "GharBase"),
                                ("a\ud800b", "GharBase"),
                                ("a@example.com", 123),
                                ("a@example.com", "")):
            with self.assertRaises(ValueError):
                otpauth_uri("JBSWY3DPEHPK3PXP", account, issuer=issuer)
        with self.assertRaises(ValueError):
            otpauth_uri("!!!bad!!!", "a@example.com")
        with self.assertRaises(ValueError):
            decode_secret_b32("A" * 100000)


class SmtpConfigTest(unittest.TestCase):
    def test_legit_config(self):
        cfg = SmtpConfig(host="smtp.example.com", port=587,
                         timeout_seconds=15.0)
        cfg.validate()
        with tempfile.TemporaryDirectory() as tmp:
            transport = transport_from_env({}, Path(tmp) / "outbox")
            self.assertEqual(transport.name, "outbox")

    def test_absurd_config_refused(self):
        for kwargs in ({"port": "587"}, {"port": 587.5},
                       {"port": True}, {"port": None},
                       {"timeout_seconds": float("nan")},
                       {"timeout_seconds": -1},
                       {"timeout_seconds": float("inf")},
                       {"timeout_seconds": "15"},
                       {"username": 123, "password": "x"},
                       {"use_ssl": "yes", "use_starttls": False},
                       {"host": None}, {"host": "h\r\nX: y"}):
            cfg = SmtpConfig(**{"host": "smtp.example.com", **kwargs})
            with self.assertRaises(EmailConfigError):
                cfg.validate()

    def test_absurd_env_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for env in (None, {"GHARBASE_EMAIL_TRANSPORT": 123},
                        {"GHARBASE_EMAIL_TRANSPORT": "smtp",
                         "GHARBASE_SMTP_HOST": 123}):
                with self.assertRaises(EmailConfigError):
                    transport_from_env(env, Path(tmp) / "outbox")
            with self.assertRaises(EmailConfigError):
                transport_from_env({}, 123)


class SessionPolicyTest(unittest.TestCase):
    def test_legit_policy(self):
        policy = SessionPolicy(idle_seconds=100, absolute_seconds=1000,
                               touch_throttle_seconds=10)
        self.assertTrue(policy.evaluate(
            created_at=0, last_seen_at=0, now=10).valid)

    def test_absurd_policy_refused(self):
        for kwargs in ({"idle_seconds": float("inf")},
                       {"idle_seconds": "100"},
                       {"idle_seconds": True},
                       {"idle_seconds": 10 ** 30},
                       {"absolute_seconds": float("nan")}):
            base = {"idle_seconds": 100, "absolute_seconds": 1000,
                    "touch_throttle_seconds": 10}
            with self.assertRaises(ValueError):
                SessionPolicy(**{**base, **kwargs})

    def test_absurd_times_fail_closed(self):
        policy = SessionPolicy(idle_seconds=100, absolute_seconds=1000,
                               touch_throttle_seconds=10)
        for created, seen, now in (
                (0, 0, float("nan")), (float("nan"), 0, 10),
                ("0", 0, 10), (10000, 10000, 10),
                (10 ** 30, 10 ** 30, 10 ** 30)):
            self.assertFalse(policy.evaluate(
                created_at=created, last_seen_at=seen, now=now).valid)


class ScopeParseTest(unittest.TestCase):
    def test_legit_scopes(self):
        self.assertEqual(normalize_scopes(["read:notes"]),
                         ("read:notes",))
        self.assertTrue(has_scope(["read:notes"], "read", "notes"))

    def test_absurd_scopes_refused(self):
        for scopes in (["read:" + "a" * 100000], {"read:notes": 1},
                       123, ["read:notes:extra"]):
            with self.assertRaises(ValidationError):
                normalize_scopes(scopes)
        with self.assertRaises(ValidationError):
            has_scope(["read:*"], "read", "a" * 100000)


class AuditQueryTest(unittest.TestCase):
    def setUp(self):
        self.log = AuditLog(":memory:")
        self.log.append(actor="admin", action="login",
                        result="success", target="x")

    def tearDown(self):
        self.log.close()

    def test_legit_query_and_append(self):
        result = self.log.query(caller_role="admin", actor="admin")
        self.assertEqual(result["total"], 1)
        # Surrogate actor/details flatten instead of crashing encode.
        event = self.log.append(actor="a\ud800", action="fuzz.probe",
                                result="success",
                                details={"k": "\ud800"})
        self.assertNotIn("\ud800", event["actor"])

    def test_absurd_query_refused(self):
        for kwargs in ({"actor": 123}, {"target_contains": 123},
                       {"target_contains": "\ud800"},
                       {"actor": "a" * 5000},
                       {"since": float("nan")},
                       {"since": float("inf")},
                       {"since": 10 ** 400},
                       {"since": "not-a-date"},
                       {"offset": 10 ** 30}):
            with self.assertRaises(ValueError):
                self.log.query(caller_role="admin", **kwargs)

    def test_absurd_append_refused(self):
        for kwargs in ({"actor": 123}, {"actor": ""},
                       {"details": "x"}, {"details": [1]},
                       {"result": ["success"]}, {"ip": 123}):
            base = {"actor": "admin", "action": "fuzz.probe",
                    "result": "success"}
            with self.assertRaises(ValueError):
                self.log.append(**{**base, **kwargs})


class CsvRenderTest(unittest.TestCase):
    def test_legit_render(self):
        out = render_csv(["title", "qty"],
                         [{"title": "kitab", "qty": 2}])
        self.assertEqual(out["exported_rows"], 1)
        # Surrogate cell exports as replacement, never a 500.
        out = render_csv(["title"], [{"title": "\ud800"}])
        out["body"].decode("utf-8")
        self.assertEqual(
            export_columns([{"name": "title"}], is_admin=False),
            ["id", "title", "created_at", "updated_at"])

    def test_absurd_render_refused(self):
        for columns, rows, kwargs in (
                ("title", [{"title": "x"}], {}),
                (None, [], {}), ([123], [{}], {}),
                (["a\ud800"], [], {}),
                (["a"], None, {}), (["a"], {"a": 1}, {}),
                (["a"], ["x"], {}),
                (["a"], [{"a": 1}], {"max_rows": float("nan")}),
                (["a"], [{"a": 1}], {"max_rows": "5"}),
                (["a"], [{"a": 1}], {"max_bytes": -1}),
                (["a"], [{"a": 1}], {"max_bytes": 10})):
            with self.assertRaises(ValueError):
                render_csv(columns, rows, **kwargs)
        for described in (None, "title", [{}], [{"name": 123}],
                          [{"name": "a\ud800"}]):
            with self.assertRaises(ValueError):
                export_columns(described, is_admin=False)


if __name__ == "__main__":
    unittest.main()
