"""Fuzz round 8 (Wave 44, Task 352): cookie header, recovery
codes, CSV mapping, webhook config, auth session, backup schedule.

Each test pins a finding class the seeded harness found on
canonical v39 (seed 352 x200/target: 1,200 runs, 549 crashes).
"""
import unittest

from gharbase.app import clear_cookie_header, session_cookie_header
from gharbase.auth import AuthService
from gharbase.csv_import import (CsvImportError, _validate_mapping,
                                 suggest_mapping)
from gharbase.totp import generate_recovery_codes
from gharbase.webhooks import WebhookError, WebhookService

COLUMNS = [
    {"name": "title", "type": "text", "writable": True, "hidden": False},
    {"name": "secret", "type": "text", "writable": True, "hidden": True},
]


class CookieHeaderTest(unittest.TestCase):
    def test_legit_token_builds(self):
        header = session_cookie_header("abc-123_X", secure=True,
                                       max_age=3600)
        self.assertIn("__Host-", header)
        self.assertIn("Max-Age=3600", header)
        self.assertIn("Max-Age=0", clear_cookie_header(secure=False))
        # A remaining-ttl computed against a moved clock may be
        # negative; it clamps to 0 instead of refusing the login.
        self.assertIn("Max-Age=0", session_cookie_header(
            "abc", secure=False, max_age=-5))

    def test_injection_tokens_refused(self):
        for token in ("x; Domain=evil", "x\r\nSet-Cookie: evil=1",
                      "x\ud800", None, 123, "x" * 5000, "a b"):
            with self.assertRaises(ValueError):
                session_cookie_header(token, secure=False, max_age=10)

    def test_absurd_max_age_refused(self):
        for age in (10 ** 400, float("nan"), float("inf"), "3600",
                    None, True, 2.5):
            with self.assertRaises(ValueError):
                session_cookie_header("abc", secure=False, max_age=age)


class RecoveryCodesTest(unittest.TestCase):
    def test_legit_counts(self):
        self.assertEqual(len(generate_recovery_codes(8)), 8)
        self.assertEqual(generate_recovery_codes(0), [])

    def test_absurd_counts_refused(self):
        for count in (10000, -1, True, 2.5, "8", None, float("nan")):
            with self.assertRaises(ValueError):
                generate_recovery_codes(count)


class CsvMappingTest(unittest.TestCase):
    def test_legit_mapping(self):
        self.assertEqual(
            suggest_mapping(["Title"], COLUMNS), {"Title": "title"})
        clean = _validate_mapping({"Title": "title"}, ["Title"], COLUMNS)
        self.assertEqual(clean, {"Title": "title"})

    def test_absurd_shapes_refused_typed(self):
        for headers, cols in ((None, COLUMNS), ("Title", COLUMNS),
                              ([["Title"]], COLUMNS), ([123], COLUMNS),
                              (["Title"], None), (["Title"], ["title"]),
                              (["Title"], [{"name": 123,
                                            "writable": True}]),
                              (["Title"], [None])):
            with self.assertRaises(CsvImportError):
                suggest_mapping(headers, cols)
        with self.assertRaises(CsvImportError):
            _validate_mapping({"Title": "title"}, None, COLUMNS)
        with self.assertRaises(CsvImportError):
            _validate_mapping({"Title": "secret"}, ["Title"], COLUMNS)


class WebhookConfigTest(unittest.TestCase):
    def test_legit_config(self):
        name, events, tables, fields = WebhookService._validate_config(
            "mera hook", ["row.created"], ["notes"], ["title"])
        self.assertEqual(name, "mera hook")

    def test_surrogate_name_refused(self):
        with self.assertRaises(WebhookError):
            WebhookService._validate_config("x\ud800", None, None, None)

    def test_error_message_bounded(self):
        with self.assertRaises(WebhookError) as ctx:
            WebhookService._validate_config(
                "hook", None, ["n" * 5000], None)
        self.assertLess(len(str(ctx.exception)), 300)


class AuthSessionTest(unittest.TestCase):
    def test_absurd_tokens_answer_none(self):
        service = AuthService(":memory:")
        try:
            for token in (None, 123, ["x"], b"bytes", "x\ud800",
                          "x" * 100000, ""):
                self.assertIsNone(service.validate_session(token))
                self.assertFalse(service.revoke_session(token))
            for user_id in (["1"], "x", None, True):
                self.assertEqual(service.revoke_all_sessions(user_id), 0)
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
