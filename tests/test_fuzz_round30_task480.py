"""Fuzz round 30 (Task 480): sdk-sse/envelope/validation-echo,
pilot-doctor, template-type/validate, totp-otpauth-label."""
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "sdk" / "python"))
sys.path.insert(0, str(REPO / "pilot"))
sys.path.insert(0, str(REPO / "templates"))

import doctor  # noqa: E402
import validate_templates as vt  # noqa: E402
from gharbase.totp import otpauth_uri  # noqa: E402
from gharbase_sdk.client import (  # noqa: E402
    _check_cap, _check_pagination, _check_table, _is_api_key_route,
    _parse_sse)
from gharbase_sdk.errors import (  # noqa: E402
    GharBaseError, ProtocolError, RateLimitError, ValidationError,
    error_from_envelope)

SURR = chr(0xD800)


class SdkSseParseTest(unittest.TestCase):
    def test_legit(self):
        events = list(_parse_sse(
            [b"event: row", b'data: {"id": 1}', b""]))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event, "row")
        self.assertEqual(events[0].data, {"id": 1})

    def test_absurd_lines_typed(self):
        for bad in (None, 123, "data: x\n\n", b"data: x\n\n",
                    [123], [None], ["data: x"], [object()]):
            with self.assertRaises(ProtocolError):
                list(_parse_sse(bad))


class SdkErrorEnvelopeTest(unittest.TestCase):
    def test_legit(self):
        exc = error_from_envelope(
            429, {"code": "rate_limited", "message_en": "slow down"},
            retry_after=30)
        self.assertIsInstance(exc, RateLimitError)
        self.assertEqual(exc.retry_after, 30)
        self.assertEqual(exc.code, "rate_limited")

    def test_absurd_bounded_typed(self):
        for status, error, retry in (
                ("429", {"code": "rate_limited"}, None),
                (None, {}, None), (True, {}, None),
                (10 ** 30, {}, None),
                (400, {"code": 123,
                       "message_en": "x" * 100000}, None),
                (400, {"code": "x" * 100000, "message_hi": SURR,
                       "message_hinglish": "y" * 100000}, None),
                (429, {"code": "rate_limited"}, -5),
                (429, {"code": "rate_limited"}, "x" * 100000),
                (429, {"code": "rate_limited"}, float("nan"))):
            exc = error_from_envelope(status, error,
                                      retry_after=retry)
            self.assertIsInstance(exc, GharBaseError)
            self.assertLessEqual(len(str(exc)), 2000)
            self.assertLessEqual(len(repr(exc)), 4000)
            str(exc).encode("utf-8")
            if exc.code is not None:
                self.assertIsInstance(exc.code, str)
                self.assertLessEqual(len(exc.code), 128)
            if exc.status is not None:
                self.assertTrue(100 <= exc.status <= 999)
            retry_after = getattr(exc, "retry_after", None)
            if retry_after is not None:
                self.assertTrue(0 <= retry_after <= 86400)


class SdkValidationEchoTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_check_table("notes"), "notes")
        self.assertTrue(_is_api_key_route("/api/v1/tables/notes/rows"))
        self.assertFalse(_is_api_key_route("/api/v1/auth/login"))
        _check_pagination(10, 0)
        self.assertEqual(_check_cap(1024, "cap"), 1024)

    def test_absurd_route_never_key(self):
        for bad in (None, 123, True, b"/api/v1/tables", object()):
            self.assertFalse(_is_api_key_route(bad))

    def test_echo_bounded(self):
        for fn in (lambda: _check_table("x" * 100000),
                   lambda: _check_table(SURR),
                   lambda: _check_pagination("x" * 100000, 0),
                   lambda: _check_pagination(10, "x" * 100000),
                   lambda: _check_cap(10 ** 30, "cap")):
            with self.assertRaises(ValidationError) as ctx:
                fn()
            self.assertLessEqual(len(str(ctx.exception)), 500)
            str(ctx.exception).encode("utf-8")


class PilotDoctorTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(doctor.check_python((3, 12)).status, "PASS")
        self.assertEqual(doctor.check_host("127.0.0.1").status, "PASS")
        self.assertEqual(doctor.check_host("::1").status, "PASS")

    def test_absurd_never_pass_never_raise(self):
        checks = [
            doctor.check_python("x"),
            doctor.check_python((3,)),
            doctor.check_python((True, 11)),
            doctor.check_port(None, 8765),
            doctor.check_port("127.0.0.1", "x"),
            doctor.check_port("127.0.0.1", None),
            doctor.check_port("x" * 100000, 18765),
            doctor.check_host("x" * 100000),
            doctor.check_data_dir(None),
            doctor.check_data_dir(123),
            doctor.check_data_dir(""),
            doctor.check_data_dir(SURR),
            doctor.check_data_dir("x" * 100000),
            doctor.check_disk(None),
            doctor.check_disk("./data", free_bytes="x"),
            doctor.check_disk("./data", free_bytes=float("nan")),
            doctor.check_disk("./data", free_bytes=-1),
        ]
        for check in checks:
            self.assertNotEqual(check.status, "PASS", check)
            self.assertLessEqual(len(check.detail), 1000)
            self.assertLessEqual(len(check.guidance_hi), 2000)
            check.detail.encode("utf-8")
            check.guidance_hi.encode("utf-8")


class TemplateTypeValidateTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(vt.type_ok("text", "kitab"))
        self.assertTrue(vt.type_ok("int", 5))
        self.assertTrue(vt.type_ok("json", {"a": [1, 2]}))
        self.assertFalse(vt.type_ok("int", True))

    def test_absurd_refused(self):
        dag = ["x"]
        for _ in range(24):
            dag = [dag, dag]
        for col_type, value in (
                ("json", float("nan")), ("json", float("inf")),
                ("json", SURR), ("json", dag),
                ("text", SURR), ("reference", 10 ** 30),
                ("int", 10 ** 30), ("datetime", "x" * 100000)):
            self.assertFalse(vt.type_ok(col_type, value),
                             (col_type, type(value)))

    def test_absurd_dir_errors_bounded(self):
        for bad in (None, 123, "x", Path(SURR), Path("x" * 300)):
            errors, _stats = vt.validate_template(bad)
            self.assertTrue(errors)
            for error in errors:
                self.assertLessEqual(len(error), 1000)
                error.encode("utf-8")


class TotpOtpauthLabelTest(unittest.TestCase):
    def test_legit(self):
        uri = otpauth_uri("JBSWY3DPEHPK3PXP", "ram@example.com")
        self.assertTrue(uri.startswith(
            "otpauth://totp/GharBase%3Aram%40example.com?"))

    def test_control_label_refused(self):
        for account, issuer in (
                ("a\nb", "GharBase"), ("a\tb", "GharBase"),
                ("a\x00b", "GharBase"), ("a\x7fb", "GharBase"),
                ("ram@example.com", "Ghar\nBase"),
                (" ram@example.com ", "GharBase")):
            with self.assertRaises(ValueError):
                otpauth_uri("JBSWY3DPEHPK3PXP", account, issuer)


if __name__ == "__main__":
    unittest.main()
