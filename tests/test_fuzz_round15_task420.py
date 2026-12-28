"""Fuzz round 15 (Wave 54, Task 420): hindi search helpers, proxy
forwarded, preview image dims, webhook json-safe, email address
validate, backup-copy names. Absurd shapes refuse typed or fail
closed; legit shapes keep working."""
import unittest

from gharbase.backup_copy import _name_stamp
from gharbase.email_otp import (EmailError, _check_address,
                                _clean_header, _normalize_email)
from gharbase.hindi_search import (_stem_variants, expand_term,
                                   fold_text)
from gharbase.preview import _dims, _pdf_literal, _png, _safe_text
from gharbase.proxy import (ProxyConfigError, resolve_client_ip,
                            resolve_forwarded_proto,
                            validate_proxy_settings)
from gharbase.webhooks import _clean_str, _json_safe


class TestHindiSearchHelpers(unittest.TestCase):
    def test_fold_absurd_shapes(self):
        self.assertIsNone(fold_text(None))
        self.assertIsNone(fold_text(["x"]))
        self.assertIsNone(fold_text(b"x"))
        self.assertIsNone(fold_text(True))
        self.assertIsNone(fold_text(float("nan")))
        self.assertEqual(fold_text(100), "100")  # numeric column
        self.assertEqual(fold_text("RAM"), "ram")

    def test_expand_and_stem_bounds(self):
        with self.assertRaises(ValueError):
            expand_term("x" * 100000)
        with self.assertRaises(ValueError):
            expand_term(123)
        self.assertIn("kitab", expand_term("kitab"))
        self.assertEqual(_stem_variants(None), [])
        self.assertEqual(_stem_variants(123), [])


class TestProxyForwarded(unittest.TestCase):
    def test_absurd_headers_trust_none(self):
        for headers in (None, "x", 123, [("X-Forwarded-For", "1.2.3.4")]):
            self.assertEqual(
                resolve_client_ip("127.0.0.1", headers,
                                  trusted_proxy=True), "127.0.0.1")
            self.assertIsNone(resolve_forwarded_proto(
                "127.0.0.1", headers, trusted_proxy=True))

    def test_legit_forwarded_still_works(self):
        headers = {"X-Forwarded-For": "198.51.100.7",
                   "X-Forwarded-Proto": "https"}
        self.assertEqual(resolve_client_ip(
            "127.0.0.1", headers, trusted_proxy=True), "198.51.100.7")
        self.assertEqual(resolve_forwarded_proto(
            "127.0.0.1", headers, trusted_proxy=True), "https")

    def test_absurd_settings_refuse(self):
        for kwargs in (dict(trusted_proxy="yes"),
                       dict(trusted_proxy=1),
                       dict(trusted_proxy=True, host=None),
                       dict(trusted_proxy=True, tls_cert=123)):
            with self.assertRaises(ProxyConfigError):
                validate_proxy_settings(
                    allowed_hosts=("example.com",),
                    tls_cert=kwargs.pop("tls_cert", None), **kwargs)


class TestPreviewImageDims(unittest.TestCase):
    def test_dims_absurd(self):
        for dims in [(None, 10), ("10", 10), (True, 10),
                     (float("nan"), 10), (0, 0)]:
            self.assertIsNone(_dims(*dims))
        self.assertEqual(_dims(100, 100)["width"], 100)

    def test_head_parsers_absurd(self):
        for head in (None, 123, "x", b""):
            self.assertIsNone(_png(head))
        self.assertIsNone(_pdf_literal(None))
        self.assertIsNone(_pdf_literal(123))

    def test_safe_text_cap_clamps(self):
        for cap in (None, "x", float("nan"), True, 10 ** 30, -1):
            self.assertLessEqual(len(_safe_text("kitab", cap=cap)), 512)
        self.assertEqual(_safe_text("kitab"), "kitab")


class TestWebhookJsonSafe(unittest.TestCase):
    def test_clean_str_absurd(self):
        for value in (None, 123, {"a": 1}, ["x"]):
            self.assertEqual(_clean_str(value), "")
        self.assertEqual(_clean_str("x"), "x")
        self.assertEqual(_clean_str("\ud800"), "\ufffd")

    def test_json_safe_still_works(self):
        self.assertEqual(_json_safe({"a": 1}), {"a": 1})


class TestEmailAddressValidate(unittest.TestCase):
    def test_check_address_absurd(self):
        for value in (None, 123, True, b"a@" + b"b.com"):
            self.assertFalse(_check_address(
                value, require_dot_domain=True))
        self.assertTrue(_check_address(
            "a@" + "example.com", require_dot_domain=True))

    def test_clean_header_cap_absurd(self):
        for cap in (None, "x", float("nan"), True, 0, -1, 10 ** 30):
            with self.assertRaises(EmailError):
                _clean_header("kitab", "subject", cap)
        self.assertEqual(_clean_header("kitab", "subject", 100),
                         "kitab")
        self.assertEqual(_normalize_email("A@" + "Example.com"),
                         "a@" + "example.com")


class TestBackupCopyNames(unittest.TestCase):
    def test_name_stamp_absurd(self):
        for name in (None, 123, "", "x"):
            self.assertEqual(_name_stamp(name), "")
        self.assertTrue(_name_stamp(
            "gharbase-backup-20261228T010203.000000Z.zip"))


if __name__ == "__main__":
    unittest.main()
