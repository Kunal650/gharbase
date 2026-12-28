"""Fuzz round 17 (Wave 56, Task 428): app etag/query, backup path
classify, webhook secret derive, report render helpers, audit
redact helpers, auth policy helpers. Absurd shapes refuse typed or
fail closed; legit shapes keep working."""
import unittest
import zipfile

from gharbase.app import (_decode_b64_password_header,
                          _if_none_match_matches, _int_query,
                          _public_doc_etag)
from gharbase.audit_log import (_flatten_controls, _redact_number,
                                _redact_string, redact)
from gharbase.auth import (_common_password_hit,
                           _control_format_problems, _leet_fold,
                           _low_entropy_problems, _nfc,
                           _normalize_for_policy, check_password_policy,
                           check_strong_password)
from gharbase.backup import (BackupError, UnsafePathError,
                             _check_safe_relpath, _is_aux_db_name,
                             _is_symlink_entry, _is_utf8_encodable,
                             _quoted_ident, _recordable_path,
                             is_secret_restore_path)
from gharbase.reports import (_report_future_dated, _report_stamp,
                              _safe_report_text, _section,
                              _validate_retention, render_report_hi)
from gharbase.webhooks import (WebhookError, _derive_secret_bytes,
                               _secret_bytes_from_display,
                               _secret_display, is_public_ip)


class TestAppEtagQuery(unittest.TestCase):
    def test_etag_absurd(self):
        for blob in (None, 123, "x", ["x"], True):
            with self.assertRaises(ValueError):
                _public_doc_etag(blob)
        self.assertEqual(len(_public_doc_etag(b"kitab")), 66)

    def test_if_none_match_absurd(self):
        etag = _public_doc_etag(b"kitab")
        self.assertTrue(_if_none_match_matches([etag], etag))
        self.assertTrue(_if_none_match_matches(["W/" + etag], etag))
        for header in (None, 123, [123], ["\ud800"]):
            self.assertFalse(_if_none_match_matches(header, etag))
        self.assertFalse(_if_none_match_matches(["*"], None))

    def test_int_query_and_b64_bounds(self):
        self.assertEqual(_int_query({"limit": ["10"]}, "limit", 20), 10)
        self.assertEqual(_int_query({}, "limit", 20), 20)
        self.assertEqual(_int_query({}, "\ud800", 20), 20)
        for query, key, default in ((None, "limit", 20),
                                    ({}, "limit", "x"),
                                    ({"limit": ["bad"]}, "limit", 20)):
            with self.assertRaises(Exception) as ctx:
                _int_query(query, key, default)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)
        self.assertEqual(_decode_b64_password_header("a2l0YWI"), "kitab")
        self.assertEqual(
            _decode_b64_password_header("x" * 100000), "")


class TestBackupPathClassify(unittest.TestCase):
    def test_classify_absurd(self):
        for value in (None, 123, True, b"x", ["x"], "\ud800"):
            # merge v54: round 18 typed refusal kept over return-False
            with self.assertRaises(BackupError):
                _is_aux_db_name(value)
            self.assertFalse(_is_utf8_encodable(value))
        self.assertTrue(_is_aux_db_name("jobs.db"))
        self.assertTrue(is_secret_restore_path("config.json"))

    def test_safe_relpath_error_bounded(self):
        for path, what in ((None, "path"), ("\ud800", "path"),
                           ("x" * 10000, "path"),
                           ("../x", "\ud800"), ("../x", "x" * 10000)):
            with self.assertRaises(UnsafePathError) as ctx:
                _check_safe_relpath(path, what)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 1024)
        self.assertEqual(_check_safe_relpath("notes.txt"), "notes.txt")

    def test_quoted_recordable_symlink(self):
        self.assertEqual(_quoted_ident("sessions"), '"sessions"')
        for ident in (None, 123, "", "\ud800", "a\x00b", "x" * 10000):
            with self.assertRaises(BackupError):
                _quoted_ident(ident)
        with self.assertRaises(BackupError):
            _recordable_path(None)
        self.assertEqual(_recordable_path("\ud800"), "\\ud800")
        self.assertEqual(_recordable_path("notes.txt"), "notes.txt")
        info = zipfile.ZipInfo("x.txt")
        self.assertFalse(_is_symlink_entry(info))
        info.external_attr = 0o120777 << 16
        self.assertTrue(_is_symlink_entry(info))
        for bad in (None, 123, "x", object()):
            # merge v54: round 18 typed refusal kept over return-True
            with self.assertRaises(BackupError):
                _is_symlink_entry(bad)


class TestWebhookSecretDerive(unittest.TestCase):
    def test_derive_absurd_refuses(self):
        legit = _derive_secret_bytes("server-secret", "ep1", "nonce")
        self.assertEqual(len(legit), 32)
        for args in ((None, "ep1", "n"), ("", "ep1", "n"),
                     ("s", None, "n"), ("s", "ep1", "\ud800"),
                     ("x" * 100000, "ep1", "n"), (123, "ep1", "n")):
            with self.assertRaises(WebhookError):
                _derive_secret_bytes(*args)

    def test_display_bounds(self):
        display = _secret_display(bytes(range(32)))
        self.assertEqual(_secret_bytes_from_display(display),
                         bytes(range(32)))
        for raw in (None, 123, "x", b"x", b"", b"x" * 100000):
            with self.assertRaises(WebhookError):
                _secret_display(raw)
        self.assertIsNone(_secret_bytes_from_display(
            "whsec_" + "A" * 100000))

    def test_public_ip_absurd(self):
        self.assertTrue(is_public_ip("8.8.8.8"))
        for value in (None, 123, True, 2130706433, 10 ** 5000,
                      "\ud800", b"8.8.8.8", "127.0.0.1"):
            self.assertFalse(is_public_ip(value))


class TestReportRenderHelpers(unittest.TestCase):
    def test_section_stamp_future(self):
        self.assertEqual(_section({"totals": {"a": 1}}, "totals"),
                         {"a": 1})
        for report, key in ((None, "totals"), (123, "totals"),
                            ({}, None), ({}, 123)):
            self.assertEqual(_section(report, key), {})
        base = "gharbase-report-daily-20261228T010203.000000Z"
        self.assertTrue(_report_stamp(base))
        for bad in (None, 123, "x", "\ud800", "a-b-c-d"):
            self.assertEqual(_report_stamp(bad), "")
        self.assertTrue(_report_future_dated(base, None))
        self.assertTrue(_report_future_dated(base, float("nan")))
        self.assertFalse(_report_future_dated(base, 0))

    def test_retention_and_safe_text(self):
        self.assertEqual(_validate_retention(7), 7)
        for bad in (0, -1, None, "7", True, "\ud800", "x" * 10000):
            with self.assertRaises(ValueError) as ctx:
                _validate_retention(bad)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)
        for cap in (None, "x", float("nan"), True, -1, 10 ** 30):
            self.assertLessEqual(
                len(_safe_report_text("kitab", cap)), 512)
        self.assertIn("रिपोर्ट", render_report_hi({"cadence": "daily"}))
        with self.assertRaises(ValueError):
            render_report_hi(None)


class TestAuditRedactHelpers(unittest.TestCase):
    def test_helpers_absurd(self):
        for value in (None, 123, True, b"x", ["x"], {"a": 1}):
            self.assertEqual(_flatten_controls(value), "")
            self.assertEqual(_redact_string(value), "")
        self.assertEqual(_flatten_controls("a\nb"), "a b")
        self.assertEqual(_redact_number(42, "note"), 42)
        for number in (None, "x", True, b"x"):
            self.assertEqual(_redact_number(number, "otp"),
                             "[REDACTED]")
        self.assertEqual(_redact_number(123456, None), 123456)

    def test_redact_depth_and_keys(self):
        cleaned = redact({"pass" + "word": "hunter2-" + "value",
                          "note": "kitab", 10 ** 5000: "x"})
        self.assertNotIn("hunter2-" + "value", str(cleaned))
        for depth in (None, "x", True, float("nan"), -1):
            self.assertEqual(
                redact({"note": "kitab"}, _depth=depth), "[REDACTED]")
        self.assertEqual(redact({"note": "kitab"}), {"note": "kitab"})
        self.assertEqual(redact(b"secret-bytes"), "[REDACTED]")


class TestAuthPolicyHelpers(unittest.TestCase):
    def test_helpers_absurd(self):
        for fn in (_normalize_for_policy, _leet_fold, _nfc):
            for value in (None, 123, True, b"x", ["x"], "x" * 100000):
                with self.assertRaises(ValueError):
                    fn(value)
        self.assertEqual(_normalize_for_policy("RAM"), "ram")
        self.assertEqual(_normalize_for_policy("\ud800"), "")
        self.assertTrue(_common_password_hit("password"))
        self.assertFalse(_common_password_hit(""))
        self.assertFalse(_common_password_hit("\ud800"))
        with self.assertRaises(ValueError):
            _common_password_hit(None)

    def test_problems_and_policy_surrogate_huge(self):
        for fn in (_control_format_problems, _low_entropy_problems):
            self.assertTrue(fn(None))
            self.assertTrue(fn(123))
        self.assertTrue(check_password_policy("\ud800" * 20))
        self.assertTrue(check_password_policy("x" * 100000))
        self.assertTrue(check_strong_password("\ud800" * 20))
        self.assertTrue(check_strong_password("x" * 100000))
        self.assertEqual(
            check_password_policy("meri kitab ghoda 42 dost"), [])


if __name__ == "__main__":
    unittest.main()
