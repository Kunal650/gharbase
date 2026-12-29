"""Fuzz round 24 (Task 456): table/storage/audit/csv/webhook/auth."""
import struct
import unittest

from gharbase.audit_log import _is_sensitive_key
from gharbase.auth import _policy_variants, _valid_user_id
from gharbase.csv_import import (CsvImportError, _checked_columns,
                                 _fatal, _importable_columns)
from gharbase.storage import (_image_dimensions,
                              _image_dimensions_too_large)
from gharbase.table_api import _json_depth_exceeded, _reject_constant
from gharbase.webhooks import _json_safe, _json_safe_inner

SURR = chr(0xD800)


class TableJsonTest(unittest.TestCase):
    def test_depth_and_dag_budget(self):
        self.assertFalse(_json_depth_exceeded({"a": [1, {"b": 2}]}))
        deep = 1
        for _ in range(150):
            deep = [deep]
        self.assertTrue(_json_depth_exceeded(deep))
        dag = [1]
        for _ in range(24):
            dag = [dag, dag]
        # Budget-bounded: returns (exceeded) instead of expanding
        # 2**24 nodes.
        self.assertTrue(_json_depth_exceeded(dag))
        cycle = []
        cycle.append(cycle)
        self.assertTrue(_json_depth_exceeded(cycle))
        self.assertFalse(_json_depth_exceeded([1] * 30000))

    def test_reject_constant_bounded(self):
        for name in ("NaN", "Infinity", None, 123, True, SURR,
                     "x" * 100000):
            with self.assertRaises(ValueError) as ctx:
                _reject_constant(name)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 200)


class StorageImageTest(unittest.TestCase):
    def _png(self, width, height):
        return (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR"
                + struct.pack(">II", width, height))

    def test_dimensions(self):
        self.assertEqual(_image_dimensions(".png", self._png(10, 20)),
                         (10, 20))
        self.assertFalse(
            _image_dimensions_too_large(".png", self._png(10, 20)))
        self.assertTrue(
            _image_dimensions_too_large(".png", self._png(100000, 100000)))
        gif = b"GIF89a" + struct.pack("<HH", 5, 6)
        self.assertEqual(_image_dimensions(".gif", gif), (5, 6))
        # Truncated real header: documented magic-only limit.
        self.assertFalse(_image_dimensions_too_large(".png", b"\x89PNG"))

    def test_absurd_and_zero_fail_closed(self):
        self.assertIsNone(_image_dimensions(".png", self._png(0, 0)))
        # Zero geometry allocates nothing: magic-only limit.
        self.assertFalse(
            _image_dimensions_too_large(".png", self._png(0, 0)))
        for ext, head in ((".png", None), (".png", 123),
                          (".png", "x" * 40), (".gif", None),
                          (".webp", "x" * 40), (".jpg", None),
                          (".jpg", ["x"])):
            self.assertIsNone(_image_dimensions(ext, head))
            self.assertTrue(_image_dimensions_too_large(ext, head))
        for ext, head in ((None, self._png(1, 1)), (123, self._png(1, 1)),
                          (SURR, self._png(1, 1))):
            self.assertIsNone(_image_dimensions(ext, head))


class AuditSensitiveKeyTest(unittest.TestCase):
    def test_keys(self):
        for key in ("api_key", "password", "recovery_code", "auth",
                    "key"):
            self.assertTrue(_is_sensitive_key(key), key)
        for key in ("author", "monkey", "key_id", "auth_method", ""):
            self.assertFalse(_is_sensitive_key(key), key)
        for key in (None, 123, True, b"password", ["x"], SURR,
                    "x" * 100000):
            self.assertTrue(_is_sensitive_key(key))


class CsvColumnsFatalTest(unittest.TestCase):
    def test_columns(self):
        cols = [{"name": "qty", "writable": True},
                {"name": "secret", "writable": True, "hidden": True},
                {"name": "ro", "writable": False}]
        self.assertEqual(
            [c["name"] for c in _importable_columns(cols)], ["qty"])
        for bad in (None, 123, "cols", [None], ["qty"],
                    [{"name": 123}], [{"name": ""}],
                    [{"name": SURR}], [{"name": "x" * 100000}],
                    [{"name": "qty", "writable": "yes"}],
                    [{"name": "qty", "writable": 1}],
                    [{"name": "qty", "hidden": "no"}]):
            with self.assertRaises(CsvImportError):
                _checked_columns(bad)

    def test_fatal_fields_bounded(self):
        err = _fatal("csv_invalid", "en", "hi", "hinglish")
        self.assertEqual((err.code, str(err)), ("csv_invalid", "en"))
        for args in ((None, None, None, None),
                     (123, ["x"], SURR, "y"),
                     ("x" * 100000, "y" * 100000, "z", "w")):
            err = _fatal(*args)
            for field in (err.code, err.message_en, err.message_hi,
                          err.message_hinglish, str(err)):
                self.assertIsInstance(field, str)
                self.assertLessEqual(len(field), 500)
                field.encode("utf-8")


class WebhookJsonSafeDepthTest(unittest.TestCase):
    def test_depth(self):
        self.assertEqual(_json_safe({"a": [1, "x"]}), {"a": [1, "x"]})
        deep = 1
        for _ in range(50):
            deep = [deep]
        self.assertIsNone(_json_safe(deep, -100))
        for depth in ("x", None, True, float("nan"), float("inf"), -1,
                      10 ** 30, [0]):
            self.assertIsNone(_json_safe({"a": 1}, depth))
            self.assertIsNone(_json_safe_inner({"a": 1}, depth))


class AuthPolicyVariantsTest(unittest.TestCase):
    def test_variants_and_user_id(self):
        self.assertIn("password12345",
                      _policy_variants("pass.word.12345"))
        for value in (None, 123, True, b"pass", ["x"], "x" * 100000):
            with self.assertRaises(ValueError):
                _policy_variants(value)
        for variant in _policy_variants(SURR + "password"):
            variant.encode("utf-8")
        self.assertTrue(_valid_user_id(1))
        self.assertTrue(_valid_user_id(2 ** 63 - 1))
        for value in (None, True, False, 0, -1, 2 ** 63, "1", 1.0,
                      float("nan")):
            self.assertFalse(_valid_user_id(value))


if __name__ == "__main__":
    unittest.main()
