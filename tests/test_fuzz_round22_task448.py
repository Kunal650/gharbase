"""Fuzz round 22 (Task 448): proxy/csv/ooxml/app/reports/board."""
import json
import unittest
from types import SimpleNamespace

from gharbase import board as bd
from gharbase import storage as st
from gharbase.app import (_chain_first, _file_dict, _key_info_dict,
                          _reject_json_constant)
from gharbase.csv_import import (CsvImportError, _checked_headers,
                                 _first_logical_record,
                                 _scan_header_record, _validate_headers)
from gharbase.proxy import (_forwarded_values, _normalise_hostname,
                            _parse_port)
from gharbase.reports import _clean_int, prune_report_outbox

SURR = chr(0xD800)


class ProxyTest(unittest.TestCase):
    def test_port_and_hostname(self):
        self.assertEqual(_parse_port("8080"), 8080)
        for value in (None, 123, True, ["80"], b"80", "9" * 5000):
            self.assertIsNone(_parse_port(value))
        self.assertEqual(_normalise_hostname("EXAMPLE.com."),
                         "example.com")
        for value in (None, SURR + ".com", "fe80::1%eth0",
                      "example.com.."):
            self.assertIsNone(_normalise_hostname(value))

    def test_forwarded_values_fail_closed(self):
        class Headers:
            def __init__(self, values):
                self._values = values

            def get_all(self, name):
                return self._values

        self.assertEqual(
            _forwarded_values(Headers(["a, b"]), "X"),
            ["a", "b"])
        # Audit20 auth L3: duplicate instances distrusted.
        self.assertEqual(
            _forwarded_values(Headers(["a, b", "c"]), "X"), [])
        for values in ([None], [123], [b"a,b"], [SURR],
                       ["a"] * 10000, "a,b", 123):
            self.assertEqual(_forwarded_values(Headers(values), "X"), [])
        self.assertEqual(_forwarded_values(Headers(["a"]), None), [])


class CsvHeaderTest(unittest.TestCase):
    def test_scan_and_first_record(self):
        self.assertEqual(_first_logical_record("a,b\n1,2"), "a,b")
        end, counts = _scan_header_record("a,b;c")
        self.assertEqual((end, counts[","]), (5, 1))
        for value in (None, 123, b"a,b", True):
            with self.assertRaises(CsvImportError):
                _first_logical_record(value)
            with self.assertRaises(CsvImportError):
                _scan_header_record(value)
        for start in (None, "1", True, -1, 10 ** 30):
            with self.assertRaises(CsvImportError):
                _scan_header_record("a,b", start)

    def test_validate_and_checked_headers(self):
        _validate_headers(["name", "qty"])
        self.assertEqual(_checked_headers(["a"]), ["a"])
        for headers in (None, 123, "a,b", [None], [SURR], ["a", "A"],
                        [""], []):
            with self.assertRaises(CsvImportError):
                _validate_headers(headers)
        for headers in ([SURR], ["x" * 100000]):
            with self.assertRaises(CsvImportError):
                _checked_headers(headers)


class OoxmlHelpersTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(st._ooxml_compact("macroEnabled"),
                         "macroenabled")
        self.assertFalse(st._ooxml_content_type_active("text/plain"))
        self.assertEqual(st._ooxml_part_key("/Word/Sheet%31.DAT"),
                         "word/sheet1.dat")
        self.assertTrue(st._ooxml_sniffs_xml(b"<x/>"))
        self.assertEqual(st._decode_ooxml_bytes(b"<x/>"), "<x/>")
        self.assertFalse(st._ooxml_binary_has_active(b"<x/>"))

    def test_absurd_fail_closed(self):
        for value in (None, 123, True, ["x"], b"x"):
            self.assertEqual(st._ooxml_compact(value), "")
            self.assertTrue(st._ooxml_content_type_active(value))
            self.assertTrue(st._ooxml_content_type_is_xml(value))
            self.assertTrue(st._ooxml_rel_type_active(value))
            self.assertTrue(st._ooxml_rel_type_is_xml(value))
            self.assertEqual(st._ooxml_part_key(value), "")
            self.assertEqual(st._strip_url_controls(value), "")
        for raw in (None, 123, "x", True):
            self.assertFalse(st._ooxml_sniffs_xml(raw))
            self.assertIsNone(st._decode_ooxml_bytes(raw))
            self.assertTrue(st._ooxml_binary_has_active(raw))


class AppChainDictsTest(unittest.TestCase):
    def test_chain(self):
        self.assertEqual(list(_chain_first(1, [2, 3])), [1, 2, 3])
        for rest in (None, 123, "bc", {"x": 1}, b"bc"):
            self.assertEqual(list(_chain_first(1, rest)), [1])

    def test_dicts_sanitised(self):
        info = SimpleNamespace(
            id=1, owner_id=2, name="key", prefix="gb",
            scopes=["read:x"], created_at="2026-01-01",
            expires_at=None, revoked_at=None, last_used_at=None,
            rate_limit_per_minute=60)
        out = _key_info_dict(info)
        self.assertEqual(out["scopes"], ["read:x"])
        # Merge v58 pin: real ApiKeyInfo id/owner_id are digit
        # strings and timestamps are floats — both must survive.
        real = SimpleNamespace(
            id="a" * 32, owner_id="2", name="key", prefix="gb_live_ab",
            scopes=("read:x",), created_at=1767225600.5,
            expires_at=None, revoked_at=None,
            last_used_at=1767225700.0, rate_limit_per_minute=60)
        out = _key_info_dict(real)
        self.assertEqual(out["id"], "a" * 32)
        self.assertEqual(out["owner_id"], "2")
        self.assertEqual(out["created_at"], 1767225600.5)
        self.assertEqual(out["last_used_at"], 1767225700.0)
        poisoned = SimpleNamespace(
            id=10 ** 5000, owner_id=SURR, name="x" * 10000,
            prefix=None, scopes="admin:*",
            created_at=float("nan"), expires_at=float("inf"),
            revoked_at=123, last_used_at=None,
            rate_limit_per_minute=-5)
        for fn, obj in ((_key_info_dict, poisoned),
                        (_key_info_dict, None),
                        (_file_dict, poisoned), (_file_dict, None)):
            encoded = json.dumps(fn(obj), allow_nan=False) \
                .encode("utf-8")
            self.assertLessEqual(len(encoded), 2000)

    def test_reject_constant_bounded(self):
        for name in ("NaN", None, 123, SURR, "x" * 100000):
            with self.assertRaises(ValueError) as ctx:
                _reject_json_constant(name)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 200)


class ReportsPruneCleanTest(unittest.TestCase):
    def test_clean_int_and_prune_dir(self):
        self.assertEqual(_clean_int(5), 5)
        self.assertIsNone(_clean_int(10 ** 20, cap=10 ** 30))
        for bad_dir in (None, 123, "/nonexistent-xyz", SURR, True):
            self.assertEqual(prune_report_outbox(bad_dir, 1), [])


class BoardEncodedErrorTest(unittest.TestCase):
    def test_encoded_absurd(self):
        self.assertEqual(list(bd._encoded_plain_segments("hello")), [])
        for value in (None, 123, True, ["x"], b"x"):
            self.assertEqual(list(bd._encoded_plain_segments(value)), [])
            self.assertEqual(
                list(bd._wrapped_base64_candidates(value)), [])

    def test_shape_may_match_fail_safe(self):
        self.assertTrue(bd._shape_may_match(999, "x", "x", True))
        for args in ((None, "x", "x", True), (-1, "x", "x", True),
                     (0, None, None, None), (True, "x", "x", True)):
            self.assertTrue(bd._shape_may_match(*args))

    def test_error_shape_bounded(self):
        for value in (None, 123, SURR, "x" * 100000, "/etc/passwd"):
            for exc in (bd._missing(value), bd._corrupt(value, value)):
                str(exc).encode("utf-8")
                self.assertLessEqual(len(str(exc)), 500)
                self.assertNotIn("/", str(exc.filename))
                out = bd._unavailable(exc)
                self.assertEqual(out["status"], "unavailable")
                self.assertIsNone(out["tasks_passed"])
        out = bd._unavailable(None)
        self.assertEqual(out["status"], "unavailable")
        self.assertIsNone(out["tasks_passed"])


if __name__ == "__main__":
    unittest.main()
