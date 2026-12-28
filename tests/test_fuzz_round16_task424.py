"""Fuzz round 16 (Task 424): storage active-scan, webhook stored
lists, board normalize, realtime freeze, jobs path/error and chain
anchor absurd shapes refuse typed / fail closed."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import chain  # noqa: E402
from gharbase.board import (  # noqa: E402
    _board_normalize, _canonical, _encoded_gap_kind, _md_escape,
    _strict_loads)
from gharbase.jobs import (  # noqa: E402
    JobError, _canonical_db_path, _safe_error_text)
from gharbase.realtime import RealtimeError, _freeze_payload  # noqa: E402
from gharbase.storage import (  # noqa: E402
    ValidationError, _formula_has_active, _html_decode_for_scan,
    _ooxml_xml_has_active, _tag_end, _text_has_active,
    _xml_unescape_value)
from gharbase.webhooks import (  # noqa: E402
    MAX_ATTEMPTS, WebhookError, _clean_str_list, _hidden_field_set,
    _safe_attempts, _safe_iso, _stored_str_list)

S = "\ud800"


class StorageActiveScanTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_xml_unescape_value("a&amp;b"), "a&b")
        self.assertFalse(_text_has_active("kitab saaf hai"))
        self.assertTrue(_text_has_active("<script>x</script>"))
        self.assertEqual(_tag_end("abc>", 0, 4), 3)

    def test_huge_char_ref_no_crash(self):
        self.assertEqual(
            _xml_unescape_value("&#" + "9" * 5000 + ";"), "\ufffd")
        self.assertEqual(
            _html_decode_for_scan("&#" + "9" * 5000), "\ufffd")
        self.assertEqual(
            _xml_unescape_value("&#00000000065;"), "A")

    def test_absurd_fails_closed(self):
        for value in (None, 123, b"x", True, ["x"]):
            with self.assertRaises(ValidationError):
                _xml_unescape_value(value)
            self.assertTrue(_text_has_active(value))
            self.assertTrue(_formula_has_active(value))
            self.assertTrue(_ooxml_xml_has_active(value))
        _xml_unescape_value(S).encode("utf-8")

    def test_tag_end_bounds(self):
        for start, limit in ((None, 4), (0, None), (True, 4),
                             (1.5, 4)):
            with self.assertRaises(ValidationError):
                _tag_end("abc>", start, limit)
        self.assertEqual(_tag_end("abc>", -5, 4), 3)
        self.assertEqual(_tag_end("abc>", 0, 10 ** 20), 3)


class WebhookStoredListsTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_hidden_field_set(["secret_col"]),
                         {"secret_col"})
        self.assertEqual(_safe_iso(0), "1970-01-01T00:00:00Z")
        self.assertEqual(_safe_attempts({"attempts": 3}), 3)
        self.assertEqual(_stored_str_list('["a"]', cap=3), ["a"])

    def test_absurd(self):
        for value in ("secret_col", 123, ["a", 1], {"a": 1}, [S],
                      ["x" * 5000],
                      ["f%d" % i for i in range(1000)]):
            self.assertEqual(_hidden_field_set(value), {"*"})
        for stamp in (None, "x", True, float("nan"), 10 ** 400,
                      -1, 4102444801):
            self.assertIsNone(_safe_iso(stamp))
        pattern = re.compile(r"^[a-z]+$")
        for cap in (None, "x", -1, True, float("nan")):
            with self.assertRaises(WebhookError):
                _clean_str_list(["a"], what="Events",
                                pattern=pattern, cap=cap)
            self.assertIsNone(_stored_str_list('["a"]', cap=cap))
        self.assertIsNone(_stored_str_list('["\\ud800"]', cap=3))
        for row in ({"attempts": "3"}, {"attempts": 10 ** 100},
                    {"attempts": True}, {"attempts": 1.9}, None):
            self.assertEqual(_safe_attempts(row), MAX_ATTEMPTS)


class BoardNormalizeTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_board_normalize("%73ecret"), "secret")
        self.assertEqual(_canonical({"a": 1}), '{"a":1}')
        self.assertEqual(_md_escape("a|b"), "a\\|b")

    def test_absurd(self):
        for value in (None, 123, b"x", ["x"]):
            with self.assertRaises(ValueError):
                _board_normalize(value)
            self.assertIsNone(_encoded_gap_kind(value))
        _board_normalize(S).encode("utf-8")
        for entry in (None, "x", {1: "x"}, {"a": S},
                      {"a": 10 ** 5000}):
            with self.assertRaises(ValueError):
                _canonical(entry)
        for line in (None, 123, b'{"a": 1}'):
            with self.assertRaises(ValueError):
                _strict_loads(line)
        for value in (b"x", ["x"], {"a": 1}, 10 ** 5000):
            self.assertEqual(_md_escape(value), "—")


class RealtimeFreezeTest(unittest.TestCase):
    def test_legit_and_immutable(self):
        frozen = _freeze_payload({"a": [1, 2]})
        self.assertEqual(frozen, {"a": [1, 2]})
        with self.assertRaises(TypeError):
            frozen["a"].append(3)

    def test_deep_refuses_typed(self):
        deep = {}
        cursor = deep
        for _ in range(5000):
            cursor["a"] = {}
            cursor = cursor["a"]
        with self.assertRaises(RealtimeError):
            _freeze_payload(deep)


class JobsPathErrorTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_canonical_db_path(":memory:"), ":memory:")
        self.assertTrue(
            _canonical_db_path("jobs.db").endswith("jobs.db"))
        # Merge v52: shipped callers pass pathlib.Path.
        from pathlib import Path
        self.assertTrue(
            _canonical_db_path(Path("jobs.db")).endswith("jobs.db"))
        self.assertEqual(_safe_error_text(RuntimeError("x")),
                         "RuntimeError: x")

    def test_absurd(self):
        for path in (None, 123, b"jobs.db", "", S + ".db",
                     "x" * 5000, True, ["x"]):
            with self.assertRaises(JobError):
                _canonical_db_path(path)
        for exc in (None, 123, "x"):
            self.assertIn("unprintable", _safe_error_text(exc))
        self.assertLessEqual(
            len(_safe_error_text(RuntimeError("x" * 100000))), 500)


class ChainAnchorTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(chain.head_anchor([])["entries"], 0)
        rendered = chain.render_anchors({"ledger": []})
        chain.check_anchors(rendered, {"ledger": []})
        self.assertEqual(chain.md_escape("a|b"), "a\\|b")

    def test_absurd(self):
        for entries in (None, "x", [123], [{"hash": 123}],
                        [{"hash": S}], [{"hash": "x" * 5000}]):
            with self.assertRaises(chain.ChainError):
                chain.head_anchor(entries)
        for chains in (None, [], {123: []}, {S: []},
                       {"x": [{"hash": S}]}):
            with self.assertRaises(chain.ChainError):
                chain.render_anchors(chains)
        for value in (b"x", ["x"], 10 ** 5000):
            self.assertEqual(chain.md_escape(value), "—")
            self.assertEqual(chain.md_code_escape(value), "—")
        with self.assertRaises(chain.ChainError):
            chain.check_anchors('{"format": true}', {"ledger": []})


if __name__ == "__main__":
    unittest.main()
