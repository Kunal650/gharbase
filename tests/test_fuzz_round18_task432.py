"""Fuzz round 18 (Task 432): config secret/validate, CSV
number/JSON/sample, storage PDF graph, build_public render,
identity sqlite files and backup aux/sqlite absurd shapes refuse
typed / fail closed."""
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import build_public as bp  # noqa: E402
import chain  # noqa: E402
from gharbase.backup import (  # noqa: E402
    BackupError, _is_aux_db_name, _is_symlink_entry,
    _is_utf8_encodable, _looks_like_sqlite)
from gharbase.config import (  # noqa: E402
    Config, ConfigError, _secret_is_weak, _validate_config_values)
from gharbase.csv_import import (  # noqa: E402
    _GROUPED_INT_RE, _ascii_digits, _finite_json_float,
    _normalise_number, _row_error, _sample_value, _sanitise_json,
    _shown)
from gharbase.identity import (  # noqa: E402
    chmod_sqlite_files, prepare_private_sqlite)
from gharbase.storage import (  # noqa: E402
    ValidationError, _pdf_char_pattern, _pdf_dict_span,
    _pdf_next_refs, _pdf_openaction_reaches,
    _pdf_span_has_uri_action, _pdf_word_pattern, _scheme_pattern)

S = "\ud800"
# Audit16 platform L5: the old fixture was a keyboard walk
# (QwErTyUiOp/AsDfGhJk/ZxCv) and is now correctly judged weak;
# this replacement is the same shape without the pattern.
STRONG = "Ab3!xY9zQw7mZ2pL8nB4vC6xK1sD5fG9h"


class ConfigSecretValidateTest(unittest.TestCase):
    def test_legit(self):
        self.assertFalse(_secret_is_weak(STRONG))
        _validate_config_values(Config(Path("/tmp"), secret=STRONG))

    def test_absurd_secret_is_weak(self):
        for value in (None, 123, True, b"x" * 40, ["a"], "",
                      "a" * 32, " " * 40, "x" * 100000, S * 40):
            self.assertTrue(_secret_is_weak(value), repr(value)[:40])

    def test_absurd_config_refused(self):
        bads = [None, "x", 123,
                Config(data_dir=None, secret=STRONG),
                Config(data_dir="", secret=STRONG),
                Config(Path("/tmp"), host=S, secret=STRONG),
                Config(Path("/tmp"), host="x" * 1000, secret=STRONG),
                Config(Path("/tmp"), port=10 ** 5000, secret=STRONG),
                Config(Path("/tmp"), debug="yes", secret=STRONG),
                Config(Path("/tmp"), secret=None),
                Config(Path("/tmp"), secret="weak")]
        for bad in bads:
            with self.assertRaises(ConfigError):
                _validate_config_values(bad)


class CsvNumberJsonSampleTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_ascii_digits("१००"), "100")
        self.assertEqual(
            _normalise_number("1,00,000", _GROUPED_INT_RE), "100000")
        self.assertEqual(_finite_json_float("1.5"), 1.5)
        self.assertEqual(_sanitise_json({"x": [1, float("nan")]}),
                         {"x": [1, None]})

    def test_absurd_typed(self):
        for value in (None, 123, True, b"1", ["1"]):
            with self.assertRaises(ValueError):
                _ascii_digits(value)
            with self.assertRaises(ValueError):
                _normalise_number(value, _GROUPED_INT_RE)
        with self.assertRaises(ValueError):
            _normalise_number("1,000", None)
        for value in (None, 123, True, b"1", "nan", "1e999"):
            with self.assertRaises(ValueError):
                _finite_json_float(value)
        for depth in (None, "x", True, -1, 10 ** 20):
            with self.assertRaises(ValueError):
                _sample_value({"x": 1}, depth=depth)
        for args in ((None, None, None, 123, "e", "h"),
                     (True, "h", "c", "x", "e", "h")):
            with self.assertRaises(ValueError):
                _row_error(*args)
        cleaned = _row_error(1, S * 100, 2, b"x", "e", "h")
        for field in ("header", "column", "value"):
            cleaned[field].encode("utf-8")
            self.assertLessEqual(len(cleaned[field]), 50)

    def test_sanitise_absurd_bounded(self):
        deep = node = {}
        for _ in range(2000):
            node["a"] = {}
            node = node["a"]
        cyclic = []
        cyclic.append(cyclic)
        for value in (deep, cyclic, {S: 1}, {(1, 2): 3}):
            text = json.dumps(_sanitise_json(value),
                              ensure_ascii=False, allow_nan=False)
            text.encode("utf-8")
            self.assertLessEqual(len(text), 10000)
        self.assertIsNone(_sample_value(float("nan")))
        for value, limit in ((None, 50), (b"x", 50), ("x", None),
                             ("x", -1), ("x", True)):
            shown = _shown(value, limit)
            shown.encode("utf-8")
            self.assertLessEqual(len(shown), 60)


class StoragePdfGraphTest(unittest.TestCase):
    def test_legit(self):
        self.assertIn("j", _scheme_pattern("javascript"))
        self.assertEqual(_pdf_next_refs(b"<< /Next 1 0 R >>"),
                         {(1, 0)})
        self.assertTrue(_pdf_openaction_reaches(
            {(1, 0)}, {(2, 0)}, {(1, 0): {(2, 0)}}))
        span, capped = _pdf_dict_span(b"<< /URI (x) >>", 0)
        self.assertIn(b"URI", span)
        self.assertFalse(capped)

    def test_absurd_typed(self):
        calls = [
            lambda: _scheme_pattern(None),
            lambda: _scheme_pattern(""),
            lambda: _scheme_pattern(S),
            lambda: _pdf_char_pattern(True),
            lambda: _pdf_char_pattern(256),
            lambda: _pdf_word_pattern("x"),
            lambda: _pdf_word_pattern(b""),
            lambda: _pdf_dict_span(None, 0),
            lambda: _pdf_dict_span(b"<<>>", -5),
            lambda: _pdf_span_has_uri_action("x"),
            lambda: _pdf_next_refs(None),
            lambda: _pdf_openaction_reaches(None, None, None),
            lambda: _pdf_openaction_reaches(
                {(1, 0)}, {(2, 0)}, {(1, 0): "x"}),
        ]
        for call in calls:
            with self.assertRaises(ValidationError):
                call()


class BuildPublicRenderTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(bp._updated([{"date_ist": "2026-12-28"}]),
                         "2026-12-28")
        self.assertEqual(bp._updated([]), "—")
        self.assertEqual(bp._pct(1, 2), "50%")

    def test_absurd_typed(self):
        for entries in (None, "x", [123], [{"date_ist": 123}],
                        [{"date_ist": S}],
                        [{"date_ist": "2026-02-31"}]):
            with self.assertRaises(chain.ChainError):
                bp._updated(entries)
        totals = {"users": 0, "revenue_paise": 0, "cost_paise": 0,
                  "net_paise": 0, "entries": 0}
        bp._check_render_inputs([], {}, totals)
        for entries, tasks, tot in (
                (None, {}, totals), ([], {1: object()}, totals),
                ([], {}, {**totals, "users": "x"}),
                ([], {}, {**totals, "revenue_paise": -1})):
            with self.assertRaises(chain.ChainError):
                bp._check_render_inputs(entries, tasks, tot)


class IdentitySqliteFilesTest(unittest.TestCase):
    def test_absurd_noop_no_files(self):
        with tempfile.TemporaryDirectory() as td:
            import os
            cwd = os.getcwd()
            os.chdir(td)
            try:
                for value in (None, 123, True, b"/tmp/x.db", ["x"],
                              "", S, "x" * 10000):
                    prepare_private_sqlite(value)
                    chmod_sqlite_files(value)
                self.assertEqual(os.listdir(td), [])
            finally:
                os.chdir(cwd)

    def test_legit_creates_private(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "app.db"
            prepare_private_sqlite(path)
            self.assertTrue(path.exists())
            chmod_sqlite_files(path)
            prepare_private_sqlite(":memory:")


class BackupAuxSqliteTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(_is_aux_db_name("jobs.db"))
        self.assertFalse(_is_aux_db_name("kitab.txt"))
        self.assertTrue(_is_utf8_encodable("kitab"))
        info = zipfile.ZipInfo("x.txt")
        self.assertFalse(_is_symlink_entry(info))

    def test_absurd_typed(self):
        for value in (None, 123, True, b"jobs.db"):
            with self.assertRaises(BackupError):
                _is_aux_db_name(value)
        for value in (None, 123, b"x"):
            self.assertFalse(_is_utf8_encodable(value))
        for value in (None, 123, True, S, ""):
            with self.assertRaises(BackupError):
                _looks_like_sqlite(value)
        for info in (None, 123, "x", object()):
            with self.assertRaises(BackupError):
                _is_symlink_entry(info)


if __name__ == "__main__":
    unittest.main()
