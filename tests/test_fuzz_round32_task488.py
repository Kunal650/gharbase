"""Fuzz round 32 (Task 488): ledger field-texts DAG, pilot
load-demo absurd paths, SDK secret/id bound, audit metadata-tail,
jobs scrub-result-string, app etag / csv shown evil str."""
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "sdk" / "python"))
sys.path.insert(0, str(REPO / "pilot"))

import ledger  # noqa: E402
import load_demo  # noqa: E402
from gharbase.app import _if_none_match_matches  # noqa: E402
from gharbase.audit_log import _is_sensitive_key, _metadata_tail  # noqa: E402
from gharbase.csv_import import _shown  # noqa: E402
from gharbase.jobs import _RESULT_REDACTED, _scrub_result_string  # noqa: E402
from gharbase_sdk.client import _check_id, _check_secret_value  # noqa: E402
from gharbase_sdk.errors import ValidationError  # noqa: E402

SURR = chr(0xD800)


class LedgerFieldTextsTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(
            ledger._field_texts("a", {"b": "kitab"}),
            [("a", "b"), ("a.b", "kitab")])

    def test_dag_and_cycle_refuse_typed(self):
        dag = ["x"]
        for _ in range(24):
            dag = [dag, dag]
        with self.assertRaises(ledger.LedgerError):
            ledger._field_texts("a", dag)
        cycle = []
        cycle.append(cycle)
        with self.assertRaises(ledger.LedgerError):
            ledger._field_texts("a", cycle)

    def test_absurd_key_and_surrogate_refuse(self):
        for bad in ({1: "x"}, {"k" * 100000: "v"}, SURR, {SURR: "v"}):
            with self.assertRaises(ledger.LedgerError):
                ledger._field_texts("a", bad)


class PilotLoadDemoTest(unittest.TestCase):
    def test_absurd_paths_typed(self):
        for bad in (None, 123, True, 1.5, b"x", [], {}, object(),
                    SURR, "x" * 100000, ""):
            with self.assertRaises(load_demo.DemoLoadError):
                load_demo.load_template(bad)
        for bad in (123, True, 1.5, b"x", [], {}, object(),
                    SURR, "x" * 100000):
            with self.assertRaises(load_demo.DemoLoadError):
                load_demo.find_repo(bad)

    def test_legit_template_loads(self):
        schema, seed = load_demo.load_template(
            REPO / "templates" / "kirana-dukaan")
        self.assertIs(seed["fake_data"], True)
        self.assertIn("tables", schema)


class SdkSecretIdTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_check_secret_value("abc123", "token"),
                         "abc123")
        self.assertEqual(_check_id(42), "42")

    def test_absurd_secret_refused(self):
        for bad in ("x" * 100000, SURR + "abc", None, 123, b"x",
                    [], {}, "a b", "a;b"):
            with self.assertRaises(ValidationError):
                _check_secret_value(bad, "token")

    def test_absurd_id_refused(self):
        for bad in (10 ** 400, 2 ** 63, -1, "x" * 100000, SURR,
                    None, 1.5, [], {}, "a/b"):
            with self.assertRaises(ValidationError) as ctx:
                _check_id(bad)
            self.assertLessEqual(len(str(ctx.exception)), 512)


class AuditMetadataTailTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(_metadata_tail(["csrf", "enabled"]))
        self.assertFalse(_is_sensitive_key("csrf_enabled"))

    def test_absurd_segments_not_tail(self):
        for bad in (None, 123, True, 1.5, b"x", [], {}, object(),
                    [None], [123], ["x" * 100000], SURR):
            self.assertFalse(_metadata_tail(bad))


class JobsScrubResultStringTest(unittest.TestCase):
    def test_legit(self):
        self.assertIn("kitab", _scrub_result_string("kitab theek hai"))

    def test_absurd_redacted_and_bounded(self):
        for bad in (None, 123, True, 1.5, b"x", [], {}, object()):
            self.assertEqual(_scrub_result_string(bad),
                             _RESULT_REDACTED)
        out = _scrub_result_string("x" * 100000)
        self.assertLessEqual(len(out), 65536)
        _scrub_result_string(SURR).encode("utf-8")


class AppEtagShownEvilStrTest(unittest.TestCase):
    def test_legit(self):
        self.assertTrue(_if_none_match_matches(['"abc"'], '"abc"'))
        self.assertEqual(_shown("kitab"), "'kitab'")

    def test_evil_str_no_crash_no_match(self):
        class EvilStr(str):
            def __len__(self):
                raise RuntimeError("evil len")

            def __repr__(self):
                raise RuntimeError("evil repr")

        for bad in (EvilStr('"abc"'), EvilStr("x"), "x" * 100000,
                    SURR, None, 123, [], {}):
            self.assertFalse(_if_none_match_matches([bad], '"abc"'))
            shown = _shown(bad)
            shown.encode("utf-8")
            self.assertLessEqual(len(shown), 200)


if __name__ == "__main__":
    unittest.main()
