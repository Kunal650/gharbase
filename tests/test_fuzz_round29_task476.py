"""Fuzz round 29 (Task 476): proxy allowed-hosts echo, decisions
poisoned entries, board/chain md-escape bound, storage char-ref
strip, reports dir/human-bytes, hindi expand/fold surrogate."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import chain  # noqa: E402
import decisions  # noqa: E402
from gharbase.board import _md_escape  # noqa: E402
from gharbase.hindi_search import expand_term, fold_text  # noqa: E402
from gharbase.proxy import (  # noqa: E402
    ProxyConfigError, normalise_allowed_hosts)
from gharbase.reports import _human_bytes, _reports_dir_path  # noqa: E402
from gharbase.storage import (  # noqa: E402
    _char_ref_code, _strip_url_controls, _xml_unescape_value)


class ProxyAllowedHostsEchoTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(
            normalise_allowed_hosts(["Meri-Dukaan.example.com:8443"]),
            ("meri-dukaan.example.com:8443",))

    def test_absurd_echo_bounded_encodable(self):
        class Evil(str):
            def __repr__(self):
                raise RuntimeError("boom")

        for value in (["x" * 100000], ["\ud800" * 1000], [None],
                      [Evil("bad host!")], "x" * 100000,
                      ["a.example.com"] * 100000):
            with self.assertRaises(ProxyConfigError) as ctx:
                normalise_allowed_hosts(value)
            str(ctx.exception).encode("utf-8")
            self.assertLessEqual(len(str(ctx.exception)), 512)


class DecisionsPoisonedEntriesTest(unittest.TestCase):
    BASE = {"decision_id": "D-0001", "date_ist": "2026-12-29",
            "title": "t", "decision": "d", "reason": "r",
            "alternatives_considered": ["a"], "reverses": None,
            "task_refs": [476], "boss": "Muse"}

    def test_legit(self):
        sealed = decisions.seal_entries([dict(self.BASE)])
        decisions.validate(sealed)
        self.assertIn("D-0001", decisions.render(sealed))

    def test_poisoned_refused_bounded(self):
        muts = [{"title": "x" * 100000},
                {"alternatives_considered": ["a"] * 100000},
                {"decision_id": "x" * 100000},
                {"date_ist": "x" * 100000},
                {"task_refs": [476] * 100000},
                {"reverses": "x" * 100000}]
        for mut in muts:
            entry = dict(self.BASE)
            entry.update(mut)
            with self.assertRaises(decisions.DecisionError) as ctx:
                decisions.validate(decisions.seal_entries([entry]))
            self.assertLessEqual(len(str(ctx.exception)), 512)
        extra = dict(decisions.seal_entries([dict(self.BASE)])[0])
        extra["k" * 100000] = 1
        with self.assertRaises(decisions.DecisionError) as ctx:
            decisions.validate([extra])
        self.assertLessEqual(len(str(ctx.exception)), 512)


class MdEscapeBoundTest(unittest.TestCase):
    def test_twins_bounded(self):
        self.assertEqual(_md_escape("a|b"), "a\\|b")
        for value in ("x" * 100000, "\ud800" * 1000, None, 123):
            for out in (_md_escape(value), chain.md_escape(value),
                        chain.md_code_escape(value)):
                out.encode("utf-8")
                self.assertLessEqual(len(out), 8192)
            self.assertEqual(_md_escape(value), chain.md_escape(value))


class StorageCharRefStripTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_xml_unescape_value("&#106;avascript"),
                         "javascript")
        self.assertEqual(_strip_url_controls("java\tscript:"),
                         "javascript:")

    def test_absurd(self):
        for value in (None, 123, True, b"x", [], {}, "\ud800",
                      object()):
            self.assertIsNone(_char_ref_code(value))
            _strip_url_controls(value).encode("utf-8")


class ReportsDirHumanBytesTest(unittest.TestCase):
    def test_legit(self):
        self.assertEqual(_human_bytes(2048), "2.0 KB")
        self.assertEqual(_reports_dir_path("reports"), Path("reports"))

    def test_absurd(self):
        for value in (None, 123, b"x", "\ud800", "x" * 100000,
                      "", ".", "./"):
            with self.assertRaises(ValueError):
                _reports_dir_path(value)
        for size in (None, True, 1.5, -1, float("nan"),
                     float("inf"), 10 ** 400, "5"):
            self.assertEqual(_human_bytes(size), "?")


class HindiExpandFoldSurrogateTest(unittest.TestCase):
    def test_legit(self):
        self.assertIn("kitab", expand_term("किताब"))
        self.assertEqual(fold_text("RAM"), "ram")

    def test_surrogate_not_question_needle(self):
        self.assertEqual(fold_text("\ud800"), "")
        self.assertEqual(expand_term("\ud800"), [])
        self.assertNotIn("?", expand_term("a\ud800b"))


if __name__ == "__main__":
    unittest.main()
