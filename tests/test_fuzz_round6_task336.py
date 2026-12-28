"""Fuzzing round 6 (Wave 42, Task 336) regression tests.

Round 6 extended tools/fuzz_harness.py with six targets for
surfaces not yet fuzzed (backup copy, report IO, table schema,
decisions chain, OTP verify, template validation). Two finding
classes, both fixed:

F1 typed-error leaks on absurd/non-string inputs: backup-copy
   non-path source/dest, report write non-JSON/surrogate values
   (the surrogate case left a partial .json behind), table
   schema columns=None and unhashable column type/on_delete,
   decisions invalid-UTF-8 load + absurd in-memory entries,
   OTP lone-surrogate code/ip/app-name, template validator
   non-object schema/seed/table/column/permissions shapes and
   type_ok("real", 10**400) overflow.
F2 state poisoning / partial writes: a surrogate OTP verify
   crashed mid-transaction and poisoned every later verify on
   the connection; report write now serialises both files
   before opening either, so a refusal leaves no partial pair.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "templates"))

ROUND6_TARGETS = [
    "backup_copy", "report_io", "table_schema",
    "decisions_chain", "otp_verify", "template_validate",
]


class FuzzRound6Tests(unittest.TestCase):
    def test_round6_targets_no_crashes(self):
        import fuzz_harness
        report = fuzz_harness.run(
            seed=336, iterations=40, deadline_seconds=180,
            target_names=ROUND6_TARGETS)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        self.assertEqual(report["total_runs"],
                         40 * len(ROUND6_TARGETS))

    def test_typed_refusals(self):
        from gharbase.backup_copy import BackupCopyError, copy_backup
        from gharbase.reports import _human_bytes, write_report
        from gharbase.table_api import Actor, TableAPI, ValidationError

        for bad in (123, None, b"x.zip", ["x"]):
            with self.assertRaises(BackupCopyError):
                copy_backup(bad, "/tmp/out")
            with self.assertRaises(BackupCopyError):
                copy_backup("x.zip", bad)

        self.assertEqual(_human_bytes(10 ** 400), "?")
        self.assertEqual(_human_bytes(float("nan")), "?")
        self.assertEqual(_human_bytes(2048), "2.0 KB")
        with tempfile.TemporaryDirectory() as td:
            for report in ({"cadence": "daily", "text_hi": "x\ud800"},
                           {"cadence": "daily", "text_hi": "x",
                            "v": {1, 2}}):
                with self.assertRaises(ValueError):
                    write_report(Path(td), report, retention=1)
                self.assertEqual(list(Path(td).iterdir()), [])

        api = TableAPI(":memory:")
        try:
            admin = Actor(1, "admin")
            for columns in (None, 123, [{"name": "x",
                                         "type": ["text"]}],
                            [{"name": "x", "type": "text",
                              "on_delete": ["restrict"]}]):
                with self.assertRaises(ValidationError):
                    api.create_table("fuzz_t", columns, admin)
            self.assertNotIn("fuzz_t", api.list_tables(admin))
        finally:
            api.close()

    def test_decisions_and_template_shapes(self):
        import decisions
        import validate_templates as vt

        for bad in (None, "x", {"a": 1}, ["x"], [None]):
            with self.assertRaises(decisions.DecisionError):
                decisions.validate(bad)
            with self.assertRaises(decisions.DecisionError):
                decisions.seal_entries(bad)
        with self.assertRaises(decisions.DecisionError):
            decisions.append_decision("/tmp/nope.jsonl", None)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "d.jsonl"
            path.write_bytes(b"\xff\xfe")
            with self.assertRaises(decisions.DecisionError):
                decisions.load_decisions(str(path))
            self.assertEqual(
                decisions.main(["--decisions", str(path), "--verify"]),
                1)

            tpl = Path(td) / "demo"
            tpl.mkdir()
            (tpl / "GUIDE-hi.md").write_text("guide", encoding="utf-8")
            (tpl / "seed.json").write_text("{}", encoding="utf-8")
            for raw in (b"[1,2]", b"\xff", b'{"tables":["x"]}',
                        b'{"template":"demo","version":true}'):
                (tpl / "schema.json").write_bytes(raw)
                errors, _stats = vt.validate_template(tpl)
                self.assertTrue(errors, raw)
        self.assertFalse(vt.type_ok("real", 10 ** 400))
        self.assertTrue(vt.type_ok("real", 1.5))

    def test_otp_surrogate_does_not_poison(self):
        from gharbase.email_otp import EmailOtpService

        class FakeTransport:
            name = "fake"

            def __init__(self):
                self.messages = []

            def send(self, msg):
                self.messages.append(msg)
                return "fake-1"

            def pending_count(self):
                return len(self.messages)

        transport = FakeTransport()
        service = EmailOtpService(
            ":memory:", transport,
            secret="-".join(["fuzz","otp","secret","abcdefgh","1234567890"]))
        try:
            service.issue_otp("login", "a@example.com",
                              ip="198.51.100.7")
            body = transport.messages[-1].get_content()
            code = next(t for t in body.replace("-", " ").split()
                        if len(t) == 6 and t.isdigit())
            self.assertFalse(service.verify_otp(
                "login", "a@example.com", "12\ud800456"))
            self.assertFalse(service.verify_otp(
                "login", "a@example.com", "1" * 100000))
            self.assertTrue(service.verify_otp(
                "login", "a@example.com", code))
            self.assertFalse(service.verify_otp(
                "login", "a@example.com", code))
        finally:
            service.close()


if __name__ == "__main__":
    unittest.main()
