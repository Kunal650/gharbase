"""Ledger tests: hash chain, tamper detection, counts, corrections."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ledger  # noqa: E402


def fields(task_id=1, event="ASSIGNED", **over):
    base = {"task_id": task_id, "event": event, "date_ist": "2026-12-27",
            "wave": 2, "attempt": 1, "boss": "Muse"}
    if event == "ASSIGNED":
        base.update(role="Tester", brief="Do a checkable thing",
                    category="Tests, fuzzing, security audits")
    if event in ("DELIVERED", "PASS"):
        base["artifact"] = "wave2/example.md"
    if event in ("REWORK", "REJECT", "BLOCKED", "CORRECTION"):
        base["reason"] = "specific falsifiable reason"
    base.update(over)
    return base


class LedgerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "ledger.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def append(self, **kw):
        return ledger.append_entry(self.path, fields(**kw))

    def rewrite_lines(self, mutate):
        with open(self.path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        lines = mutate(lines)
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


class TestHashChain(LedgerTestCase):
    def test_append_assigns_monotonic_ids_and_chain_verifies(self):
        e1 = self.append(task_id=1)
        e2 = self.append(task_id=1, event="DELIVERED")
        e3 = self.append(task_id=1, event="PASS")
        self.assertEqual([e1["entry_id"], e2["entry_id"], e3["entry_id"]],
                         ["L-000001", "L-000002", "L-000003"])
        self.assertEqual(e1["prev_hash"], ledger.GENESIS_HASH)
        self.assertEqual(e2["prev_hash"], e1["hash"])
        self.assertEqual(e3["prev_hash"], e2["hash"])
        ledger.verify_chain(ledger.read_entries(self.path))  # no raise

    def test_tamper_editing_a_field_breaks_chain(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")

        def mutate(lines):
            entry = json.loads(lines[0])
            entry["brief"] = "Quietly rewritten brief"
            lines[0] = json.dumps(entry, sort_keys=True)
            return lines
        self.rewrite_lines(mutate)
        with self.assertRaisesRegex(ledger.LedgerError, "hash mismatch"):
            ledger.verify_chain(ledger.read_entries(self.path))

    def test_tamper_deleting_a_line_breaks_chain(self):
        self.append(task_id=1)
        self.append(task_id=1, event="REWORK")
        self.append(task_id=1, attempt=2)
        self.append(task_id=1, event="PASS", attempt=2)
        self.rewrite_lines(lambda lines: [lines[0], lines[3]])  # hide REWORK
        with self.assertRaises(ledger.LedgerError):
            ledger.verify_chain(ledger.read_entries(self.path))

    def test_tamper_reordering_lines_breaks_chain(self):
        self.append(task_id=1)
        self.append(task_id=2)
        self.rewrite_lines(lambda lines: [lines[1], lines[0]])
        with self.assertRaises(ledger.LedgerError):
            ledger.verify_chain(ledger.read_entries(self.path))

    def test_append_refuses_to_extend_tampered_ledger(self):
        self.append(task_id=1)
        self.rewrite_lines(lambda lines: [lines[0].replace("Tester", "Faker!")])
        with self.assertRaises(ledger.LedgerError):
            self.append(task_id=2)

    def test_caller_cannot_forge_reserved_fields(self):
        with self.assertRaisesRegex(ledger.LedgerError, "reserved"):
            ledger.append_entry(self.path, fields(hash="f" * 64))


class TestValidation(LedgerTestCase):
    def test_invalid_task_id_event_date_wave(self):
        for over in ({"task_id": 0}, {"task_id": 10001}, {"task_id": "1"},
                     {"event": "MAYBE"}, {"date_ist": "27-12-2026"},
                     {"date_ist": "2026-02-30"}, {"wave": 0}, {"attempt": 0}):
            with self.subTest(over=over):
                with self.assertRaises(ledger.LedgerError):
                    ledger.append_entry(self.path, fields(**over))

    def test_worker_cannot_self_pass(self):
        with self.assertRaisesRegex(ledger.LedgerError, "boss"):
            ledger.append_entry(self.path, fields(event="PASS", boss="worker-7"))

    def test_assigned_needs_role_brief_category(self):
        for missing in ("role", "brief", "category"):
            f = fields()
            del f[missing]
            with self.subTest(missing=missing):
                with self.assertRaises(ledger.LedgerError):
                    ledger.append_entry(self.path, f)

    def test_unknown_category_rejected(self):
        with self.assertRaisesRegex(ledger.LedgerError, "category"):
            self.append(category="Made-up bucket")

    def test_rework_reject_blocked_need_reason(self):
        for event in ("REWORK", "REJECT", "BLOCKED"):
            f = fields(event=event)
            del f["reason"]
            with self.subTest(event=event):
                with self.assertRaisesRegex(ledger.LedgerError, "reason"):
                    ledger.append_entry(self.path, f)

    def test_secret_in_brief_blocks_append(self):
        fake_key = "sk-" + "Ab3dEf6h" * 5  # constructed, never a real key
        with self.assertRaises(ledger.SecretBlocked):
            self.append(brief=f"Use key {fake_key} for the demo")
        self.assertEqual(ledger.read_entries(self.path), [])  # nothing written


class TestCountsAndCorrections(LedgerTestCase):
    def counts(self):
        return ledger.counts(ledger.fold(ledger.read_entries(self.path)))

    def test_count_computation_across_states(self):
        self.append(task_id=1); self.append(task_id=1, event="PASS")
        self.append(task_id=2); self.append(task_id=2, event="REWORK")
        self.append(task_id=3); self.append(task_id=3, event="REJECT")
        self.append(task_id=4); self.append(task_id=4, event="BLOCKED")
        self.append(task_id=5)  # still running
        c = self.counts()
        self.assertEqual((c["passed"], c["rework"], c["rejected"],
                          c["blocked"], c["running"]), (1, 1, 1, 1, 1))
        self.assertEqual(c["total"], 10000)
        # First verdicts: PASS, REWORK, REJECT -> 1/3 first-attempt pass.
        self.assertAlmostEqual(c["first_attempt_pass_rate"], 1 / 3)

    def test_double_pass_rejected(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        with self.assertRaisesRegex(ledger.LedgerError, "exactly once"):
            self.append(task_id=1, event="PASS", attempt=2)
        self.assertEqual(self.counts()["passed"], 1)

    def test_correction_moves_count_down_then_repass_counts_again(self):
        self.append(task_id=1)
        passed = self.append(task_id=1, event="PASS")
        self.assertEqual(self.counts()["passed"], 1)
        self.append(task_id=1, event="CORRECTION", corrects=passed["entry_id"],
                    revised_verdict="REWORK",
                    reason="PASS granted in error: tests were not re-run")
        c = self.counts()
        self.assertEqual(c["passed"], 0)   # count moved DOWN, in public
        self.assertEqual(c["rework"], 1)
        self.append(task_id=1, attempt=2)
        self.append(task_id=1, event="PASS", attempt=2)
        self.assertEqual(self.counts()["passed"], 1)

    def test_correction_without_revised_verdict_keeps_count(self):
        self.append(task_id=1)
        passed = self.append(task_id=1, event="PASS")
        self.append(task_id=1, event="CORRECTION", corrects=passed["entry_id"],
                    reason="Artifact path typo fixed; verdict unchanged")
        self.assertEqual(self.counts()["passed"], 1)

    def test_correction_must_reference_existing_same_task_entry(self):
        self.append(task_id=1)
        self.append(task_id=1, event="PASS")
        with self.assertRaisesRegex(ledger.LedgerError, "does not exist"):
            self.append(task_id=1, event="CORRECTION", corrects="L-000099",
                        revised_verdict="REJECT")
        with self.assertRaisesRegex(ledger.LedgerError, "task_id"):
            self.append(task_id=2, event="CORRECTION", corrects="L-000002",
                        revised_verdict="REJECT")

    def test_rework_then_pass_counts_once_with_history(self):
        self.append(task_id=1)
        self.append(task_id=1, event="REWORK")
        self.append(task_id=1, attempt=2)
        self.append(task_id=1, event="DELIVERED", attempt=2)
        self.append(task_id=1, event="PASS", attempt=2)
        tasks = ledger.fold(ledger.read_entries(self.path))
        self.assertEqual(tasks[1].state, "PASS")
        self.assertEqual(len(tasks[1].history), 5)
        self.assertEqual(self.counts()["passed"], 1)
        self.assertEqual(self.counts()["first_attempt_pass_rate"], 0.0)


class TestScannerH3(LedgerTestCase):
    """Audit H3: entry text can never exempt a ledger entry."""

    FAKE = "sk-" + "Ab3dEf6h" * 5  # constructed, never a real key
    MARKER = "scan-allow: openai-style-key documented fake example"

    def test_marker_plus_credential_same_field_blocked(self):
        with self.assertRaises(ledger.SecretBlocked):
            self.append(brief=f"{self.MARKER} key {self.FAKE}")
        self.assertEqual(ledger.read_entries(self.path), [])

    def test_marker_in_brief_credential_elsewhere_blocked(self):
        # Marker in one field, credential in another: still blocked.
        self.append(task_id=1, brief=f"Scanner fix {self.MARKER}")
        with self.assertRaises(ledger.SecretBlocked):
            self.append(task_id=1, event="REWORK",
                        reason=f"leaked key {self.FAKE} in report")
        with self.assertRaises(ledger.SecretBlocked):
            self.append(task_id=1, event="DELIVERED",
                        artifact=f"wave4/{self.FAKE}.md")
        self.assertEqual(len(ledger.read_entries(self.path)), 1)

    def test_old_reason_only_marker_also_exempts_nothing(self):
        with self.assertRaises(ledger.SecretBlocked):
            self.append(brief=f"scan-allow: fake example {self.FAKE}")

    def test_marker_text_alone_is_just_text(self):
        entry = self.append(brief=f"Fix scanner exemption {self.MARKER}")
        self.assertEqual(entry["entry_id"], "L-000001")
        ledger.validate_ledger(ledger.read_entries(self.path))

    def test_validate_ledger_blocks_handbuilt_exploit_entry(self):
        entry = fields(brief=f"{self.MARKER} {self.FAKE}")
        entry.update(seq=1, entry_id="L-000001",
                     prev_hash=ledger.GENESIS_HASH)
        entry["hash"] = ledger.entry_hash(entry)  # chain-valid, still blocked
        with self.assertRaises(ledger.SecretBlocked):
            ledger.validate_ledger([entry])

    def test_fixture_email_and_phone_in_brief_pass_real_block(self):
        self.append(task_id=1, brief="Fixture owner@example.in phone 9000000001")
        with self.assertRaises(ledger.SecretBlocked):
            self.append(task_id=2, brief="Mail real.person" + "@" + "gmail.com")
        with self.assertRaises(ledger.SecretBlocked):
            self.append(task_id=3, brief="Call 981234567" + "8 today")


if __name__ == "__main__":
    unittest.main()
