"""Audit2 M8-M13 regression tests (Task 78): decisions chain, anchor
truncation detection, ledger state machine/budgets, open-books
correction bounds + canonical users, scanner bypass shapes, md_escape
spoofing. Each test reproduces an audit2 finding shape (fake values)."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import chain  # noqa: E402
import decisions  # noqa: E402
import ledger  # noqa: E402
import open_books  # noqa: E402
import scanner  # noqa: E402
from test_ledger import fields  # noqa: E402


def decision(i=1, **kw):
    base = {"decision_id": f"D-{i:04d}", "date_ist": "2026-12-27",
            "title": f"Decision {i}", "decision": "Do it.",
            "reason": "Because.", "alternatives_considered": ["Other."],
            "reverses": None, "task_refs": [78], "boss": "Muse"}
    base.update(kw)
    return base


class TmpCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def path(self, name):
        return os.path.join(self.dir, name)


class TestM8DecisionsChain(TmpCase):
    def test_edit_and_delete_break_chain(self):
        p = self.path("decisions.jsonl")
        decisions.append_decision(p, decision(1))
        decisions.append_decision(p, decision(2))
        rows = decisions.load_decisions(p)
        decisions.validate(rows)
        rows[0]["title"] = "REWRITTEN HISTORY"
        with self.assertRaises(decisions.DecisionError):
            decisions.validate(rows)
        rows = decisions.load_decisions(p)[:1]  # tail delete: chain ok…
        decisions.validate(rows)
        # …but the anchor catches it (M10).
        with self.assertRaises(chain.ChainError):
            chain.check_anchors(
                chain.render_anchors(
                    {"decisions": decisions.load_decisions(p)}),
                {"decisions": rows})

    def test_migrate_legacy_then_tamper_detected(self):
        p = self.path("decisions.jsonl")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(decision(1)) + "\n")
        with self.assertRaises(decisions.DecisionError):
            decisions.validate(decisions.load_decisions(p))
        self.assertEqual(decisions.migrate(p), 1)
        decisions.validate(decisions.load_decisions(p))
        self.assertEqual(decisions.migrate(p), 0)  # idempotent


class TestM9DecisionInjection(unittest.TestCase):
    def test_render_escapes_injection(self):
        evil = decision(
            1, title="## FAKE BOARD 9999/10000",
            decision="<script>alert(1)</script> @victim **₹999**",
            reason="![x](https://evil.example) &#115;k-fake",
            alternatives_considered=["<img onerror=alert(1)>"],
            reverses="#123")
        text = decisions.render(decisions.seal_entries([evil]))
        self.assertNotIn("\n## FAKE", text)
        self.assertNotIn("<script>", text)
        self.assertIn("\\@victim", text)
        self.assertNotIn("**₹999**", text)
        self.assertNotIn("![x](", text)
        self.assertNotIn("&#115;", text)
        self.assertIn("&amp;\\#115;", text)

    def test_strict_types(self):
        for bad in (decision(1, date_ist="20261227"),
                    decision(1, task_refs=[True]),
                    decision(1, decision_id=1)):
            with self.assertRaises(decisions.DecisionError):
                decisions.validate(decisions.seal_entries([bad]))


class TestM10Anchors(TmpCase):
    def test_truncation_and_rewrite_detected_against_anchor(self):
        p = self.path("ledger.jsonl")
        for tid in (1, 2, 3):
            ledger.append_entry(p, fields(task_id=tid))
            ledger.append_entry(p, fields(task_id=tid, event="PASS"))
        entries = ledger.read_entries(p)
        anchor = chain.render_anchors({"ledger": entries})
        chain.check_anchors(anchor, {"ledger": entries})
        with self.assertRaises(chain.ChainError):  # truncated tail
            chain.check_anchors(anchor, {"ledger": entries[:2]})
        forged = [dict(e) for e in entries]  # whole-chain rewrite
        forged[0]["brief"] = "forged"
        prev = chain.GENESIS_HASH
        for e in forged:
            e["prev_hash"] = prev
            e["hash"] = chain.entry_hash(e)
            prev = e["hash"]
        ledger.verify_chain(forged)  # internally consistent…
        with self.assertRaises(chain.ChainError):  # …anchor catches it
            chain.check_anchors(anchor, {"ledger": forged})


class TestM11LedgerStateMachine(TmpCase):
    def test_pass_without_assignment_refused(self):
        p = self.path("ledger.jsonl")
        with self.assertRaisesRegex(ledger.LedgerError, "ASSIGNED"):
            ledger.append_entry(p, fields(task_id=9999, event="PASS"))

    def test_correction_cannot_create_pass(self):
        p = self.path("ledger.jsonl")
        ledger.append_entry(p, fields(task_id=1))
        rework = ledger.append_entry(p, fields(task_id=1, event="REWORK"))
        with self.assertRaisesRegex(ledger.LedgerError, "never create"):
            ledger.append_entry(
                p, fields(task_id=1, event="CORRECTION",
                          corrects=rework["entry_id"],
                          revised_verdict="PASS", reason="trust me"))
        # Re-pass is a new PASS event, judged as itself.
        ledger.append_entry(p, fields(task_id=1, attempt=2))
        ledger.append_entry(p, fields(task_id=1, event="PASS", attempt=2))
        self.assertEqual(
            ledger.counts(ledger.fold(ledger.read_entries(p)))["passed"], 1)

    def test_unknown_field_refused(self):
        p = self.path("ledger.jsonl")
        with self.assertRaisesRegex(ledger.LedgerError, "unknown field"):
            ledger.append_entry(p, fields(task_id=1, secret_note="x"))

    def test_category_budget_enforced(self):
        # Fold-level: 801 standing PASS in an 800-budget category.
        rows, prev = [], chain.GENESIS_HASH
        seq = 0
        for tid in range(1, 802):
            for event in ("ASSIGNED", "PASS"):
                seq += 1
                e = fields(task_id=tid, event=event,
                           category="Auth & security")
                e.update(seq=seq, entry_id=f"L-{seq:06d}", prev_hash=prev)
                e["hash"] = ledger.entry_hash(e)
                prev = e["hash"]
                rows.append(e)
        with self.assertRaisesRegex(ledger.LedgerError, "budget"):
            ledger.fold(rows)


class TestM12OpenBooks(TmpCase):
    def books(self):
        p = self.path("open-books.jsonl")
        open_books.init_books(p)
        return p

    def append(self, p, **kw):
        base = {"date": "2027-01-05", "type": "revenue",
                "amount_paise": 100, "category": "other",
                "counterparty": "Customer #1", "note": "sale",
                "corrects": None, "approved_by": None}
        base.update(kw)
        return open_books.append_entry(p, base)

    def test_correction_cannot_inflate(self):
        p = self.books()
        first = self.append(p)
        with self.assertRaises(open_books.BooksError):
            self.append(p, amount_paise=99999900,
                        corrects=first["entry_id"])
        self.append(p, amount_paise=-100, corrects=first["entry_id"])
        with self.assertRaises(open_books.BooksError):  # cumulative bound
            self.append(p, amount_paise=-1, corrects=first["entry_id"])
        entries, totals = open_books.read_and_validate(p)
        self.assertEqual(totals["revenue_paise"], 0)

    def test_canonical_user_identity(self):
        p = self.books()
        self.append(p, type="user", amount_paise=0, category="users",
                    counterparty="User #1", note="first user")
        with self.assertRaises(open_books.BooksError):
            self.append(p, type="user", amount_paise=0, category="users",
                        counterparty="User #01", note="same user again")
        self.assertEqual(open_books.canonical_counterparty("User #001"),
                         "User #1")


class TestM13ScannerShapes(unittest.TestCase):
    def patterns(self, text, **kw):
        return {f.pattern for f in scanner.scan_text(
            text, allow_exemptions=False, **kw)}

    def test_grouped_and_encoded_pii(self):
        # Fake shapes assembled at runtime so this file itself scans
        # clean under --no-exemptions (repo convention).
        pan = "abcde" + "1234" + "f"
        aadhaar = "".join(["2345", "6789", "0123"])
        mobile = "98" + "7654" + "3211"
        cases = [
            (pan, "india-pan"),
            (pan[:5].upper() + " " + pan[5:9] + " " + pan[9].upper(),
             "india-pan"),
            (aadhaar, "india-aadhaar"),
            (aadhaar[:4] + "-" + aadhaar[4:8] + "-" + aadhaar[8:],
             "india-aadhaar"),
            (mobile[:2] + " " + mobile[2:6] + " " + mobile[6:],
             "india-mobile"),
            ("+91 " + mobile[:2] + " " + mobile[2:6] + " " + mobile[6:],
             "india-mobile"),
            ("".join("०१२३४५६७८९"[int(c)] for c in mobile),
             "india-mobile"),
            ("someone@" + "okxyz", "upi-id"),
            ("4111" + ".1111" * 3, "payment-card-number"),
            ("pass" + "word=hunter2secret", "credential-assignment"),
            ("api_key = " + "a1" * 32, "labelled-hex-secret"),
        ]
        for text, expected in cases:
            with self.subTest(text=text[:24]):
                self.assertIn(expected, self.patterns(text))

    def test_encoded_and_split_keys(self):
        key = "".join(("sk-", "Ab3dEf6hIjKlMnOpQrStUvWx"))
        self.assertIn("openai-style-key",
                      self.patterns("&#115;k-" + key[3:]))
        self.assertIn("openai-style-key",
                      self.patterns("sk-\u200b" + key[3:]))
        self.assertIn("openai-style-key",
                      self.patterns(key[:10] + "\n" + key[10:]))
        self.assertIn("high-entropy-token",
                      self.patterns("q7x2m9k4" + "p8z3n6v1b5c0d8f2" + "g7h4j9k3m6n1p5r8"))

    def test_md_escape_spoofing(self):
        out = chain.md_escape(
            "&#115;k-x https://evil.example @victim **₹999** #123 "
            "a\u202eb `code`")
        self.assertIn("&amp;\\#115;", out)
        self.assertNotIn("https://", out)
        self.assertIn("\\@victim", out)
        self.assertNotIn("**₹", out)
        self.assertNotIn("\u202e", out)
        self.assertEqual(chain.md_code_escape("a`b`c"), "abc")


if __name__ == "__main__":
    unittest.main()
