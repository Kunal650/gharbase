"""Task 32 tests: open-books ledger, weekly report, board integration.

Run: python3 -m unittest discover -s tools/tests -v   (from repo root)
Fake PII shapes are assembled at runtime so this file itself never
contains a literal PAN/UPI/phone/email for scanners to flag.
"""

from __future__ import annotations

import inspect
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))  # tools/

import board as board_mod
import chain
import open_books
import task_ledger
import weekly_report

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..")
ROOT = os.path.join(HERE, "..", "..")  # repo root (public/ lives here)

FAKE_PAN = "ABCDE" + "1234" + "F"
FAKE_UPI = "someone" + "@" + "okhdfcbank"
FAKE_PHONE = "98" + "76543210"
FAKE_EMAIL = "person" + "@" + "gmail.com"
FAKE_AADHAAR = "2345" + " " + "6789" + " " + "0123"


def make_ledger(specs):
    """Build a hash-chained task-ledger entry list from field dicts."""
    entries = []
    for fields in specs:
        entries.append(chain.seal(entries, task_ledger.PREFIX, fields))
    return entries


def task_entry(task_id, event, day="2026-12-22", wave=1, attempt=1, **kw):
    fields = {"task_id": task_id, "event": event, "date_ist": day,
              "wave": wave, "attempt": attempt, "boss": "Muse"}
    fields.update(kw)
    return fields


def assigned(task_id, day="2026-12-22", wave=1, brief="Thing"):
    # Audit10 platform M2: standalone board/weekly fold is strict
    # now (ASSIGNED before verdict, category required) -- fixtures
    # must be legitimate ledger shapes, not PASS-only shortcuts.
    return task_entry(task_id, "ASSIGNED", day=day, wave=wave,
                      role="Engineer", brief=brief,
                      category="Core platform")


class BooksCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.books = os.path.join(self.tmp.name, "open-books.jsonl")
        open_books.init_books(self.books)

    def tearDown(self):
        self.tmp.cleanup()

    def entries(self):
        return chain.read_entries(self.books)

    def append(self, **kw):
        fields = {"date": "2027-01-05", "type": "revenue",
                  "amount_paise": 299900, "category": "setup-service",
                  "counterparty": "Customer #1", "note": "Setup sprint settled"}
        fields.update(kw)
        return open_books.append_entry(self.books, fields)


class TestOpeningAndTotals(BooksCase):
    def test_opening_entry_is_zero_zero_dated_2026_12_27(self):
        entries, t = open_books.read_and_validate(self.books)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["entry_id"], "B-000001")
        self.assertEqual(entries[0]["date"], "2026-12-27")
        self.assertEqual(entries[0]["type"], "opening")
        self.assertEqual(t, {"revenue_paise": 0, "cost_paise": 0,
                             "net_paise": 0, "users": 0, "entries": 1})

    def test_init_refuses_overwrite(self):
        with self.assertRaises(open_books.BooksError):
            open_books.init_books(self.books)

    def test_append_before_opening_refused(self):
        path = os.path.join(self.tmp.name, "empty.jsonl")
        with self.assertRaises(open_books.BooksError):
            open_books.append_entry(path, {
                "date": "2027-01-05", "type": "revenue", "amount_paise": 100,
                "category": "support", "counterparty": "Customer #1",
                "note": "x"})

    def test_revenue_cost_user_totals_derived(self):
        self.append()
        self.append(type="cost", amount_paise=49900, category="hosting",
                    counterparty="Example Hosting Co",
                    note="VPS month", approved_by="Kunal")
        self.append(type="user", amount_paise=0, category="users",
                    counterparty="User #1", note="Installed and ran it; "
                    "evidence on file")
        _, t = open_books.read_and_validate(self.books)
        self.assertEqual(t["revenue_paise"], 299900)
        self.assertEqual(t["cost_paise"], 49900)
        self.assertEqual(t["net_paise"], 250000)
        self.assertEqual(t["users"], 1)

    def test_format_inr(self):
        self.assertEqual(open_books.format_inr(0), "₹0")
        self.assertEqual(open_books.format_inr(299900), "₹2,999")
        self.assertEqual(open_books.format_inr(149950), "₹1,499.50")
        self.assertEqual(open_books.format_inr(-50000), "-₹500")
        self.assertEqual(open_books.format_inr(5), "₹0.05")

    def test_correction_moves_total_down(self):
        first = self.append()
        self.append(amount_paise=-299900, corrects=first["entry_id"],
                    note="Refund issued; original entry stays visible")
        _, t = open_books.read_and_validate(self.books)
        self.assertEqual(t["revenue_paise"], 0)

    def test_correction_beyond_recorded_refused(self):
        first = self.append()
        with self.assertRaises(open_books.BooksError):
            self.append(amount_paise=-300000, corrects=first["entry_id"],
                        note="Too much back")

    def test_duplicate_user_refused(self):
        self.append(type="user", amount_paise=0, category="users",
                    counterparty="User #1", note="Evidence on file")
        with self.assertRaises(open_books.BooksError):
            self.append(type="user", amount_paise=0, category="users",
                        counterparty="User #1", note="Same person again")

    def test_second_opening_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(type="opening", amount_paise=0, category="opening",
                        counterparty="none", note="Again")


class TestChainTamper(BooksCase):
    def _rewrite(self, entries):
        with open(self.books, "w", encoding="utf-8") as fh:
            for e in entries:
                fh.write(chain.canonical(e) + "\n")

    def test_tampered_amount_detected(self):
        self.append()
        entries = self.entries()
        entries[1]["amount_paise"] = 99999900  # inflate revenue silently
        self._rewrite(entries)
        with self.assertRaises(chain.ChainError):
            open_books.read_and_validate(self.books)

    def test_deleted_line_detected(self):
        self.append()
        self.append(counterparty="Customer #2", note="Second sprint")
        entries = self.entries()
        self._rewrite([entries[0], entries[2]])
        with self.assertRaises(chain.ChainError):
            open_books.read_and_validate(self.books)

    def test_reordered_lines_detected(self):
        self.append()
        entries = self.entries()
        self._rewrite([entries[1], entries[0]])
        with self.assertRaises(chain.ChainError):
            open_books.read_and_validate(self.books)

    def test_append_onto_tampered_books_refused(self):
        self.append()
        entries = self.entries()
        entries[1]["note"] = "edited history"
        self._rewrite(entries)
        with self.assertRaises(chain.ChainError):
            self.append(counterparty="Customer #2", note="New sale")


class TestPIIBlocked(BooksCase):
    def assert_blocked_and_untouched(self, **kw):
        with open(self.books, encoding="utf-8") as fh:
            before = fh.read()
        with self.assertRaises(open_books.BooksError):
            self.append(**kw)
        with open(self.books, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), before)

    def test_pan_in_note_blocked(self):
        self.assert_blocked_and_untouched(note=f"PAN {FAKE_PAN} on file")

    def test_upi_in_counterparty_blocked(self):
        self.assert_blocked_and_untouched(counterparty=FAKE_UPI)

    def test_upi_in_note_blocked(self):
        self.assert_blocked_and_untouched(note=f"Paid via {FAKE_UPI}")

    def test_phone_in_note_blocked(self):
        self.assert_blocked_and_untouched(note=f"Call {FAKE_PHONE}")

    def test_email_in_note_blocked(self):
        self.assert_blocked_and_untouched(note=f"Receipt to {FAKE_EMAIL}")

    def test_aadhaar_in_note_blocked(self):
        self.assert_blocked_and_untouched(note=f"ID {FAKE_AADHAAR}")

    def test_real_name_counterparty_blocked(self):
        # Anonymised allowlist: a person's name is not a counterparty.
        self.assert_blocked_and_untouched(counterparty="Ramesh Kumar")

    def test_scanner_findings_are_redacted(self):
        findings = open_books.scan_text(f"note {FAKE_PAN} {FAKE_PHONE}")
        self.assertTrue(findings)
        for f in findings:
            self.assertNotIn(FAKE_PAN, f)
            self.assertNotIn(FAKE_PHONE, f)


class TestFieldValidation(BooksCase):
    def test_float_amount_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(amount_paise=2999.0)

    def test_bool_amount_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(amount_paise=True)

    def test_zero_revenue_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(amount_paise=0)

    def test_cost_without_kunal_approval_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(type="cost", amount_paise=10000, category="domain",
                        counterparty="Example Registrar", note="Domain")

    def test_unknown_field_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(invoice_number="INV-1")

    def test_reserved_chain_fields_cannot_be_forged(self):
        with self.assertRaises(chain.ChainError):
            self.append(hash="0" * 64)

    def test_wrong_category_refused(self):
        with self.assertRaises(open_books.BooksError):
            self.append(category="hosting")  # cost category on revenue


class TestWeeklyReport(BooksCase):
    def synthetic(self):
        # Merge v65: Audit18 platform L10 made open-books dates
        # monotonic, and the opening entry is dated 2026-12-27,
        # so this fixture now lives in W53 (from 2026-12-28) with
        # every books entry chronological after the opening.
        ledger = make_ledger([
            assigned(5, day="2026-12-21", brief="Earlier thing"),
            task_entry(5, "PASS", day="2026-12-21",  # previous week
                       artifact="wave1/t5.md"),
            assigned(1, day="2026-12-29", brief="Build thing"),
            task_entry(1, "PASS", day="2026-12-29",
                       artifact="wave1/task01.md"),
            assigned(2, day="2026-12-30", brief="Second thing"),
            task_entry(2, "PASS", day="2026-12-30", artifact="wave1/t2.md"),
            assigned(3, day="2026-12-31", brief="Third thing"),
            task_entry(3, "REWORK", day="2026-12-31",
                       reason="Tests missing for edge case"),
            assigned(4, day="2026-12-31", brief="Fourth thing"),
            task_entry(4, "REJECT", day="2026-12-31",
                       reason="Padded micro-task, no real outcome"),
            assigned(6, day="2027-01-02", wave=2, brief="Next thing"),
        ])
        self.append(date="2026-12-27", counterparty="Customer #2",
                    amount_paise=100000, note="Earlier week sale")
        self.append(date="2026-12-30")  # in week: revenue ₹2,999
        self.append(date="2026-12-31", type="cost", amount_paise=49900,
                    category="hosting", counterparty="Example Hosting Co",
                    note="VPS", approved_by="Kunal")
        self.append(date="2027-01-01", type="user", amount_paise=0,
                    category="users", counterparty="User #1",
                    note="Evidence on file")
        return ledger, self.entries()

    def test_report_numbers_match_inputs(self):
        ledger, books = self.synthetic()
        report = weekly_report.generate_report(
            ledger, books, date(2026, 12, 28))
        self.assertIn("2026-W53", report)
        # Standing: 3 passed (incl. previous week) of 10,000.
        self.assertIn("3 / 10,000 tasks passed", report)
        self.assertIn("1 users", report)
        self.assertIn("Revenue ₹3,999", report)   # 299900+100000 paise
        self.assertIn("Cost ₹499", report)
        # This week only: +2 PASS, 1 REWORK, 1 REJECT.
        self.assertIn("+2 PASS · 1 REWORK · 1 REJECT · 0 BLOCKED", report)
        self.assertIn("in ₹2,999 · out ₹499 · net ₹2,500", report)
        # Failures listed with reasons, visible.
        self.assertIn("Task 3 — REWORK", report)
        self.assertIn("Tests missing for edge case", report)
        self.assertIn("Task 4 — REJECT", report)
        self.assertIn("Padded micro-task", report)
        # Next wave derived from running task 6 in wave 2.
        self.assertIn("In flight (wave 2): task 6", report)
        self.assertIn("Zero hand-typed numbers", report)

    def test_report_is_deterministic(self):
        ledger, books = self.synthetic()
        a = weekly_report.generate_report(ledger, books, date(2026, 12, 28))
        b = weekly_report.generate_report(ledger, books, date(2026, 12, 28))
        self.assertEqual(a, b)

    def test_zero_state_report_is_honest(self):
        books = self.entries()  # opening only
        report = weekly_report.generate_report([], books, date(2026, 12, 28))
        self.assertIn("0 / 10,000 tasks passed (0%) · 0 users · "
                      "Revenue ₹0 · Cost ₹0", report)
        self.assertIn("+0 PASS · 0 REWORK · 0 REJECT", report)
        self.assertIn("Nothing has passed yet", report)
        self.assertIn("revenue ₹0, cost ₹0", report)
        self.assertIn("No tasks are in the ledger yet", report)

    def test_report_refuses_tampered_ledger(self):
        ledger, books = self.synthetic()
        ledger[1]["event"] = "REJECT"  # rewrite history
        with self.assertRaises(chain.ChainError):
            weekly_report.generate_report(ledger, books, date(2026, 12, 21))

    def test_report_refuses_tampered_books(self):
        ledger, books = self.synthetic()
        books[1]["amount_paise"] = 1
        with self.assertRaises(chain.ChainError):
            weekly_report.generate_report(ledger, books, date(2026, 12, 21))


class TestBoardIntegration(BooksCase):
    def test_board_has_no_typed_number_parameters(self):
        params = set(inspect.signature(board_mod.render_board).parameters)
        self.assertEqual(params, {"ledger_entries", "book_entries"})
        params = set(inspect.signature(board_mod.board_line).parameters)
        self.assertEqual(params, {"ledger_entries", "book_entries"})

    def test_board_users_revenue_cost_come_from_books(self):
        ledger = make_ledger([
            assigned(1, brief="Build thing"),
            task_entry(1, "PASS", artifact="wave1/task01.md")])
        zero = board_mod.render_board(ledger, self.entries())
        self.assertIn("1 / 10,000 tasks passed (0.01%) · 0 users · "
                      "Revenue ₹0 · Cost ₹0", zero)
        self.append()
        self.append(type="user", amount_paise=0, category="users",
                    counterparty="User #1", note="Evidence on file")
        # Same ledger, changed books -> board money/users change with no
        # other input. That is the integration proof.
        after = board_mod.render_board(ledger, self.entries())
        self.assertIn("1 users · Revenue ₹2,999 · Cost ₹0", after)

    def test_board_refuses_tampered_books(self):
        books = self.entries()
        books[0]["note"] = "edited"
        with self.assertRaises(chain.ChainError):
            board_mod.render_board([], books)


class TestCLI(BooksCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, *args], cwd=TOOLS, capture_output=True,
            text=True, timeout=60)

    def test_cli_verify_board_report_roundtrip(self):
        ledger_path = os.path.join(self.tmp.name, "ledger.jsonl")
        entries = make_ledger([
            assigned(1, brief="Build thing"),
            task_entry(1, "PASS", artifact="wave1/task01.md")])
        with open(ledger_path, "w", encoding="utf-8") as fh:
            for e in entries:
                fh.write(chain.canonical(e) + "\n")
        board_path = os.path.join(self.tmp.name, "BOARD.md")
        report_path = os.path.join(self.tmp.name, "2026-W52.md")

        r = self.run_cli("open_books.py", "verify", "--books", self.books)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("revenue ₹0", r.stdout)

        r = self.run_cli("board.py", "--ledger", ledger_path,
                         "--open-books", self.books, "--out", board_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_cli("board.py", "--ledger", ledger_path,
                         "--open-books", self.books, "--check", board_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Hand-edit the board -> check must fail.
        with open(board_path, "a", encoding="utf-8") as fh:
            fh.write("Revenue ₹1,00,000 (trust me)\n")
        r = self.run_cli("board.py", "--ledger", ledger_path,
                         "--open-books", self.books, "--check", board_path)
        self.assertEqual(r.returncode, 1)

        r = self.run_cli("weekly_report.py", "--ledger", ledger_path,
                         "--open-books", self.books,
                         "--week-start", "2026-12-21", "--out", report_path)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(report_path, encoding="utf-8") as fh:
            self.assertIn("1 / 10,000 tasks passed", fh.read())

    def test_cli_append_pii_blocked_exit_1(self):
        r = self.run_cli(
            "open_books.py", "append", "--books", self.books,
            "--date", "2027-01-05", "--type", "revenue",
            "--amount-paise", "10000", "--category", "support",
            "--counterparty", "Customer #1", "--note", f"PAN {FAKE_PAN}")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(FAKE_PAN, r.stderr)  # redacted in output too
        self.assertEqual(len(self.entries()), 1)  # nothing appended

    def test_seeded_public_books_verify(self):
        seeded = os.path.join(ROOT, "public", "open-books.jsonl")
        entries, t = open_books.read_and_validate(seeded)
        self.assertEqual(entries[0]["date"], "2026-12-27")
        self.assertEqual(t["revenue_paise"], 0)
        self.assertEqual(t["cost_paise"], 0)
        self.assertEqual(t["users"], 0)
        # And the seeded file is exactly one opening entry, JSONL-clean.
        with open(seeded, encoding="utf-8") as fh:
            lines = [json.loads(line) for line in fh if line.strip()]
        self.assertEqual(len(lines), 1)


if __name__ == "__main__":
    unittest.main()
