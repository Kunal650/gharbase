"""Task 54 regression tests: audit M10 (ledger concurrency, typed board
numbers, Markdown injection) closure."""

import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import build_public  # noqa: E402
import chain  # noqa: E402
import ledger  # noqa: E402
import open_books  # noqa: E402
from test_ledger import fields  # noqa: E402


class TestM10(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger_path = os.path.join(self.tmp.name, "ledger.jsonl")
        self.books_path = os.path.join(self.tmp.name, "open-books.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_concurrent_ledger_appends_do_not_fork(self):
        errors = []

        def append(task_id):
            try:
                ledger.append_entry(self.ledger_path,
                                    fields(task_id=task_id))
            except Exception as exc:  # noqa: BLE001 - collected + asserted
                errors.append(exc)

        threads = [threading.Thread(target=append, args=(i,))
                   for i in range(1, 21)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        entries = ledger.read_entries(self.ledger_path)
        self.assertEqual(len(entries), 20)
        ledger.verify_chain(entries)  # seq 1..20, one chain, no fork
        self.assertEqual([e["seq"] for e in entries], list(range(1, 21)))

    def test_concurrent_open_books_appends_do_not_fork(self):
        open_books.init_books(self.books_path)
        errors = []

        def append(n):
            try:
                open_books.append_entry(self.books_path, {
                    "date": "2026-12-27", "type": "user", "amount_paise": 0,
                    "category": "users",
                    "counterparty": f"User #{n}",
                    "note": "evidenced external user",
                    "corrects": None, "approved_by": None,
                })
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=append, args=(i,))
                   for i in range(1, 11)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        entries, totals = open_books.read_and_validate(self.books_path)
        self.assertEqual(len(entries), 11)
        self.assertEqual(totals["users"], 10)

    def test_no_typed_board_numbers(self):
        ledger.append_entry(self.ledger_path, fields(task_id=1))
        ledger.append_entry(self.ledger_path,
                            fields(task_id=1, event="PASS"))
        # Missing open books: refuse, never invent zeros.
        with self.assertRaises(ledger.LedgerError):
            build_public.generate(self.ledger_path)
        open_books.init_books(self.books_path)
        outputs = build_public.generate(self.ledger_path)
        self.assertIn("0 users", outputs["BOARD.md"])
        self.assertIn("Revenue ₹0", outputs["BOARD.md"])
        # The old typed flags are gone (argparse usage error).
        with self.assertRaises(SystemExit):
            build_public.main(["--ledger", self.ledger_path,
                               "--users", "9999"])

    def test_markdown_injection_escaped(self):
        open_books.init_books(self.books_path)
        ledger.append_entry(self.ledger_path, fields(
            task_id=1, brief="[click](https://example.invalid) <script>"))
        outputs = build_public.generate(self.ledger_path)
        text = outputs["LEDGER.md"]
        self.assertNotIn("[click](https://", text)
        self.assertNotIn("<script>", text)
        self.assertIn("\\[click\\]", text)
        self.assertIn("\\<script\\>", text)

    def test_md_escape_unit(self):
        self.assertEqual(chain.md_escape("a|b"), "a\\|b")
        self.assertEqual(chain.md_escape("![x](y)"), "\\!\\[x\\]\\(y\\)")
        self.assertEqual(chain.md_escape("line1\nline2"), "line1 line2")


if __name__ == "__main__":
    unittest.main()
