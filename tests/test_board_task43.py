"""Task 43 board-wiring tests: generated, never typed, honest on failure.

Run: python3 -m unittest tests.test_board_task43 -v
(or discover -s tests). Stdlib only, offline, fake data only.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.board import build_board, render_board_md  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
GENESIS = "0" * 64


def seal_all(prefix: str, rows: list[dict]) -> list[dict]:
    """Independently hash-chain rows (test-side, not board code)."""
    out, prev = [], GENESIS
    for i, row in enumerate(rows, start=1):
        entry = dict(row)
        entry["seq"] = i
        entry["entry_id"] = f"{prefix}-{i:06d}"
        entry["prev_hash"] = prev
        body = json.dumps(entry, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False)
        entry["hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
        prev = entry["hash"]
        out.append(entry)
    return out


def write_jsonl(path: Path, entries: list[dict]) -> None:
    path.write_text("".join(
        json.dumps(e, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False) + "\n" for e in entries),
        encoding="utf-8")


def ledger_row(task_id, event, category="Core platform", **kw):
    row = {"task_id": task_id, "event": event, "date_ist": "2026-12-27",
           "wave": 6, "attempt": 1, "boss": "Muse", "role": "Tester",
           "brief": f"task {task_id} {event}", "artifact": "x/",
           "reason": "fixture reason",
           "category": category}
    row.update(kw)
    return row


def opening_row():
    return {"date": "2026-12-27", "type": "opening", "amount_paise": 0,
            "category": "opening", "counterparty": "none",
            "note": "Opening balance: revenue ₹0, cost ₹0, users 0.",
            "corrects": None, "approved_by": None}


def shipped_counts() -> dict:
    """Fold the shipped ledger test-side: standing state per task.

    Totals are DERIVED, never hardcoded — a merge that appends PASS or
    CORRECTION entries must not need a test edit to stay green (the
    stale-hardcode failure found by Tasks 106/115 clean-clone).
    """
    standing = {}
    for line in (ROOT / "public/ledger.jsonl").read_text(
            encoding="utf-8").splitlines():
        e = json.loads(line)
        if e["event"] == "CORRECTION":
            if e.get("revised_verdict"):
                standing[e["task_id"]] = e["revised_verdict"]
        elif e["event"] == "ASSIGNED":
            standing.setdefault(e["task_id"], "RUNNING")
        else:
            standing[e["task_id"]] = e["event"]
    counts = {}
    for state in standing.values():
        counts[state] = counts.get(state, 0) + 1
    return counts


class BoardCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.public = Path(self.tmp.name) / "public"
        self.public.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, ledger_rows, book_rows):
        write_jsonl(self.public / "ledger.jsonl",
                    seal_all("L", ledger_rows))
        write_jsonl(self.public / "open-books.jsonl",
                    seal_all("B", book_rows))


class TestShippedBoard(BoardCase):
    def test_shipped_board_matches_ledger_and_books_inputs(self):
        # Independent fold of the shipped files (not board.py logic):
        ledger = [json.loads(l) for l in
                  (ROOT / "public/ledger.jsonl").read_text().splitlines()]
        books = [json.loads(l) for l in
                 (ROOT / "public/open-books.jsonl").read_text().splitlines()]
        standing = {}
        for e in ledger:
            standing[e["task_id"]] = e
        passed = [e for e in standing.values() if e["event"] == "PASS"]
        board = build_board(ROOT / "public")
        self.assertEqual(board["status"], "ok")
        self.assertTrue(board["generated"])
        self.assertEqual(board["source"], "ledger+open-books")
        self.assertIsNone(board["error"])
        self.assertEqual(board["tasks_passed"], len(passed))
        self.assertEqual(board["tasks_passed"], shipped_counts()["PASS"])
        self.assertEqual(board["tasks_total"], 10000)
        self.assertEqual(board["ledger_entries"], len(ledger))
        self.assertEqual(board["ledger_head"], ledger[-1]["hash"][:12])
        self.assertEqual(board["books_entries"], len(books))
        self.assertEqual(board["books_head"], books[-1]["hash"][:12])
        # Users/revenue/cost derived from books, shown as honest zeros.
        self.assertEqual(board["users"], 0)
        self.assertEqual(board["revenue_paise"], 0)
        self.assertEqual(board["cost_paise"], 0)
        self.assertEqual(board["revenue_inr"], 0)
        self.assertEqual(board["cost_inr"], 0)
        # Categories: every passed task accounted for exactly once.
        cat_sum = sum(r["passed"] for r in board["categories"])
        self.assertEqual(cat_sum + board["uncategorised_passed"],
                         board["tasks_passed"])
        self.assertEqual(board["uncategorised_passed"], 0)  # Task 48 re-seed categorised Wave 1 too
        self.assertEqual(sum(r["budget"] for r in board["categories"]),
                         10000)
        # Every entry carries a locked category.
        for e in ledger:
            if e["event"] in ("ASSIGNED", "PASS"):
                self.assertIn(e["category"],
                              {r["category"] for r in board["categories"]})

    def test_render_board_md_matches_api_numbers(self):
        board = build_board(ROOT / "public")
        md = render_board_md(board)
        passed = shipped_counts()["PASS"]
        self.assertIn(f"{passed} / 10,000 tasks passed "
                      f"({passed / 100:.2f}%)", md)
        self.assertIn("0 users", md)
        self.assertIn("Revenue ₹0", md)
        shipped = (ROOT / "public/BOARD.md").read_text(encoding="utf-8")
        self.assertIn(f"{passed} / 10,000 tasks passed "
                      f"({passed / 100:.2f}%)", shipped)
        self.assertIn("open-books.jsonl", shipped)


class TestDerivedNumbers(BoardCase):
    def test_counts_categories_and_money_all_derived(self):
        self.write(
            [ledger_row(1, "ASSIGNED", "Core platform"),
             ledger_row(1, "PASS", "Core platform"),
             ledger_row(2, "ASSIGNED", "SDKs"),
             ledger_row(2, "PASS", "SDKs"),
             ledger_row(3, "ASSIGNED", "SDKs"),
             ledger_row(3, "REWORK", "SDKs"),
             ledger_row(4, "ASSIGNED", "Core platform"),
             ledger_row(4, "REJECT", "Core platform"),
             ledger_row(5, "ASSIGNED", "Core platform"),
             ledger_row(5, "BLOCKED", "Core platform"),
             ledger_row(6, "ASSIGNED", "Core platform"),
             ledger_row(7, "ASSIGNED", "Core platform"),
             ledger_row(7, "PASS", "Core platform"),
             # Correction moves the passed count DOWN in public.
             ledger_row(7, "CORRECTION", "Core platform",
                        corrects="L-000013", revised_verdict="REWORK")],
            [opening_row(),
             {"date": "2027-01-05", "type": "revenue",
              "amount_paise": 299900, "category": "setup-service",
              "counterparty": "Customer #1", "note": "Setup sprint",
              "corrects": None, "approved_by": None},
             {"date": "2027-01-06", "type": "cost", "amount_paise": 49950,
              "category": "hosting", "counterparty": "Example Host",
              "note": "VPS month", "corrects": None,
              "approved_by": "Kunal"},
             {"date": "2027-01-06", "type": "user", "amount_paise": 0,
              "category": "users", "counterparty": "User #1",
              "note": "First evidenced user", "corrects": None,
              "approved_by": None}])
        board = build_board(self.public)
        self.assertEqual(board["status"], "ok")
        self.assertEqual(board["tasks_passed"], 2)
        self.assertEqual(board["tasks_rework"], 2)
        self.assertEqual(board["tasks_rejected"], 1)
        self.assertEqual(board["tasks_blocked"], 1)
        self.assertEqual(board["tasks_running"], 1)
        cats = {r["category"]: r["passed"] for r in board["categories"]}
        self.assertEqual(cats["Core platform"], 1)
        self.assertEqual(cats["SDKs"], 1)
        self.assertEqual(board["users"], 1)
        self.assertEqual(board["revenue_paise"], 299900)
        self.assertEqual(board["revenue_inr"], 2999)
        self.assertEqual(board["cost_paise"], 49950)
        self.assertEqual(board["cost_inr"], 499.5)
        self.assertEqual(board["net_paise"], 249950)

    def test_zero_state_is_generated_not_unavailable(self):
        # Empty ledger file + opening-only books = honest zeros.
        (self.public / "ledger.jsonl").write_text("", encoding="utf-8")
        write_jsonl(self.public / "open-books.jsonl",
                    seal_all("B", [opening_row()]))
        board = build_board(self.public)
        self.assertEqual(board["status"], "ok")
        self.assertTrue(board["generated"])
        self.assertEqual(board["tasks_passed"], 0)
        self.assertEqual(board["tasks_total"], 10000)
        self.assertEqual(board["users"], 0)
        self.assertEqual(board["revenue_inr"], 0)
        self.assertEqual(board["cost_inr"], 0)
        self.assertIsNone(board["first_attempt_pass_rate"])


class TestHonestFailure(BoardCase):
    def assert_unavailable(self, board, code, filename):
        self.assertEqual(board["status"], "unavailable")
        self.assertFalse(board["generated"])
        self.assertEqual(board["source"], "unavailable")
        self.assertEqual(board["error"]["code"], code)
        self.assertEqual(board["error"]["file"], filename)
        for key in ("tasks_passed", "tasks_total", "users",
                    "revenue_paise", "cost_paise", "revenue_inr",
                    "cost_inr", "categories"):
            self.assertIsNone(board[key], key)  # never invented, not zero

    def test_tampered_ledger_reported(self):
        self.write([ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")], [opening_row()])
        path = self.public / "ledger.jsonl"
        path.write_text(path.read_text().replace("task 1 PASS",
                                                 "task 1 FAKED"))
        board = build_board(self.public)
        self.assert_unavailable(board, "board_source_corrupt",
                                "ledger.jsonl")
        self.assertIn("hash mismatch", board["error"]["detail"])
        with self.assertRaises(Exception):
            render_board_md(board)

    def test_tampered_books_reported(self):
        self.write([ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
                   [opening_row(),
                    {"date": "2027-01-05", "type": "revenue",
                     "amount_paise": 100, "category": "other",
                     "counterparty": "Customer #1", "note": "x",
                     "corrects": None, "approved_by": None}])
        path = self.public / "open-books.jsonl"
        path.write_text(path.read_text().replace('"amount_paise":100',
                                                 '"amount_paise":99999900'))
        board = build_board(self.public)
        self.assert_unavailable(board, "board_source_corrupt",
                                "open-books.jsonl")

    def test_missing_files_are_unavailable_not_zero(self):
        board = build_board(self.public)  # neither file exists
        self.assert_unavailable(board, "board_source_missing",
                                "ledger.jsonl")
        write_jsonl(self.public / "ledger.jsonl",
                    seal_all("L", [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")]))
        board = build_board(self.public)  # books missing
        self.assert_unavailable(board, "board_source_missing",
                                "open-books.jsonl")

    def test_corrupt_json_and_empty_books(self):
        (self.public / "ledger.jsonl").write_text("{not json\n")
        write_jsonl(self.public / "open-books.jsonl",
                    seal_all("B", [opening_row()]))
        self.assert_unavailable(build_board(self.public),
                                "board_source_corrupt", "ledger.jsonl")
        write_jsonl(self.public / "ledger.jsonl",
                    seal_all("L", [ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")]))
        (self.public / "open-books.jsonl").write_text("")
        board = build_board(self.public)
        self.assert_unavailable(board, "board_source_corrupt",
                                "open-books.jsonl")
        self.assertIn("opening", board["error"]["detail"])

    def test_resealed_double_pass_is_semantically_corrupt(self):
        self.write([ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS"),
                    ledger_row(1, "PASS")],
                   [opening_row()])
        board = build_board(self.public)
        self.assert_unavailable(board, "board_source_corrupt",
                                "ledger.jsonl")
        self.assertIn("second PASS", board["error"]["detail"])


class TestHttpBoard(BoardCase):
    def fetch_board(self, public_dir):
        data_dir = Path(self.tmp.name) / "data"
        app = GharBaseApp(data_dir, host="127.0.0.1", port=0,
                          auth_config=TEST_AUTH, public_dir=public_dir)
        app.start()
        try:
            conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
            conn.request("GET", "/api/v1/board")
            resp = conn.getresponse()
            body = json.loads(resp.read().decode("utf-8"))
            conn.close()
            return resp.status, body
        finally:
            app.stop()
            app.close()

    def test_http_board_generated_from_shipped_files(self):
        status, body = self.fetch_board(ROOT / "public")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        data = body["data"]
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["generated"])
        self.assertEqual(data["tasks_passed"], shipped_counts()["PASS"])
        self.assertNotIn("placeholder", json.dumps(data))

    def test_http_board_unavailable_on_tamper(self):
        self.write([ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")], [opening_row()])
        path = self.public / "ledger.jsonl"
        path.write_text(path.read_text().replace("Tester", "Faker!"))
        status, body = self.fetch_board(self.public)
        self.assertEqual(status, 200)  # honest answer, not a 500
        data = body["data"]
        self.assertEqual(data["status"], "unavailable")
        self.assertIsNone(data["tasks_passed"])
        self.assertIsNone(data["users"])
        self.assertEqual(data["error"]["file"], "ledger.jsonl")

    def test_dashboard_has_no_placeholder_path(self):
        js = (ROOT / "gharbase/dashboard/app.js").read_text(encoding="utf-8")
        html = (ROOT / "gharbase/dashboard/index.html").read_text(
            encoding="utf-8")
        self.assertNotIn("board_placeholder", js)
        self.assertIn("board_generated", js)
        self.assertIn("board_unavailable", js)
        self.assertIn('id="board-categories"', html)
        app_py = (ROOT / "gharbase/app.py").read_text(encoding="utf-8")
        self.assertNotIn("BOARD_PLACEHOLDER", app_py)


class TestBuildPublicDerivation(BoardCase):
    def test_typed_money_refused_and_books_derived(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import build_public  # noqa: E402
        self.write([ledger_row(1, "ASSIGNED"), ledger_row(1, "PASS")],
                   [opening_row(),
                    {"date": "2027-01-05", "type": "revenue",
                     "amount_paise": 150000, "category": "support",
                     "counterparty": "Donor #1", "note": "Support",
                     "corrects": None, "approved_by": None}])
        outputs = build_public.generate(str(self.public / "ledger.jsonl"))
        self.assertIn("Revenue ₹1,500", outputs["BOARD.md"])
        self.assertIn("open-books.jsonl", outputs["BOARD.md"])
        with self.assertRaises(Exception):
            build_public.generate(str(self.public / "ledger.jsonl"),
                                  revenue_inr=999999)


if __name__ == "__main__":
    unittest.main()
