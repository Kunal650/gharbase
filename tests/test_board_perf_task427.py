"""Task 427: board cold-fold performance, semantics unchanged.

The cold fold re-scanned every repeated key/value and ran every
secret shape over every unique text; under shared-VM load it
crossed the 10s board-HTTP test client timeout. The fix is
exact-semantics only: a normalize fast path for plain ASCII,
necessary-condition shape prefilters, a bounded cache of
successful scans, and cheaper encoded-run bookkeeping. These
tests pin that detection did not weaken: one constructed example
per secret shape is still refused, encoded forms still refused,
plain prose still passes, and a refused text is refused on every
scan (failures are never cached).
"""
import base64
import unittest

from gharbase import board
from gharbase.board import BoardSourceError

_A = "A" * 40


def _examples():
    secret = "sk-" + _A
    b64 = base64.b64encode(secret.encode()).decode()
    return [
        "-" * 5 + "BEGIN " + "PRIVATE" + " KEY" + "-" * 5,
        "AGE-SECRET-KEY-1" + "q" * 58,
        "AKIA" + "A1" * 8,
        "ghp_" + _A,
        "github_pat_" + _A,
        secret,
        "sk-ant-" + _A,
        "AIza" + "A1-_" * 8 + "ABC",
        "xoxb-" + "1" * 12,
        "sk_live_" + _A,
        "rzp_live_" + "A1" * 7,
        "glpat-" + _A,
        "npm_" + "a1" * 18,
        "pypi-" + _A + "a" * 20,
        "SG." + "A" * 22 + "." + "B" * 43,
        "12345678:AA" + "A1-_" * 8,
        "SK" + "a1" * 16,
        "eyJ" + "A" * 12 + "." + "B" * 12 + "." + "C" * 12,
        "Bearer " + _A,
        'api_key = "' + "Ab1" * 4 + '"',
        "".join(["API_", "KE"+"Y", "=", "Ab1Cd2Ef3Gh4"]),
        "<password>" + "Ab1" * 4 + "</password>",
        "token: " + "a1" * 20,
        "postgres://" + "user:" + "pass1234" + "@host/db",
        "ABCDE" + "1234F",
        "2345 " + "6789 0123",
        "98765" + "43211",
        "someone" + "@okhdfcbank",
        "12345678901",
        b64,
        " ".join(b64[i:i + 4] for i in range(0, len(b64), 4)),
        base64.b32encode(secret.encode()).decode(),
        secret.encode().hex(),
    ]


class BoardPerfTask427Tests(unittest.TestCase):
    def test_prefilter_table_covers_every_shape(self):
        self.assertEqual(len(board._SHAPE_PREFILTERS),
                         len(board._SECRET_SHAPES))

    def test_every_shape_example_still_refused(self):
        for text in _examples():
            with self.subTest(text=text[:24]):
                with self.assertRaises(BoardSourceError):
                    board._scan_shapes(text, "ledger.jsonl", "entry 1")

    def test_plain_prose_still_passes(self):
        for text in ("hello world plain prose",
                     "Muse boss category wave56",
                     "2026-12-28 PASS attempt 1",
                     "कुल योग शून्य"):
            board._scan_shapes(text, "ledger.jsonl", "entry 1")

    def test_normalize_fast_path_and_slow_path(self):
        self.assertEqual(board._board_normalize("plain ASCII text"),
                         "plain ASCII text")
        self.assertEqual(board._board_normalize("a%20b"), "a b")
        self.assertEqual(board._board_normalize("a&amp;b"), "a&b")
        self.assertEqual(board._board_normalize("x=73y"), "xsy")
        self.assertEqual(board._board_normalize("कुल १२३"), "कुल 123")

    def test_refused_text_never_cached_as_ok(self):
        entry = {"brief": "sk-" + _A}
        for _ in range(2):
            with self.assertRaises(BoardSourceError):
                board._scan_entry_text(entry, "ledger.jsonl",
                                       "entry 1")
        self.assertNotIn("sk-" + _A, board._SCAN_OK_CACHE)

    def test_repeated_ok_text_scans_fine(self):
        entry = {"boss": "Muse", "category": "Core platform"}
        for _ in range(3):
            board._scan_entry_text(entry, "ledger.jsonl", "entry 1")

    def test_shipped_board_folds(self):
        result = board.build_board()
        self.assertEqual(result["status"], "ok")
        self.assertGreater(result["tasks_passed"], 0)


if __name__ == "__main__":
    unittest.main()
