"""Task 350: board/doc cold-cache single-flight (load v12 stampede)."""
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from gharbase import board as board_mod  # noqa: E402
from gharbase.board import build_board, verified_public_doc  # noqa: E402


class SingleFlightCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pub = Path(self.tmp) / "public"
        shutil.copytree(ROOT / "public", self.pub)
        board_mod._clear_verified_doc_cache()
        self.addCleanup(board_mod._clear_verified_doc_cache)

    def _burst(self, fn, n=25):
        barrier = threading.Barrier(n)
        out, errs = [], []

        def run():
            try:
                barrier.wait(timeout=10)
                out.append(fn())
            except Exception as exc:  # noqa: BLE001
                errs.append(exc)

        threads = [threading.Thread(target=run) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(errs, [])
        return out

    def test_cold_doc_burst_regenerates_once(self):
        real = board_mod.regenerate_public_docs
        calls = []

        def counting(base=None):
            calls.append(1)
            time.sleep(0.05)  # widen the stampede window
            return real(base)

        board_mod.regenerate_public_docs = counting
        try:
            out = self._burst(
                lambda: verified_public_doc(self.pub, "BOARD.md"))
        finally:
            board_mod.regenerate_public_docs = real
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(o == out[0] and o for o in out))

    def test_sibling_docs_cached_from_one_regeneration(self):
        real = board_mod.regenerate_public_docs
        calls = []
        board_mod.regenerate_public_docs = (
            lambda base=None: (calls.append(1), real(base))[1])
        try:
            self.assertIsNotNone(verified_public_doc(self.pub, "BOARD.md"))
            self.assertIsNotNone(verified_public_doc(self.pub, "LEDGER.md"))
            self.assertIsNotNone(
                verified_public_doc(self.pub, "OPEN-BOOKS.md"))
        finally:
            board_mod.regenerate_public_docs = real
        self.assertEqual(len(calls), 1)

    def test_tamper_still_refused_after_flight(self):
        data = verified_public_doc(self.pub, "BOARD.md")
        self.assertIsNotNone(data)
        (self.pub / "BOARD.md").write_bytes(data + b"tamper\n")
        self.assertIsNone(verified_public_doc(self.pub, "BOARD.md"))

    def test_cold_board_burst_folds_once(self):
        real = board_mod._build_board_uncached
        calls = []

        def counting(base):
            calls.append(1)
            time.sleep(0.05)
            return real(base)

        board_mod._build_board_uncached = counting
        try:
            out = self._burst(lambda: build_board(self.pub))
        finally:
            board_mod._build_board_uncached = real
        self.assertEqual(len(calls), 1)
        self.assertTrue(all(o["status"] == "ok" for o in out))
        self.assertEqual(len({o["tasks_passed"] for o in out}), 1)

    def test_board_mutation_does_not_poison_cache(self):
        first = build_board(self.pub)
        first["tasks_passed"] = 9999
        first["categories"][0]["passed"] = 9999
        second = build_board(self.pub)
        self.assertNotEqual(second["tasks_passed"], 9999)
        self.assertNotEqual(second["categories"][0]["passed"], 9999)

    def test_source_change_forces_refold_and_unavailable_not_cached(self):
        self.assertEqual(build_board(self.pub)["status"], "ok")
        ledger = self.pub / "ledger.jsonl"
        original = ledger.read_bytes()
        ledger.write_bytes(original + b"\n")
        self.assertEqual(build_board(self.pub)["status"], "unavailable")
        ledger.write_bytes(original)
        self.assertEqual(build_board(self.pub)["status"], "ok")

    def test_flight_registry_cleans_up(self):
        self._burst(lambda: verified_public_doc(self.pub, "BOARD.md"), n=8)
        self.assertEqual(board_mod._FLIGHT_LOCKS, {})


if __name__ == "__main__":
    unittest.main()
