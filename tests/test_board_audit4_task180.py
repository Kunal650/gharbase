#!/usr/bin/env python3
"""Task 180: Audit4 board/public-docs Mediums M1-M6 regressions."""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import sys
sys.path.insert(0, str(ROOT))
from gharbase.app import GharBaseApp          # noqa: E402
from gharbase.board import build_board        # noqa: E402


def make_app(public_dir):
    app = GharBaseApp.__new__(GharBaseApp)
    app.public_dir = Path(public_dir)
    app._board_cache_lock = threading.Lock()
    app._board_cache_key = None
    app._board_cache_value = None
    return app


class Audit4BoardTask180(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pub = Path(self.tmp) / "public"
        shutil.copytree(ROOT / "public", self.pub,
                        ignore=shutil.ignore_patterns("reports"))
        self.app = make_app(self.pub)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_m1_stale_doc_refused_fresh_doc_served(self):
        self.assertIsNotNone(self.app.public_doc("BOARD.md"))
        (self.pub / "BOARD.md").write_text(
            "# STALE FAKE 9999/10000 tasks\n", encoding="utf-8")
        self.assertIsNone(self.app.public_doc("BOARD.md"))
        # Corrupt ledger: board unavailable -> docs refused too.
        with open(self.pub / "ledger.jsonl", "a", encoding="utf-8") as fh:
            fh.write("{}\n")
        self.assertEqual(self.app.board()["status"], "unavailable")
        self.assertIsNone(self.app.public_doc("LEDGER.md"))

    def test_m2_symlink_doc_refused(self):
        secret = Path(self.tmp) / "secret.txt"
        secret.write_text("FAKE-SECRET", encoding="utf-8")
        (self.pub / "LEDGER.md").unlink()
        os.symlink(secret, self.pub / "LEDGER.md")
        self.assertIsNone(self.app.public_doc("LEDGER.md"))

    def test_m3_fifo_and_oversized_doc_refused_fast(self):
        # Task 326: refusal must not pay the ledger fold at all --
        # prove it deterministically by making regeneration explode
        # if it is reached, instead of relying on wall-clock alone
        # (which flaked as the ledger grew).
        import gharbase.board as board_mod
        real_regen = board_mod.regenerate_public_docs

        def forbidden_regen(*args, **kwargs):
            raise AssertionError(
                "regeneration reached for a refused doc file")

        board_mod.regenerate_public_docs = forbidden_regen
        try:
            (self.pub / "BOARD.md").unlink()
            os.mkfifo(self.pub / "BOARD.md")
            start = time.time()
            self.assertIsNone(self.app.public_doc("BOARD.md"))
            self.assertLess(time.time() - start, 2.0)
            (self.pub / "BOARD.md").unlink()
            (self.pub / "BOARD.md").write_bytes(
                b"x" * (8 * 1024 * 1024 + 1))
            start = time.time()
            self.assertIsNone(self.app.public_doc("BOARD.md"))
            self.assertLess(time.time() - start, 2.0)
        finally:
            board_mod.regenerate_public_docs = real_regen

    def test_m4_anchor_tamper_and_same_size_swap_rebuild(self):
        self.assertEqual(self.app.board()["status"], "ok")
        anchor = json.loads((self.pub / "HEAD-ANCHORS.json")
                            .read_text(encoding="utf-8"))
        anchor["ledger"]["entries"] += 1
        (self.pub / "HEAD-ANCHORS.json").write_text(
            json.dumps(anchor), encoding="utf-8")
        self.assertEqual(self.app.board()["status"], "unavailable")
        # Same-size, same-mtime content swap must also rebuild.
        shutil.copytree(ROOT / "public", self.pub, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("reports"))
        self.app = make_app(self.pub)
        self.assertEqual(self.app.board()["status"], "ok")
        ledger = self.pub / "ledger.jsonl"
        st = ledger.stat()
        data = ledger.read_bytes().replace(b'"PASS"', b'"PXSS"', 1)
        ledger.write_bytes(data)
        os.utime(ledger, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.app.board()["status"], "unavailable")

    def test_m5_secret_entry_id_not_echoed(self):
        fake = "ghp_" + "A" * 40
        lines = (self.pub / "ledger.jsonl").read_text(
            encoding="utf-8").splitlines()
        entry = json.loads(lines[2])
        entry["entry_id"] = fake
        lines[2] = json.dumps(entry)
        (self.pub / "ledger.jsonl").write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
        board = build_board(self.pub)
        self.assertEqual(board["status"], "unavailable")
        self.assertNotIn(fake, board["error"]["detail"])
        self.assertNotIn("ghp_", board["error"]["detail"])

    def test_m6_long_dotted_reason_fast_unavailable(self):
        lines = (self.pub / "ledger.jsonl").read_text(
            encoding="utf-8").splitlines()
        entry = json.loads(lines[-1])
        entry["reason"] = "ab." * 33333
        lines[-1] = json.dumps(entry)
        (self.pub / "ledger.jsonl").write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
        start = time.time()
        board = build_board(self.pub)
        self.assertLess(time.time() - start, 5.0)
        self.assertEqual(board["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
