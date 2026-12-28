"""Audit11 platform Mediums (Task 357, Wave 45).

M1: scanner/board encoded-key evasion -- wrapped/grouped hex and
non-uniform/short-group/separator wrapped base64 scanned clean.
M2: wrapped-base64 candidate generation DoS on repeated chunks,
plus unbounded scanner file read.
"""
import base64
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import scanner  # noqa: E402
from gharbase import board as runtime_board  # noqa: E402


def _wrap(s, n, sep="\n"):
    return sep.join(s[i:i + n] for i in range(0, len(s), n))


class M1EncodedEvasionTest(unittest.TestCase):
    def setUp(self):
        self.key = b"sk-" + b"A1b2C3d4" * 5  # fake shape, split literal
        self.b64 = base64.b64encode(self.key).decode()
        self.hex = self.key.hex()

    def _variants(self):
        b64, hx = self.b64, self.hex
        variants = {
            "wrap3": _wrap(b64, 3),
            "wrap2": _wrap(b64, 2),
            "wrap16_hyphen": _wrap(b64, 16, "-"),
            "wrap16_dot": _wrap(b64, 16, "."),
            "wrap16_comma_sp": _wrap(b64, 16, ", "),
            "wrap16_pipe": _wrap(b64, 16, " | "),
            "wrap16_qp_softbreak": _wrap(b64, 16, "=\n"),
            "irregular_16_15": "\n".join(
                [b64[:16], b64[16:31], b64[31:47], b64[47:]]),
            "irregular_10_20_10": "\n".join(
                [b64[:10], b64[10:30], b64[30:40], b64[40:]]),
            "hex_wrap32": _wrap(hx, 32),
            "hex_wrap16": _wrap(hx, 16),
            "hex_sp8": _wrap(hx, 8, " "),
            "hex_sp2": _wrap(hx, 2, " "),
            "hex_colon": ":".join(
                hx[i:i + 2] for i in range(0, len(hx), 2)),
        }
        long_b64 = base64.b64encode(b"x" * 450 + b" " + self.key).decode()
        variants["b64_long_wrap16_key_at_end"] = _wrap(long_b64, 16)
        for trial in range(256):
            cand = b"key is " + self.key + bytes([trial])
            enc = base64.urlsafe_b64encode(cand).decode()
            if "-" in enc or "_" in enc:
                variants["b64url_wrap16"] = _wrap(enc, 16)
                break
        return variants

    def test_scanner_catches_every_variant(self):
        for label, text in self._variants().items():
            patterns = [f.pattern for f in scanner.scan_text(
                text, allow_exemptions=False, allow_fixtures=False)]
            self.assertTrue(
                any(p.endswith("openai-style-key") for p in patterns),
                (label, patterns))

    def test_board_refuses_every_variant(self):
        for label, text in self._variants().items():
            with self.assertRaises(runtime_board.BoardSourceError,
                                   msg=label):
                runtime_board._scan_shapes(
                    text, "ledger.jsonl", "entry 1")

    def test_prose_and_hash_stay_clean(self):
        prose = ("this that with from they were been have will "
                 "would there their what when your")
        self.assertEqual(
            scanner.scan_text(prose, allow_exemptions=False), [])
        runtime_board._scan_shapes(prose, "ledger.jsonl", "entry 1")
        self.assertEqual(scanner.scan_text(
            "a" * 64, allow_exemptions=False), [])
        # Punctuation-only / empty text has no encoded chunks.
        for text in ("", "-", "---", "2026-12-28", "₹0/₹0"):
            self.assertEqual(
                scanner.scan_text(text, allow_exemptions=False), [])
            runtime_board._scan_shapes(text, "ledger.jsonl", "entry 1")
        # A list of hex ids / MAC-style groups is not a key.
        ids = " ".join("deadbeef" for _ in range(8))
        self.assertEqual(
            scanner.scan_text(ids, allow_exemptions=False), [])


class M2CandidateDosTest(unittest.TestCase):
    def test_repeated_chunks_linear_and_few_candidates(self):
        text = "Aa1B " * 25000  # 125 KB, Audit11 M2 shape
        start = time.process_time()
        candidates = list(scanner._wrapped_base64_candidates(text))
        findings = scanner.scan_text(text, allow_exemptions=False)
        elapsed = time.process_time() - start
        self.assertEqual(findings, [])
        # One squashed run, not ~10^5 sub-sequence candidates.
        self.assertLessEqual(len(candidates), 2)
        # Old generation alone took ~3.4s CPU at this size and
        # grew with the 128-chunk window; linear pass is far
        # under this generous bound even on a loaded VM.
        self.assertLess(elapsed, 5.0)

    def test_oversized_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "big.txt")
            with open(path, "w") as fh:
                fh.write("x" * 4096)
            old = scanner._MAX_SCAN_FILE_BYTES
            scanner._MAX_SCAN_FILE_BYTES = 1024
            try:
                findings = scanner.scan_paths([path])
            finally:
                scanner._MAX_SCAN_FILE_BYTES = old
            self.assertEqual([f.pattern for f in findings],
                             ["file-too-large-to-scan"])


if __name__ == "__main__":
    unittest.main()
