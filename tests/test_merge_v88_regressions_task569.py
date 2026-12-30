"""Merge v88 regression: encoded budget charges a run once.

Task 567's Audit25 L8 budget charged the same squashed run
once per encoding spec (base64 + base32hex + hex), so the
Audit11 clean shape ("Aa1B " * 25000, 125 KB text, one
100k squashed run) spent 300k against the 262144 budget
and tripped encoded-scan-budget -- a finding reserved for
>262K grouped-encoded bulk. Accounting now dedupes
identical squashed runs (as the contiguous pass already
deduped identical tokens); every spec still decodes.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import scanner  # noqa: E402


class EncodedBudgetUniqueChargeTest(unittest.TestCase):
    def test_repeated_chunks_clean_no_budget(self):
        text = "Aa1B " * 25000
        self.assertEqual(
            scanner.scan_text(text, allow_exemptions=False), [])

    def test_grouped_bulk_still_fails_closed(self):
        for unit in ("QUJD ", "a1b2 "):
            text = (unit * 16 + "\n") * 16000
            patterns = [f.pattern for f in scanner.scan_text(text)]
            self.assertIn("encoded-scan-budget", patterns, unit)


if __name__ == "__main__":
    unittest.main()
