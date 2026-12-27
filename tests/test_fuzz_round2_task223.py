"""Fuzzing round 2 (Wave 28, Task 223) regression tests.

Round 2 extended tools/fuzz_harness.py with nine targets for the
surfaces built since canonical v12 (webhooks, search_hi, preview,
TOTP, reports, backup archives, board fold, CSV export, dashboard
markdown). Two findings, both fixed:

F1 verify_signature raised TypeError on a non-ASCII v1 header value
   (hmac.compare_digest on str) instead of returning False.
F2 dashboard markdown inline parser was quadratic on bracket runs
   ("[" * 100000 took ~31s); link/image/autolink attempts are now
   gated on cached delimiter positions.
"""

from __future__ import annotations

import base64
import sys
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

ROUND2_TARGETS = [
    "webhook_url", "search_hi_text", "preview_headers",
    "totp_codes", "report_validate", "backup_archive",
    "board_fold", "csv_export_cells", "markdown_render",
]


class FuzzRound2Tests(unittest.TestCase):
    def test_round2_targets_no_crashes(self):
        import fuzz_harness
        report = fuzz_harness.run(
            seed=223, iterations=60, deadline_seconds=120,
            target_names=ROUND2_TARGETS)
        self.assertEqual(report["crash_count"], 0, report["crashes"])
        self.assertEqual(report["total_runs"], 60 * len(ROUND2_TARGETS))

    def test_verify_signature_non_ascii_header_is_false_not_crash(self):
        from gharbase.webhooks import sign_payload, verify_signature
        secret = "wh" + "sec_" + base64.urlsafe_b64encode(
            bytes(range(32))).decode("ascii").rstrip("=")
        header = sign_payload(secret, b"body", 1700000000)
        self.assertTrue(verify_signature(
            secret, b"body", header, now=1700000000))
        self.assertFalse(verify_signature(
            secret, b"body", "t=1700000000,v1=किताब",
            now=1700000000))
        self.assertFalse(verify_signature(
            secret, b"other", header, now=1700000000))

    def test_markdown_bracket_run_not_quadratic(self):
        import fuzz_harness
        target = fuzz_harness._MarkdownTarget()
        try:
            for payload in (b"[" * 60000, b"![" * 30000,
                            b"<https://" * 7000):
                started = time.monotonic()
                target(payload)
                self.assertLess(time.monotonic() - started, 2.0)
        finally:
            target.close()


if __name__ == "__main__":
    unittest.main()
