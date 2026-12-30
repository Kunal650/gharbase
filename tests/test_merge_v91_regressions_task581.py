"""Merge v91 (Task 581) regressions.

Wave 94 branches were based on canonical v89. Task 575
(Audit26 Mediums, merged in v90) appended 15 patterns to
``gharbase.jobs._RESULT_STRING_PATTERNS`` (30 -> 45) and
widened scanner arms; Task 579 (Audit26 Lows) added the
positional ``_RESULT_PATTERN_TRIGGERS`` table for the v89
30 and a scanner/jobs differential corpus captured on v89.
The merge realigns the trigger table to 45 entries and
updates three corpus expectations to v90 behaviour
(otp code double-flags, --password <value> flags
bearer-token, Cookie header also flags cookie-header).
Detection must not weaken: the shapes below still redact.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import scanner  # noqa: E402
from gharbase.audit_log import redact  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    _RESULT_PATTERN_TRIGGERS,
    _RESULT_STRING_PATTERNS,
    _scrub_result_string,
)

V = "Zx9QwErTy123456"
R = "[REDACTED]"


class MergeV91RegressionsTest(unittest.TestCase):
    def test_trigger_table_aligned_with_patterns(self):
        self.assertEqual(len(_RESULT_PATTERN_TRIGGERS),
                         len(_RESULT_STRING_PATTERNS))
        self.assertEqual(len(_RESULT_STRING_PATTERNS), 66)

    def test_appended_pattern_shapes_still_redact(self):
        cases = [
            "account_key=" + V,               # 30 conn-string
            "github_pat=" + V,                # 31/33 name+sep
            "creds=" + V,                     # 31/33 name+sep
            "api_key_value=" + V,             # 32 *_key sep
            "password (" + V + ")",           # 34 bracket
            "password **" + V + "**",         # 35 markdown
            "https://x.example/?sig=" + V,    # 36 query
            "x-api-key: " + V,                # 37 header
            "ldapsearch -w " + V,             # 38 CLI
            "https://" + V + "@example.com",  # 39 URI token
            V + " = drowssap",                # 41 reversed
            "password: !!binary " + V,        # 42 yaml binary
        ]
        for case in cases:
            self.assertNotIn(V, _scrub_result_string(case), case)

    def test_innocent_shapes_still_visible(self):
        for case in ("sort_key=abc123", "primary_key = id",
                     "partition_key: user_id",
                     "notes about password policy",
                     "password is required"):
            self.assertEqual(_scrub_result_string(case), case)

    def test_audit_redact_placeholder_idempotent(self):
        # Fuzz seed 581 case 18: [PHONE] placeholder before a
        # separator read as a bracket-param name on pass two.
        case = ("plain tex1e9991e9991e9991e9991e9991e999"
                "1111111======1111e999")
        once = redact(case)
        self.assertEqual(redact(once), once)
        self.assertEqual(redact("db[phone]=9876543210"),
                         "db[phone]=" + R)

    def test_scanner_corpus_v90_behaviour(self):
        self.assertEqual(
            [f.pattern for f in scanner.scan_text("otp" + chr(61) + "731" + "905")],
            ["credential-assignment", "credential-code-assignment"])
        self.assertEqual(
            [f.pattern for f in
             scanner.scan_text("-" * 2 + "password " + V)],
            ["bearer-token"])
        self.assertEqual(
            [f.pattern for f in
             scanner.scan_text("Cookie: session=" + V)],
            ["credential-assignment", "cookie-header"])


if __name__ == "__main__":
    unittest.main()
