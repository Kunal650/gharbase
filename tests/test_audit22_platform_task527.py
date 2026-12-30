"""Audit22 platform Mediums (Task 527, Wave 81 slice).

M1 audit-log redaction: bare prefixed core assignments
(db_password=, client_secret:, access_token=), the next
provider-token set, and dict keys (db_pass, dob, imei, pan,
salary, phrase, ...) reached details_json verbatim through
live append(). Assignment names are now judged by the same
rule as dict keys; legit metadata keys (password_enabled,
token_count, hash_algorithm) stay visible.

M2 scanner comment-strip was quadratic on unterminated /*
(8 KB took 5s); nested matches are stack-computed in one
pass and absent closers memoised, verdicts unchanged.

M3 SDK base-URL IDNA: the JS SDK mapped the Kelvin sign to
k.example.com; Go/Dart/Ruby/PHP neither punycoded nor
refused IDN/deviation hosts. JS now refuses deviation /
collapse-to-ASCII hosts typed (legit IDN still punycodes);
the other SDKs refuse typed IDN hosts with the xn-- form
(ASCII and xn-- work). No Go/Dart/Ruby/PHP runtime on this
machine: those are pinned by source + native-test presence
here and their conformance harnesses, not executed.

Fake/placeholder values only, built at runtime so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import json
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase.audit_log import AuditLog, redact  # noqa: E402
import scanner as scanner_mod  # noqa: E402

REDACTED = "[REDACTED]"
SENTINEL = "sentinel" + "Value1234567890abcdef"
A = "A" * 60


def note(text):
    return redact({"note": text})["note"]


BARE_25 = (
    [f"{p}_{c}={SENTINEL}"
     for p in ("db", "admin", "client", "app", "user")
     for c in ("password", "secret", "token")]
    + ["totp" + "_secret=" + SENTINEL,
       "mfa" + "_secret: " + SENTINEL,
       "db" + "_pass=" + SENTINEL,
       "upi" + "_pin=" + SENTINEL,
       "mpin: " + SENTINEL,
       "auth: " + SENTINEL,
       "key: " + SENTINEL,
       "seed" + "_words: alpha bravo charlie delta echo",
       "someone" + "@okhdfcbank",
       "09876" + "543211"]
)

PROVIDER_17 = [
    "re_" + "A" * 32, "lin" + "_api_" + "A" * 40,
    "ntn_" + "A" * 46, "figd_" + "A" * 40,
    "xapp" + "-1-" + "A" * 30, "1//0" + "A" * 30,
    "ABIA" + "A" * 16, "ACCA" + "A" * 16,
    "sb" + "_secret_" + "A" * 30, "pplx-" + "A" * 48,
    "r8_" + "A" * 37, "dapi" + "a" * 32,
    "EAA" + "A" * 60, "hvs." + "A" * 24,
    "sq0" + "atp-" + "A" * 30,
    "https://canary.discord.com/api/webhooks/"
    "123456789012345678/" + A,
    "https://hooks.slack.com/triggers/T00000000/123456789/"
    + "A" * 24,
]

DICT_19 = [
    "db_pass", "user_pass", "upi_id", "card_number", "dob",
    "date_of_birth", "mother_maiden_name", "security_question",
    "pass_hint", "fingerprint", "imei", "gps_location", "pan",
    "voter_id", "salary", "wallet_address", "recovery_words",
    "phrase", "digest",
]

# Full probe1 sweep neighbours of the same shapes.
DICT_SWEEP = DICT_19 + [
    "client_id", "card_expiry", "expiry_date", "birth_date",
    "answer", "hint_answer", "biometric", "face_id",
    "voice_print", "device_id", "imsi", "latitude",
    "longitude", "home_address", "driving_licence",
    "dl_number", "ration_card", "kisan_id", "employee_id",
    "income", "ifsc", "swift_code", "routing_number",
    "sort_code", "btc_address", "crypto_wallet",
    "backup_words", "key_phrase", "pass_phrase_value",
    "checksum_value", "seed_words",
]


class M1RedactionTest(unittest.TestCase):
    def test_bare_prefixed_assignments_25(self):
        self.assertEqual(len(BARE_25), 25)
        for text in BARE_25:
            out = note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn("alpha bravo", out, text[:40])
            self.assertNotEqual(out, text, text[:40])

    def test_provider_shapes_17(self):
        self.assertEqual(len(PROVIDER_17), 17)
        for text in PROVIDER_17:
            out = note(text)
            self.assertNotIn("A" * 24, out, text[:40])
            self.assertNotEqual(out, text, text[:40])

    def test_provider_neighbours(self):
        texts = [
            "secret_" + "A" * 43, "PMAK-" + "a" * 24 + "-"
            + "b" * 34,
            "pat" + "A" * 17 + "." + "a" * 64,
            "sbp_" + "a" * 40,
            "HRKU-" + "a" * 8 + "-" + "b" * 4 + "-" + "c" * 4
            + "-" + "d" * 4 + "-" + "e" * 12,
            "ghu_" + "A" * 36, "ghs_" + "A" * 36,
            "hooks.slack.com/services/T00000000/B00000000/"
            + "A" * 24,
            "https://ptb.discord.com/api/webhooks/"
            "123456789012345678/" + A,
            "https://discordapp.com/api/v10/webhooks/"
            "123456789012345678/" + A,
            "someone" + "@paytm", "98765" + "43210" + "@upi",
            "09876" + "543210",
        ]
        for text in texts:
            out = note(text)
            self.assertNotIn("A" * 24, out, text[:40])
            self.assertNotIn("a" * 32, out, text[:40])
            self.assertNotEqual(out, text, text[:40])

    def test_dict_keys_19_and_sweep(self):
        self.assertEqual(len(DICT_19), 19)
        out = redact({k: SENTINEL for k in DICT_SWEEP})
        for key in DICT_SWEEP:
            self.assertEqual(out[key], REDACTED, key)

    def test_quoted_xml_camel_variants(self):
        texts = [
            '{"db_pass": "' + SENTINEL + '"}',
            '{"client_id": "' + SENTINEL + '"}',
            '{"dob": 19900512}',
            "<db_pass>" + SENTINEL + "</db_pass>",
            "dbPassword=" + SENTINEL,
            "accessToken: " + SENTINEL,
            "secret" + "_key_id=" + SENTINEL,
            "card" + "_number=" + SENTINEL,
            "password" + "_hint: " + SENTINEL,
            "phrase: alpha bravo charlie delta",
            "recovery" + "_words=alpha bravo charlie delta",
            "https://x.example/cb?db_password=" + SENTINEL
            + "&page=2",
        ]
        for text in texts:
            out = note(text)
            self.assertNotIn(SENTINEL, out, text[:40])
            self.assertNotIn("alpha bravo", out, text[:40])
        self.assertIn("page=2", note(texts[-1]))

    def test_legit_keys_and_prose_stay_visible(self):
        details = {
            "password_enabled": True, "token_count": 3,
            "hash_algorithm": "sha256", "session_count": 2,
            "author": "kunal", "monkey": "bandar",
            "keyboard": "hindi", "key_id": "k-1",
            "key_name": "dukaan", "auth_method": "otp",
            "status": "ok", "status_code": "200",
            "ticket_id": "T-9", "bank_name": "Example",
            "account_id": "a-1", "passport_expiry": "2030",
            "tax_id_type": "pan", "pan_count": 1,
            "salary_type": "monthly",
        }
        self.assertEqual(redact(details), details)
        prose = [
            '"password_enabled": "true"', '"token_count": "42"',
            '"hash_algorithm": "sha256"', "session_count=3",
            "hash_algorithm=sha256", "monkey=bandar",
            "author: kunal", "key_id=k-1", "page=2",
            "<name>Kunal</name>", "<token_count>42</token_count>",
            "password policy is strict", "otp is required",
            "date 2026-12-29", "re_short", "EAAshort",
            "design=blue config=prod page=2",
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)

    def test_live_append_clean(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin@example.com", action="auth.login",
                result="failure",
                details={
                    "note": "db_password=" + SENTINEL
                    + " client_secret: " + SENTINEL,
                    "db_pass": SENTINEL, "dob": "1990-05-12",
                    "author": "kunal",
                })
            exported = log.export_json(caller_role="admin")
            self.assertTrue(log.verify_chain().ok)
            log.close()
            row = sqlite3.connect(db).execute(
                "SELECT details_json FROM audit_events"
            ).fetchone()[0]
        self.assertNotIn(SENTINEL, row)
        self.assertNotIn("1990-05-12", row)
        self.assertNotIn(SENTINEL, exported)
        self.assertEqual(json.loads(row)["author"], "kunal")


class M2ScannerLinearTest(unittest.TestCase):
    def test_audit_shape_fast(self):
        for n in (4000, 16000):
            text = "/*" * n
            started = time.time()
            findings = scanner_mod.scan_text(
                text, allow_exemptions=False)
            elapsed = time.time() - started
            self.assertEqual(findings, [])
            # Was 5.085s at n=4000 (8 KB) before the fix.
            self.assertLess(elapsed, 2.0, f"n={n} {elapsed:.2f}s")

    def test_strip_verdicts_unchanged(self):
        strip = scanner_mod._strip_comments
        cases = [
            ("a /* x /* y */ z */ b", True, "a  b"),
            ("a /* x /* y */ z */ b", False, "a  z */ b"),
            ("/*" * 5, True, "/*" * 5),
            # Overlapping opener/closer: the old verdict.
            ("/*" * 5, False, "*/*/*"),
            ("/* /* */", True, "/* "),
            ("/* /* */", False, ""),
            ("<!-- x <!-- y --> z -->", True, ""),
            ("<!-- x <!-- y --> z -->", False, " z -->"),
            ("a (* x *) b {- y -} c", True, "a  b  c"),
            ("a --[[ x ]] b", False, "a  b"),
            ("plain text, no comments", True,
             "plain text, no comments"),
        ]
        for text, nested, expected in cases:
            self.assertEqual(
                strip(text, nested=nested), expected,
                (text, nested))

    def test_strip_fuzz_invariants(self):
        # Deterministic token soup: stripping only deletes,
        # so the output is a subsequence of the input.
        rng = random.Random(22)
        tokens = ["/*", "*/", "<!--", "-->", "(*", "*)",
                  "{-", "-}", "--[[", "]]", "//", "#", "a",
                  " ", "\n", '"x"', "+", "/", "*"]
        for _ in range(500):
            text = "".join(rng.choice(tokens)
                           for _ in range(rng.randrange(0, 50)))
            for nested in (False, True):
                out = scanner_mod._strip_comments(
                    text, nested=nested)
                self.assertLessEqual(len(out), len(text))
                it = iter(text)
                self.assertTrue(
                    all(ch in it for ch in out),
                    (text, out, nested))


class M3SdkIdnaTest(unittest.TestCase):
    def test_js_deviation_refused_legit_works(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "const {GharBaseClient, ValidationError} = "
            "require(process.argv[1]);"
            "const bad = ['\\u212a.example.com',"
            "'fa\\u00df.example.com', '\\u03c2.example.com',"
            "'\\ufb01le.example.com',"
            "'\\uff26\\uff2f\\uff2f.example.com',"
            "'%e2%84%aa.example.com'];"
            "for (const h of bad) { let refused = false;"
            " try { new GharBaseClient({baseUrl:"
            " 'https://' + h}); }"
            " catch (e) { refused = e instanceof"
            " ValidationError && e.code === 'invalid_base_url'; }"
            " if (!refused) { console.error('accepted ' + h);"
            " process.exit(1); } }"
            "const good = [['m\\u00fcnchen.de',"
            "'https://xn--mnchen-3ya.de'],"
            "['xn--fa-hia.example.com',"
            "'https://xn--fa-hia.example.com'],"
            "['example.com', 'https://example.com']];"
            "for (const [h, want] of good) {"
            " const got = new GharBaseClient({baseUrl:"
            " 'https://' + h}).baseUrl;"
            " if (got !== want) { console.error(h, got);"
            " process.exit(1); } }"
            "console.log('js-idna-ok');"
        )
        proc = subprocess.run(
            [node, "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna-ok", proc.stdout)

    def test_other_sdks_refusal_pinned(self):
        # No Go/Dart/Ruby/PHP runtime here (honest limit):
        # pin the refusal in source, native tests and the
        # conformance harnesses; execution happens where
        # those toolchains exist.
        surfaces = [
            ("sdk/go/client.go", "sdk/go/gharbase_test.go",
             "sdk/go/conformance_check.py"),
            ("sdk/dart/lib/src/client.dart",
             "sdk/dart/test/gharbase_test.dart",
             "sdk/dart/conformance_check.py"),
            ("sdk/ruby/lib/gharbase/client.rb",
             "sdk/ruby/test/gharbase_test.rb",
             "sdk/ruby/conformance_check.py"),
            ("sdk/php/src/GharBaseClient.php",
             "sdk/php/tests/gharbase_test.php",
             "sdk/php/conformance_check.py"),
        ]
        for src, test, harness in surfaces:
            self.assertIn(
                "Audit22 platform M3",
                (ROOT / src).read_text(encoding="utf-8"), src)
            self.assertIn(
                "xn--", (ROOT / src).read_text(encoding="utf-8"),
                src)
            self.assertIn(
                "Audit22 M3",
                (ROOT / test).read_text(encoding="utf-8"), test)
            self.assertIn(
                "Audit22 M3",
                (ROOT / harness).read_text(encoding="utf-8"),
                harness)


if __name__ == "__main__":
    unittest.main()
