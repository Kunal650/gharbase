"""Audit23 platform Mediums (Task 539, Wave 84 slice).

M1 redaction/scanner/board/jobs: next separators
(=>, ->, :=, ==, ::, fullwidth colon/equals, bracket
params, YAML > / !!str, prose name is/was <token>),
next names (vpa, account_no, aadhar, mobile_no,
residential_address, nonce_value, ...) bare and as dict
keys, and next providers (Telegram non-AA + bot URL,
Zapier/IFTTT webhook URLs, Discord bot/mfa., AWS
AGPA/AIDA/..., PayPal, amzn.mws., doo/dor_v1_, pat-,
sntrys_, glsa_) stored/scanned clean verbatim. Legit
keys/prose stay visible; redaction stays idempotent.

M2 scanner comment-strip quadratic on line comments:
_before_context unpacked the whole chunk list per
candidate. Context is now tracked incrementally;
verdicts pinned against brute-force context and known
strip cases, timing pinned for # / // repeats.

M3 JS SDK IDNA: ideographic/fullwidth dot skipped the
label-count collapse check. Raw labels now split on
every separator URL splits on; legit IDN punycodes.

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
from gharbase import board as board_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    _is_credential_payload_key, _scrub_result_string)
import scanner as scanner_mod  # noqa: E402

REDACTED = "[REDACTED]"
S = "sentinel" + "Value1234567890abcdef"
A = "A" * 60


def note(text):
    return redact({"note": text})["note"]


NAMES = [
    "vpa", "virtual_payment_address", "account_no",
    "acct_number", "acct_no", "aadhar", "gst_no",
    "mobile_no", "phone_no", "contact_number",
    "whatsapp_number", "email_id", "mail_id",
    "residential_address", "permanent_address",
    "current_address", "coordinates", "lat_long",
    "serial_number", "nonce_value", "bank_balance",
    "account_balance", "security_q", "maiden_name",
    "pet_name", "first_school",
]

PROVIDERS = [
    "".join(("123456", chr(58), "ABC-DEF1234",
             "ghIkl-zyx57W2v1u123ew11")),
    "".join(("https://api.tele", "gram.org/bot123456",
             chr(58), "ABC", S, "/sendMessage")),
    "https://hooks." + "zapier.com/hooks/catch/123/" + S + "/",
    "https://maker." + "ifttt.com/trigger/ev/with/key/" + S,
    "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA" + "." + "A" * 6
    + "." + "B" * 27,
    "mfa" + "." + "A" * 84,
    "AGPA" + "A" * 16, "AIDA" + "A" * 16,
    "ANPA" + "A" * 16, "ANVA" + "A" * 16,
    "APKA" + "A" * 16, "AROA" + "A" * 16,
    "access_token" + "$production$" + "a" * 16
    + "$" + "b" * 32,
    "amzn" + ".mws." + "a" * 36,
    "doo" + "_v1_" + "a" * 64, "dor" + "_v1_" + "a" * 64,
    "pat" + "-" + "A" * 40, "sntrys" + "_" + "A" * 40,
    "glsa" + "_" + "A" * 40,
]


def separator_shapes():
    shapes = []
    for sep in (" => ", " -> ", " := ", " == ", ":: ",
                ":", "=", "\uff1a", "\uff1d"):
        shapes.append("pass" + "word" + sep + S)
    shapes += [
        '"' + "pass" + "word" + '" => "' + S + '"',
        "'" + "pass" + "word" + "' => '" + S + "'",
        "db[" + "pass" + "word" + "]=" + S,
        "form['" + "pass" + "word" + "'] => " + S,
        "pass" + "word: >\n  " + S,
        "pass" + "word: |\n  " + S,
        "pass" + "word: !!str " + S,
        "pass" + "word: " + S + " " + S + "2",
        "pass" + "word is " + S,
        "pass" + "word was " + S,
        "pwd is " + S, "secret is " + S,
        "token is " + S, "api_key is " + S,
        "passphrase is " + S + " words here",
        "mnem" + "onic is alpha bravo " + S,
        "seed phr" + "ase is alpha " + S,
        "db_pass" + "word -> " + S,
        "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44"
        + "=" + S,
        "pass" + "\u200bword=" + S,
    ]
    return shapes


class M1AuditRedactionTest(unittest.TestCase):
    def test_separators(self):
        for text in separator_shapes():
            out = note(text)
            self.assertNotIn(S, out, text[:40])
            self.assertNotIn("alpha bravo", out, text[:40])

    def test_names_bare_and_dict(self):
        out = redact({name: S for name in NAMES})
        for name in NAMES:
            self.assertEqual(out[name], REDACTED, name)
            bare = note(name + "=" + S)
            self.assertNotIn(S, bare, name)
            prose = note(name + " is " + S)
            self.assertNotIn(S, prose, name)

    def test_providers(self):
        for text in PROVIDERS:
            out = note("x " + text + " y")
            self.assertNotIn(S, out, text[:40])
            self.assertNotIn("A" * 24, out, text[:40])
            self.assertNotEqual(out, "x " + text + " y",
                                text[:40])

    def test_legit_stays_visible(self):
        details = {
            "username": "kunal", "user_id": "u-1",
            "key_id": "k-1", "token_type": "bearer",
            "password_length": 12, "password_enabled": True,
            "token_count": 3, "hash_algorithm": "sha256",
            "author": "kunal", "monkey": "bandar",
            "vpa_count": 2, "mobile_no_type": "personal",
            "nonce_count": 1, "carpet_name": "lal",
            "devpanel": "on", "flat_long": "x",
            "status": "ok", "page": 2,
        }
        self.assertEqual(redact(details), details)
        prose = [
            "pass" + "word is required",
            "token is expired", "otp is required",
            "pass" + "word policy is strict",
            "passphrase is required for login",
            "author: kunal", "monkey=bandar", "key_id=k-1",
            "page=2", "note: alpha beta2 gamma",
            "status: ok done", "re_short", "pat-short",
            "glsa_short", "time 12:30 ratio 3:4",
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)

    def test_idempotent(self):
        texts = separator_shapes() + PROVIDERS + [
            name + "=" + S for name in NAMES]
        texts += [
            "pass" + "word => " + REDACTED,
            "pass" + "word: >   " + REDACTED,
            "pass" + "word: !!str " + REDACTED,
            "Authorization: Bearer " + S,
            "Cookie: session=" + S,
            "https://x.example/cb?db_" + "password=" + S
            + "&page=2",
        ]
        rng = random.Random(539)
        tokens = ["pass" + "word", "token", "vpa", "note",
                  "is", "was", "=>", "->", ":=", "==", ":",
                  "=", S, "required", "alpha", "beta2",
                  "[REDACTED]", "!!str", ">", "page=2",
                  "db[password]", "mnemonic"]
        for _ in range(600):
            texts.append(" ".join(
                rng.choice(tokens)
                for _ in range(rng.randrange(1, 10))))
        for text in texts:
            once = note(text)
            self.assertEqual(note(once), once, text[:60])

    def test_live_append_clean(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "audit.db")
            log = AuditLog(db)
            log.append(
                actor="admin@example.com",
                action="auth.login", result="failure",
                details={
                    "note": "pass" + "word => " + S
                    + " vpa=" + S,
                    "vpa": S, "account_no": S,
                    "author": "kunal",
                })
            self.assertTrue(log.verify_chain().ok)
            log.close()
            row = sqlite3.connect(db).execute(
                "SELECT details_json FROM audit_events"
            ).fetchone()[0]
        self.assertNotIn(S, row)
        self.assertEqual(json.loads(row)["author"], "kunal")


class M1ScannerBoardJobsTest(unittest.TestCase):
    def shapes(self):
        return separator_shapes() + PROVIDERS + [
            name + "=" + S for name in NAMES]

    def test_scanner_blocks(self):
        for text in self.shapes():
            findings = scanner_mod.scan_text(
                text, allow_exemptions=False)
            self.assertTrue(findings, text[:50])

    def test_board_blocks(self):
        # Real entry path normalises first (fullwidth
        # name/colon fold to ASCII), then shape-scans.
        for text in self.shapes():
            with self.assertRaises(Exception, msg=text[:50]):
                board_mod._scan_shapes(
                    board_mod._board_normalize(text), "x", "y")

    def test_scanner_board_legit_clean(self):
        for text in ("pass" + "word is required",
                     "token is expired", "author: kunal",
                     "page=2", "monkey=bandar",
                     "key_id=k-1", "username=kunal9x"):
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            board_mod._scan_shapes(text, "x", "y")

    def test_pattern_counts_unchanged(self):
        # Widened in place: no index shift for board
        # fixture-phone / example-email positions.
        self.assertEqual(len(scanner_mod._PATTERNS), 75)
        self.assertEqual(len(board_mod._SECRET_SHAPES), 77)
        self.assertEqual(
            len(board_mod._SECRET_SHAPES),
            len(board_mod._SHAPE_PREFILTERS))
        self.assertEqual(
            board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
            frozenset({39, 40, 76}))
        self.assertEqual(
            board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)
        for index, (_name, rx) in enumerate(
                scanner_mod._PATTERNS):
            self.assertEqual(
                rx.pattern,
                board_mod._SECRET_SHAPES[index].pattern,
                index)

    def test_jobs_keys_and_scrub(self):
        for key in NAMES + ["nonce", "password_hint"]:
            self.assertTrue(
                _is_credential_payload_key(key), key)
        for key in ("token_count", "nonce_count",
                    "vpa_count", "username", "user_id",
                    "page"):
            self.assertFalse(
                _is_credential_payload_key(key), key)
        for text in self.shapes():
            out = _scrub_result_string(text)
            self.assertNotIn(S, out, text[:50])
            self.assertNotIn("A" * 24, out, text[:50])
        self.assertEqual(
            _scrub_result_string(
                "pass" + "word is required"),
            "pass" + "word is required")


class M2ScannerLinearTest(unittest.TestCase):
    def test_line_comment_shapes_fast(self):
        for text in ("# " * 16000, "// " * 16000,
                     "/*" * 16000):
            started = time.time()
            findings = scanner_mod.scan_text(
                text, allow_exemptions=False)
            elapsed = time.time() - started
            self.assertEqual(findings, [])
            # # x16000 strip alone was 1.977s before.
            self.assertLess(elapsed, 2.0,
                            f"{text[:12]!r} {elapsed:.2f}s")
        for text in ('"a" //x\n+"b"\n' * 8000,
                     "/*x*/ # " * 8000):
            for nested in (False, True):
                started = time.time()
                scanner_mod._strip_comments(
                    text, nested=nested)
                self.assertLess(time.time() - started, 2.0)

    def test_strip_verdicts_unchanged(self):
        strip = scanner_mod._strip_comments
        cases = [
            ("a /* x /* y */ z */ b", True, "a  b"),
            ("a /* x /* y */ z */ b", False, "a  z */ b"),
            ("/*" * 5, True, "/*" * 5),
            ("/*" * 5, False, "*/*/*"),
            ("a#b\nc", False, "a\nc"),
            ("a #b\nc", False, "a #b\nc"),
            ("# heading\ntext", False, "# heading\ntext"),
            ("a//b\nc", False, "a\nc"),
            ("https://example.com", False,
             "https://example.com"),
            ('"x" //note\n+"y"', False, '"x" \n+"y"'),
            ("/*x*/ # y\nz", False, " # y\nz"),
            ("/*x*/#y\nz", False, "#y\nz"),
            ("plain text, no comments", True,
             "plain text, no comments"),
        ]
        for text, nested, expected in cases:
            self.assertEqual(
                strip(text, nested=nested), expected,
                (text, nested))

    def test_before_context_brute_force(self):
        rng = random.Random(539)
        alphabet = "ab \t\n\"+"
        for _ in range(2000):
            chunks = [
                "".join(rng.choice(alphabet)
                        for _ in range(rng.randrange(0, 6)))
                for _ in range(rng.randrange(0, 6))]
            pending = "".join(
                rng.choice(alphabet)
                for _ in range(rng.randrange(0, 6)))
            joined = "".join(chunks) + pending
            last = joined[-1] if joined else ""
            line = joined.rsplit("\n", 1)[-1].rstrip(" \t")
            expected = (last, line[-1] if line else "")
            self.assertEqual(
                scanner_mod._before_context(chunks, pending),
                expected, (chunks, pending))

    def test_strip_fuzz_invariants(self):
        rng = random.Random(539)
        tokens = ["/*", "*/", "<!--", "-->", "(*", "*)",
                  "{-", "-}", "--[[", "]]", "//", "#", "a",
                  " ", "\n", '"x"', "+", "/", "*"]
        for _ in range(800):
            text = "".join(
                rng.choice(tokens)
                for _ in range(rng.randrange(0, 50)))
            for nested in (False, True):
                out = scanner_mod._strip_comments(
                    text, nested=nested)
                self.assertLessEqual(len(out), len(text))
                it = iter(text)
                self.assertTrue(
                    all(ch in it for ch in out),
                    (text, out, nested))


class M3JsIdnaTest(unittest.TestCase):
    def test_unicode_dot_collapse_refused_legit_works(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "const {GharBaseClient, ValidationError} = "
            "require(process.argv[1]);"
            "const bad = ["
            "'\\uff45\\uff58\\uff41\\uff4d\\uff50\\uff4c\\uff45"
            "\\u3002com',"
            "'\\uff45\\uff58\\uff41\\uff4d\\uff50\\uff4c\\uff45"
            "\\uff0ecom',"
            "'\\uff45\\uff58\\uff41\\uff4d\\uff50\\uff4c\\uff45"
            "\\uff61com',"
            "'\\ufb00\\u3002example.com',"
            "'\\ufb01le\\u3002example.com',"
            "'\\u2460\\u3002example.com',"
            "'\\u24d4xample\\u3002com',"
            "'example.com\\u3002',"
            "'\\uff11\\uff12\\uff17\\u30020\\u30020\\u30021'];"
            "for (const h of bad) { let refused = false;"
            " try { new GharBaseClient({baseUrl:"
            " 'https://' + h}); }"
            " catch (e) { refused = e instanceof"
            " ValidationError && e.code === 'invalid_base_url'; }"
            " if (!refused) { console.error('accepted ' + h);"
            " process.exit(1); } }"
            "const good = ["
            "['m\\u00fcnchen\\u3002example.com',"
            "'https://xn--mnchen-3ya.example.com'],"
            "['m\\u00fcnchen.de',"
            "'https://xn--mnchen-3ya.de'],"
            "['xn--fa-hia.example.com',"
            "'https://xn--fa-hia.example.com'],"
            "['example.com', 'https://example.com'],"
            "['example\\u3002com', 'https://example.com']];"
            "for (const [h, want] of good) {"
            " const got = new GharBaseClient({baseUrl:"
            " 'https://' + h}).baseUrl;"
            " if (got !== want) { console.error(h, got);"
            " process.exit(1); } }"
            "console.log('js-idna23-ok');"
        )
        proc = subprocess.run(
            [node, "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna23-ok", proc.stdout)



class RedactIdempotenceRegression(unittest.TestCase):
    """Coordinator integration: fuzz audit_redact case 12 --
    innocent outer name whose value truncates at "]" left an
    already-[REDACTED] inner marker bracketless, and each pass
    grew another "]"."""

    def test_truncated_marker_not_re_redacted(self):
        from gharbase.audit_log import redact
        once = redact('{"nested":{"token":-0')
        self.assertEqual(once, '{"nested":{"token":[REDACTED]')
        self.assertEqual(redact(once), once)
        self.assertEqual(redact(redact(once)), once)


if __name__ == "__main__":
    unittest.main()
