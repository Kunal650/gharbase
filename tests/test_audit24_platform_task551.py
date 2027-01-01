"""Audit24 platform Mediums (Task 551, Wave 87 slice).

M1 redaction/scanner/board/jobs: CLI flag forms, quoted/
prose and Hindi/Hinglish/Devanagari names, curl -u, OAuth
?code=, triple-quote/anchor/brace values, homoglyph/
invisible/math names, percent/entity/escape/base64/
base32/hex encoded assignments, provider shapes (bcrypt,
sha512crypt, xprv, Brevo, Mailgun, Instagram, Teams
webhook, Google refresh, Shopify shppa_) and the next
sensitive-name set (psk, iccid, msisdn, national_id,
loan_account, uan_number, *_value, ...) leaked on one or
more surfaces, including live ledger append and jobs
payload/result persistence. Legit values stay visible;
redaction stays idempotent.

M2 scanner superlinear blow-up: repeated QUJD-/4111-/
password= shapes took seconds at 5-36 KB. Prefilters on
long lines/variants, bounded regex prefixes/lookaheads,
merged-interval overlap checks and encoded-run dedup make
them linear; verdicts are differential-tested against the
no-prefilter scan on a corpus.

M3 JS SDK IDNA ignored-character collapse: soft hyphen /
CGJ / ZWSP / word joiner / U+206A / Mongolian / Khmer /
variation-selector hosts collapsed onto a different
domain. Typed-refused on the raw authority in JS, Python
SDK and webhooks; legit IDN/ASCII/xn-- still work.

Fake/placeholder values only, built at runtime so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import base64
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from gharbase.audit_log import redact  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    PersistentJobQueue, _is_credential_payload_key,
    _scrub_result_string)
from gharbase.webhooks import validate_webhook_url  # noqa: E402
from gharbase_sdk import GharBaseClient as PyClient  # noqa: E402
import ledger as ledger_mod  # noqa: E402
import scanner as scanner_mod  # noqa: E402

REDACTED = "[REDACTED]"
S = "sentinel" + "Value1234567890abcdef"
PW = "pass" + "word"

NAMES = [
    "psk", "wifi_psk", "xprv", "chain_code", "entropy",
    "encryption_material", "iccid", "msisdn", "national_id",
    "cif_number", "loan_account", "policy_number",
    "vehicle_number", "chassis_number", "epf_number",
    "uan_number", "esic_number", "micr_code", "dl_no",
    "ration_no", "sim_number", "bluetooth_address",
    "ip_address", "tax_number", "account_value",
    "address_value", "phone_value", "email_value",
]

PROVIDERS = [
    "$2b$12$" + "A" * 53,
    "$6$rounds=5000$saltstring$" + "A" * 86,
    "xprv" + "A" * 107,
    "xkeysib" + "-" + "A" * 64,
    "key" + "-" + "a" * 32,
    "IGQVJ" + "A" * 50,
    "https://outlook.office.com/webhook/" + "a" * 36
    + "@x/IncomingWebhook/" + "b" * 32 + "/y",
    "1//0" + "A" * 30,
    "shppa" + "_" + "a" * 32,
]


def shapes():
    plain = PW + "=" + S
    return [
        "--" + PW + " " + S,
        "-p " + S,
        PW + " '" + S + "'",
        "curl -u user:" + S + " https://example.com",
        "https://example.com/cb?code=" + S,
        PW + " hai " + S,
        "mera otp " + S,
        "\u092a\u093e\u0938\u0935\u0930\u094d\u0921=" + S,
        PW + " \u200d" + S,
        PW + " = '''" + S + "'''",
        PW + ": &anchor " + S,
        PW + "={ " + S + "}",
        "p\u0430ssword=" + S,
        "pass" + "\u2060word=" + S,
        "\U0001d429\U0001d41a\U0001d42c\U0001d42c"
        "\U0001d430\U0001d428\U0001d42b\U0001d41d=" + S,
        PW + "%3D" + S,
        PW + "&#61;" + S,
        "\\u0070assword=" + S,
        base64.b64encode(plain.encode()).decode(),
        base64.b32encode(plain.encode()).decode(),
        plain.encode().hex(),
    ]


def note(text):
    return redact({"note": text})["note"]


def board_blocked(text):
    try:
        board_mod._scan_shapes(
            board_mod._board_normalize(text), "x", "y")
    except Exception:
        return True
    return False


class M1SurfacesTest(unittest.TestCase):
    def test_shapes_all_surfaces(self):
        for text in shapes():
            self.assertNotIn(S, note(text), text[:40])
            self.assertTrue(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), text[:40])
            self.assertTrue(board_blocked(text), text[:40])
            self.assertNotIn(
                S, _scrub_result_string(text), text[:40])

    def test_providers_all_surfaces(self):
        for text in PROVIDERS:
            wrapped = "x " + text + " y"
            self.assertNotIn(text[:60], note(wrapped), text[:24])
            self.assertTrue(
                scanner_mod.scan_text(
                    wrapped, allow_exemptions=False), text[:24])
            self.assertTrue(board_blocked(wrapped), text[:24])
            self.assertNotIn(
                text[:60], _scrub_result_string(wrapped),
                text[:24])

    def test_names_all_surfaces(self):
        out = redact({name: S for name in NAMES})
        for name in NAMES:
            self.assertEqual(out[name], REDACTED, name)
            bare = name + "=" + S
            self.assertNotIn(S, note(bare), name)
            self.assertTrue(
                scanner_mod.scan_text(
                    bare, allow_exemptions=False), name)
            self.assertTrue(board_blocked(bare), name)
            self.assertNotIn(S, _scrub_result_string(bare), name)
            self.assertTrue(
                _is_credential_payload_key(name), name)

    def test_pattern_counts_unchanged(self):
        # Widened in place: no index shift for board
        # fixture-phone / example-email positions.
        self.assertEqual(len(scanner_mod._PATTERNS), 75)
        self.assertEqual(len(board_mod._SECRET_SHAPES), 77)
        self.assertEqual(
            len(board_mod._SECRET_SHAPES),
            len(board_mod._SHAPE_PREFILTERS))
        self.assertEqual(len(scanner_mod._PATTERN_PREFILTERS), 75)
        self.assertEqual(
            board_mod._FIXTURE_PHONE_SHAPE_INDEXES,
            frozenset({39, 40, 76}))
        self.assertEqual(
            board_mod._EXAMPLE_EMAIL_SHAPE_INDEX, 75)
        for index, (_name, rx) in enumerate(
                scanner_mod._PATTERNS):
            self.assertEqual(
                rx.pattern,
                board_mod._SECRET_SHAPES[index].pattern, index)

    def test_legit_stays_visible(self):
        details = {
            "username": "kunal", "user_id": "u-1",
            "key_id": "k-1", "token_type": "bearer",
            "psk_count": 2, "policy_number_type": "personal",
            "ip_address_type": "ipv4", "entropy_level": "high",
            "status": "ok", "page": 2,
        }
        self.assertEqual(redact(details), details)
        prose = [
            PW + " is required", "token is expired",
            "--" + PW + " required", "-p 2222",
            "curl -u user:pass https://example.com",
            "https://example.com/cb?code=200&page=2",
            "author: kunal", "monkey=bandar", "key_id=k-1",
            "page=2", "xpub" + "A" * 40,
            "https://example.com/?q=hello%20world",
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            self.assertFalse(board_blocked(text), text)
            self.assertEqual(_scrub_result_string(text), text)

    def test_idempotent(self):
        texts = shapes() + PROVIDERS + [
            name + "=" + S for name in NAMES]
        texts += [
            "--" + PW + " " + REDACTED,
            PW + " hai " + REDACTED,
            PW + "={ " + REDACTED + "}",
            "curl -u user" + ":" + REDACTED + " https://example.com",
        ]
        rng = random.Random(551)
        tokens = [PW, "token", "psk", "note", "hai", "mera",
                  "otp", "--" + PW, "-p", "?code=", S,
                  "required", "alpha", "beta2", REDACTED,
                  "&anchor", "'''", "page=2", "iccid"]
        for _ in range(600):
            texts.append(" ".join(
                rng.choice(tokens)
                for _ in range(rng.randrange(1, 10))))
        for text in texts:
            once = note(text)
            self.assertEqual(note(once), once, text[:60])
            scrubbed = _scrub_result_string(text)
            self.assertEqual(
                _scrub_result_string(scrubbed), scrubbed,
                text[:60])

    def test_live_ledger_and_jobs_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            path = str(Path(td) / "ledger.jsonl")
            Path(path).write_text("")
            for brief in ["--" + PW + " " + S,
                          PW + " hai " + S,
                          "xprv" + "A" * 107]:
                with self.assertRaises(Exception, msg=brief[:24]):
                    ledger_mod.append_entry(path, {
                        "task_id": 1, "event": "ASSIGNED",
                        "date_ist": "2026-12-30", "wave": 87,
                        "attempt": 1, "boss": "Muse",
                        "role": "audit", "brief": brief,
                        "category": "Core platform",
                    })
            queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
            queue.register(
                "noop",
                lambda payload: {"note": "--" + PW + " " + S,
                                 "psk": S})
            for payload in [{"psk": S}, {"iccid": S},
                            {"note": "--" + PW + " " + S}]:
                with self.assertRaises(Exception, msg=str(payload)[:24]):
                    queue.enqueue("noop", payload)
            job_id = queue.enqueue("noop", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            queue.close()


class M2ScannerLinearTest(unittest.TestCase):
    def test_repeated_shapes_fast(self):
        cases = [
            ("QUJD-" * 2000, 0),          # 10 KB, was >20 s
            ("4111-" * 2000, None),       # 10 KB, was >20 s
            (PW + "=" * 1 * 0 + (PW + "=") * 4000, 0),  # 36 KB
            ("aaaa-" * 2000, 0),
            ("hello world\n" * 10000, 0),
            ("a\r\n" * 20000, 0),
        ]
        for text, expected in cases:
            started = time.time()
            findings = scanner_mod.scan_text(
                text, allow_exemptions=False)
            elapsed = time.time() - started
            if expected is not None:
                self.assertEqual(len(findings), expected)
            self.assertLess(
                elapsed, 3.0,
                f"{text[:12]!r} {len(text)} {elapsed:.2f}s")

    def test_prefilter_differential(self):
        # Verdicts with prefilters must equal verdicts with
        # every pattern forced to run, on long texts where
        # prefilters engage (>=128 chars).
        corpus = shapes() + PROVIDERS + [
            name + "=" + S for name in NAMES]
        corpus = [t + " " + "filler text here " * 7
                  for t in corpus]
        corpus += [
            "hello world " * 40,
            PW + " is required " * 12,
            "QUJD-" * 200 + " " + PW + "=" + S,
            "4111-" * 200,
            (PW + "=") * 200 + S,
            "a" * 500 + " " + "xkeysib" + "-" + "A" * 64,
            "note " * 100 + "?code=" + S,
        ]
        saved = scanner_mod._PATTERN_PREFILTERS
        try:
            with_prefilter = [
                sorted(f.pattern for f in scanner_mod.scan_text(
                    t, allow_exemptions=False))
                for t in corpus]
            scanner_mod._PATTERN_PREFILTERS = [None] * len(saved)
            without = [
                sorted(f.pattern for f in scanner_mod.scan_text(
                    t, allow_exemptions=False))
                for t in corpus]
        finally:
            scanner_mod._PATTERN_PREFILTERS = saved
        self.assertEqual(with_prefilter, without)

    def test_interval_helpers_brute_force(self):
        rng = random.Random(551)
        for _ in range(500):
            starts, ends, spans = [], [], []
            for _ in range(rng.randrange(0, 12)):
                s = rng.randrange(0, 60)
                e = s + rng.randrange(1, 20)
                expected = any(s < be and bs < e
                               for bs, be in spans)
                self.assertEqual(
                    scanner_mod._intervals_overlap(
                        starts, ends, s, e), expected)
                scanner_mod._intervals_add(starts, ends, s, e)
                spans.append((s, e))
            # merged intervals stay disjoint and sorted
            self.assertEqual(starts, sorted(starts))
            for i in range(len(starts) - 1):
                self.assertLess(ends[i], starts[i + 1])

    def test_inside_hex_token_bounded(self):
        # A mobile-shaped run inside a 64-hex hash is exempt;
        # the same run in a longer hex token is not.
        mobile = "9876543210"
        token = "a" * 27 + mobile + "b" * 27
        self.assertEqual(len(token), 64)
        self.assertTrue(scanner_mod._inside_hex_token(
            token, 27, 37))
        long_token = "a" * 500 + mobile + "b" * 500
        self.assertFalse(scanner_mod._inside_hex_token(
            long_token, 500, 510))


class M3IdnaIgnoredTest(unittest.TestCase):
    IGNORED = [0x00AD, 0x034F, 0x200B, 0x2060, 0x206A,
               0x180B, 0x17B4, 0xFE0F, 0xE0100]

    def test_python_sdk_and_webhooks_refuse(self):
        for cp in self.IGNORED:
            url = f"https://a{chr(cp)}\u00fc.example.com"
            with self.assertRaises(Exception, msg=hex(cp)):
                PyClient(url)
            with self.assertRaises(Exception, msg=hex(cp)):
                validate_webhook_url(url + "/hook")
        for url, want in [
                ("https://m\u00fcnchen.example.com",
                 "https://xn--mnchen-3ya.example.com"),
                ("https://xn--mnchen-3ya.example.com",
                 "https://xn--mnchen-3ya.example.com"),
                ("https://example.com", "https://example.com"),
                ("https://a\u00fc.example.com",
                 "https://xn--a-eha.example.com")]:
            self.assertEqual(PyClient(url).base_url, want)
            self.assertEqual(
                validate_webhook_url(url + "/hook").host,
                want.removeprefix("https://"))

    def test_js_sdk_refuses_ignored(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "import(process.argv[1]).then(m => {"
            "const bad = [0x00ad,0x034f,0x200b,0x2060,0x206a,"
            "0x180b,0x17b4,0xfe0f,0xe0100];"
            "for (const cp of bad) {"
            " const h = 'a' + String.fromCodePoint(cp)"
            " + '\\u00fc.example.com';"
            " let refused = false;"
            " try { new m.GharBaseClient({baseUrl:"
            " 'https://' + h}); }"
            " catch (e) { refused = e.code ==="
            " 'invalid_base_url'; }"
            " if (!refused) { console.error('accepted',"
            " cp.toString(16)); process.exit(1); } }"
            "const good = ["
            "['m\\u00fcnchen.example.com',"
            "'https://xn--mnchen-3ya.example.com'],"
            "['xn--mnchen-3ya.example.com',"
            "'https://xn--mnchen-3ya.example.com'],"
            "['example.com','https://example.com'],"
            "['a\\u00fc.example.com',"
            "'https://xn--a-eha.example.com']];"
            "for (const [h, want] of good) {"
            " const got = new m.GharBaseClient({baseUrl:"
            " 'https://' + h}).baseUrl;"
            " if (got !== want) { console.error(h, got);"
            " process.exit(1); } }"
            "console.log('js-idna24-ok'); })"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna24-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
