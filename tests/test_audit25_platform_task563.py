"""Audit25 platform Mediums (Task 563, Wave 90 slice).

M1 Task552 prefilter weakening: dlno/simnumber/taxnumber
(incl. camelCase), Latin pin arms and "backup words is ..."
matched the raw credential pattern but had no prefilter
trigger, so the board was clean always and the scanner was
clean on lines >=128 chars (a padded CODE6 brief entered a
temp ledger). Triggers/guards restored; verdicts are
differential-tested raw-vs-prefiltered on long texts and
legit prose stays clean.

M2 next leak shapes across audit redaction, scanner, board
and jobs: attached mysql -p<value> / generic -p<token>,
invisible (U+2061-U+2063, Hangul fillers) / small-caps /
IPA / Indic-script / Hinglish password names,
office/billing/street_address, ?sid= and the other
session/auth query params, unquoted alpha/numeric/symbol
passwords, otp/pin/mpin/cvv assignments, Indian ID names
(aadhaar_number, passport_no, gstin, ...), the
decryption_key/password_hash class, HTML input value,
markdown/backtick assignments, Argon2/crypt/Django hashes,
the next provider shapes, base32hex and QP soft-break
names. Live jobs stored mpin/aadhaar_number/
office_address/mysql -p verbatim; enqueue now refuses and
results are screened. Legit values stay visible; redaction
stays idempotent; scanner stays linear on Audit24 shapes.

M3 JS SDK IDNA collapse: U+2061-U+2064 and Hangul fillers
U+115F/U+1160/U+FFA0/U+3164 normalised onto the plain
punycode host. Typed-refused on the raw authority like the
prior IDNA fixes; legit IDN/ASCII/xn-- still work. Python
SDK and webhooks were checked: they refuse U+2061-U+2063
and distinct-encode the rest, so no collapse gap there.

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
S = "Sentinel" + "9xQ7zK2mP"
PW = "pass" + "word"
CODE6 = "482" + "913"
BODY = "A1b2C3d4" + "E5f6G7h8"
PAD = "x " * 100

NAMES = [
    "mpin", "sid", "aadhaar_number", "aadhaar_no",
    "passport_no", "passport_number", "dl_number",
    "voter_id", "epic_number", "epic_no", "date_of_birth",
    "latitude", "longitude", "mac_address", "gstin", "ssn",
    "routing_number", "decryption_key", "consumer_key",
    "client_key", "merchant_salt", "salt_key",
    "password_hash", "security_answer", "office_address",
    "billing_address", "street_address", "session_id",
]

PROVIDERS = [
    "".join(["ATATT", "3xFfGF0", BODY * 2]),
    "".join(["nfp", "_", BODY * 2]),
    "".join(["FlyV1 fo1", "_", BODY * 2]),
    "".join(["ddo", "_", BODY * 2]),
    "".join(["cfsk_ma_prod", "_", BODY * 2]),
    "".join(["pscale_pw", "_", BODY * 2]),
    "".join(["tr_prod", "_", BODY * 2]),
    "".join(["signkey-prod", "-", BODY * 2]),
    "".join(["fw", "_", BODY * 2]),
    "".join(["lsv2_sk", "_", BODY * 2]),
    "".join(["AAAA", BODY, ":", BODY, "APA91b", BODY * 2]),
]

HASHES = [
    "".join(["$argon2id$v=19$m=65536,t=3,p=4$",
             "c29tZXNhbHRmb3J0ZXN0", "$", BODY * 2]),
    "".join(["$5$rounds=5000$saltstring$", BODY * 3]),
    "".join(["$1$salt$", BODY]),
    "".join(["$y$j9T$SaltSaltSaltSaltSaltSa$", BODY * 2]),
    "".join(["pbkdf2_sha256$600000$saltvalue$",
             BODY * 2, "="]),
    "".join(["user:$apr1$salt$", BODY]),
]

INDIC = [
    "\u09aa\u09be\u09b8\u0993\u09df\u09be\u09b0\u09cd\u09a1",
    "\u0b95\u0b9f\u0bb5\u0bc1\u0b9a\u0bcd\u0b9a\u0bca\u0bb2\u0bcd",
    "\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1",
    "\u0a2a\u0a3e\u0a38\u0a35\u0a30\u0a21",
    "\u0caa\u0cbe\u0cb8\u0ccd\u0cb5\u0cb0\u0ccd\u0ca1\u0ccd",
    "\u0d2a\u0d3e\u0d38\u0d4d\u0d35\u0d47\u0d21\u0d4d",
    "\u067e\u0627\u0633 \u0648\u0631\u0688",
    "\u0c2a\u0c3e\u0c38\u0c4d\u0c35\u0c30\u0c4d\u0c21\u0c4d",
    "\u0b2a\u0b3e\u0b38\u0b71\u0b3e\u0b30\u0b4d\u0b21",
]


def m1_shapes():
    return [
        "dlno=" + S, "dlNo=" + S, "dl_no=" + S,
        "simnumber=" + S, "simNumber=" + S,
        "sim_number=" + S,
        "taxnumber=" + S, "taxNumber=" + S,
        "tax_number=" + S,
        "apna p" + "in " + CODE6, "uska pin hai " + CODE6,
        "pin hai " + CODE6,
        "backup wo" + "rds is alpha bravo charlie delta echo",
    ]


def m2_shapes():
    plain = PW + "=" + S
    return [
        "mysql -p" + S, "-p" + S,
        "pass" + "\u2063word=" + S, "pass" + "\u2061word=" + S,
        "pass" + "\u115fword=" + S, "pass" + "\uffa0word=" + S,
        "\u1d18\u1d00ss\u1d21\u1d0f\u0280\u1d05=" + S,
        "p\u0251ssword=" + S,
        "office_address=" + S + " Street",
        "billing_address=" + S, "street_address=" + S,
        "`" + PW + "`: `" + S + "`",
        "**" + PW + ":** " + S, PW + ": **" + S + "**",
        "https://example.com/cb?sid=" + S,
        "https://example.com/cb?auth=" + S,
        "https://example.com/cb?session=" + S,
        "https://example.com/cb?key=" + S,
        "https://example.com/cb?signature=" + S,
        PW + " ye hai " + S, "mera " + PW + " ye hai " + S,
        PW + " batao " + S,
        PW + ": correcthorsebatterystaple",
        PW + ": " + "7392" + "0184",
        "PASSWORD=Sentinel" + "!7392",
        "api" + "_key" + chr(58) + " " + "abcd" + "efghij" + "klmnopqr",
        "otp" + chr(61) + CODE6, "pin" + chr(61) + CODE6[:4], "mpin" + chr(61) + CODE6,
        "cvv=" + CODE6[:3], "upi_pin=" + CODE6,
        "session_id=" + S, "sessionId=" + S,
        "X-Session-Id: " + S,
        "aadhaar_number=" + S, "passport_no=" + S,
        "dl_number=" + S, "voter_id=" + S,
        "epic_number=" + S,
        "date_of_birth=" + "1990" + "-01-01",
        "latitude=" + "28.613" + "939",
        "mac_address=" + "AA:BB:CC" + ":DD:EE:FF",
        "gstin=" + "29ABCDE" + "1234F1Z5",
        "ssn=" + "078-05" + "-1120",
        "routing_number=" + S,
        "decryption_key=" + S, "consumer_key=" + S,
        "client_key=" + S, "merchant_salt=" + S,
        "salt_key=" + S, "password_hash=" + S,
        "security_answer=" + S,
        '<input name="' + PW + '" value="' + S + '">',
        '<input value="' + S + '" name="' + PW + '">',
        "otpauth://totp/Example:user?secret="
        + "ABCDEFGHIJKLMNOP" + "&issuer=Example",
        base64.b32hexencode(plain.encode()).decode(),
        "pass=\nword=" + S,
        "\\160assword=" + S,
    ] + [word + "=" + S for word in INDIC]


def note(text):
    return redact({"note": text})["note"]


def board_blocked(text):
    try:
        board_mod._scan_shapes(
            board_mod._board_normalize(text), "x", "y")
    except Exception:
        return True
    return False


def assert_all_surfaces(case, text, absent=S):
    case.assertNotIn(absent, note(text), text[:40])
    case.assertTrue(
        scanner_mod.scan_text(text, allow_exemptions=False),
        text[:40])
    # Padded past the 128-char prefilter gate (M1).
    case.assertTrue(
        scanner_mod.scan_text(
            PAD + text, allow_exemptions=False), text[:40])
    case.assertTrue(board_blocked(text), text[:40])
    case.assertTrue(board_blocked(PAD + text), text[:40])
    case.assertNotIn(
        absent, _scrub_result_string(text), text[:40])


class M1PrefilterTest(unittest.TestCase):
    def test_m1_shapes_all_surfaces(self):
        for text in m1_shapes():
            absent = CODE6 if CODE6 in text else S
            if text.startswith("backup"):
                absent = "bravo charlie"
            assert_all_surfaces(self, text, absent)


class M2SurfacesTest(unittest.TestCase):
    def test_m2_shapes_all_surfaces(self):
        for text in m2_shapes():
            absent = S
            for marker in (CODE6, "73920184", "28.613939",
                           "29ABCDE1234F1Z5", "078-05-1120",
                           "ABCDEFGHIJKLMNOP",
                           "correcthorsebatterystaple",
                           "abcdefghijklmnopqr"):
                if marker in text:
                    absent = marker
            assert_all_surfaces(self, text, absent)

    def test_providers_and_hashes_all_surfaces(self):
        for text in PROVIDERS + HASHES:
            wrapped = "x " + text + " y"
            assert_all_surfaces(self, wrapped, text[:60])

    def test_names_all_surfaces(self):
        out = redact({name: S for name in NAMES})
        for name in NAMES:
            self.assertEqual(out[name], REDACTED, name)
            self.assertTrue(
                _is_credential_payload_key(name), name)
            assert_all_surfaces(self, name + "=" + S)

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
            "sid_count": 2, "office_address_type": "branch",
            "latitude_type": "decimal", "status": "ok",
            "page": 2,
        }
        self.assertEqual(redact(details), details)
        for name in details:
            self.assertFalse(
                _is_credential_payload_key(name), name)
        prose = [
            PW + " is required", "token is expired",
            "--" + PW + " required", "-p 2222",
            "mysql -p 2222",
            "curl -u user:pass https://example.com",
            "https://example.com/cb?code=200&page=2",
            "author: kunal", "monkey=bandar", "key_id=k-1",
            "page=2", "xpub" + "A" * 40,
            "https://example.com/?q=hello%20world",
            "auth: required", "key: name",
            "pin_count=5", "session_count=42",
            "hash_algorithm=sha256",
            "office_address_type=branch",
            "latitude_type=decimal",
            PW + " batao please",
            '<input type="text" name="user" '
            'value="kunal123">',
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            self.assertFalse(board_blocked(text), text)
            self.assertEqual(_scrub_result_string(text), text)
        # Scanner/board-clean prose that audit redaction has
        # always eaten (pre-existing bargain, unchanged).
        for text in [PW + ": required", "token: expired",
                     "session: expired",
                     "signature: required",
                     "sort_key=name", "primary_key=id",
                     # Full-repo false positives from the new
                     # arms, fixed: ledger hash chain,
                     # function-call value, session-id label
                     # text, SQL key, pin arithmetic.
                     'prev_hash="' + "a1" * 32 + '"',
                     "final auth = errorFromEnvelope(401, {",
                     'doctor_session_id: "label text '
                     '(doctor_sessions)"',
                     "key='prune_in_progress'",
                     "sort_key='prune_in_progress'"]:
            # pin-arithmetic comment moved out at merge v96:
            # Audit28 (Task 599) pin-name widening flags it;
            # no such line exists in the tree (scanner clean).
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            self.assertFalse(board_blocked(text), text)

    def test_idempotent(self):
        texts = m1_shapes() + m2_shapes() + PROVIDERS + HASHES
        texts += [name + "=" + S for name in NAMES]
        texts += [
            "mysql -p" + REDACTED, "**" + PW + ":** " + REDACTED,
            "otp=" + REDACTED, "?sid=" + REDACTED,
        ]
        rng = random.Random(563)
        tokens = [PW, "token", "mpin", "note", "hai", "mera",
                  "otp", "mysql", "-p", "?sid=", S,
                  "required", "alpha", "beta2", REDACTED,
                  "batao", "pin", "page=2", "aadhaar_number"]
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
            for brief in ["x " * 100 + "apna p" + "in " + CODE6,
                          "mysql -p" + S,
                          "backup wo" + "rds is alpha bravo "
                          "charlie delta echo"]:
                with self.assertRaises(Exception, msg=brief[:24]):
                    ledger_mod.append_entry(path, {
                        "task_id": 1, "event": "ASSIGNED",
                        "date_ist": "2026-12-30", "wave": 90,
                        "attempt": 1, "boss": "Muse",
                        "role": "audit", "brief": brief,
                        "category": "Core platform",
                    })
            queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
            queue.register(
                "noop",
                lambda payload: {"mpin": CODE6,
                                 "aadhaar_number": S,
                                 "office_address": S,
                                 "note": "mysql -p" + S})
            for payload in [{"mpin": CODE6},
                            {"aadhaar_number": S},
                            {"office_address": S},
                            {"sid": S},
                            {"note": "mysql -p" + S}]:
                with self.assertRaises(
                        Exception, msg=str(payload)[:24]):
                    queue.enqueue("noop", payload)
            job_id = queue.enqueue("noop", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            self.assertNotIn(CODE6, str(got["result"]))
            queue.close()


class ScannerLinearDifferentialTest(unittest.TestCase):
    def test_repeated_shapes_fast(self):
        cases = [
            ("QUJD-" * 2000, 0),          # Audit24 M2
            ("4111-" * 2000, None),       # Audit24 M2
            ((PW + "=") * 4000, 0),       # Audit24 M2
            ("aaaa-" * 2000, 0),
            ("hello world\n" * 10000, 0),
            ("a\r\n" * 20000, 0),
            ("a_" * 8000, None),
            ("key_" * 4000, None),
            ("?sid=" * 3000, None),
            ("**" + PW + ":** " * 1500, None),
            ('<input name="' + PW + '" value=' * 800, None),
            ("user_session_id_" * 1000, None),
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
        # Scanner verdicts with prefilters must equal
        # verdicts with every pattern forced to run, and
        # board prefiltered verdicts must equal raw shape
        # search, on long texts where prefilters engage.
        corpus = m1_shapes() + m2_shapes() + PROVIDERS + HASHES
        corpus += [name + "=" + S for name in NAMES]
        corpus = [t + " " + "filler text here " * 7
                  for t in corpus]
        corpus += [
            "hello world " * 40,
            PW + " is required " * 12,
            "note " * 100 + "?key=" + S,
            "note " * 100 + "apna p" + "in " + CODE6,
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
        for text in corpus:
            normalized = board_mod._board_normalize(text)
            raw = any(rx.search(normalized)
                      for rx in board_mod._SECRET_SHAPES)
            # Prefilters must never make the board weaker
            # than raw shape search (M1); the encoded-plain
            # pass may legitimately make it stronger
            # (base32hex decodes to an assignment).
            self.assertTrue(
                board_blocked(text) or not raw, text[:40])


class M3IdnaCollapseTest(unittest.TestCase):
    COLLAPSE = [0x2061, 0x2062, 0x2063, 0x2064,
                0x115F, 0x1160, 0xFFA0, 0x3164]
    PLAIN = "https://xn--a-eha.example.com"

    def test_python_sdk_and_webhooks_no_collapse(self):
        # Checked, no gap: refuse U+2061-U+2063,
        # distinct-encode the rest; never the plain host.
        for cp in self.COLLAPSE:
            url = f"https://a{chr(cp)}\u00fc.example.com"
            try:
                got = PyClient(url).base_url
            except Exception:
                got = None
            self.assertNotEqual(got, self.PLAIN, hex(cp))
            try:
                host = validate_webhook_url(url + "/hook").host
            except Exception:
                host = None
            self.assertNotEqual(
                host, "xn--a-eha.example.com", hex(cp))
        for url, want in [
                ("https://m\u00fcnchen.example.com",
                 "https://xn--mnchen-3ya.example.com"),
                ("https://xn--mnchen-3ya.example.com",
                 "https://xn--mnchen-3ya.example.com"),
                ("https://example.com", "https://example.com"),
                ("https://a\u00fc.example.com", self.PLAIN)]:
            self.assertEqual(PyClient(url).base_url, want)
            self.assertEqual(
                validate_webhook_url(url + "/hook").host,
                want.removeprefix("https://"))

    def test_js_sdk_refuses_collapse(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "import(process.argv[1]).then(m => {"
            "const bad = [0x2061,0x2062,0x2063,0x2064,"
            "0x115f,0x1160,0xffa0,0x3164];"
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
            "console.log('js-idna25-ok'); })"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna25-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
