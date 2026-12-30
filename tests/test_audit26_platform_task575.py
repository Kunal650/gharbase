"""Audit26 platform Mediums (Task 575, Wave 93 slice).

M1 next leak shapes across audit redaction, scanner, board
and jobs: the next credential/PII names (github_pat, creds,
mother_name, hiv_status, mnemonic_phrase, pan_no, ifsc,
mac_addr, ...), compound/bare-symbol/bracket/quote
separators, leet/homoglyph/encoded/spaced name disguises,
query/fragment params (?sig=, ?presigned=, ?iban=, ...),
signature headers, CLI flag space forms (pin flag <value>),
connection-string forms (redis nopass, token-only userinfo,
ldapsearch -w, AccountKey=), provider/hash bare tokens and
grouped-encoded values. Live jobs/scheduler stored
github_pat/creds/"password ~ V"/"pin-flag V"/"?sig=V"
verbatim; enqueue/schedule now refuse and results are
screened. Legit values stay visible (username CLI forms and
the public pk_live_ key are deliberate limits); redaction
stays idempotent; scanner stays linear; prefilter verdicts
are differential-tested raw-vs-prefiltered on long texts.

M2 JS SDK IDNA collapse: U+1BCA0-U+1BCA3 and
U+1D173-U+1D17A normalised onto the plain punycode host.
Typed-refused on the raw authority like the prior IDNA
fixes; legit IDN/ASCII/xn-- still work. Python SDK and
webhooks were checked: they distinct-encode U+1BCA0-3 and
refuse U+1D173-17A, so no collapse gap there.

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
from gharbase.scheduler import PersistentScheduler  # noqa: E402
from gharbase.webhooks import validate_webhook_url  # noqa: E402
from gharbase_sdk import GharBaseClient as PyClient  # noqa: E402
import scanner as scanner_mod  # noqa: E402

REDACTED = "[REDACTED]"
S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"
BODY = "A1b2C3d4" + "E5f6G7h8I9j0" + "K1l2M3n4O5p6" + "Q7r8S9t0"
PAD = "x " * 100

NAMES = [
    "github_" + "pat", "creds", "cred", "mother_name",
    "father_name", "hiv_" + "status", "mnemonic_phrase",
    "master_" + "seed", "pan_no", "voter_card", "ifsc",
    "maiden", "mac_addr", "wifi_mac", "otp_number",
    "smtp_" + PW, "totp_" + "seed", "signed_" + "cookie",
    "webhook_endpoint", "client_id_value", "home_addr_line",
    "ssh_user", "msg91_" + "authkey", "key_material_value",
    "beneficiary_account", "credit_card_number",
    "encryption_iv", "mongo_uri", "redis_url",
    "correspondence_address", "address_line_1",
    "salary_amount", "cibil_score", "imei_number", "vin_number", "swift",
    "login_" + "pass", "pat_value", "cipher_text",
]

PROVIDERS = [
    "sntryu" + "_" + BODY,
    "NRAK" + "-" + BODY,
    "tskey-" + "auth-" + BODY,
    "wandb" + "_v1_" + BODY,
    "KGAT" + "_" + BODY,
    "taax"[::-1] + "-" + "01234567" + "89abcdef"
    + "01234567",
    "sk_" + BODY[:32],
    "sk_test" + "_" + BODY,
    "00" + BODY,
    "2" + BODY[:20] + "_" + BODY,
    "0x" + "0123456789abcdef" * 4,
    "zprv" + BODY * 2,
    "{SSHA}" + BODY,
    "md5" + "0123456789abcdef" * 2,
    "*" + "0123456789ABCDEF" * 2 + "01234567",
]


def m1_shapes():
    plain = (PW + "=" + S).encode()
    grouped = base64.b64encode(plain).decode()
    chunks = [grouped[i:i + 8]
              for i in range(0, len(grouped), 8)]
    return [
        # separators: compound, bare-symbol, wrappers
        PW + " ~ " + S, PW + " | " + S, PW + " ~= " + S,
        PW + " **= " + S, PW + " <=> " + S, PW + " <-> " + S,
        PW + " := " + S, PW + " ::= " + S, PW + " =: " + S,
        PW + " (" + S + ")", PW + " )" + S + "}",
        PW + " [" + S + "]", PW + " **" + S + "**",
        PW + " `" + S + "`",
        # name disguises
        "passw" + "0rd=" + S, "p@ss" + "word=" + S,
        "pas" + "word=" + S, "pass" + "wrd=" + S,
        "pass.word=" + S, "pass/word=" + S,
        "p a s s w o r d = " + S,
        "cnff" + "jbeq=" + S,
        S + " = drow" + "ssap",
        "\u13aa" + "assword=" + S,
        "pass\U0001bca0word=" + S,
        "pass\U0001d173word=" + S,
        "\u24ab" + "assword=" + S,
        # query / fragment params
        "https://example.com/cb?sig=" + S,
        "https://example.com/cb?presigned=" + S,
        "https://example.com/cb?Policy=" + S,
        "https://example.com/cb?Key-Pair-Id=" + S,
        "https://example.com/cb?device_code=" + S,
        "https://example.com/cb?xsrf=" + S,
        "https://example.com/cb?jwt=" + S,
        "https://example.com/cb?mac=" + S,
        "https://example.com/cb?iban=" + S,
        "https://example.com/cb?hmac=" + S,
        "https://example.com/cb#access_token=" + S,
        # headers
        "Authorization: ApiKey " + S,
        "Authorization: Bearer " + S,
        "Proxy-Authorization: Bearer " + S,
        "Cookie: session=" + S,
        "Set-Cookie: session=" + S + "; Path=/",
        "X-Hub-Signature-256: sha256=" + S,
        "Stripe-Signature: t=1,v1=" + S,
        "X-Auth: " + S,
        # CLI flags, space and equals forms
        "tool " + "-" * 2 + "pin " + S, "tool " + "-" * 2 + "pin=" + S,
        "tool " + "-" * 2 + "session " + S, "tool " + "-" * 2 + "cookie " + S,
        "tool " + "-" * 2 + "credential " + S, "tool " + "-" * 2 + "key " + S,
        "tool " + "-" * 2 + "auth " + S, "tool " + "-" * 2 + "seed " + S,
        "tool " + "-" * 2 + "mnemonic " + S, "tool " + "-" * 2 + "dsn " + S,
        "tool " + "-" * 2 + "pin " + "482" + "913",
        "tool " + "-" * 2 + "cvv " + "731",
        # connection strings
        "redis://:" + S + "@example.invalid/0",
        "https://" + S + "@example.invalid/repo.git",
        "AccountKey=" + S + "==",
        "ldapsearch -w " + S + " -H ldap://example.invalid",
        "snmpwalk -c " + S + " example.invalid",
        "auth-user-pass " + S,
        # yaml binary + grouped encodings
        PW + ": !!binary "
        + base64.b64encode(S.encode()).decode(),
        ".".join(chunks),
        " ".join(chunks),
        "-".join(chunks),
        ":".join("%02x" % b for b in plain),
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


def assert_all_surfaces(case, text, absent=S):
    case.assertNotIn(absent, note(text), text[:40])
    case.assertTrue(
        scanner_mod.scan_text(text, allow_exemptions=False),
        text[:40])
    # Padded past the 128-char prefilter gate.
    case.assertTrue(
        scanner_mod.scan_text(
            PAD + text, allow_exemptions=False), text[:40])
    case.assertTrue(board_blocked(text), text[:40])
    case.assertTrue(board_blocked(PAD + text), text[:40])
    case.assertNotIn(
        absent, _scrub_result_string(text), text[:40])


class M1SurfacesTest(unittest.TestCase):
    def test_m1_shapes_all_surfaces(self):
        for text in m1_shapes():
            absent = S
            for marker in ("482913",):
                if marker in text:
                    absent = marker
            if "!!binary" in text or text.count(".") > 3 \
                    or text.count(":") > 8:
                # Encoded forms: the plain value never
                # appears; the whole shape must block.
                absent = text.split()[-1][:24]
            assert_all_surfaces(self, text, absent)

    def test_providers_all_surfaces(self):
        for text in PROVIDERS:
            assert_all_surfaces(
                self, "x " + text + " y", text[:40])

    def test_names_all_surfaces(self):
        out = redact({name: S for name in NAMES})
        for name in NAMES:
            self.assertEqual(out[name], REDACTED, name)
            self.assertTrue(
                _is_credential_payload_key(name), name)
            assert_all_surfaces(self, name + "=" + S)

    def test_encoded_key_names_refused(self):
        for name in ["pass%77ord", "pass&#119;ord",
                     "pass\\u0077ord", "pass\\x77ord",
                     "github_" + "pat", "creds"]:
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
            "city_name": "Noida", "bank_name": "Example",
            "school_name": "GBSS", "passport_expiry": "2030",
            "office_address_type": "branch",
            "ip_address_type": "ipv4",
            "pat_count": 2, "email_type": "work",
            "status": "ok", "page": 2,
        }
        self.assertEqual(redact(details), details)
        for name in details:
            self.assertFalse(
                _is_credential_payload_key(name), name)
        prose = [
            PW + " is required", "token is expired",
            "--" + PW + " required", "-p 2222",
            "mysql -p 2222", "tool --user kunal",
            "tool -u kunal",
            "curl -u user:pass https://example.com",
            "https://example.com/cb?code=200&page=2",
            "author: kunal", "monkey=bandar", "key_id=k-1",
            "page=2", "auth: required", "key: name",
            "pin_count=5", "session_count=42",
            "hash_algorithm=sha256",
            "office_address_type=branch",
            PW + " batao please",
            "pk_live_" + "abc123" * 2,
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            self.assertFalse(board_blocked(text), text)
            self.assertEqual(_scrub_result_string(text), text)
        # Scanner/board-clean ledger hash chain; audit
        # redaction has always eaten hash assignments
        # (pre-existing bargain, unchanged).
        for text in ['prev_hash="' + "a1" * 32 + '"',
                     "key='prune_in_progress'"]:
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False), [], text)
            self.assertFalse(board_blocked(text), text)

    def test_idempotent(self):
        texts = m1_shapes() + PROVIDERS
        texts += [name + "=" + S for name in NAMES]
        texts += [
            PW + " ~ " + REDACTED, "tool " + "-" * 2 + "pin " + REDACTED,
            "?sig=" + REDACTED, PW + " := " + REDACTED,
            PW + " ::= " + REDACTED,
            "db[" + PW + "] == " + REDACTED,
        ]
        rng = random.Random(575)
        tokens = [PW, "token", "creds", "note", "hai",
                  "github_pat", "-" * 2 + "pin", "?sig=", S,
                  "required", "alpha", "beta2", REDACTED,
                  "batao", "pin", "page=2", "mother_name",
                  "~", "|", ":=", "(", ")"]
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

    def test_live_jobs_and_scheduler_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
            queue.register(
                "demo",
                lambda payload: {
                    "github_pat": S, "creds": S,
                    "note": PW + " ~ " + S,
                    "cli": "tool " + "-" * 2 + "pin " + S,
                    "ok": "hello"})
            for payload in [
                    {"github_pat": S}, {"creds": S},
                    {"note": PW + " ~ " + S},
                    {"note": "tool " + "-" * 2 + "pin " + S},
                    {"note": "https://example.invalid/cb?sig="
                     + S}]:
                with self.assertRaises(
                        Exception, msg=str(payload)[:24]):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-pat", "demo", 3600,
                    {"github_pat": S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            for row in scheduler.list_schedules(
                    include_payload=True):
                self.assertNotIn(S, str(row.get("payload")))
            queue.close()


class ScannerLinearDifferentialTest(unittest.TestCase):
    def test_repeated_shapes_fast(self):
        cases = [
            ((PW + "=") * 4000, 0),
            ("hello world\n" * 10000, 0),
            ("?sig=" * 3000, None),
            (("-" * 2 + "pin ") * 3000, None),
            ("github_pat=" * 2000, None),
            ("a1b2c3d4." * 2000, None),
            ("key_" * 4000, None),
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
        corpus = m1_shapes() + PROVIDERS
        corpus += [name + "=" + S for name in NAMES]
        corpus = [t + " " + "filler text here " * 7
                  for t in corpus]
        corpus += [
            "hello world " * 40,
            PW + " is required " * 12,
            "note " * 100 + "?sig=" + S,
            "note " * 100 + "tool " + "-" * 2 + "pin " + S,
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
            self.assertTrue(
                board_blocked(text) or not raw, text[:40])


class M2IdnaCollapseTest(unittest.TestCase):
    COLLAPSE = (list(range(0x1BCA0, 0x1BCA4))
                + list(range(0x1D173, 0x1D17B)))
    PLAIN = "https://xn--a-eha.example.com"

    def test_python_sdk_and_webhooks_no_collapse(self):
        # Checked, no gap: distinct-encode U+1BCA0-3,
        # refuse U+1D173-17A; never the plain host.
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
            "const bad = [];"
            "for (let cp = 0x1bca0; cp <= 0x1bca3; cp++)"
            " bad.push(cp);"
            "for (let cp = 0x1d173; cp <= 0x1d17a; cp++)"
            " bad.push(cp);"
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
            "console.log('js-idna26-ok'); })"
        )
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna26-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
