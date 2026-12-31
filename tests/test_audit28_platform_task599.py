"""Audit28 platform Mediums (Task 599, Wave 99 slice).

M1: next leak shapes across audit redaction, scanner,
board and jobs (biometric/health/sensitive-attribute/
Indian-ID names, word/bracketed/symbol/arrow separators,
bare two-word names, /pass/-class URL paths, leet names,
k8s/JSON-array/Redis/MySQL/gh-actions shapes, query/
header/CLI next sets, distinct provider prefixes, next
i18n password names). Live jobs and the scheduler stored
these verbatim; enqueue/schedule now refuse and results
are screened. Legit prose stays visible, redaction stays
idempotent. Deliberate exclusions: survey_number /
plot_number / isin_number (public identifiers), generic
hex/base58 bare tokens, invented provider prefixes and
public publishable keys are not flagged.

M2: IDNA divergence next class (Cherokee/Adlam/Old
Hungarian, format/tag chars, leading combining mark,
RTL+digit and non-ASCII-digit labels) typed-refused in
the JS SDK, Python SDK and webhooks; legit IDN, ASCII
and punycode hosts still work. Go/Dart/PHP/Ruby SDKs
refuse every typed non-ASCII host, vectors added there.

Fake placeholder values only, split-concatenated so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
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

S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"

NAMES = [
    "vein_pattern", "iris_code", "face_embedding",
    "voice_embedding", "fingerprint_template", "palm_print",
    "retina_template", "dna_sequence", "blood_type",
    "hiv_test_result", "syphilis_status", "herpes_status",
    "diabetes_status", "epilepsy_status", "autism_status",
    "adhd_status", "anxiety_status", "bipolar_status",
    "ptsd_status", "opioid_use", "cannabis_use",
    "infertility_treatment", "ivf_status", "sperm_donor",
    "egg_donor", "surrogacy_status", "sexual_orientation",
    "gender_identity", "marital_history", "divorce_status",
    "abuse_history", "caste_name", "gotra_name",
    "political_affiliation", "political_party",
    "criminal_charge", "arrest_record", "conviction_record",
    "parole_status", "refugee_status", "asylum_status",
    "pmjdy_account", "khata_number", "khasra_number",
    "gata_number", "consumer_number", "meter_number",
    "smart_meter_id", "adoption_record", "udid_number",
    "rc_book_number", "pucc_number", "permit_number",
    "meid_number", "esn_number", "eim_number", "eid_number",
    "euicc_id", "cif_id", "ucic_number", "dp_id_number",
    "dh_shared_value", "payslip_number", "hra_value",
    "allowance_value", "deduction_value", "gratuity_value",
    "car_loan_number", "lat_value", "long_value",
    "lng_value", "photo_id_number", "fingerprint_id",
    "iris_id", "voice_id_value", "palm_id", "retina_value",
    "gait_id", "keystroke_id", "heartbeat_id",
    "blood_donor_id", "organ_donor_id", "sperm_donor_id",
    "private_exponent", "signing_exponent",
    "pass_phrase_value", "recovery_phrase_value",
    "exact_address_value", "spouse_mobile_number",
    "child_mobile_number", "minor_mobile_number",
    "masked_card_number", "mac_address", "master_key",
    "root_key", "data_key", "csrf_token", "session_cookie",
    "totp_secret", "mfa_secret", "domicile_number",
    "aws_access_key_id",
]


def board_blocks(text):
    try:
        board_mod._scan_entry_text({"brief": text}, "x", "y")
        return False
    except Exception:
        return True


def assert_all_surfaces(case, text, marker=S):
    case.assertNotIn(marker, str(redact(text)), text[:40])
    case.assertTrue(
        scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False), text[:40])
    case.assertTrue(board_blocks(text), text[:40])
    case.assertNotIn(marker, _scrub_result_string(text),
                     text[:40])


class Audit28M1NamesTest(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))
                assert_all_surfaces(self, name + "=" + S)

    def test_benign_names_visible(self):
        for name in ("survey_number", "plot_number",
                     "isin_number", "vein_pattern_type",
                     "blood_type_type", "author", "monkey",
                     "key_id", "password_enabled",
                     "token_count"):
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name))


class Audit28M1ShapesTest(unittest.TestCase):
    def test_word_and_symbol_separators(self):
        for sep in (" known as ", " recorded as ", " reads ",
                    " shows ", " given as ", " entered as ",
                    " typed as ", " chosen as ", " changed to ",
                    " reset to ", " defaults to ", " contains ",
                    " holds ", " stored as ", " kept as ",
                    " saved as ", " noted as ", " listed as ",
                    " written as ", " printed as ",
                    " displayed as ", " (is) ", " [is] ",
                    " {is} ", " <is> ", " *is* ", " **is** ",
                    " _is_ ", " $ ", " % ", " & ", ") ", "] ",
                    "} ", "> ", "' ", '" ', "` ", " << ",
                    " >> ", " <> ", " || ", " && ", " ?? ",
                    " -- ", " __ ", " ** ", " ## ", " @@ ",
                    " // ", " \u27f5 ", " \u27f7 ", " \u27f8 ",
                    " \u2900 ", " \u297f ", "\r", "\v", "\f",
                    "\x85", "\u2028", "\u2029", " is: "):
            with self.subTest(sep=repr(sep)):
                assert_all_surfaces(self, PW + sep + S)

    def test_bare_and_structured(self):
        cases = [
            "api key " + S,
            "p455" + "w0rd=" + S,
            "- name: " + PW.upper() + "\n  value: " + S,
            '["' + PW + '", "' + S + '"]',
            "https://example.invalid/pass/" + S,
            "https://example.invalid/key/" + S,
            "https://example.invalid/verify/" + S,
            "https://example.invalid/magic/" + S,
            "https://example.invalid/invite/" + S,
            "SET " + PW.upper()
            + " FOR 'admin'@'%' = '" + S + "';",
            "AUTH admin " + S,
            "AUTH " + S,
            "ssh-keygen -P " + S + " -f key",
            "zip -P " + S + " out.zip x",
            "unzip -P " + S + " out.zip",
            "openssl enc -pass pass:" + S + " -in x",
            PW + ": ${{ secrets." + PW.upper() + " }} " + S,
            "Authorization Basic " + S + S,
            "[default]\naws_access_key_id = AKIA" + S
            + "\naws_secret_access_key = " + S,
        ]
        for text in cases:
            with self.subTest(text=text[:40]):
                assert_all_surfaces(self, text)

    def test_query_header_cli(self):
        for name in ("khata_number", "khasra_number",
                     "domicile_number", "udid_number",
                     "pucc_number", "cif_id", "gender_identity",
                     "political_affiliation", "criminal_charge",
                     "blood_type", "diabetes_status",
                     "hiv_test_result", "private_exponent",
                     "birth_certificate_number",
                     "masked_card_number"):
            with self.subTest(name=name):
                assert_all_surfaces(
                    self, "https://example.invalid/cb?"
                    + name + "=" + S)
                assert_all_surfaces(
                    self, "https://example.invalid/cb#"
                    + name + "=" + S)
        for header in ("X-Abha", "X-Khata",
                       "X-Private-Exponent", "X-Csrf-Token",
                       "X-Session-Cookie", "X-Master-Key"):
            with self.subTest(header=header):
                assert_all_surfaces(self, header + ": " + S)
        for flag in ("secret-phrase", "seed-phrase",
                     "private-exponent", "root-key", "data-key",
                     "session-cookie", "abha", "khata",
                     "khasra", "domicile", "udid", "rc-number",
                     "pucc", "cif", "blood-type",
                     "gender-identity",
                     "political-affiliation"):
            with self.subTest(flag=flag):
                for form in (" ", "=", ":"):
                    assert_all_surfaces(
                        self, "tool --" + flag + form + S)

    def test_provider_prefixes(self):
        tokens = [
            "csk-" + S + S, "e2b_" + S + S, "ak-" + S + S,
            "as-" + S + S, "fal_" + S + S, "key_" + S + S,
            "secret-test-" + S + S, "ck-" + S + S,
            "bb_live_" + S + S, "mfa." + S + S,
            "EAA" + S + S, "EAAB" + S + S,
            "oauth:" + S + S, "HRKU-" + S + S,
            "cfk_" + S + S, "pk_" + S + S, "NRAL-" + S + S,
            "glc_" + S + S, "u+" + S + S, "phc_" + S + S,
            "sk_" + S + S, "gho_" + S + S, "ghu_" + S + S,
            "ghs_" + S + S, "ghr_" + S + S, "npg_" + S + S,
            "lin_oauth_" + S + S,
            "sig=" + S + S + "&st=2026-01-01",
            ("a1b2" + "c3d4") * 4 + "-us" + "1",
        ]
        for token in tokens:
            with self.subTest(token=token[:12]):
                assert_all_surfaces(self, token, marker=token)

    def test_i18n_names(self):
        for name in ("कूटशब्द", "गुप्त कोड", "خفیہ کوڈ",
                     "كلمة السر", "رمز عبور", "গোপন কোড",
                     "ரகசிய குறியீடு", "mật_khẩu", "kata_sandi",
                     "kata_laluan", "nenosiri", "wachtwoord",
                     "lösenord", "passord", "adgangskode",
                     "salasana", "heslo", "jelszó", "parolă",
                     "парола", "лозинка", "lozinka", "geslo",
                     "κωδικός", "գաղտնաբառ", "პაროლი",
                     "құпия_сөз", "нууц_үг", "סיסמה", "parool",
                     "parole", "slaptažodis", "စကားဝှက်",
                     "ពាក្យសម្ងាត់", "lykilorð"):
            with self.subTest(name=name):
                assert_all_surfaces(self, name + "=" + S)
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))

    def test_prose_and_idempotent(self):
        for text in (PW + " is required",
                     PW + " contains letters and digits",
                     "token shows expired",
                     "secret key rotation policy",
                     "var token = state.csrf;",
                     "password !== again",
                     "blood_type=O+",
                     "survey_number=" + S):
            with self.subTest(text=text):
                # Audit dict/name judgement is stricter;
                # scanner/board keep the token-shaped
                # bargain so prose/code stays visible there.
                self.assertFalse(board_blocks(text))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False))
        once = redact(PW + " known as " + S)
        self.assertEqual(once, redact(once))
        scrubbed = _scrub_result_string("api key " + S)
        self.assertEqual(
            scrubbed, _scrub_result_string(scrubbed))

    def test_live_jobs_and_scheduler_refuse(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(str(Path(td) / "jobs.db"))
            queue.register(
                "demo",
                lambda payload: {
                    "vein_pattern": S, "khata_number": S,
                    "sexual_orientation": S,
                    "hiv_test_result": S,
                    "note": PW + " known as " + S,
                    "api": "api key " + S,
                    "url": "https://example.invalid/pass/" + S,
                    "provider": "csk-" + S + S,
                    "i18n": "wachtwoord=" + S,
                    "ok": "hello"})
            for payload in (
                    {"vein_pattern": S}, {"khata_number": S},
                    {"sexual_orientation": S},
                    {"hiv_test_result": S},
                    {"note": PW + " known as " + S},
                    {"note": "api key " + S},
                    {"note": "https://example.invalid/pass/"
                     + S},
                    {"note": "csk-" + S + S},
                    {"note": "wachtwoord=" + S}):
                with self.assertRaises(Exception):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            self.assertEqual(got["result"]["ok"], "hello")
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-vein", "demo", 3600,
                    {"vein_pattern": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-known", "demo", 3600,
                    {"note": PW + " known as " + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            for row in scheduler.list_schedules(
                    include_payload=True):
                self.assertNotIn(S, str(row.get("payload")))
            queue.close()


class Audit28M2IdnaTest(unittest.TestCase):
    DIVERGENT = [
        "\u13a0ü.example.com", "\u13f8ü.example.com",
        "\uab70ü.example.com", "\U0001e900ü.example.com",
        "\U00010c80ü.example.com", "a\u0600ü.example.com",
        "a\u0890ü.example.com", "a\u08e2ü.example.com",
        "a\u2064ü.example.com", "a\U000110bdü.example.com",
        "a\U00013430ü.example.com", "a\U0001bca0ü.example.com",
        "a\U000e0000ü.example.com", "a\U000e0002ü.example.com",
        "\u0301ü.example.com", "\u0301.example.com",
        "\u05d01.example.com", "مثال1.example.com",
        "\u0661a.example.com", "a\u0661.example.com",
        "x.\u0967\u0968\u0969", "x.\u0661\u0662\u0663",
        "a\u0967.example.com",
    ]
    LEGIT = [
        ("münchen.de", "xn--mnchen-3ya.de"),
        ("bücher.example.com", "xn--bcher-kva.example.com"),
        ("हिन्दी.example.com", None),
        ("हिन्दी1.example.com", None),
        ("مثال.example.com", "xn--mgbh0fb.example.com"),
        ("日本.example.com", None),
        ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
        ("example.com", "example.com"),
    ]

    def test_python_and_webhook_refuse_divergent(self):
        for host in self.DIVERGENT:
            with self.subTest(host=host):
                with self.assertRaises(Exception):
                    PyClient(base_url="https://" + host)
                with self.assertRaises(Exception):
                    validate_webhook_url(
                        "https://" + host + "/hook")

    def test_python_and_webhook_legit(self):
        for host, expected in self.LEGIT:
            with self.subTest(host=host):
                client = PyClient(base_url="https://" + host)
                if expected:
                    self.assertIn(expected, client.base_url)
                parsed = validate_webhook_url(
                    "https://" + host + "/hook")
                if expected:
                    self.assertEqual(parsed.host, expected)

    @unittest.skipUnless(shutil.which("node"), "node absent")
    def test_js_refuses_divergent_and_legit_works(self):
        script = (
            "const sdk=require(process.argv[1]);"
            "const C=sdk.GharBaseClient;"
            "for(const h of JSON.parse(process.argv[2])){"
            "try{console.log('ACCEPT '+new C({baseUrl:"
            "'https://'+h}).baseUrl)}"
            "catch(e){console.log('refuse')}}")
        import json
        hosts = self.DIVERGENT + [h for h, _ in self.LEGIT]
        out = subprocess.run(
            ["node", "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js"),
             json.dumps(hosts)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        lines = out.stdout.strip().split("\n")
        self.assertEqual(
            lines[:len(self.DIVERGENT)],
            ["refuse"] * len(self.DIVERGENT))
        for line in lines[len(self.DIVERGENT):]:
            self.assertTrue(line.startswith("ACCEPT "), line)


if __name__ == "__main__":
    unittest.main()
