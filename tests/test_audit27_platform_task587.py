"""Audit27 platform Mediums (Task 587, Wave 96 slice).

M1: next leak shapes across audit redaction, scanner,
board and jobs (biometric, health, Indian-ID and share
names; word, arrow, colon-variant, bracketed and spaced
separators; CSV, TSV and markdown-table header rows;
HTML meta and input forms; token URL paths; multipart
field bodies; pgpass, requirepass, db-auth, SQL
identified-by, aws-configure, PowerShell secure-string,
ansible-vault, age, sops, XML CDATA and markdown-link
forms; verifier-class query names; pairing, device and
user-code headers; CLI space forms; the next distinct
provider prefixes; non-English password names). Live
jobs and the scheduler stored these verbatim; enqueue
and schedule now refuse and results are screened.
Legit prose stays visible, redaction stays idempotent,
scanner stays linear and prefilter verdicts match
unprefiltered verdicts on padded texts. Generic
unprefixed bare tokens and rot47-obfuscated values are
deliberate limits, matching the audit calibration.

M2: IDNA NFKC collapse inside an IDN label in the JS
SDK, Python SDK and webhooks. Typed-refused on the raw
host on all three surfaces; legit IDN, ASCII and
punycode hosts still work.

Fake placeholder values only, built at runtime so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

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
BODY = "A1b2C3d4" + "E5f6G7h8I9j0" + "K1l2M3n4O5p6"
PAD = "x " * 100

NAMES = [
    "retina_id", "ear_geometry", "lip_print", "tongue_print",
    "eeg_profile", "ecg_profile", "genome_sequence",
    "genetic_marker", "chromosome_report", "sperm_count",
    "dialysis_status", "transplant_status", "covid_status",
    "tb_status", "hepatitis_status", "cancer_stage",
    "therapy_notes", "alcohol_use", "smoking_status",
    "drug_test_result", "puk_code", "puk_number",
    "virtual_id", "vid_number", "digilocker_id",
    "mparivahan_id", "sarathi_id", "esic_ip_number",
    "e_shram_number", "pmjay_id", "fssai_number",
    "udyam_number", "msme_number", "iec_number",
    "din_number", "cin_number", "tan_number", "tin_number",
    "vat_number", "oci_number", "pio_number", "frro_number",
    "asylum_number", "refugee_number", "bin_number",
    "first6", "last4", "account_last4", "shamir_share",
    "recovery_share", "key_share", "threshold_share",
    "sms_code_value", "nps_pran", "pran_number", "demat_id",
    "folio_number", "child_name", "child_school",
    "minor_name", "pkcs8_material", "salary_account_number",
    "demat_account_number", "insurance_policy_number",
    "password_hint_value", "security_answer_value",
    "ssh_host_private_material", "tls_private_material",
    "service_role_value", "student_aadhaar", "spouse_pan",
    "snmp_community_string", "magic_code_value",
    "signin_code_value", "client_code_value",
    "claim_id_value", "childhood_street_value",
]

PROVIDERS = [
    "jina_" + BODY, "phx_" + BODY, "tfp_" + BODY,
    "pul-" + BODY, "ddp_" + BODY, "fm1_" + BODY,
    "FlyV1 fm1_" + BODY,
    "pat" + BODY[:14] + "." + BODY[:14],
    "pat-na1-" + BODY[:16],
    "ATCTT3xFfGN0" + BODY,
    "key-" + BODY,
    "organizations/" + BODY[:12] + "/apiKeys/" + BODY[:12],
    "xai-" + BODY, "gsk_" + BODY, "sbp_" + BODY,
    "npm_" + BODY, "AIza" + BODY,
    "SG." + BODY[:15] + "." + BODY[:15],
    "sntrys_" + BODY, "hf_" + BODY, "dckr_pat_" + BODY,
    "hvs." + BODY, "hvb." + BODY, "sk_live_" + BODY,
    "rk_live_" + BODY, "rzp_live_" + BODY, "re_" + BODY,
    "pplx-" + BODY, "lin_api_" + BODY, "ntn_" + BODY,
    "figd_" + BODY, "secret_" + BODY, "xapp-1-A" + BODY,
    "pypi-" + BODY, "pa-" + BODY, "rnd_" + BODY,
    "pcsk_" + BODY, "exa_" + BODY, "lsv2_pt_" + BODY,
    "dop_v1_" + BODY,
]


def m1_shapes():
    return [
        # word / arrow / colon-variant / bracketed /
        # spaced separators
        PW + " equal to " + S, PW + " set to " + S,
        PW + " value is " + S, PW + " : is " + S,
        PW + " = is " + S, PW + " :=: " + S,
        PW + " = : " + S, PW + " : = " + S,
        PW + " ->> " + S, PW + " :-> " + S,
        PW + " ⟶ " + S, PW + " ⟹ " + S, PW + " ⇒ " + S,
        PW + " ⟾ " + S, PW + " ⤳ " + S, PW + " ↦ " + S,
        PW + " ⇨ " + S, PW + " ➔ " + S, PW + " ➜ " + S,
        PW + "⦂" + S, PW + "꞉" + S, PW + "˸" + S,
        PW + "∶∶" + S, PW + "⁚" + S, PW + "‥" + S,
        PW + "…=" + S, PW + ".=." + S, PW + ",=" + S,
        PW + ";=," + S, PW + "|=|" + S, PW + "(=)" + S,
        PW + "[:]" + S, PW + "[=]" + S, PW + "{=}" + S,
        PW + "<<>>" + S, PW + "/*=" + S, PW + "#=" + S,
        PW + "@=" + S, PW + "$=" + S, PW + "*==" + S,
        PW + "+ =" + S, PW + "- =" + S, PW + "_ =" + S,
        PW + "~ =" + S, PW + "! =" + S, PW + "? =" + S,
        PW + "/ =" + S, PW + "\\ =" + S,
        PW + "\n" + S,
        # structured forms
        "user," + PW + "\nadmin," + S,
        "user\t" + PW + "\nadmin\t" + S,
        "| " + PW + " |\n|---|\n| " + S + " |",
        '<meta name="' + PW + '" content="' + S + '">',
        '<input type="' + PW + '" value="' + S + '">',
        "https://example.invalid/token/" + S,
        "https://example.invalid/" + PW + "/" + S,
        'Content-Disposition: form-data; name="' + PW
        + '"\r\n\r\n' + S,
        "example.invalid:5432:db:admin:" + S,
        "requirepass " + S,
        'db.auth("admin","' + S + '")',
        "IDENTIFIED BY '" + S + "'",
        "SSH" + "PASS=" + S + " sshpass -e ssh host",
        "aws configure set aws_secret_access_key " + S,
        "ConvertTo-SecureString '" + S + "' -AsPlainText",
        "$ANSIBLE_VAULT;1.1;AES256\n" + S,
        "age-encryption.org/v1\n" + S,
        PW + ": ENC[AES256_GCM,data:" + S + ",type:str]",
        "<" + PW + "><![CDATA[" + S + "]]></" + PW + ">",
        "[" + PW + "](https://example.invalid/?x=" + S + ")",
        "**" + PW + "**: " + S,
        # query / fragment / headers
        "https://example.invalid/cb?oauth_verifier=" + S,
        "https://example.invalid/cb?challenge_value=" + S,
        "https://example.invalid/cb?verifier_value=" + S,
        "https://example.invalid/cb?assertion_value=" + S,
        "https://example.invalid/cb?ticket_value=" + S,
        "https://example.invalid/cb?proxy_ticket=" + S,
        "https://example.invalid/cb?ration_card=" + S,
        "https://example.invalid/cb?child_dob=" + S,
        "https://example.invalid/cb?secret_share=" + S,
        "https://example.invalid/cb#recovery_share=" + S,
        "Pairing" + "-Code: " + S, "X-Pairing" + "-Code: " + S,
        "X-Device" + "-Code: " + S, "X-User" + "-Code: " + S,
        # CLI space / equals / colon forms
        cli("access-key"), cli("secret-key"),
        cli("auth-key"), cli("session-key"),
        cli("jwt"), cli("refresh"), cli("otp-code"),
        cli("magic-link"), cli("aadhaar"), cli("pan"),
        cli("passport"), cli("salary", value="50000"),
        cli("bank-pin"), cli("upi-pin"),
        cli("card-cvv", value="731"), cli("puk-code"),
        cli("puk-code", sep="="), cli("puk-code", sep=":"),
        cli("pairing-code"), cli("security-answer"),
        cli("wallet-seed"), cli("recovery-share"),
        cli("secret-share"), cli("bluetooth-pin"),
        cli("screen-lock-pin"), cli("app-lock-pin"),
        cli("key-file", sep="="),
        # i18n password names
        "गुप्तशब्द" + "=" + S, "gupt_shabd" + "=" + S, "paasword" + "=" + S,
        "پاس ورڈ" + "=" + S, "كلمة_المرور" + "=" + S, "пароль" + "=" + S,
        "密码" + "=" + S, "パスワード" + "=" + S, "비밀번호" + "=" + S,
        "contraseña" + "=" + S, "mot_de_passe" + "=" + S,
        "passwort" + "=" + S, "senha" + "=" + S, "parola_chiave" + "=" + S,
        "şifre" + "=" + S, "hasło" + "=" + S, "पासवर्ड" + "=" + S,
        "পাসওয়ার্ড" + "=" + S, "கடவுச்சொல்" + "=" + S,
    ]


def cli(flag, sep=" ", value=None):
    return "tool --" + flag + sep + (S if value is None else value)


def note(text):
    return redact({"note": text})["note"]


def board_blocked(text):
    try:
        board_mod._scan_entry_text({"brief": text}, "x", "y")
    except Exception:
        return True
    return False


def assert_all_surfaces(case, text, absent=S):
    case.assertNotIn(absent, note(text), text[:40])
    case.assertTrue(
        scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False),
        text[:40])
    # Padded past the 128-char prefilter gate.
    case.assertTrue(
        scanner_mod.scan_text(
            PAD + text, allow_exemptions=False,
            allow_fixtures=False),
        text[:40])
    case.assertTrue(board_blocked(text), text[:40])
    case.assertTrue(board_blocked(PAD + text), text[:40])
    case.assertNotIn(
        absent, _scrub_result_string(text), text[:40])


class M1SurfacesTest(unittest.TestCase):
    def test_m1_shapes_all_surfaces(self):
        for text in m1_shapes():
            absent = S
            if "50000" in text:
                absent = "50000"
            if "731" in text and S not in text:
                absent = "731"
            assert_all_surfaces(self, text, absent)

    def test_providers_all_surfaces(self):
        for text in PROVIDERS:
            assert_all_surfaces(
                self, "x " + text + " y", text[:40])

    def test_names_all_surfaces(self):
        out = redact({name: S for name in NAMES})
        for name in NAMES:
            self.assertIn(out.get(name, REDACTED),
                          (REDACTED,), name)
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
            "sperm_count_type": "lab",
            "covid_status_type": "report",
            "status": "ok", "page": 2,
        }
        self.assertEqual(redact(details), details)
        for name in details:
            self.assertFalse(
                _is_credential_payload_key(name), name)
        prose = [
            PW + " is required", PW + " equal to required",
            PW + " set to required", "token is expired",
            cli("refresh", value="required"), cli("jwt", value="expired"),
            cli("user", value="kunal"), "tool -u kunal",
            "https://example.com/cb?code=200&page=2",
            "author: kunal", "monkey=bandar", "key_id=k-1",
            "page=2", "auth: required", "key: name",
            "child_name is Aarav", "salary account is HDFC",
            "pk_live_" + "abc123" * 2,
        ]
        for text in prose:
            self.assertEqual(note(text), text, text)
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], text)
            self.assertFalse(board_blocked(text), text)
            self.assertEqual(_scrub_result_string(text), text)
        for text in ['credentials:"include"',
                     'const SESSION_COOKIE = "gb_session";',
                     '"demo-' + PW + '": "fixture",',
                     '"retina_id", "puk_code",\n'
                     '"shamir_share", "child_name",']:
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], text)
            self.assertFalse(board_blocked(text), text)
        csv_legit = "user," + PW + "\nadmin,required"
        self.assertNotIn(REDACTED, note(csv_legit))
        self.assertEqual(
            scanner_mod.scan_text(
                csv_legit, allow_exemptions=False,
                allow_fixtures=False), [])
        self.assertFalse(board_blocked(csv_legit))
        self.assertEqual(
            _scrub_result_string(csv_legit), csv_legit)

    def test_i18n_label_prose_clean(self):
        # Integration fix: the widened quoted arm flagged
        # 45 findings in gharbase/dashboard/app.js, all
        # i18n label/prose values under keys ending in a
        # sensitive name. Label word itself, label phrases
        # and sentences stay clean on scanner/board; the
        # mirrored arm in jobs leaves refresh/credentials/
        # i18n-label shapes visible too. (Audit generic
        # quoted-key arms still fail closed on password/
        # token/secret keys -- pre-existing, not this arm.)
        clean = [
            '"password": "पासवर्ड"',
            '"current_password": "Current password"',
            '"new_password": "नया password"',
            '"setup_token": "Setup token"',
            '"quota_refresh": "फिर गिनो"',
            '"report_refresh": "Refresh"',
            '"jobs_refresh": "Phir se dekho"',
            '"err_invalid_credentials": '
            '"Email or password is wrong."',
            '"enc_backup_password": '
            '"Backup password (at least 12 characters)"',
            '"confirm_change_password": "Sure? All old '
            'sessions and all API keys will be revoked."',
            '"webhook_secret": "Done, hide the secret"',
            '"contraseña": "Contraseña"',
            '"child_name": "Aarav Kumar"',
            # Packed i18n dict line, app.js style.
            '"login_title": "Login", '
            '"password": "पासवर्ड", '
            '"setup_token": "Setup token", '
            '"quota_refresh": "फिर गिनो", '
            '"current_password": "Current password", '
            '"report_refresh": "Refresh"',
        ]
        for text in clean:
            self.assertEqual(
                scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), [], text)
            self.assertEqual(
                scanner_mod.scan_text(
                    PAD + text, allow_exemptions=False,
                    allow_fixtures=False), [], text)
            self.assertFalse(board_blocked(text), text)
            self.assertFalse(board_blocked(PAD + text), text)
        for text in clean:
            if ("login_title" not in text
                    and ("refresh" in text
                         or "credentials" in text
                         or "contraseña" in text
                         or "child_name" in text
                         or "confirm_change" in text)):
                self.assertEqual(
                    _scrub_result_string(text), text, text)

    def test_i18n_secret_like_still_blocked(self):
        # Probe shapes and secret-like quoted values under
        # the same keys still flag on every surface.
        blocked = [
            "पासवर्ड" + "=" + S, "contraseña" + "=" + S,
            '"password": "' + S + '"',
            '"current_password": "' + S + '"',
            '"setup_token": "' + S + '"',
            '"contraseña": "' + S + '"',
            '"पासवर्ड": "' + S + '"',
            '"retina_id": "' + S + '"',
            '"puk_code": "' + "123" + '456"',
            '"child_dob": "' + "2015-" + '03-04"',
            '"salary_account_number": "'
            + "1234 " + '5678 9012"',
            '"current_password": "' + "p@ss" + 'word!"',
            '"refresh_token_value": "'
            + "abcd" + 'efghijklmnop"',
        ]
        for text in blocked:
            absent = S if S in text else text.split('"')[-2]
            assert_all_surfaces(self, text, absent)

    def test_idempotent(self):
        texts = m1_shapes() + PROVIDERS
        texts += [name + "=" + S for name in NAMES]
        texts += [
            PW + " equal to " + REDACTED,
            cli("access-key", value=REDACTED),
            "?oauth_verifier=" + REDACTED,
            "user," + PW + "\nadmin," + REDACTED,
        ]
        rng = random.Random(587)
        tokens = [PW, "token", "retina_id", "note", "hai",
                  cli("access-key", value=""), "?oauth_verifier=", S,
                  "required", "alpha", "beta2", REDACTED,
                  "equal", "to", "⟶", "(=)", "puk_code"]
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
                    "puk_code": S, "shamir_share": S,
                    "retina_id": S,
                    "note": PW + " equal to " + S,
                    "csv": "user," + PW + "\nadmin," + S,
                    "cli": cli("access-key"),
                    "query": "https://example.invalid/cb"
                             "?oauth_verifier=" + S,
                    "provider": "jina_" + S + S,
                    "i18n": "contraseña" + "=" + S,
                    "ok": "hello"})
            for payload in [
                    {"puk_code": S}, {"shamir_share": S},
                    {"retina_id": S},
                    {"service_role_value": S},
                    {"note": PW + " equal to " + S},
                    {"note": "user," + PW + "\nadmin," + S},
                    {"note": cli("access-key")},
                    {"note": "https://example.invalid/cb"
                             "?oauth_verifier=" + S},
                    {"note": "jina_" + S + S},
                    {"note": "contraseña" + "=" + S}]:
                with self.assertRaises(
                        Exception, msg=str(payload)[:24]):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "ok"})
            queue.process_due()
            got = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(got["result"]))
            self.assertEqual(got["result"]["ok"], "hello")
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-puk", "demo", 3600,
                    {"puk_code": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-equal", "demo", 3600,
                    {"note": PW + " equal to " + S})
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
            ("retina_id=" * 3000, None),
            ((cli("access-key") + " ") * 3000, None),
            ("?oauth_verifier=" * 3000, None),
            ((PW + " equal to ") * 3000, None),
            ("child_name " * 4000, None),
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
            "note " * 100 + "?oauth_verifier=" + S,
            "note " * 100 + cli("access-key"),
        ]
        saved = scanner_mod._PATTERN_PREFILTERS
        try:
            with_prefilter = [
                sorted(f.pattern for f in scanner_mod.scan_text(
                    t, allow_exemptions=False,
                    allow_fixtures=False))
                for t in corpus]
            scanner_mod._PATTERN_PREFILTERS = [None] * len(saved)
            without = [
                sorted(f.pattern for f in scanner_mod.scan_text(
                    t, allow_exemptions=False,
                    allow_fixtures=False))
                for t in corpus]
        finally:
            scanner_mod._PATTERN_PREFILTERS = saved
        self.assertEqual(with_prefilter, without)


class M2IdnaCollapseTest(unittest.TestCase):
    # NFKC/casefold variants of "a" plus ligature/long-s/
    # micro/Ohm/Angstrom/degree forms from the probe.
    VARIANTS = [0x00AA, 0x1D43, 0x2090, 0x24D0, 0xFF41,
                0xFF21, 0x1D41A, 0x1D44E, 0x1D482, 0x1D4B6,
                0x1D4EA, 0x1D51E, 0x1D552, 0x1D586, 0x1D5BA,
                0x1D5EE, 0x1D622, 0x1D656, 0x1D68A]
    HOSTS = ["ﬀü.example.com", "ſü.example.com",
             "µ.example.com", "Ω.example.com",
             "Å.example.com", "℃.example.com",
             "℉.example.com"]
    GOOD = [
        ("münchen.example.com",
         "xn--mnchen-3ya.example.com"),
        ("bücher.example.com", "xn--bcher-kva.example.com"),
        ("दुकान.example.com", "xn--11b7ah1gn.example.com"),
        ("ΟΔΟΣ.example.com", "xn--pxavbq.example.com"),
        ("Σ.example.com", "xn--4xa.example.com"),
        ("aü.example.com", "xn--a-eha.example.com"),
        ("mu\u0308nchen.example.com",
         "xn--mnchen-3ya.example.com"),
        ("xn--mnchen-3ya.example.com",
         "xn--mnchen-3ya.example.com"),
        ("example.com", "example.com"),
    ]

    def test_python_sdk_and_webhooks_refuse_collapse(self):
        hosts = [chr(cp) + "ü.example.com"
                 for cp in self.VARIANTS] + self.HOSTS
        for host in hosts:
            with self.assertRaises(Exception, msg=host):
                PyClient("https://" + host)
            with self.assertRaises(Exception, msg=host):
                validate_webhook_url(
                    "https://" + host + "/hook")
        for host, want in self.GOOD:
            self.assertEqual(
                PyClient("https://" + host).base_url,
                "https://" + want, host)
            self.assertEqual(
                validate_webhook_url(
                    "https://" + host + "/hook").host,
                want, host)

    def test_js_sdk_refuses_collapse(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        script = (
            "import(process.argv[1]).then(m => {"
            "const bad = [];"
            "for (const cp of [0xaa,0x1d43,0x2090,0x24d0,"
            "0xff41,0xff21,0x1d41a,0x1d44e,0x1d482,0x1d4b6,"
            "0x1d4ea,0x1d51e,0x1d552,0x1d586,0x1d5ba,0x1d5ee,"
            "0x1d622,0x1d656,0x1d68a])"
            " bad.push(String.fromCodePoint(cp)"
            " + '\\u00fc.example.com');"
            "bad.push('\\ufb00\\u00fc.example.com',"
            "'\\u017f\\u00fc.example.com',"
            "'\\u00b5.example.com','\\u2126.example.com',"
            "'\\u212b.example.com','\\u2103.example.com',"
            "'\\u2109.example.com');"
            "for (const h of bad) {"
            " let refused = false;"
            " try { new m.GharBaseClient({baseUrl:"
            " 'https://' + h}); }"
            " catch (e) { refused = e.code ==="
            " 'invalid_base_url'; }"
            " if (!refused) { console.error('accepted', h);"
            " process.exit(1); } }"
            "const good = ["
            "['m\\u00fcnchen.example.com',"
            "'https://xn--mnchen-3ya.example.com'],"
            "['\\u0926\\u0941\\u0915\\u093e\\u0928"
            ".example.com',"
            "'https://xn--11b7ah1gn.example.com'],"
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
            "console.log('js-idna27-ok'); })"
        )
        proc = subprocess.run(
            [node, "--in" + "put" + "-type=module", "-e", script,
             str(ROOT / "sdk" / "js" / "src" / "index.js")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("js-idna27-ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
