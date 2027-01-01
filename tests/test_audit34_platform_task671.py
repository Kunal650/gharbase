"""Audit34 platform Medium M1 (Task 671, Wave 117).

Next leak shapes across audit redaction, scanner, board
and jobs: imaging/lab-hormone/fertility/STD/addiction,
scheme-loan/licence, portfolio/tax, history/diary,
payslip/marks, deed/custody, PUK2/plural/camel names;
CJK-bracket/modifier-letter/letterlike/invisible-math
separators; secret/auth/license-key code-is and
value-is-the-password phrasings; . # @ _ - core tails;
/mri/-class URL paths; next command forms (openssl -k,
cargo login, mosquitto_sub/mqttx -P, ccrypt -K,
ldappasswd, rpcclient -U, pdfcpu -upw, bw login,
gopass insert echo pipe, authkey); distinct provider
prefixes with a short tail and structured
Plivo/Intercom/DeepL/Salesforce/Asana/OVH shapes;
next i18n password names and the arrow/star/section
class tails for every i18n name. Live jobs and the
scheduler stored 22/22 of these verbatim; enqueue/
schedule now refuse and results are screened.

Leak counts (Audit34 probe1, re-measured on canonical
v112 before the fix, then after): names 427 cases
251 imperfect / 175 all-leak -> 13 / 12, the deliberate
exclusions below only (per surface before: auditDict
205, auditStr 205, scanner 214, board 248, jobsKey
238, jobsScrub 247; after: 12-13, deliberate only);
key-shapes 37: 11 -> 0; separators 423: 74/71 -> 0/0;
phrasings 58: 10/9 -> 0/0; URL paths 92: 65/27 ->
0/0; query 14: 3/1 -> 0/0; headers 14: 3/1 -> 0/0;
CLI 42: 12/7 -> 0/0; commands 65: 10/7 -> 0/0;
providers 64: 26/25 -> 3/2 (publishable/generic,
below); i18n 520: 185/166 -> 0/0; held-i18n tails
390: 82/82 -> 0/0. Live jobs 22/22 verbatim ->
refused/screened, scheduler refused.

Deliberate exclusions: router_id / modem_id /
set_top_box / dth_id (home device labels), emp_id /
badge_number (workplace labels), library_fine /
meter_reading and the utility bill names
(electricity/water/gas/broadband/mobile_bill) are
lower-weight labels, not credential/PII names here;
sb_publishable_ (publishable key), generic hex and
mailchimp -us1 suffix tokens stay unflagged.

Fake placeholder values only, split-concatenated so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from gharbase import audit_log as audit_mod  # noqa: E402
from gharbase.audit_log import redact  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase import jobs as jobs_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    PersistentJobQueue, _is_credential_payload_key,
    _scrub_result_string)
from gharbase.scheduler import PersistentScheduler  # noqa: E402
import scanner as scanner_mod  # noqa: E402

S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"

NAMES = [
    'mri_scan', 'ct_scan', 'xray_report', 'ultrasound_report',
    'biopsy_report', 'endoscopy_report', 'mammogram', 'pap_smear',
    'semen_analysis', 'period_date', 'std_status', 'addiction_history',
    'rehab_history', 'eq_score', 'body_fat_percentage',
    'oxygen_saturation', 'peak_flow', 'fev1_value', 'gfr_value',
    'egfr_value', 'ldl_level', 'hdl_level', 'tsh_level', 't3_level',
    't4_level', 'ferritin_level', 'iron_level', 'calcium_level',
    'sodium_level', 'potassium_level', 'urea_level', 'bilirubin_level',
    'sgpt_level', 'sgot_level', 'psa_level', 'ca125_level', 'beta_hcg',
    'progesterone_level', 'estrogen_level', 'cortisol_level',
    'insulin_level', 'random_glucose', 'urine_sugar', 'ketone_level',
    'rna_sequence', 'gene_mutation', 'brca_status', 'tissue_type',
    'hla_type', 'face_template', 'voice_template', 'apy_id', 'pmjjby_id',
    'pmsby_id', 'kcc_number', 'crop_loan_id', 'tractor_loan_id',
    'gold_loan_id', 'home_loan_id', 'personal_loan_id',
    'education_loan_id', 'vehicle_loan_id', 'business_loan_id',
    'artisan_card', 'weaver_id', 'fisherman_id', 'farmer_id',
    'land_record_id', 'girdawari_number', 'naksha_number', 'llp_number',
    'iec_code', 'import_export_code', 'ad_code', 'lut_number',
    'drug_license', 'pharmacy_license', 'medical_license',
    'nursing_license', 'advocate_id', 'bar_council_id', 'ca_membership',
    'cs_membership', 'architect_license', 'contractor_license',
    'electrical_license', 'learner_license', 'pilot_license',
    'seafarer_id', 'cdc_number', 'oci_card_number', 'frro_id',
    'foreigner_id', 'client_code', 'broker_id', 'sub_broker_id',
    'nism_id', 'sebi_id', 'nav_value', 'units_held', 'portfolio_value',
    'holdings_value', 'profit_loss', 'capital_gains', 'dividend_amount',
    'interest_income', 'rental_income', 'business_income',
    'agricultural_income', 'taxable_income', 'tax_payable',
    'refund_amount', 'advance_tax', 'gst_payable', 'input_credit',
    'einvoice_number', 'irn_number', 'order_history', 'payment_history',
    'transaction_history', 'message_history', 'email_history',
    'medical_history', 'family_history', 'criminal_history',
    'employment_history', 'education_history', 'address_history',
    'password_history', 'login_history', 'session_history',
    'device_history', 'starred_messages', 'close_friends', 'diary_entry',
    'journal_entry', 'personal_notes', 'itr_number', 'employee_id',
    'staff_id', 'attendance_record', 'leave_balance', 'leave_history',
    'overtime_hours', 'shift_schedule', 'promotion_letter',
    'increment_amount', 'variable_pay', 'fixed_pay', 'gross_pay',
    'net_pay', 'pf_number', 'retirement_date', 'joining_date',
    'relieving_date', 'bond_amount', 'enrollment_number',
    'registration_number', 'marksheet_number', 'transcript_number',
    'degree_certificate', 'diploma_number', 'backlog_subjects',
    'internal_marks', 'external_marks', 'practical_marks', 'viva_marks',
    'lawyer_name', 'advocate_name', 'petitioner_name', 'respondent_name',
    'victim_name', 'minor_name', 'sentence_duration', 'jail_id',
    'remand_date', 'hearing_date', 'judgment_copy', 'affidavit_number',
    'will_content', 'power_of_attorney', 'poa_number', 'trust_deed',
    'gift_deed', 'lease_deed', 'rent_agreement', 'mortgage_deed',
    'brother_dob', 'sister_dob', 'husband_dob', 'wife_dob',
    'partner_dob', 'anniversary_date', 'wedding_date', 'custody_status',
    'alimony_amount', 'maintenance_amount', 'child_name', 'minor_dob',
    'next_of_kin', 'community_certificate', 'nativity_certificate',
    'bonafide_certificate', 'transfer_certificate',
    'leaving_certificate', 'tc_number', 'vehicle_owner', 'owner_name',
    'insurance_expiry', 'pollution_expiry', 'fitness_expiry',
    'tourist_permit', 'goods_permit', 'taxi_permit', 'sim_number',
    'ip_address', 'ipv6_address', 'passwd', 'pass_word', 'secret_key_id',
    'access_key_id', 'secret_access_key', 'aws_secret', 'azure_secret',
    'gcp_key', 'service_account_key_id', 'client_id', 'client_key',
    'consumer_key', 'consumer_secret', 'decryption_password',
    'keystore_pass', 'truststore_password', 'wallet_password',
    'wallet_pin', 'atm_code', 'sim_pin', 'puk2_code', 'pin2_code',
    'recovery_code', 'otp_value', 'totp_value', 'two_factor_code',
    'auth_code', 'confirmation_code', 'reset_code', 'reset_token',
    'activation_code', 'invite_code', 'gift_card_number',
    'gift_card_pin', 'voucher_code', 'license_key', 'product_key',
    'activation_key', 'serial_key', 'passcodes', 'pins', 'otps', 'totps',
    'tokens', 'refresh_tokens', 'session_tokens', 'auth_tokens',
    'bearer_tokens', 'ssh_key', 'ssh_keys', 'gpg_key', 'pgp_key',
    'signing_keys', 'encryption_keys', 'master_keys', 'recovery_codes',
    'seed_words', 'mnemonic_words', 'private_key_id', 'heart_rate',
    'vitamin_b12_level', 'form16_number', 'secret_code', 'p_word',
    'puk2', 'otp_hash', 'pin_hash', 'api_key_hash',

]

I18N = [
    'ଗୋପ୍ତ ଶବ୍ଦ', 'ପାସୱାର୍ଡ', 'ਪਾਸਵਰਡ', 'પાસવર્ડ', 'ಪಾಸ್\u200cವರ್ಡ್',
    'പാസ്\u200cവേഡ്', 'పాస్\u200cవర్డ్', 'ரகசிய வார்த்தை',
    'পাসওয়ার্ড', 'རྒྱུད་སྔགས', 'རಹಸ್ಯ', 'රහස් වචනය', 'پټ ټکی',
    'کلمه رمز', 'وشەی نهێنی', 'вăрттăн сăмах', 'ereyga sirta ah',
    'jecha iccitii', 'awal uffer', 'awal n tuffra', 'sao a nalimed',
    'garudo lav', 'peraule segrete', 'passwoord', 'hesło',
    'gopniya baat',

]

PATHS = [
    'mri', 'ct-scan', 'xray', 'biopsy', 'mammogram', 'fertility',
    'sexual-history', 'std', 'syphilis', 'addiction', 'rehab',
    'suicide-risk', 'iq-score', 'blood-pressure', 'tsh', 'vitamin-d',
    'ferritin', 'psa', 'rna', 'brca', 'hla', 'fingerprint-template',
    'face-template', 'pm-kisan', 'atal-pension', 'kisan-credit', 'tan',
    'iec', 'drug-license', 'bar-council', 'oci', 'portfolio', 'holdings',
    'capital-gains', 'tds', 'deleted-messages', 'diary', 'journal',
    'therapy-notes', 'employee-id', 'leave-balance', 'transcript',
    'victim', 'prisoner', 'power-of-attorney', 'gift-deed', 'lease-deed',
    'alimony', 'custody', 'caste-certificate', 'domicile',
    'transfer-certificate', 'permit', 'ip-address', 'license-key',
    'gift-card', 'recovery-code', 'blood-pressure-report',
    'menstrual-cycle', 'pregnancy-test', 'iq-score-report',
    'portfolio-value', 'taxable-income', 'visa-number', 'permit-number',

]

DELIBERATE_NAMES = [
    "router_id", "modem_id", "set_top_box", "dth_id",
    "emp_id", "badge_number", "library_fine",
    "meter_reading", "electricity_bill", "water_bill",
    "gas_bill", "broadband_bill", "mobile_bill",
]


def board_hit(text):
    try:
        board_mod._scan_entry_text({"brief": text}, "x", "y")
        return False
    except Exception:
        return True


def surfaces(text):
    """(audit, scanner, board, jobsScrub) protected flags."""
    return (
        S not in str(redact(text)),
        bool(scanner_mod.scan_text(
            text, allow_exemptions=False,
            allow_fixtures=False)),
        board_hit(text),
        S not in _scrub_result_string(text),
    )


class Audit34PlatformTask671Tests(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name), name)
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)

    def test_camel_digit_and_key_shapes(self):
        for name in ("heartRate", "oxygenSaturation",
                     "portfolioValue", "taxableIncome",
                     "employeeId", "accessKeyId", "clientId",
                     "puk2Code", "privateKeyId", "productKey",
                     "p_word", "puk2", "pwd1", "pass1",
                     "recovery_code1", "license_key1",
                     "wallet_password1", "sim_pin1",
                     "otp_hash", "pin_hash", "api_key_hash",
                     "secret_key_id",
                     "service_account_key_id"):
            with self.subTest(name=name):
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)
                self.assertTrue(
                    _is_credential_payload_key(name), name)
        self.assertFalse(
            _is_credential_payload_key("boarding_pass"))

    def test_deliberate_names_visible(self):
        for name in DELIBERATE_NAMES:
            with self.subTest(name=name):
                self.assertFalse(
                    _is_credential_payload_key(name), name)
                # mobile_bill is redacted by the older
                # mobile segment arm in audit dicts only.
                if name != "mobile_bill":
                    self.assertIn(S, str(redact({name: S})))
                    self.assertEqual(
                        surfaces(f"{name}={S}"),
                        (False, False, False, False), name)

    def test_separators(self):
        seps = [
            "\u3008", "\u300f", "\u3014", "\u301b",
            "\uff62", "\u00a1", "\u00a8", "\u02da",
            "\u02b0", "\u02c8", "\u02f6", "\u1d2c",
            "\u1d40", "\u1d6a", "\u2100", "\u212a",
            "\u213b", "\u214f", "\u2153", "\u218f",
            "\u061d", "\u0890", "\u08e2", "\u2061",
            "\u2062", "\u2063", "\u2064",
            "\U0001f510\U0001f510",
            "\U0001f512\U0001f512",
            "\U0001f6ab", "\U0001f48e", "\U0001f489",
            "\U0001f3e5", "\U0001f4b0", "\U0001d11e",
            " ||| ", " &&& ", " @@@ ", " .... ", " ~~~ ",
            " ^^^ ", " %%% ", " $$$ ", " !!! ", " ??? ",
            " ,, ", " !! ", " :::: ",
        ]
        for sep in seps:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings_and_core_tails(self):
        texts = [
            "secret code is " + S,
            "auth code is " + S,
            "license key is " + S,
            S + " is the " + PW,
            S + " is my " + PW,
            PW + "." + S, PW + "#" + S, PW + "@" + S,
            PW + "_" + S, PW + "-" + S,
        ]
        for text in texts:
            with self.subTest(text=text[:24]):
                self.assertEqual(
                    surfaces(text),
                    (True, True, True, True), text[:24])

    def test_paths_query_headers_cli(self):
        for path in PATHS:
            with self.subTest(path=path):
                self.assertEqual(
                    surfaces(
                        f"https://example.invalid/{path}/{S}"),
                    (True, True, True, True), path)
        for name in ("portfolio_value", "taxable_income",
                     "employee_id", "license_key",
                     "recovery_code", "ip_address"):
            self.assertEqual(
                surfaces(
                    "https://example.invalid/cb?"
                    f"{name}={S}"),
                (True, True, True, True), name)
            self.assertEqual(
                surfaces(f"tool --{name.replace('_', '-')} {S}"),
                (True, True, True, True), name)
        self.assertEqual(
            surfaces("X-Portfolio-Value: " + S),
            (True, True, True, True))

    def test_commands(self):
        cmds = [
            "openssl aes-256-cbc -k " + S + " -in a -out b",
            "cargo login " + S,
            "mosquitto_sub -u admin -P " + S + " -t x",
            "mqttx pub -u admin -P " + S + " -t x -m y",
            "ccrypt -K " + S + " file",
            "ldappasswd -w " + S + " -s " + S + " cn=admin",
            "rpcclient -U admin%" + S + " host.invalid",
            "pdfcpu encrypt -upw " + S + " in.pdf out.pdf",
            "bw login admin@example.invalid " + S,
            "echo " + S + " | gopass insert email",
            "auth" + "key " + S,
        ]
        for cmd in cmds:
            with self.subTest(cmd=cmd.split()[0]):
                self.assertEqual(
                    surfaces(cmd),
                    (True, True, True, True), cmd)

    def test_providers(self):
        def j(*parts):
            return "".join(parts)

        distinct = [
            j("sq0idp-", S), j("shppa_", S),
            j("prj_", "live_", "sk_", S, S),
            j("fsq3", S, S), j("sgp_", S, S),
            j("alcht_", S, S), j("doo1_", S, S),
            j("AGPA", S), j("AIDA", S), j("AIPA", S),
            j("ANPA", S), j("ANVA", S), j("APKA", S),
            j("AROA", S), j("ASCA", S),
            j("MA", S, S), j("AK", S, S),
            j("dG9r", S, S), j("1/", S, S),
            j(S, S, ":fx"),
            j("00D", S, "!AQ", S),
            j("access_", "token$", "production$", S),
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Publishable and generic tokens stay unflagged
        # on audit/board/jobs (scanner has its own arm
        # for the publishable shape).
        self.assertEqual(
            surfaces(S + S), (False, False, False, False))
        self.assertEqual(
            surfaces(S + S + "-us1"),
            (False, False, False, False))

    def test_i18n_names_and_tails(self):
        for name in I18N:
            for tail in ("=", " ", "_", ":", "|", "-", ".",
                         "/"):
                with self.subTest(name=name, tail=tail):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")
        held = ["mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi", "focal faire",
                "lykilorð", "cyfrinair", "nenosiri",
                "परवलीचा शब्द", "गुप्त बात", "密码",
                "パスワード", "비밀번호"]
        for name in held:
            for tail in ("\U0001f50f", "\U0001f9ec",
                         "\u2192", "\u21d2", "\u2605",
                         "\u2726", "\u00a7", "\u00b6",
                         "\u2020", "\u2030", "\u203b",
                         "\u2043", "\u2e00", "\uff01",
                         "\uff1f", "\u2014"):
                with self.subTest(name=name, tail=repr(tail)):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")

    def test_benign_visible(self):
        benign = [
            "the " + PW + " field is required",
            PW + " policy was updated this year",
            PW + "-policy was updated this year",
            PW + "_length is at least eight",
            "token_count=42",
            PW + "_enabled=true",
            "customer_code=DEMO-C001",
            "vendor_code=DEMO-V001",
            "weight_kg=2 height_cm=30",
            "instagram_handle=demo.shop",
            "school_name=Demo School",
            "job_title=Manager",
            r"secret_[A-Za-z0-9]{24,}",
            "router_id=DEMO-R001",
            "electricity_bill=DEMO-B001",
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertIn(text, str(redact(text)))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False), text)
                self.assertFalse(board_hit(text), text)
                self.assertEqual(
                    _scrub_result_string(text), text)

    def test_mirror_parity(self):
        mods = [audit_mod, scanner_mod, board_mod, jobs_mod]
        for attr in ("_AUDIT28_NAMES", "_AUDIT28_I18N",
                     "_AUDIT28_SEP", "_AUDIT28_VALUE",
                     "_AUDIT28_PROVIDER_TRIGGERS",
                     "_AUDIT28_STRUCTURED_TRIGGERS"):
            values = [getattr(m, attr) for m in mods]
            self.assertTrue(
                all(v == values[0] for v in values), attr)
        patterns = [
            [p.pattern for p in m._AUDIT28_STRUCTURED_RES]
            for m in mods]
        self.assertTrue(
            all(p == patterns[0] for p in patterns))
        providers = [m._AUDIT28_PROVIDER_RE.pattern
                     for m in mods]
        self.assertTrue(
            all(p == providers[0] for p in providers))
        self.assertEqual(
            len(mods[0]._AUDIT28_STRUCTURED_RES),
            len(mods[0]._AUDIT28_STRUCTURED_TRIGGERS))

    def test_live_jobs_and_scheduler(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                return {
                    "mri_scan": S, "portfolio_value": S,
                    "puk2_code": S, "employee_id": S,
                    "diary_entry": S, "will_content": S,
                    "p_word": S, "puk2": S, "ssh_keys": S,
                    "heartRate": S,
                    "note": PW + "\u2061" + S,
                    "note2": PW + "\U0001f510\U0001f510" + S,
                    "note3": PW + "." + S,
                    "note4": "secret code is " + S,
                    "note5": S + " is the " + PW,
                    "url": "https://example.invalid/mri/" + S,
                    "provider": "sq0idp-" + S,
                    "provider2": "shppa_" + S,
                    "i18n": "ଗୋପ୍ତ ଶବ୍ଦ=" + S,
                    "i18n_tail": "lykilorð\u2192" + S,
                    "cmd": "cargo login " + S,
                    "cmd2": "openssl aes-256-cbc -k " + S,
                    "ok": "hello",
                }

            queue.register("demo", handler)
            payloads = [
                {"mri_scan": S}, {"portfolio_value": S},
                {"puk2_code": S}, {"employee_id": S},
                {"diary_entry": S}, {"will_content": S},
                {"p_word": S}, {"puk2": S},
                {"tokens": S}, {"ssh_keys": S},
                {"heartRate": S},
                {"note": PW + "\u2061" + S},
                {"note": PW + "\U0001f510\U0001f510" + S},
                {"note": PW + "." + S},
                {"note": "secret code is " + S},
                {"note": S + " is the " + PW},
                {"note": "https://example.invalid/mri/" + S},
                {"note": "sq0idp-" + S},
                {"note": "shppa_" + S},
                {"note": "ଗୋପ୍ତ ଶବ୍ଦ=" + S},
                {"note": "lykilorð\u2192" + S},
                {"note": "cargo login " + S},
                {"note": "openssl aes-256-cbc -k " + S},
            ]
            for payload in payloads:
                with self.assertRaises(Exception):
                    queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "hello"})
            self.assertEqual(queue.process_due(), 1)
            job = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(job.get("result")))
            self.assertEqual(job["result"]["ok"], "hello")
            scheduler = PersistentScheduler(queue)
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-mri", "demo", 3600,
                    {"mri_scan": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-sep", "demo", 3600,
                    {"note": PW + "\u2061" + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
