"""Audit32 platform Medium M1 (Task 647, Wave 111 slice).

Next leak shapes across audit redaction, scanner, board
and jobs: biometric/health-score/Indian-scheme/UTR-RRN/
passkey names, hyphenation-point/tag/deprecated-format/
eye-shield-emoji and << >> <- =< separators, bracketed-
holder colon, reversed drowssap, login-credentials/creds
pair and pin/security/totp/2fa/mfa code phrasings,
/pmjay/-class URL paths, next command forms (htpasswd -i
/ cryptsetup echo pipes, rar -hp, lftp -u user,value,
bw unlock, ansible-vault --vault-password-file echo),
distinct provider prefixes (pscale_tkn_/pscale_pw_/
secret-test-/secret-live-/tgp_v1_), next i18n password
names (incl. possessives) and the - . / | # @ ~ ; tails
for every i18n name. Live jobs and the scheduler stored
12/12 of these verbatim; enqueue/schedule now refuse
and results are screened.

Leak counts (Audit32 probe1, re-measured on canonical
v106 before the fix, then after): names 192 cases
109 imperfect / 56 all-leak -> 7 / 5, the deliberate
exclusions below only (per surface before: auditDict
87, auditStr 87, scanner 68, board 107, jobsKey 106,
jobsScrub 106; after: 7, 7, 5, 7, 7, 7); separators
74: 34/33 -> 0/0; phrasings 41: 9/6 -> 0/0; URL paths
60: 54/25 -> 0/0; query 20: 4/2 -> 0/0; headers 20:
7/5 -> 0/0; CLI 60: 25/21 -> 0/0; commands 38: 6/6 ->
0/0; providers 60: 34/34 -> 30/30 deliberate generic
prefixes only; i18n 616: 416/395 -> 0/0; held-i18n
tails 72: 46/46 -> 0/0. Live jobs 12/12 verbatim ->
12/12 refused, result screened, scheduler refused.

Deliberate exclusions: generic or short invented
provider prefixes with no distinct shape (K2/QN-/bg_/
co_/ms_/dg_/aai_/gl_/leo_/fal-/loops_/pm_/cio_/td_/
miro_/dd_/pd_/og_/rb_/bs_/hb_/mp_/amp_/seg_/heap_/lr_/
hj_ and bare dG9r/1//eyJ token starts) are not flagged;
customer_code / vendor_code are business labels in
shipped templates, weight_kg / height_cm are parcel/
product dimension labels, and instagram_handle /
twitter_handle / linkedin_profile are public handles;
workplace labels (school_name / college_name /
employer_name / job_title / designation / department)
and password metadata tails stay visible.

Also pins the jobs candidate-name gate CPU bound: the
all-windows scan was superlinear on underscore-dense
text (992 chars ~4 s on v106); bounded windows plus
anchor segments keep the same verdicts (differential
samples below) at linear cost.

Fake placeholder values only, split-concatenated so the
scanner sees no credential literals. Offline.
"""

from __future__ import annotations

import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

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
    'retina_scan', 'iris_template', 'fingerprint_template',
    'palm_vein_pattern', 'ear_geometry', 'lip_pattern',
    'keystroke_dynamics', 'mouse_dynamics', 'gait_signature',
    'face_geometry', 'voice_spectrogram', 'sleep_apnea_index',
    'snoring_index', 'menstrual_cycle', 'ovulation_date',
    'pregnancy_status', 'abortion_record', 'ivf_record', 'sperm_count',
    'testosterone_level', 'thyroid_level', 'vitamin_d_level',
    'blood_donation_record', 'organ_recipient', 'dialysis_schedule',
    'insulin_dose', 'seizure_history', 'migraine_history',
    'depression_score', 'anxiety_score', 'phq9_score', 'gad7_score',
    'iq_score', 'personality_profile', 'political_affiliation',
    'religious_affiliation', 'caste_category', 'sexual_orientation',
    'gender_identity', 'marital_status', 'household_income',
    'monthly_expense', 'rent_amount', 'emi_amount',
    'credit_utilization', 'loan_outstanding', 'gold_loan_amount',
    'vehicle_loan_amount', 'education_loan_amount', 'home_loan_amount',
    'kisan_credit_card', 'pm_kisan_id', 'pmjay_id', 'ayushman_id',
    'abha_id', 'abha_number', 'health_id_number', 'cowin_id',
    'digilocker_id', 'umang_id', 'parivahan_id', 'sarathi_id',
    'vahan_id', 'eshram_id', 'jan_dhan_account', 'pmjdy_id',
    'atal_pension_id', 'sukanya_account', 'ssy_account',
    'scss_account', 'electricity_consumer_number',
    'water_connection_number', 'gas_connection_number',
    'lpg_consumer_number', 'ration_shop_id', 'anganwadi_id',
    'asha_worker_id', 'school_udise_code', 'board_roll_number',
    'admit_card_number', 'scholarship_id', 'hostel_allotment',
    'multisig_policy', 'timelock_hash', 'hashlock_value',
    'invoice_macaroon', 'admin_macaroon', 'readonly_macaroon',
    'shamir_share', 'slip39_share', 'social_recovery_guardian',
    'guardian_address', 'passkey_credential', 'webauthn_credential',
    'fido_credential', 'attestation_object', 'authenticator_data',
    'credential_public_key', 'close_friends_list', 'story_viewers',
    'profile_visitors', 'search_history', 'watch_history',
    'listening_history', 'reading_history', 'purchase_history',
    'travel_history', 'location_history', 'call_history',
    'sms_history', 'chat_history', 'deleted_messages',
    'archived_chats', 'notification_history', 'cheque_number',
    'demand_draft_number', 'neft_utr', 'rtgs_utr', 'imps_rrn',
    'upi_rrn', 'transaction_reference', 'arn_number', 'chargeback_id',
    'dispute_id', 'refund_id', 'settlement_id', 'payout_id',
    'imei2_number', 'meid_number', 'esn_number',
    'device_serial_number', 'mac_address', 'bluetooth_address',
    'wifi_mac_address', 'ethernet_mac', 'sim_serial', 'iccid_number',
    'imsi_number', 'msisdn_number', 'subscriber_id',
    'blood_oxygen_level', 'spo2_level', 'pulse_rate',
    'respiratory_rate', 'body_temperature', 'bmi_value',
    'waist_circumference', 'hip_circumference', 'neck_circumference',
    'father_dob', 'mother_dob', 'sibling_dob', 'guardian_dob',
    'emergency_contact_number', 'alternate_mobile_number',
    'whatsapp_number', 'telegram_id', 'signal_id',
    'employee_id_number', 'staff_id_number', 'contractor_id_number',
    'supplier_gstin', 'buyer_gstin', 'seller_gstin', 'transporter_id',
    'eway_bill_number', 'lorry_receipt_number', 'bilty_number',
    'consignment_number', 'airway_bill_number',
    'bill_of_lading_number', 'shipping_bill_number',
    'customs_duty_amount', 'excise_duty_amount', 'stamp_duty_amount',
    'registration_fee_amount', 'court_fee_amount',
    'advocate_id_number', 'notary_id_number', 'stamp_vendor_id',
    'property_tax_id', 'house_tax_id', 'water_tax_id',
    'professional_tax_id', 'entertainment_tax_id', 'eway_bill',
    'property_tax', 'pin_code', 'security_code', 'totp_code',
    '2fa_code', 'mfa_code', 'login_credentials', 'creds',
]

I18N_NEW = [
    'गुप्तपदम्', 'परवलीचा शब्द', 'गुप्त उतर', 'गुप್ತ ಪಾತೆರ',
    'nenosiri', 'nywila', 'ọ̀rọ̀ ìgbaniwọlé', 'okwuntughe',
    'kalmar sirri', 'የይለፍ ቃል', 'erayga sirta ah', 'jecha icciitii',
    'ቃል ምስጢር', 'igama lokungena', 'iphasiwedi', 'igama lokugqithisa',
    'phasewete', 'izwi repasiwedhi', 'mawu achinsinsi',
    "ekigambo ky'ekyama", "ijambo ry'ibanga", 'tenimiafina',
    'pakasqa simi', "ñe'ẽ ñemi", 'imantata aru', 'tlahtolli ichtac',
    'kupuhipa', 'lea fufuu', 'vosa vuni', 'parau huna', 'tok hait',
    'gupt shabd', 'rahasya shabd', 'khufiya lafz', 'gopon shobdo',
    'rahasiya varthai', 'guptha padam', 'rahasyapadam',
    'gupt shabd hai', 'mera password', 'मेरा पासवर्ड',
    'मेरा गुप्त शब्द', 'আমার পাসওয়ার্ড', 'என் கடவுச்சொல்',
    'నా పాస్\u200cవర్డ్', 'ನನ್ನ ಪಾಸ್\u200cವರ್ಡ್',
    'എന്റെ പാസ്\u200cവേഡ്', 'ਮੇਰਾ ਪਾਸਵਰਡ', 'મારો પાસવર્ડ',
    'ମୋ ପାସୱାର୍ଡ', 'මගේ මුරපදය', 'میرا پاس ورڈ', 'زما پټ نوم',
    'رمز عبور من', 'كلمة سري', 'סיסמתי', 'мой пароль', 'мій пароль',
    'моя парола', 'moje heslo', 'moje geslo', 'moja lozinka',
    'moj password', 'mon mot de passe', 'mi contraseña', 'minha senha',
    'mein Passwort', 'mijn wachtwoord', 'mitt lösenord', 'mit passord',
    'min adgangskode', 'salasanani', 'minu parool', 'mana parole',
    'mano slaptažodis', 'jelszavam', 'parola mea',
]

# Held i18n names from earlier audits: every tail form.
I18N_HELD = [
    "mot de passe", "contraseña", "senha", "Passwort",
    "kata sandi", "focal faire", "lykilorð", "cyfrinair",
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


class Audit32M1NamesTest(unittest.TestCase):
    def test_names_all_surfaces_no_leaks(self):
        leaks = {"auditDict": 0, "auditStr": 0,
                 "scanner": 0, "board": 0,
                 "jobsKey": 0, "jobsScrub": 0}
        for name in NAMES:
            text = name + "=" + S
            if S in str(redact({name: S})):
                leaks["auditDict"] += 1
            if S in str(redact(text)):
                leaks["auditStr"] += 1
            if not scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False):
                leaks["scanner"] += 1
            if not board_blocks(text):
                leaks["board"] += 1
            if not _is_credential_payload_key(name):
                leaks["jobsKey"] += 1
            if S in _scrub_result_string(text):
                leaks["jobsScrub"] += 1
        self.assertEqual(
            leaks, {key: 0 for key in leaks})

    def test_benign_names_visible(self):
        # Deliberate exclusions + workplace labels +
        # password metadata: audit/board/jobs keep the
        # value and the key is not a credential key.
        # (Scanner's older tables already flag
        # instagram_handle/linkedin_profile/
        # reporting_manager; not pinned either way.)
        for name in ("weight_kg", "height_cm",
                     "instagram_handle", "twitter_handle",
                     "linkedin_profile", "vendor_code",
                     "customer_code", "school_name",
                     "college_name", "employer_name",
                     "job_title", "designation",
                     "department", "reporting_manager",
                     "password_policy", "password_length",
                     "password_count", "password_type",
                     "password_method", "password_enabled",
                     "token_count"):
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name))
                self.assertFalse(board_blocks(name + "=" + S))
                self.assertIn(
                    S, _scrub_result_string(name + "=" + S))
        for name in ("weight_kg", "height_cm",
                     "twitter_handle", "vendor_code",
                     "customer_code", "school_name",
                     "job_title", "department"):
            with self.subTest(scanner=name):
                self.assertFalse(scanner_mod.scan_text(
                    name + "=" + S, allow_exemptions=False,
                    allow_fixtures=False))


class Audit32M1ShapesTest(unittest.TestCase):
    def test_separators(self):
        for sep in ("\u2027", "\u30fb", "\uff65",
                    "\u2024", "\u00d7", "\u2042",
                    "\u2051", "\U0001f6e1", "\U0001f441",
                    "\U0001f6e1\ufe0f", "\u00ad",
                    "\u206a", "\u206b", "\u206c",
                    "\u206d", "\u206e", "\u206f",
                    "\ufff9", "\ufffa", "\ufffb",
                    "\U000e0020", "\U000e0001",
                    "\ufffc", "<<", ">>", "<-", "=<",
                    "\u02f8", "\u02f9", "\u02fa",
                    "\u02fb", "\u02fc", "\u02fd",
                    "\u02fe", "\u02ff", "\u16eb"):
            with self.subTest(sep=repr(sep)):
                assert_all_surfaces(self, PW + sep + S)

    def test_phrasings(self):
        for text in (PW + " (admin): " + S,
                     "drowssap=" + S,
                     "login credentials: admin / " + S,
                     "creds are admin:" + S,
                     "pin code is " + S,
                     "security code is " + S,
                     "totp code: " + S,
                     "2fa code: " + S,
                     "mfa code: " + S):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_url_paths(self):
        for word in (
                "pmjay ayushman eshram pmkisan jan-dhan "
                "sukanya scholarship admit-card "
                "roll-number mac-address iccid imsi "
                "msisdn iris fingerprint menstrual "
                "pregnancy abortion ivf dialysis "
                "insulin seizure depression anxiety "
                "political sexual-orientation "
                "household-income emi cheque utr rrn "
                "chargeback dispute refund payout "
                "settlement webauthn shamir guardian "
                "search-history watch-history "
                "location-history call-history "
                "chat-history spo2 bmi eway-bill "
                "lorry-receipt consignment airway-bill "
                "customs-duty stamp-duty property-tax "
                "professional-tax").split():
            with self.subTest(word=word):
                assert_all_surfaces(
                    self, "https://example.invalid/"
                    + word + "/" + S)

    def test_query_headers_cli(self):
        for name in ("eshram_id", "caste_category",
                     "household_income", "neft_utr"):
            with self.subTest(query=name):
                assert_all_surfaces(
                    self, "https://example.invalid/cb?"
                    + name + "=" + S)
        for header in ("X-Eshram-Id", "X-Caste-Category",
                       "X-Household-Income", "X-Neft-Utr",
                       "X-Spo2-Level", "X-Eway-Bill",
                       "X-Property-Tax"):
            with self.subTest(header=header):
                assert_all_surfaces(self, header + ": " + S)
        for flag in ("ayushman-id eshram-id "
                     "caste-category household-income "
                     "cheque-number neft-utr iccid-number "
                     "shamir-share " "spo2-" "level eway-bill "
                     "property-tax").split():
            for form in (" ", "=", ":"):
                with self.subTest(flag=flag, form=form):
                    assert_all_surfaces(
                        self, "tool --" + flag + form + S)

    def test_commands(self):
        for text in (
                "printf " + S + " | htpasswd -i "
                ".htpasswd admin",
                "rar a -hp" + S + " a.rar file.txt",
                "lftp -u admin," + S
                + " ftp.example.invalid",
                "echo " + S
                + " | cryptsetup open /dev/sda1 vault -",
                "bw unlock " + S,
                "ansible-vault encrypt "
                "--vault-password-file <(echo " + S
                + ") file.yml"):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_provider_distinct_prefixes(self):
        for prefix in ("pscale_" + "tkn_",
                       "pscale_" + "pw_",
                       "secret-" + "test-",
                       "secret-" + "live-",
                       "tgp_" + "v1_"):
            with self.subTest(prefix=prefix):
                assert_all_surfaces(self, prefix + S)

    def test_provider_generic_prefixes_visible(self):
        for prefix in ("K" + "2", "QN" + "-", "bg" + "_",
                       "co" + "_", "ms" + "_", "dg" + "_",
                       "aai" + "_", "gl" + "_", "leo" + "_",
                       "fal" + "-", "loops" + "_",
                       "pm" + "_", "cio" + "_", "td" + "_",
                       "miro" + "_", "dd" + "_", "pd" + "_",
                       "og" + "_", "rb" + "_", "bs" + "_",
                       "hb" + "_", "mp" + "_", "amp" + "_",
                       "seg" + "_", "heap" + "_",
                       "lr" + "_", "hj" + "_"):
            with self.subTest(prefix=prefix):
                text = prefix + S + S
                self.assertIn(S, str(redact(text)))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False))
                self.assertFalse(board_blocks(text))
                self.assertIn(S, _scrub_result_string(text))

    def test_i18n_names_all_tails(self):
        for name in I18N_NEW:
            for tail in ("=", " ", "_", ":", "|", "-",
                         ".", "/"):
                with self.subTest(text=(name + tail)[:30]):
                    assert_all_surfaces(
                        self, name + tail + S)

    def test_i18n_held_names_next_tails(self):
        for name in I18N_HELD:
            for tail in (":", "|", "-", ".", "/", "#",
                         "@", "~", ";"):
                with self.subTest(text=(name + tail)[:30]):
                    assert_all_surfaces(
                        self, name + tail + S)

    def test_prose_visible_and_idempotent(self):
        for text in ("the refund window opens Monday",
                     "guardian meeting at noon",
                     "the dispute was settled in 2026",
                     "mot de passe is French for password",
                     "school_name is GBSS",
                     "department meeting at noon"):
            with self.subTest(text=text):
                self.assertEqual(text, redact(text))
                self.assertFalse(board_blocks(text))
        once = redact(PW + "\u2027" + S)
        self.assertNotIn(S, once)
        self.assertEqual(once, redact(once))


class Audit32M1LiveJobsTest(unittest.TestCase):
    def test_payloads_refused_result_screened(self):
        payloads = [
            {"lip_pattern": S}, {"eshram_id": S},
            {"neft_utr": S}, {"slip39_share": S},
            {"depression_score": S},
            {"note": PW + "\u2027" + S},
            {"note": PW + "\U0001f6e1" + S},
            {"note": "https://example.invalid/pmjay/"
                     + S},
            {"note": "pscale_" + "tkn_" + S},
            {"note": "परवलीचा शब्द=" + S},
            {"note": "mot de passe-" + S},
            {"note": "printf " + S
                     + " | htpasswd -i .htpasswd admin"},
        ]
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(td + "/jobs.db")

            def handler(payload):
                return {"lip_pattern": S,
                        "eshram_id": S,
                        "neft_utr": S,
                        "slip39_share": S,
                        "note": PW + "\u2027" + S,
                        "note2": PW + "\U0001f6e1" + S,
                        "url": "https://example.invalid"
                               "/pmjay/" + S,
                        "provider": "pscale_" + "tkn_" + S,
                        "i18n": "परवलीचा शब्द=" + S,
                        "i18n_tail": "mot de passe-" + S,
                        "cmd": "printf " + S
                               + " | htpasswd -i "
                                 ".htpasswd admin",
                        "ok": "hello"}

            queue.register("demo", handler)
            for payload in payloads:
                with self.subTest(payload=str(payload)[:30]):
                    with self.assertRaises(Exception):
                        queue.enqueue("demo", payload)
            job_id = queue.enqueue("demo", {"note": "hello"})
            queue.process_due()
            job = queue.get(job_id, include_payload=True)
            self.assertNotIn(S, str(job.get("result")))
            self.assertEqual(
                "hello", job["result"]["ok"])
            scheduler = PersistentScheduler(queue)
            for payload in ({"eshram_id": S},
                            {"note": PW + "\u2027" + S}):
                with self.assertRaises(Exception):
                    scheduler.add_interval(
                        "sched", "demo", 3600, payload)
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


class Audit32GateCpuTest(unittest.TestCase):
    def test_candidate_gate_verdict_samples(self):
        # Brute-force all-windows verdict (the old,
        # superlinear algorithm) on samples incl.
        # joined names and long tail chains.
        def brute(index, candidate):
            name_re = jobs_mod._name_alternation_re(index)
            segments = re.split(r"[_-]", candidate)
            return any(
                name_re.match("_".join(segments[lo:hi]))
                for lo in range(len(segments))
                for hi in range(len(segments), lo, -1))

        samples = [
            "a_b_c_d_e_f_g_h", "apikey", "panno",
            "otpvalue", "x_password_value",
            "password" + "_value" * 30,
            "zz_" * 40 + "shared_access_signature",
            "client_id_value", "home_addr_line",
            "x_y_z_secret", "near_miss_name_here",
        ]
        for index in (48, 52, 54, 55):
            for sample in samples:
                with self.subTest(index=index,
                                  sample=sample[:30]):
                    self.assertEqual(
                        jobs_mod._candidate_name_may_match(
                            index, sample, {}),
                        brute(index, sample))

    def test_underscore_dense_scrub_bounded(self):
        text = "a_b_c_d_e_f_g_h_" * 500
        start = time.perf_counter()
        out = _scrub_result_string(text)
        elapsed = time.perf_counter() - start
        self.assertEqual(out, text)
        # v106 took ~4 s for 992 chars of this shape
        # (superlinear); bounded gate is milliseconds.
        # Generous bound for loaded shared VMs.
        self.assertLess(elapsed, 5.0)


if __name__ == "__main__":
    unittest.main()
