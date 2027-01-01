"""Audit30 platform Medium M1 (Task 623, Wave 105 slice).

Next leak shapes across audit redaction, scanner, board
and jobs: biometric/health/Indian-ID/lightning/sensitive
names (voiceprint, gait_pattern, pregnancy_test,
suicide_risk, donor_id, csc_id, descriptor, cosigner,
lnurl, bolt11, preimage, channel_id, gotra,
mother_tongue, patient_id, exchange_api, kyc_document,
left_thumb, history names, menstrual names, pronouns,
deadname, children_names, termination/resignation
reasons, eps/gratuity/pension, branch_code, customer_id,
joint_holder, household/census/beneficiary/anganwadi/
scholarship/student ids, cgpa/sgpa, toll/parking tags,
and the board/jobs tail: ayushman/e_shram/labour cards,
annual_income, card_expiry, swift_code, wallet_address,
imei, sim_serial, hotp_counter, wallet phrases,
deposit/withdrawal addresses, typing/location history,
uan_epf, ppf/epf/pf balances, library/mess/bus/metro/
smart/access cards and visitor/gate/entry/exit passes);
dash-variant/ZWSP/BOM/middle-dot/repeated-symbol and
bracketed/quoted-holder separators; is-dash and ^~/`
phrasings and the XML element form; /claim/-class URL
paths; query/header/CLI next sets; command forms (psql
backslash-password, Redis ACL SETUSER, mongo
changeUserPassword, chpasswd, net user, dscl, security
add-generic-password, keytool storepass, vercel env
herestring, npm _authToken, consul acl token, etcdctl
user add, terraform login, cmdkey, ipmitool); distinct
provider prefixes (SG./AKIA/ASIA/lsv2_/secret-token-/AC/
shpat_/shpss_/xkeysib-/ghp_/CFPAT-); next i18n password
names in =, space and underscore spellings. Live jobs
and the scheduler stored these verbatim; enqueue/
schedule now refuse and results are screened. Legit
prose stays visible, redaction stays idempotent.

Deliberate exclusions: school_name / college_name /
employer_name / job_title / designation / department /
reporting_manager are workplace labels, not sensitive
names; invented/generic provider prefixes (ck_/cs_/
msg91_/cf_/phonepe_/paytm_/00/convex_/appwrite_/ghost_/
wp_ and exchange/messaging/AI vendor word prefixes) are
not flagged.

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

from gharbase.audit_log import redact  # noqa: E402
from gharbase import board as board_mod  # noqa: E402
from gharbase.jobs import (  # noqa: E402
    PersistentJobQueue, _is_credential_payload_key,
    _scrub_result_string)
from gharbase.scheduler import PersistentScheduler  # noqa: E402
import scanner as scanner_mod  # noqa: E402

S = "Zx9Qw" + "ErTy123456"
PW = "pass" + "word"

NAMES = [
    'retina_scan', 'iris_template', 'voiceprint', 'gait_pattern',
    'sperm_count', 'pregnancy_test', 'tb_status', 'psychiatric_diagnosis',
    'suicide_risk', 'addiction_record', 'abortion_record', 'ivf_record',
    'donor_id', 'organ_donor', 'blood_donor', 'abha_id', 'abha_number',
    'health_id', 'ayushman_card', 'pmjay_id', 'e_shram_card',
    'labour_card', 'aadhaar_vid', 'vid_number', 'virtual_id',
    'masked_aadhaar', 'itr_password', 'gst_password', 'epfo_password',
    'digilocker_pin', 'csc_id', 'dl_number', 'driving_licence_number',
    'challan_number', 'descriptor', 'output_descriptor', 'cosigner',
    'multisig_descriptor', 'session_key', 'ephemeral_key', 'signing_key',
    'revocation_key', 'walletconnect_uri', 'lnurl', 'bolt11', 'preimage',
    'payment_hash', 'r_hash', 'channel_id', 'caste', 'gotra', 'religion',
    'mother_tongue', 'marital_status', 'divorce_record', 'orphan_status',
    'latitude', 'longitude', 'geo_coordinates', 'home_address',
    'permanent_address', 'current_address', 'work_address',
    'school_address', 'salary', 'annual_income', 'bank_balance',
    'loan_amount', 'emi_amount', 'credit_limit', 'debit_card_number',
    'card_expiry', 'cardholder_name', 'swift_code', 'iban',
    'wallet_address', 'imei', 'meid', 'iccid', 'eid', 'sim_serial',
    'bluetooth_address', 'wifi_mac', 'patient_id', 'hospital_id',
    'insurance_policy_number', 'policy_number', 'claim_number',
    'loan_account_number', 'demat_id', 'totp_seed', 'hotp_counter',
    'mnemonic_phrase', 'private_seed', 'master_seed', 'root_seed',
    'recovery_phrase', 'backup_phrase', 'wallet_phrase', 'paper_wallet',
    'brain_wallet', 'cold_wallet', 'hot_wallet', 'exchange_api',
    'exchange_secret', 'trading_api', 'withdrawal_whitelist',
    'deposit_address', 'withdrawal_address', 'kyc_status', 'kyc_document',
    'source_of_funds', 'beneficial_owner', 'director_id', 'shareholder_id',
    'partner_id', 'proprietor_id', 'authorised_signatory',
    'specimen_signature', 'thumb_impression', 'left_thumb', 'right_index',
    'ear_print', 'lip_print', 'keystroke_dynamics', 'typing_pattern',
    'mouse_pattern', 'behaviour_profile', 'location_history',
    'travel_history', 'call_history', 'sms_history', 'chat_history',
    'browser_history', 'search_history', 'purchase_history',
    'viewing_history', 'listening_history', 'reading_history',
    'menstrual_cycle', 'ovulation_date', 'last_period',
    'expected_delivery', 'fertility_window', 'contraceptive_method',
    'pronouns', 'deadname', 'maiden_name', 'spouse_name', 'partner_name',
    'children_names', 'appraisal_rating', 'performance_rating',
    'disciplinary_record', 'termination_reason', 'resignation_reason',
    'notice_period', 'last_working_day', 'uan_epf', 'eps_number',
    'gratuity_amount', 'pension_amount', 'superannuation', 'nps_tier1',
    'ppf_balance', 'epf_balance', 'pf_balance', 'bank_ifsc', 'branch_code',
    'micr_code', 'customer_id', 'cif_number', 'crn_cif', 'account_holder',
    'joint_holder', 'nominee_name', 'nominee_relation', 'guardian_name',
    'emergency_contact', 'blood_relation', 'family_member', 'household_id',
    'census_id', 'enumeration_block', 'survey_id', 'beneficiary_id',
    'ration_shop_id', 'fair_price_shop', 'anganwadi_id', 'asha_worker_id',
    'anganwadi_worker', 'midday_meal_id', 'scholarship_id', 'student_id',
    'roll_number', 'admission_number', 'hall_ticket', 'exam_centre',
    'result_rank', 'percentile_score', 'grade_point', 'cgpa', 'sgpa',
    'attendance_percentage', 'library_card', 'hostel_room', 'mess_card',
    'bus_pass', 'metro_card', 'smart_card', 'toll_tag', 'parking_tag',
    'access_card', 'visitor_pass', 'gate_pass', 'entry_pass', 'exit_pass',
    'hiv', 'vid', 'retina', 'walletconnect',
]

I18N = [
    'পাছৱৰ্ড', 'پاس ورڈ', 'پاسورڊ', 'गोप्य शब्द', 'خفیہ لفظ', 'گذرواژه',
    'መሕለፊ ቃል', 'nywila', 'izwi rakavanzika', 'mawu achinsinsi',
    "ekigambo ky'ekyama", "ijambo ry'ibanga", 'kupuhipa', 'upu faataga',
    'ʻōlelo huna', 'isissutissaq', 'beassansátni', 'loyniorð', 'ger-kuzh',
    'ger-tremen', 'fockle-fillee', 'senhal', 'peraule clâf', 'pled-clav',
    'κωδικός πρόσβασης', 'συνθηματικό', 'wachtwurd', 'wagwoord',
    'pasvorto', 'passwuert', 'parola', 'parol', 'құпия сөз', 'сыр сөз',
    'গোপনীয় শব্দ', 'অভিজ্ঞান শব্দ', 'রহস্য শব্দ', 'গুপ্ত শব্দ',
    'गोपनीय शब्द', 'संकेताक्षर', 'കടവുചൊല്ല്', 'ரகசிய சொல்', 'రహస్య పదం',
    'ಗುಪ್ತ ಶಬ್ದ', 'මුර පදය', 'လျှို့ဝှက်စကား', 'ລະຫັດລັບ', 'รหัสลับ',
    'mật khẩu', 'kata sandi', 'kata laluan', 'salitang-panlihim',
    'password ng lihim', 'lihim na password', 'sandi rahasia',
    'frasa rahasia',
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


class Audit30M1NamesTest(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name))
                assert_all_surfaces(self, name + "=" + S)

    def test_names_value_suffix_subset(self):
        for name in NAMES[::17]:
            with self.subTest(name=name):
                assert_all_surfaces(
                    self, name + "_value=" + S)

    def test_benign_names_visible(self):
        for name in ("school_name", "college_name",
                     "employer_name", "job_title",
                     "designation", "department",
                     "reporting_manager", "author",
                     "monkey", "denomination", "npub",
                     "survey_number", "plot_number"):
            with self.subTest(name=name):
                self.assertIn(S, str(redact({name: S})))
                self.assertFalse(
                    _is_credential_payload_key(name))


class Audit30M1ShapesTest(unittest.TestCase):
    def test_separators(self):
        for sep in (" \u2014", "\u2014", "\u2013",
                    "\u200b", "\ufeff", " \u2010 ",
                    " \u2011 ", " \u2012 ", " \u2015 ",
                    " \u1806 ", " \u00b7 ",
                    " \u00b7\u00b7\u00b7 ", " ___ ",
                    " --- ", " *** ", " ### ", " = = ",
                    " :\u2014 ", " :\u2013 ",
                    " (admin) ", " [admin] ",
                    " {admin} ", " <admin> ",
                    ' "admin" ', " 'admin' ",
                    " `admin` "):
            with self.subTest(sep=repr(sep)):
                assert_all_surfaces(self, PW + sep + S)

    def test_phrasings(self):
        for text in (PW + " is - " + S, PW + "^" + S,
                     PW + "~" + S, PW + "`" + S,
                     "<" + PW + ">" + S + "</" + PW + ">"):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_url_paths(self):
        for word in (
                "cookie account admin profile enroll join "
                "claim redeem gift voucher coupon ticket "
                "booking order invoice receipt file media "
                "photo video record patient medical "
                "aadhaar pan visa licence result salary "
                "payslip bank upi wallet backup restore "
                "export import sync pair device imei sim "
                "abha vid hiv caste lnurl retina dashboard "
                "settings register document statement "
                "passbook passport certificate marksheet "
                "latitude religion descriptor preimage "
                "voiceprint").split():
            with self.subTest(word=word):
                assert_all_surfaces(
                    self, "https://example.invalid/"
                    + word + "/" + S)

    def test_query_headers_cli(self):
        for name in ("vid descriptor retina walletconnect "
                     "lnurl bolt11 preimage channel_id "
                     "patient_id gotra hiv voiceprint "
                     "payment_hash").split():
            with self.subTest(query=name):
                assert_all_surfaces(
                    self, "https://example.invalid/cb?"
                    + name + "=" + S)
        for header in ("X-Lnurl", "X-Preimage",
                       "X-Patient-Id", "X-Descriptor",
                       "X-Gotra", "X-Imei", "X-Voiceprint"):
            with self.subTest(header=header):
                assert_all_surfaces(self, header + ": " + S)
        for flag in ("imei iccid latitude lnurl preimage "
                     "voiceprint caste religion dl-number "
                     "policy-number claim-number patient-id "
                     "descriptor totp-seed gotra "
                     "walletconnect").split():
            for form in (" ", "=", ":"):
                with self.subTest(flag=flag, form=form):
                    assert_all_surfaces(
                        self, "tool --" + flag + form + S)

    def test_commands(self):
        for text in (
                "\\" + PW + " admin\n" + S,
                "ACL SETUSER admin on >" + S + " allcommands",
                "db.changeUserPassword('admin','" + S + "')",
                "echo admin:" + S + " | chpasswd",
                "net user admin " + S + " /add",
                "dscl . -passwd /Users/admin " + S,
                "security add-generic-password -a admin "
                "-s x -w " + S,
                "keytool -genkey -storepass " + S
                + " -keystore x.jks",
                "vercel env add PASSWORD production <<< " + S,
                "npm config set //registry.npmjs.org/"
                ":_authToken " + S,
                "consul acl token create -description x "
                "-policy-name y " + S,
                "etcdctl user add admin:" + S,
                "terraform login " + S,
                "cmdkey /pass:" + S,
                "ipmitool -I lanplus -U admin -P " + S
                + " chassis status"):
            with self.subTest(text=text[:30]):
                assert_all_surfaces(self, text)

    def test_provider_distinct_prefixes(self):
        for prefix in ("SG" + ".", "AK" + "IA", "AS" + "IA",
                       "lsv2" + "_", "secret-token" + "-",
                       "A" + "C", "shp" + "at_", "shp" + "ss_",
                       "xkeysib" + "-", "gh" + "p_",
                       "CFPAT" + "-"):
            with self.subTest(prefix=prefix):
                assert_all_surfaces(self, prefix + S + S)

    def test_provider_generic_prefixes_visible(self):
        # Audit33 superseded: ck_ long-tail now flags
        # (WooCommerce consumer key).
        for prefix in ("msg91" + "_",
                       "phonepe" + "_", "convex" + "_",
                       "ghost" + "_", "binance" + "_",
                       "vonage" + "_", "mistral" + "_"):
            with self.subTest(prefix=prefix):
                text = prefix + S + S
                self.assertIn(S, str(redact(text)))
                self.assertFalse(scanner_mod.scan_text(
                    text, allow_exemptions=False,
                    allow_fixtures=False))
                self.assertFalse(board_blocks(text))
                self.assertIn(S, _scrub_result_string(text))

    def test_i18n_names(self):
        for name in I18N:
            for text in (name + "=" + S, name + " " + S,
                         name.replace(" ", "_") + "=" + S):
                with self.subTest(text=text[:30]):
                    assert_all_surfaces(self, text)

    def test_prose_visible_and_idempotent(self):
        for text in ("the claim was filed in 2026",
                     "school_name is GBSS",
                     "department meeting at noon",
                     "see the record office for forms"):
            with self.subTest(text=text):
                self.assertEqual(text, redact(text))
                self.assertFalse(board_blocks(text))
        once = redact(PW + "\u2014" + S)
        self.assertNotIn(S, once)
        self.assertEqual(once, redact(once))


class Audit30M1LiveJobsTest(unittest.TestCase):
    def test_payloads_refused_result_screened(self):
        payloads = [
            {"preimage": S}, {"lnurl": S},
            {"descriptor": S}, {"gotra": S},
            {"patient_id": S}, {"voiceprint": S},
            {"imei": S},
            {"note": PW + "\u2014" + S},
            {"note": PW + "^" + S},
            {"note": "https://example.invalid/claim/" + S},
            {"note": "SG" + "." + S + S},
            {"note": "kata sandi=" + S},
        ]
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(td + "/jobs.db")

            def handler(payload):
                return {"preimage": S, "lnurl": S,
                        "descriptor": S, "gotra": S,
                        "patient_id": S, "voiceprint": S,
                        "imei": S,
                        "note": PW + "\u2014" + S,
                        "csv": PW + "^" + S,
                        "url": "https://example.invalid"
                               "/claim/" + S,
                        "provider": "SG" + "." + S + S,
                        "i18n": "kata sandi=" + S,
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
            for payload in ({"preimage": S},
                            {"note": PW + "\u2014" + S}):
                with self.assertRaises(Exception):
                    scheduler.add_interval(
                        "sched", "demo", 3600, payload)
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
