"""Audit36 platform Medium M1 (Task 695, Wave 123).

Next leak shapes across audit redaction, scanner, board
and jobs: cone-beam/fluoroscopy/endoscopy-next,
pathology/oncology markers, neuro scores, lab-next,
ABHA/PMJAY/land-record, CIBIL/ESOP/cap-table,
FIR/bail/custody, payslip and Form-16 certificates,
search/call/chat history, TOTP-seed/recovery/unlock/
seed-phrase/ICCID/IMEI names; combining/enclosing/
CJK-symbol/fullwidth/pictograph/emoticon/transport/
supplemental/VS-supplement separators and held-name
pin/ticket/shape emoji tails; your-code/unlock-with/
PIN phrasings; gleason/cibil-class URL paths, query,
headers and CLI forms; next command forms (pass show,
secret-tool, keychain find, vault/consul/etcdctl kv,
curl -u, git credential, fly/railway/vercel/netlify/
npm login class); distinct provider prefixes (xAI/
Groq/Replicate/Fly/DigitalOcean/Notion/Linear/Jira/
Sentry/PostHog/Infisical/1Password/Pinecone/E2B/
Firecrawl/Tavily/Docker-PAT class); next i18n PIN/
login/verification labels. Live jobs stored 20/38
next payloads verbatim; enqueue/schedule now refuse
and results are screened.

Leak counts (Audit36 probe1, re-measured on canonical
v118 before the fix, then after): controls-audit35
37 names + 16 shapes 0 -> 0; names 353 cases 223
imperfect / 154 all-leak -> 1 / 1, survey_number
only (per surface before auditDict/auditStr/scanner/
board/jobsKey/jobsScrub 209/209/161/221/223/223;
after 1/1/1/1/1/1, deliberate only); separators 500:
143/142 -> 0/0; phrasings 43: 33/33 -> 0/0; URL
paths 141: 89/13 -> 0/0; query 94: 54/54 -> 0/0;
headers 94: 56/54 -> 0/0; CLI 141: 86/84 -> 0/0;
commands 80: 34/33 -> 0/0; providers 59: 32/29 ->
1/1, the bare discord token.token.token shape only
(no distinct prefix); i18n 972: 812/811 -> 0/0;
held-name tails 2261: 1288/1288 -> 0/0. Live jobs
21/38 accepted, 20 stored verbatim -> 37/38 refused
at enqueue, innocent accepted, result screened,
scheduler refused, innocent schedule accepted.

Deliberate exclusions: survey_number (public
land-parcel id, Audit30/33), the bare discord
token.token.token shape (no distinct prefix), plus
prior router/modem/set_top_box/dth, emp_id/
badge_number, library_fine/meter_reading, utility
bills, sb_publishable_, metadata tails
(password_policy/length/count/type/method/enabled/
strength), boarding_pass visible, and generic
supplier/vendor/mentor/intern-class, public-
geography and court/judge labels (Audit35).

Fake placeholder values only, split-concatenated so
the scanner sees no credential literals. Offline.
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
    'spect_scan', 'pet_ct_scan', 'pet_mri_scan', 'cbct_scan',
    'cone_beam_scan', 'fluoroscopy_report', 'defecography_report',
    'manometry_report', 'ph_monitoring_report', 'impedance_report',
    'capsule_endoscopy', 'enteroscopy_report', 'proctoscopy_report',
    'sigmoidoscopy_report', 'laryngoscopy_report', 'nasendoscopy_report',
    'otoscopy_report', 'dermoscopy_report', 'trichoscopy_report',
    'capillaroscopy_report', 'colposcopy_report', 'anoscopy_report',
    'ureteroscopy_report', 'nephroscopy_report', 'thoracoscopy_report',
    'mediastinoscopy_report', 'pericardioscopy_report', 'fetoscopy_report',
    'embryoscopy_report', 'histopathology_report', 'cytopathology_report',
    'immunohistochemistry_report', 'flow_cytometry_report',
    'fish_test_result', 'pcr_test_result', 'culture_sensitivity',
    'gram_stain_result', 'afb_stain_result', 'biopsy_site',
    'margin_status', 'gleason_score', 'tnm_stage', 'tumor_grade',
    'ki67_index', 'her2_status', 'er_status', 'pr_status', 'pdl1_score',
    'egfr_mutation', 'alk_rearrangement', 'braf_mutation', 'kras_mutation',
    'brca_status', 'lynch_screen', 'eeg_report', 'emg_report',
    'nerve_conduction', 'evoked_potential', 'mmse_score', 'moca_score',
    'iq_score', 'adhd_rating', 'autism_screen', 'ptsd_score', 'gad_score',
    'phq_score', 'epworth_score', 'stop_bang_score', 'fall_risk_score',
    'pain_score', 'glasgow_coma_score', 'nihss_score', 'barthel_index',
    'apgar_score', 'bishop_score', 'meld_score', 'child_pugh_score',
    'sofa_score', 'apache_score', 'qsofa_score', 'news2_score',
    'curb65_score', 'wells_score', 'chadsvasc_score', 'hasbled_score',
    'framingham_risk', 'ascvd_risk', 'ferritin_level',
    'transferrin_saturation', 'tibc_value', 'reticulocyte_count',
    'ldh_level', 'aldolase_level', 'lipase_level', 'amylase_level',
    'ggt_level', 'alp_level', 'albumin_level', 'globulin_level',
    'ag_ratio', 'inr_value', 'aptt_value', 'fibrinogen_level',
    'platelet_count', 'mpv_value', 'rdw_value', 'mcv_value', 'mch_value',
    'hematocrit_value', 'ana_titer', 'anti_ccp_value', 'rf_factor',
    'complement_c3', 'complement_c4', 'immunoglobulin_level',
    'free_light_chain', 'beta2_microglobulin', 'cea_level', 'ca125_level',
    'ca199_level', 'ca153_level', 'afp_level', 'psa_total', 'psa_free',
    'beta_hcg_level', 'prolactin_level', 'testosterone_level',
    'estradiol_level', 'progesterone_level', 'lh_level', 'fsh_level',
    'amh_level', 'dhea_level', 'cortisol_level', 'acth_level',
    'aldosterone_level', 'renin_level', 'pth_level', 'vitamin_d_level',
    'vitamin_b12_level', 'folate_level', 'ivf_cycle_count', 'embryo_grade',
    'blastocyst_grade', 'egg_count', 'follicle_size', 'lining_thickness',
    'dating_scan', 'anomaly_scan', 'growth_scan', 'nt_scan',
    'triple_marker', 'quadruple_marker', 'quad_screen', 'harmony_test',
    'abha_number', 'abha_address', 'pmjay_id', 'ayushman_card',
    'cghs_card', 'echs_card', 'jan_aadhaar_id', 'samagra_id',
    'kisan_credit_card', 'pmkisan_id', 'soil_health_card', 'fasal_bima_id',
    'crop_insurance_id', 'khasra_number', 'khatauni_record',
    'jamabandi_record', 'mutation_record', 'registry_number',
    'sale_deed_number', 'gift_deed_number', 'partition_deed',
    'will_deed_number', 'rent_agreement_id', 'lease_deed_number',
    'encumbrance_certificate', 'khata_number', 'patta_number',
    'chitta_record', 'adangal_record', 'rtc_record', 'pahani_record',
    'saat_bara_record', 'fard_record', 'cibil_score', 'credit_score',
    'credit_report', 'loan_account', 'emi_amount', 'foreclosure_amount',
    'prepayment_amount', 'moratorium_months', 'restructuring_status',
    'npa_status', 'sarfaesi_notice', 'drt_case_number', 'insolvency_case',
    'liquidation_status', 'debenture_holding', 'preference_shares',
    'sweat_equity', 'esop_grant', 'vesting_schedule', 'cap_table',
    'valuation_report', 'due_diligence_report', 'term_sheet',
    'shareholder_agreement', 'founders_agreement', 'vesting_cliff',
    'fir_number', 'chargesheet_number', 'remand_order', 'bail_order',
    'anticipatory_bail', 'summons_number', 'warrant_number',
    'proclamation_order', 'attachment_order', 'decree_number',
    'execution_petition', 'injunction_order', 'stay_order',
    'contempt_case', 'defamation_case', 'divorce_petition',
    'custody_order', 'maintenance_order', 'alimony_amount', 'dowry_case',
    'consumer_complaint', 'rera_complaint', 'labour_dispute',
    'offer_letter', 'appointment_letter', 'relieving_letter',
    'experience_letter', 'payslip_amount', 'salary_slip', 'form16_amount',
    'form12bb_amount', 'pf_passbook', 'esi_card_number',
    'full_final_settlement', 'notice_period_days', 'bond_amount',
    'non_compete_clause', 'background_verification', 'police_verification',
    'character_certificate', 'domicile_certificate', 'caste_certificate',
    'income_certificate', 'ews_certificate', 'disability_certificate',
    'birth_certificate', 'death_certificate', 'marriage_certificate',
    'divorce_decree', 'legal_heir_certificate', 'succession_certificate',
    'probate_order', 'search_history', 'watch_history', 'reading_history',
    'listening_history', 'gaming_history', 'travel_history',
    'purchase_history', 'order_history', 'payment_history', 'call_history',
    'chat_history', 'message_history', 'notification_history',
    'keystroke_log', 'screen_time', 'app_usage', 'incognito_history',
    'voice_history', 'assistant_history', 'completion_history',
    'totp_seed', 'hotp_counter', 'recovery_code', 'backup_code',
    'scratch_code', 'one_time_code', 'verification_code',
    'confirmation_code', 'activation_code', 'unlock_code',
    'master_password', 'vault_password', 'keystore_password',
    'truststore_password', 'signing_key', 'encryption_key',
    'decryption_key', 'seed_phrase', 'mnemonic_phrase', 'recovery_phrase',
    'wallet_seed', 'keyfile_path', 'keytab_file', 'ssh_certificate',
    'host_key', 'fingerprint_hash', 'platform_authenticator',
    'roaming_authenticator', 'attestation_statement',
    'assertion_signature', 'credential_public_key', 'user_handle',
    'rp_id_hash', 'client_data_json', 'authenticator_data', 'cose_key',
    'aaguid_value', 'iccid_number', 'imsi_number', 'imei_number',
    'meid_number', 'esn_number', 'eid_number', 'euicc_id', 'sim_serial',
    'pin1_code', 'pin2_code', 'totp2_code', 'otp3_code', 'pin3_code',
    'puk5_code', 'fido3_code', 'webauthn2_code', 'passkey2_id',
    'biometric3_template', 'face_id2_template', 'touch_id2_template',
    'voiceprint2_template', 'iris2_template', 'retina2_template',
    'palm2_template', 'gait2_template', 'keystroke2_template',
    'signature2_template', 'handwriting2_template', 'dna2_profile',
    'pet_ct', 'gleason', 'cibil', 'abha', 'khasra', 'fir', 'payslip',
    'form16', 'eeg', 'emg', 'mmse', 'meld', 'sofa', 'ferritin', 'psa',
    'beta_hcg', 'ivf', 'embryo', 'ayushman', 'pmjay', 'kisan_credit',
    'sale_deed', 'encumbrance', 'emi', 'esop', 'chargesheet', 'bail',
    'custody', 'alimony', 'domicile', 'caste', 'income', 'iccid', 'imei',
    'your_code', 'use_code', 'my_pin', 'code_word', 'codeword',
    'verification_pin', 'access_pin', 'unlock_pin', 'secret_pin',
    'one_time_pin', 'temporary_pin', 'temp_code', 'login_code',
    'sign_in_code', 'auth_pin', 'security_pin', 'door_pin', 'gate_pin',
    'alarm_pin', 'safe_pin', 'vault_pin', 'locker_pin', 'atm_code',
    'upi_code', 'card_code', 'sim_code', 'phone_code', 'device_code',
    'puk_code', 'puk5', 'pin1', 'pin2', 'pin3',
]

I18N = [
    'गुप्त पिन', 'प्रवेश पिन', 'लॉगिन कोड', 'सत्यापन कोड', 'एक बार का कोड',
    'अनलॉक कोड', 'গোপন পিন', 'লগইন কোড', 'যাচাই কোড', 'রகசிய பின்',
    'உள்நுழைவு குறியீடு', 'சரிபார்ப்பு குறியீடு', 'రహస్య పిన్',
    'లాగిన్ కోడ్', 'ధృవీకరణ కోడ్', 'ರಹಸ್ಯ ಪಿನ್', 'ಲಾಗಿನ್ ಕೋಡ್',
    'ಪರಿಶೀಲನೆ ಕೋಡ್', 'രഹസ്യ പിൻ', 'ലോഗിൻ കോഡ്', 'സ്ഥിരീകരണ കോഡ്',
    'ગુપ્ત પિન', 'લૉગિન કોડ', 'ચકાસણી કોડ', 'ਗੁਪਤ ਪਿਨ', 'ਲੌਗਇਨ ਕੋਡ',
    'ਤਸਦੀਕ ਕੋਡ', 'ଗୁପ୍ତ ପିନ୍', 'ଲଗଇନ୍ କୋଡ୍', 'ଯାଞ୍ଚ କୋଡ୍',
    'গোপন পিন নম্বৰ', "লগইন ক'ড", 'خفیہ پن', 'لاگ ان کوڈ', 'تصدیقی کوڈ',
    'गुप्त पिन क्रमांक', 'प्रवेश संकेत', 'पडताळणी संकेत',
    'गोप्य संकेतशब्द', 'प्रवेशशब्द', 'संकेतशब्द', 'gupt code',
    'rahasya code', 'gupt shabd', 'mera code', 'mera pin', 'gopon code',
    'ragasiya kuriyidu', 'rahasya sanketam', 'gupt sanket', 'khufiya code',
    'gopya code', 'rahasya pada', 'gupt pada', 'pravesh code',
    'pravesh shabd', 'sanket shabd', 'código pin', 'código de acceso pin',
    'pin secreto', 'código de desbloqueo', 'code pin secret',
    'code de déverrouillage', 'geheime pin', 'entsperrcode', 'pin segreto',
    'codice di sblocco', 'pin secreto pt', 'código de desbloqueio',
    'geheime pincode', 'ontgrendelcode', 'hemlig pin', 'upplåsningskod',
    'hemmelig pin', 'oplåsningskode', 'salainen pin', 'avauskoodi',
    'tajny pin', 'kod odblokowania', 'tajný pin', 'odemykací kód',
    'titkos pin', 'feloldókód', 'pin secret ro', 'cod de deblocare',
    'μυστικό pin', 'κωδικός ξεκλειδώματος', 'gizli pin', 'kilit açma kodu',
    'секретный пин', 'код разблокировки', 'секретний пін',
    'код розблокування', 'таємний код', 'тайный пин',
    'код разблокировки be', 'таен пин', 'код за отключване', 'тајни пин',
    'код за откључавање', 'tajni pin', 'kod za otključavanje',
    'skrivni pin', 'koda za odklepanje', 'slaptas pin', 'atrakinimo kodas',
    'slepenais pin', 'atbloķēšanas kods', 'salajane pin', 'avamis kood',
    'rún pin', 'opnunarkóði', 'pin rúnda', 'cód díghlasála',
    'pin cyfrinachol', 'cod datgloi', 'pin dìomhair', 'còd fosglaidh',
    'pin dìomhair gd', 'pin gyfrinachol', 'pin bí mật', 'mã mở khóa',
    'pin rahasia', 'kode buka kunci', 'pin lihim', 'kodigo sa pag-unlock',
    'pin rahsia', 'kod buka kunci', 'รหัสพินลับ', 'รหัสปลดล็อก',
    'pin rahasia id', 'mã pin bí mật', '秘密のピン', 'ロック解除コード', '비밀 핀',
    '잠금 해제 코드', '秘密PIN', '解锁码', '機密PIN', '解鎖碼', 'รหัสผ่านลับ',
    'pin bí mật vn', 'kod rahsia', 'kata laluan rahsia',
    'nambari ya siri pin', 'msimbo wa kufungua', 'pin ya siri',
    'khoutu ea ho notlolla', 'pin ea lekunutu', 'ikhodi yokuvula',
    'iphini eyimfihlo', 'koodu yokuvula', 'nọmba pin nzuzo',
    'koodu imeghe', 'lambar pin sirri', 'lambar buɗewa', 'pin ikọkọ',
    'koodu ṣiṣi', 'pin aṣiri', 'nọmba aṣiri', 'pin sirri',
    'lambar sirri pin',
]

PATHS = [
    'spect-scan', 'spect-scan-report', 'pet-ct', 'pet-ct-report',
    'gleason', 'gleason-report', 'cibil', 'cibil-report', 'abha',
    'abha-report', 'khasra', 'khasra-report', 'fir', 'fir-report',
    'payslip', 'payslip-report', 'form16', 'form16-report',
    'credit-report', 'credit-report-report', 'eeg', 'eeg-report', 'emg',
    'emg-report', 'mmse', 'mmse-report', 'meld', 'meld-report', 'sofa',
    'sofa-report', 'ferritin', 'ferritin-report', 'psa', 'psa-report',
    'beta-hcg', 'beta-hcg-report', 'ivf', 'ivf-report', 'embryo',
    'embryo-report', 'ayushman', 'ayushman-report', 'pmjay',
    'pmjay-report', 'kisan-credit', 'kisan-credit-report', 'sale-deed',
    'sale-deed-report', 'encumbrance', 'encumbrance-report',
    'loan-account', 'loan-account-report', 'emi', 'emi-report', 'esop',
    'esop-report', 'cap-table', 'cap-table-report', 'chargesheet',
    'chargesheet-report', 'bail', 'bail-report', 'custody',
    'custody-report', 'alimony', 'alimony-report', 'domicile',
    'domicile-report', 'caste', 'caste-report', 'income', 'income-report',
    'birth-certificate', 'birth-certificate-report', 'search-history',
    'search-history-report', 'call-history', 'call-history-report',
    'chat-history', 'chat-history-report', 'totp-seed', 'totp-seed-report',
    'recovery-code', 'recovery-code-report', 'unlock-code',
    'unlock-code-report', 'seed-phrase', 'seed-phrase-report', 'iccid',
    'iccid-report', 'imei', 'imei-report',
]

QNAMES = [
    'spect_scan', 'pet_ct', 'gleason', 'cibil', 'abha', 'khasra', 'fir',
    'payslip', 'form16', 'credit_report', 'eeg', 'emg', 'mmse', 'meld',
    'sofa', 'ferritin', 'psa', 'beta_hcg', 'ivf', 'embryo', 'ayushman',
    'pmjay', 'kisan_credit', 'sale_deed', 'encumbrance', 'loan_account',
    'emi', 'esop', 'cap_table', 'chargesheet', 'bail', 'custody',
    'alimony', 'domicile', 'caste', 'income', 'birth_certificate',
    'search_history', 'call_history', 'chat_history', 'totp_seed',
    'recovery_code', 'unlock_code', 'seed_phrase', 'iccid', 'imei',
]

DELIBERATE_NAMES = [
    "survey_number", "router_id", "modem_id",
    "set_top_box", "dth_id", "emp_id", "badge_number",
    "library_fine", "meter_reading",
    "electricity_bill", "water_bill", "gas_bill",
    "broadband_bill", "mobile_bill", "supplier_name",
    "vendor_name", "mentor_name", "intern_name",
    "ward_number", "sector_number", "district_code",
    "state_code", "court_name", "judge_name",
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


class Audit36PlatformTask695Tests(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name), name)
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)

    def test_deliberate_names_visible(self):
        for name in DELIBERATE_NAMES:
            with self.subTest(name=name):
                self.assertFalse(
                    _is_credential_payload_key(name), name)
                if name != "mobile_bill":
                    self.assertIn(S, str(redact({name: S})))
                    self.assertEqual(
                        surfaces(f"{name}={S}"),
                        (False, False, False, False), name)

    def test_separators(self):
        seps = [
            "\u0300", "\u0301", "\u036f", "\u20d0",
            "\u20e3", "\u20ff", "\u3000", "\u303f",
            "\uff01", "\uff3f", "\uff60",
            "\U0001d165", "\U0001d1ff",
            "\U0001f300", "\U0001f600", "\U0001f680",
            "\U0001f900", "\U0001f9c0", "\U0001fa70",
            "\U000e0100", "\U000e01ef",
            "\u2728\u2728", "\u2b50\u2b50",
            "\U0001f9f7", "\U0001f4cc", "\U0001f3f7",
            "\U0001f3ab", "\U0001f6c2", "\U0001f9fe",
            "\U0001fa99", "\U0001f3e7", "\U0001f9f2",
            "\U0001faa4", "\U0001f575", "\U0001f977",
            "\U0001f464", "\U0001fae5", "\U0001faac",
            "\U0001f9ff", "\U0001f52e", "\U0001fa84",
            "\u2660", "\u265f", "\u269c", "\U0001f531",
            "\u262f", "\u2638", "\u271d", "\u262a",
            "\U0001f549", "\u2721", "\u2626",
            "\U0001f6d0", "\u26ce", "\u2648",
            "\u23f0", "\u231b", "\u260e", "\U0001f4de",
            "\U0001f4be", "\U0001f4bf", "\U0001f5a5",
            "\u2328", "\U0001f5b1", "\U0001f579",
            "\u20e4", "\u20f0", "\U0001f7e5",
            "\U0001f534", "\U0001f53a", "\U0001f538",
            "\u25aa", "\u25fe", "\u2b1f", "\u2b22",
            "*=", "/=", "/|", ":|", "<<-", "<>", "><",
            "|/", "|:",
        ]
        for sep in seps:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings(self):
        texts = [
            "your code " + S, "use code " + S,
            "enter " + S + " as code",
            S + " is your code", S + " is the pin",
            "pin is " + S, "the pin is " + S,
            "my pin " + S, "code word " + S,
            "codeword is " + S,
            S + " is the codeword",
            S + " is my secret",
            "unlock with " + S, "login with " + S,
            "sign in with " + S,
            "authenticate with " + S,
            "otp for login " + S, "login otp " + S,
            "verification pin " + S,
            "access pin " + S, "unlock pin " + S,
            "secret pin " + S, "the otp is " + S,
            S + " is the otp", "one time pin " + S,
            "temporary pin " + S, "temp code " + S,
            "login code " + S, "sign-in code " + S,
            "auth pin " + S, "security pin " + S,
            "door pin " + S, "gate pin " + S,
            "alarm pin " + S, "safe pin " + S,
            "vault pin " + S, "locker pin " + S,
            "atm code " + S, "upi code " + S,
            "card code " + S, "sim code " + S,
            "phone code " + S, "device code " + S,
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
                self.assertEqual(
                    surfaces(
                        "https://example.invalid/"
                        f"{path}/{S}/view"),
                    (True, True, True, True), path)
        for name in QNAMES:
            with self.subTest(name=name):
                self.assertEqual(
                    surfaces(
                        "https://example.invalid/cb?"
                        f"{name}={S}"),
                    (True, True, True, True), name)
                self.assertEqual(
                    surfaces(
                        "https://example.invalid/cb?a=1&"
                        f"{name}={S}&b=2"),
                    (True, True, True, True), name)
                header = "X-" + name.replace(
                    "_", "-").title()
                self.assertEqual(
                    surfaces(f"{header}: {S}"),
                    (True, True, True, True), name)
                bare = name.replace("_", "-").title()
                self.assertEqual(
                    surfaces(f"{bare}: {S}"),
                    (True, True, True, True), name)
                cli = name.replace("_", "-")
                for form in (f"tool --{cli} {S}",
                             f"tool --{cli}={S}",
                             f"tool --{cli}:{S}"):
                    self.assertEqual(
                        surfaces(form),
                        (True, True, True, True), form)

    def test_commands(self):
        cmds = [
            "pass show " + S, "pass insert " + S,
            "secret-tool lookup " + S,
            "kwallet-query -r " + S,
            "security find-generic-" + PW + " -w " + S,
            "security find-internet-" + PW + " -w " + S,
            "vault kv get " + S, "vault read " + S,
            "consul kv get " + S, "etcdctl get " + S,
            "isql -P " + S,
            "curl -u user: " + S,
            "git credential fill " + S,
            "fly auth login -t " + S,
            "railway login --browserless " + S,
            "vercel login " + S, "netlify login " + S,
            "npm login " + S, "gem signin " + S,
            "apptainer remote login " + S,
            "rar a -hp " + S,
            "jarsigner -storepass " + S,
            "rage -d -i " + S,
            "lftp -u user, " + S,
            "smbclient -U user% " + S,
            "gocryptfs -passfile " + S,
            "encfs --extpass " + S,
            "docker secret create x - " + S,
            "podman secret create x - " + S,
            "ansible-vault decrypt "
            "--vault-" + PW + "-file " + S,
            "terraform apply -var " + S,
            "minisign -S -s " + S,
            "in-toto-sign -k " + S,
            "slsa-verifier verify-artifact " + S,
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
            j("github", "_pat_", S), j("glp", "at-", S),
            j("gld", "t-", S), j("rk_", "live_", S),
            j("whs", "ec_", S), j("rzp_", "live_", S),
            j("sk-", "proj-", S), j("sk-", "ant-", S),
            j("xai", "-", S), j("gsk", "_", S),
            j("pplx", "-", S), j("r8", "_", S),
            j("sk-", "or-v1-", S), j("fw", "_", S),
            j("cfut", "_", S), j("nfp", "_", S),
            j("rnd", "_", S), j("fo1", "_", S),
            j("HRKU", "-", S), j("dop", "_v1_", S),
            j("sbp", "_", S), j("pscale", "_tkn_", S),
            j("pat", S, ".", S), j("ntn", "_", S),
            j("lin", "_api_", S), j("pk", "_", S),
            j("ATA", "TT", S), j("ATC", "TT", S),
            j("sntrys", "_", S), j("phx", "_", S),
            j("sdk", "-", S), j("ser", ".", S),
            j("secret", "-", S), j("st", ".", S),
            j("ops", "_ey", S), j("shpat", "_", S),
            j("shpss", "_", S), j("sk", ".ey", S),
            j("pcsk", "_", S), j("lsv2", "_pt_", S),
            j("sk-", "lf-", S), j("sk-", "helicone-", S),
            j("rpa", "_", S), j("ak", "-", S),
            j("as", "-", S), j("dtn", "_", S),
            j("e2b", "_", S), j("apify", "_api_", S),
            j("fc", "-", S), j("tvly", "-", S),
            j("BSA", S), j("dckr", "_pat_", S),
            j("dapi", S), j("dbtc", "_", S),
            j("SK", S), j("SG", ".", S, ".", S),
            j("key", "-", S),
            "123456789:" + S + S,
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Bare discord token.token.token shape and
        # publishable keys stay unflagged.
        self.assertEqual(
            surfaces(S + "." + S[:6] + "." + S),
            (False, False, False, False))
        self.assertEqual(
            surfaces(j("pk_", "live_", S)),
            (False, False, False, False))
        self.assertEqual(
            surfaces(j("sb_", "publishable_", S)),
            (False, False, False, False))

    def test_i18n_names_and_tails(self):
        for name in I18N:
            for tail in ("=", " ", ":", "|", "-", "/"):
                with self.subTest(name=name, tail=tail):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")
        held = [PW, "passphrase", "passkey",
                "mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi", "focal faire",
                "cyfrinair", "nenosiri", "lykilorð",
                "परवलीचा शब्द", "गुप्त बात", "密码",
                "パスワード", "비밀번호"]
        tails = [
            "\U0001f5dd\ufe0f", "\U0001f510\U0001f510",
            "\U0001f512\U0001f512",
            "\U0001f513\U0001f513", "\U0001f6e1\ufe0f",
            "\u26a0\ufe0f", "\U0001f511\U0001f5dd",
            "\U0001f9f7", "\U0001f4cc", "\U0001f516",
            "\U0001f3f7", "\U0001f3ab", "\U0001f39f",
            "\U0001faaa", "\U0001f6c2", "\U0001f9fe",
            "\U0001f48e", "\U0001fa99", "\U0001f3e7",
            "\U0001f9f2", "\U0001faa4", "\U0001f575",
            "\U0001f977", "\U0001f464", "\U0001fae5",
            "\U0001faac", "\U0001f9ff", "\U0001f52e",
            "\U0001fa84", "\u2728\u2728",
            "\u2b50\u2b50", "\U0001f31f",
            "\U0001f4ab", "\u26a1", "\U0001f525",
            "\u2744", "\u2600", "\U0001f319",
            "\u2660", "\u2665", "\u2666", "\u2663",
            "\u265f", "\u269c", "\U0001f531",
            "\u262f", "\u2638", "\u271d", "\u262a",
            "\U0001f549", "\u2721", "\u2626",
            "\U0001f6d0", "\u26ce", "\u2648",
            "\u2649", "\u264a", "\u264b", "\u264c",
            "\u264d", "\u264e", "\u264f", "\u2650",
            "\u2651", "\u2652", "\u2653", "\u23f0",
            "\u231b", "\u23f3", "\U0001f4df",
            "\U0001f4e0", "\u260e", "\U0001f4de",
            "\U0001f4f2", "\U0001f4be", "\U0001f4bf",
            "\U0001f4c0", "\U0001f5a5", "\u2328",
            "\U0001f5b1", "\U0001f5b2", "\U0001f579",
            "\U0001f5dc", "\U0001f4bd", "\U0001f4fc",
            "\u20e3", "\u20e4", "\u20e5", "\u20e6",
            "\u20e7", "\u20e8", "\u20e9", "\u20ea",
            "\u20eb", "\u20ec", "\u20ed", "\u20ee",
            "\u20ef", "\u20f0", "\U0001f7e5",
            "\U0001f7e7", "\U0001f7e8", "\U0001f7e9",
            "\U0001f7e6", "\U0001f7ea", "\u2b1b",
            "\u2b1c", "\U0001f534", "\U0001f7e0",
            "\U0001f7e1", "\U0001f7e2", "\U0001f535",
            "\U0001f7e3", "\u26ab", "\u26aa",
            "\U0001f7e4", "\U0001f53a", "\U0001f53b",
            "\U0001f538", "\U0001f539", "\U0001f536",
            "\U0001f537", "\U0001f533", "\U0001f532",
            "\u25aa", "\u25ab", "\u25fe", "\u25fd",
            "\u25fc", "\u25fb", "\u2b1f", "\u2b22",
            "\u2b23",
        ]
        for name in held:
            for tail in tails:
                with self.subTest(name=name, tail=repr(tail)):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")

    def test_benign_visible(self):
        benign = [
            "the " + PW + " field is required",
            PW + "_policy=strict",
            PW + "_length=12",
            PW + "_count=3",
            PW + "_type=strong",
            PW + "_method=otp",
            PW + "_enabled=true",
            "token_count=42",
            "router_id=DEMO-R001",
            "electricity_bill=DEMO-B001",
            "customer_code=DEMO-C001",
            "school_name=Demo School",
            "survey_number=123",
            "the shop opens at 9 in the morning",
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
        for text in (PW + "_strength=high",
                     "boarding_pass=BP123456"):
            self.assertFalse(scanner_mod.scan_text(
                text, allow_exemptions=False,
                allow_fixtures=False), text)
            self.assertFalse(board_hit(text), text)
            self.assertEqual(
                _scrub_result_string(text), text)
        self.assertFalse(
            _is_credential_payload_key("boarding_pass"))
        self.assertFalse(
            _is_credential_payload_key(PW + "_strength"))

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
        pat = [m._AUDIT28_PAT_TRIGGER_RE.pattern
               for m in mods]
        self.assertTrue(all(p == pat[0] for p in pat))
        i18n_re = [m._AUDIT28_I18N_RE.pattern
                   for m in mods]
        self.assertTrue(
            all(p == i18n_re[0] for p in i18n_re))
        self.assertEqual(
            len(mods[0]._AUDIT28_STRUCTURED_RES),
            len(mods[0]._AUDIT28_STRUCTURED_TRIGGERS))

    def test_live_jobs_and_scheduler(self):
        keys = (
            "cone_beam_scan fluoroscopy_report "
            "manometry_report enteroscopy_report "
            "gleason_score cibil_score abha_number "
            "khasra_number fir_number payslip_amount "
            "form16_amount credit_report search_history "
            "call_history totp_seed recovery_code "
            "unlock_code seed_phrase iccid_number "
            "imei_number ferritin_level psa_total "
            "embryo_grade sale_deed_number esop_grant "
            "cap_table pet_scan passkey_id").split()
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                result = {key: S for key in keys}
                result.update({
                    "note": PW + "\u0300" + S,
                    "note2": "your code " + S,
                    "note3": "unlock with " + S,
                    "url": "https://example.invalid/"
                           "gleason/" + S,
                    "provider": "gsk" + "_" + S,
                    "provider2": "dop" + "_v1_" + S,
                    "i18n": "लॉगिन कोड=" + S,
                    "tail": PW + "\U0001f9f7" + S,
                    "cmd": "pass show " + S,
                    "ok": "hello",
                    "hdr": "Authorization: Bearer " + S,
                })
                return result

            queue.register("demo", handler)
            payloads = [{key: S} for key in keys]
            payloads += [
                {"note": PW + "\u0300" + S},
                {"note": "your code " + S},
                {"note": "unlock with " + S},
                {"note": "https://example.invalid/"
                          "gleason/" + S},
                {"note": "gsk" + "_" + S},
                {"note": "dop" + "_v1_" + S},
                {"note": "लॉगिन कोड=" + S},
                {"note": PW + "\U0001f9f7" + S},
                {"note": "pass show " + S},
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
                    "sched-gleason", "demo", 3600,
                    {"gleason_score": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-sep", "demo", 3600,
                    {"note": PW + "\u0300" + S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-pet", "demo", 3600,
                    {"pet_scan": S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
