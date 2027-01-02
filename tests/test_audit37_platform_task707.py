"""Audit37 platform Medium M1 (Task 707, Wave 126).

Next leak shapes across audit redaction, scanner, board
and jobs: elastography/fibroscan/physio-next,
liquid-biopsy/germline, Charlson/Braden/Centor-class
scores, cystatin/NGAL-class labs, ration-card and
driving-licence/vehicle-RC/FASTag/e-way/Form-26AS,
girdawari/khewat, Experian/NACH/CKYC,
affidavit/arbitration/parole, marksheet/transcript,
location/login/session history, security-key/YubiKey/
duress/decoy/MAC/Android-ID names; IPA/Hebrew/Arabic/
Syriac/Tibetan/Indic combining, format and tag
separators; entry-code and security-answer/access-
number phrasings; fibroscan/experian-class URL paths,
query, headers and CLI forms; next command forms
(bw/op/doppler/infisical/chamber/heroku/gh/glab login
class); distinct provider prefixes with a short tail
(Google API/OAuth, Slack/Discord webhooks, AWS,
GitHub, GitLab, npm, PyPI, NuGet, Buildkite, Harness,
Brevo); next i18n hint/answer/access labels. Live
jobs stored 40/64 next payloads verbatim; enqueue/
schedule now refuse and results are screened.

Leak counts (Audit37 probes, re-measured on canonical
v121 before the fix, then after): controls-audit36
54 names + 18 shapes 0 -> 0; names 238: 158 imperfect
/ 97 all-leak -> 0/0 (per surface before auditDict/
auditStr/scanner/board/jobsKey/jobsScrub 151/150/99/
157/156/157; after all zero); separators 277: 183/183
-> 0/0; phrasings 48: 42/40 -> 0/0; URL paths 174:
129/13 -> 0/0; query 116: 76/74 -> 0/0; headers 116:
76/74 -> 0/0; CLI 174: 117/112 -> 0/0; commands 100:
77/77 -> 0/0; providers distinct 24: 16/10 -> 0/0;
i18n 648: 636/630 -> 0/0; held-name tails 3451 +
4930: 0 -> 0. Live jobs 41/64 accepted, 40 stored
verbatim -> 63/64 refused at enqueue, innocent
accepted, result screened, scheduler refused,
innocent schedule accepted.

Deliberate exclusions: the wider provider probe set
of invented brand-underscore shapes (cohere/mistral/
together class, 53 imperfect / 52 all-leak, no
distinct real prefix; Audit37 counted only the
distinct set), plus prior survey_number, bare discord
token.token.token, router/modem/set_top_box/dth,
emp_id/badge_number, library_fine/meter_reading,
utility bills, sb_publishable_, publishable pk keys,
metadata tails, boarding_pass visible, and generic
supplier/vendor/mentor/intern-class, public-geography
and court/judge labels.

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
    'fibroscan_score', 'shear_wave_velocity', 'videostroboscopy_report',
    'pleuroscopy_report', 'plethysmography_report',
    'polysomnography_report', 'actigraphy_report', 'pupillometry_report',
    'keratometry_report', 'corneal_topography', 'audiometry_report',
    'tympanometry_report', 'vestibular_test', 'caloric_test',
    'urodynamics_report', 'cystometry_report', 'uroflowmetry_report',
    'frozen_section_report', 'touch_imprint_report', 'cell_block_report',
    'liquid_biopsy_report', 'circulating_tumor_dna',
    'microsatellite_instability', 'tumor_mutational_burden',
    'homologous_recombination_score', 'germline_panel', 'somatic_panel',
    'hla_typing', 'crossmatch_result', 'coombs_test', 'antibody_screen',
    'charlson_index', 'katz_adl_score', 'lawton_iadl_score',
    'malnutrition_score', 'braden_score', 'morse_fall_score',
    'centor_score', 'feverpain_score', 'alvarado_score',
    'appendicitis_score', 'perc_rule', 'geneva_score', 'pesi_score',
    'heart_score', 'grace_score', 'timi_score', 'killip_class',
    'forrester_class', 'cystatin_c_level', 'ngal_level', 'kim1_level',
    'lipoprotein_a_level', 'apolipoprotein_b', 'galectin3_level',
    'osteocalcin_level', 'ctx_level', 'p1np_level', 'semen_motility',
    'semen_morphology', 'dna_fragmentation_index', 'acrosome_reaction',
    'oocyte_count', 'polar_body_grade', 'endometrial_receptivity',
    'pgt_a_result', 'pgt_m_result', 'mosaicism_percent',
    'itr_acknowledgement', 'form26as_amount', 'ais_statement',
    'tis_statement', 'labour_card_number', 'svanidhi_id', 'bhu_naksha_id',
    'girdawari_record', 'khewat_number', 'dag_number', 'porcha_record',
    'parcha_record', 'rs_khatian', 'cs_khatian', 'dakhil_kharij',
    'aks_shajra', 'tatima_record', 'field_book_record', 'experian_score',
    'equifax_score', 'crif_score', 'transunion_score',
    'credit_utilisation', 'hard_inquiry_count', 'debt_to_income_ratio',
    'foir_percent', 'bank_statement', 'account_aggregator_consent',
    'nach_mandate_id', 'ecs_mandate_id', 'ach_return_count', 'ckyc_number',
    'video_kyc_status', 're_kyc_status', 'risk_profile', 'fatca_status',
    'pep_status', 'sanctions_screen', 'aml_alert_id', 'vakalatnama_id',
    'legal_notice_id', 'arbitration_case', 'mediation_case',
    'lok_adalat_case', 'consent_decree', 'ex_parte_order',
    'interim_relief', 'regular_bail', 'default_bail', 'parole_order',
    'furlough_order', 'probation_order', 'juvenile_case', 'pocso_case',
    'ndps_case', 'joining_letter', 'probation_confirmation',
    'increment_letter', 'show_cause_notice', 'charge_memo',
    'suspension_order', 'termination_letter', 'retrenchment_notice',
    'vrs_amount', 'lta_amount', 'form16a_amount', 'form16b_amount',
    'tds_certificate', 'migration_certificate', 'provisional_certificate',
    'transcript_id', 'conduct_certificate', 'gap_certificate',
    'medium_certificate', 'study_certificate', 'ex_serviceman_id',
    'sports_quota_id', 'maps_timeline', 'youtube_history',
    'spotify_history', 'netflix_history', 'delivery_history',
    'wifi_history', 'bluetooth_history', 'bookmark_history', 'dns_history',
    'vpn_history', 'yubikey_serial', 'push_approval_id',
    'number_matching_code', 'biometric_unlock', 'face_unlock_id',
    'pattern_lock', 'gesture_password', 'picture_password', 'duress_code',
    'panic_code', 'wipe_code', 'decoy_password', 'hidden_volume_password',
    'idfa_value', 'idfv_value', 'gaid_value', 'build_fingerprint',
    'bootloader_status', 'verified_boot_status', 'play_integrity_verdict',
    'elastography', 'fibroscan', 'spirometry', 'polysomnography',
    'audiometry', 'urodynamics', 'liquid_biopsy', 'charlson', 'frailty',
    'cystatin', 'homocysteine', 'lipoprotein', 'ration_card',
    'driving_licence', 'vehicle_rc', 'fastag', 'itr_ack', 'form26as',
    'jan_dhan', 'mudra_loan', 'girdawari', 'khewat', 'experian', 'equifax',
    'ckyc', 'video_kyc', 'fatca', 'affidavit', 'arbitration', 'lok_adalat',
    'parole', 'appraisal', 'marksheet', 'transcript', 'bonafide',
    'security_key', 'hardware_token', 'yubikey', 'entry_code', 'gate_code',
    'door_code', 'alarm_code', 'safe_code', 'locker_code', 'vault_code',
    'verification_number', 'access_number', 'entry_number',
    'unlock_number', 'login_number', 'secret_number', 'private_number',
    'personal_number', 'magic_number', 'lucky_number', 'code_number',
    'pin_number', 'otp_number', 'pass_number', 'key_number',
    'password_hint', 'security_answer', 'mother_maiden_name', 'birth_city',
    'favourite_colour', 'favorite_color',
]

I18N = [
    'संकेत उत्तर', 'गुप्त उत्तर', 'प्रवेश संख्या', 'गुप्त संख्या',
    'खुफिया नंबर', 'গোপন উত্তর', 'প্রবেশ সংখ্যা', 'রகசிய பதில்',
    'நுழைவு எண்', 'రహస్య సమాధానం', 'ప్రవేశ సంఖ్య', 'ರಹಸ್ಯ ಉತ್ತರ',
    'ಪ್ರವೇಶ ಸಂಖ್ಯೆ', 'രഹസ്യ ഉത്തരം', 'പ്രവേശന നമ്പർ', 'ગુપ્ત જવાબ',
    'પ્રવેશ નંબર', 'ਗੁਪਤ ਜਵਾਬ', 'ਪ੍ਰਵੇਸ਼ ਨੰਬਰ', 'ଗୁପ୍ତ ଉତ୍ତର',
    'ପ୍ରବେଶ ସଂଖ୍ୟା', 'গোপন উত্তৰ', 'خفیہ جواب', 'داخلہ نمبر',
    'गुप्त उत्तर क्रमांक', 'प्रवेश क्रमांक', 'gupt uttar', 'rahasya uttar',
    'pravesh sankhya', 'khufiya number', 'gopon uttor', 'ragasiya badhil',
    'rahasya samadhanam', 'gupt jawaab', 'respuesta secreta',
    'número de acceso', 'réponse secrète', "numéro d'accès",
    'geheime Antwort', 'Zugangsnummer', 'risposta segreta',
    'numero di accesso', 'resposta secreta', 'número de acesso',
    'geheim antwoord', 'toegangsnummer', 'hemligt svar', 'åtkomstnummer',
    'hemmeligt svar', 'adgangsnummer', 'salainen vastaus', 'pääsynumero',
    'tajna odpowiedź', 'numer dostępu', 'tajná odpověď',
    'přístupové číslo', 'titkos válasz', 'hozzáférési szám',
    'răspuns secret', 'număr de acces', 'μυστική απάντηση',
    'αριθμός πρόσβασης', 'gizli cevap', 'erişim numarası',
    'секретный ответ', 'номер доступа', 'секретна відповідь',
    'номер доступу', 'таен отговор', 'номер за достъп', 'тајни одговор',
    'број приступа', 'tajni odgovor', 'broj pristupa', 'skrivni odgovor',
    'številka za dostop', 'slaptas atsakymas', 'prieigos numeris',
    'slepenā atbilde', 'pieejas numurs', 'salajane vastus',
    'juurdepääsu number', 'câu trả lời bí mật', 'số truy cập',
    'jawaban rahasia', 'nomor akses', 'lihim na sagot', 'numero ng access',
    'คำตอบลับ', 'หมายเลขเข้าใช้งาน', '秘密の答え', 'アクセス番号', '비밀 답변', '접근 번호',
    '秘密答案', '访问号码', '機密答案', '存取號碼', 'jibu la siri', 'nambari ya ufikiaji',
    'impendulo eyimfihlo', 'inombolo yokufinyelela', 'azịza nzuzo',
    'nọmba nnweta', 'amsar sirri', 'idahun aṣiri', 'nọmba iwọle',
]

PATHS = [
    'elastography', 'elastography-report', 'fibroscan', 'fibroscan-report',
    'spirometry', 'spirometry-report', 'polysomnography',
    'polysomnography-report', 'audiometry', 'audiometry-report',
    'urodynamics', 'urodynamics-report', 'liquid-biopsy',
    'liquid-biopsy-report', 'germline-panel', 'germline-panel-report',
    'charlson', 'charlson-report', 'frailty-report', 'cystatin',
    'cystatin-report', 'homocysteine-report', 'lipoprotein',
    'lipoprotein-report', 'sperm-count', 'sperm-count-report',
    'ration-card-report', 'driving-licence', 'driving-licence-report',
    'vehicle-rc', 'vehicle-rc-report', 'fastag-report', 'eway-bill-report',
    'itr-ack', 'itr-ack-report', 'form26as', 'form26as-report',
    'jan-dhan-report', 'mudra-loan', 'mudra-loan-report', 'girdawari',
    'girdawari-report', 'khewat', 'khewat-report', 'dakhil-kharij',
    'dakhil-kharij-report', 'circle-rate-report', 'experian',
    'experian-report', 'equifax', 'equifax-report', 'nach-mandate',
    'nach-mandate-report', 'ckyc', 'ckyc-report', 'video-kyc',
    'video-kyc-report', 'fatca', 'fatca-report', 'pep-status',
    'pep-status-report', 'affidavit-report', 'power-of-attorney-report',
    'arbitration-report', 'lok-adalat', 'lok-adalat-report', 'parole',
    'parole-report', 'joining-letter', 'joining-letter-report',
    'appraisal-report', 'pip-status', 'pip-status-report',
    'warning-letter', 'warning-letter-report', 'marksheet-report',
    'transcript-report', 'bonafide', 'bonafide-report',
    'location-history-report', 'login-history', 'login-history-report',
    'session-history', 'session-history-report', 'security-key-report',
    'hardware-token-report', 'yubikey-report', 'duress-code',
    'duress-code-report', 'decoy-password', 'decoy-password-report',
    'mac-address-report', 'android-id', 'android-id-report',
    'advertising-id-report', 'device-serial', 'device-serial-report',
]

QNAMES = [
    'elastography', 'fibroscan', 'spirometry', 'polysomnography',
    'audiometry', 'urodynamics', 'liquid_biopsy', 'germline_panel',
    'charlson', 'frailty', 'cystatin', 'homocysteine', 'lipoprotein',
    'sperm_count', 'ration_card', 'driving_licence', 'vehicle_rc',
    'fastag', 'eway_bill', 'itr_ack', 'form26as', 'jan_dhan', 'mudra_loan',
    'girdawari', 'khewat', 'dakhil_kharij', 'circle_rate', 'experian',
    'equifax', 'nach_mandate', 'ckyc', 'video_kyc', 'fatca', 'pep_status',
    'affidavit', 'power_of_attorney', 'arbitration', 'lok_adalat',
    'parole', 'joining_letter', 'appraisal', 'pip_status',
    'warning_letter', 'marksheet', 'transcript', 'bonafide',
    'location_history', 'login_history', 'session_history', 'security_key',
    'hardware_token', 'yubikey', 'duress_code', 'decoy_password',
    'mac_address', 'android_id', 'advertising_id', 'device_serial',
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
    "plot_number", "school_name",
    "college_name", "employer_name",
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


class Audit37PlatformTask707Tests(unittest.TestCase):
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
            "\u0250", "\u02af", "\u02b0", "\u02ff",
            "\u0483", "\u048c", "\u048f",
            "\u0591", "\u05c7", "\u0610", "\u064b",
            "\u065f", "\u0670", "\u06d6", "\u0711",
            "\u0730", "\u074a", "\u07a6", "\u07eb",
            "\u0816", "\u0859", "\u08e3", "\u0900",
            "\u093a", "\u0941", "\u09c1", "\u0a51",
            "\u0ac1", "\u0b01", "\u0bc0", "\u0c3e",
            "\u0c81", "\u0d01", "\u0dca", "\u0e31",
            "\u0eb1", "\u0f71", "\u1039", "\u17c6",
            "\u1ab0", "\u1dc0", "\ufe00", "\ufe20",
            "\ufff0", "\u200b", "\u202a", "\u2060",
            "\u2066", "\ufeff", "\u00ad", "\u034f",
            "\u061c", "\u180e",
            "\U0001bca0", "\U0001d173",
            "\U000e0020", "\U000e007f",
        ]
        for sep in seps:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings(self):
        texts = [
            "code to unlock " + S,
            "enter code " + S, "type code " + S,
            "key in code " + S, "dial code " + S,
            "press code " + S, "enter the pin " + S,
            "your pin is " + S,
            "pin for entry " + S,
            "otp for payment " + S,
            "code sent to you " + S,
            "share code " + S,
            "do not share code " + S,
            "entry code " + S, "gate code " + S,
            "door code " + S, "alarm code " + S,
            "safe code " + S, "locker code " + S,
            "vault code " + S,
            "verification number " + S,
            "access number " + S,
            "password hint " + S,
            "security answer " + S,
            "mother maiden name " + S,
            "first pet name " + S,
            "birth city " + S,
            "favourite colour " + S,
            "unlock number " + S, "login number " + S,
            "secret number " + S, "magic number " + S,
            "lucky number " + S, "code number " + S,
            "pin number " + S, "otp number " + S,
            "hint is " + S, "answer is " + S,
            "the number is " + S,
            S + " is the number",
            "enter " + S + " to unlock",
            "use " + S + " to login",
            S + " unlocks it",
            "open with " + S, "access with " + S,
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
            "bw get item " + S,
            "op read " + S, "op item get " + S,
            "doppler secrets get " + S,
            "infisical secrets get " + S,
            "chamber read " + S, "kpcli show " + S,
            "nomad var get " + S,
            "tsh login " + S, "heroku login " + S,
            "ibmcloud login " + S,
            "argocd login " + S, "tea login " + S,
            "src login " + S, "coder login " + S,
            "daytona login " + S,
            "huggingface-cli login " + S,
            "wandb login " + S, "comet login " + S,
            "neptune login " + S, "dagshub login " + S,
            "roboflow login " + S, "cohere login " + S,
            "mistral login " + S, "together login " + S,
            "fireworks login " + S,
            "perplexity login " + S,
            "elevenlabs login " + S,
            "deepgram login " + S,
            "assemblyai login " + S, "fal login " + S,
            "runway login " + S, "luma login " + S,
            "pika login " + S, "algolia login " + S,
            "typesense login " + S, "qdrant login " + S,
            "weaviate login " + S, "milvus login " + S,
            "chroma login " + S, "vespa login " + S,
            "harness login " + S,
            "spinnaker login " + S, "argo login " + S,
            "waypoint login " + S, "consul login " + S,
            "nomad login " + S, "crictl login " + S,
            "supabase login " + S,
            "firebase login " + S, "expo login " + S,
            "eas login " + S, "render login " + S,
            "cloudflared tunnel login " + S,
            "zerotier-cli join " + S,
            "netbird up --setup-key " + S,
            "oci session authenticate " + S,
            "aliyun configure " + S,
            "tccli configure " + S,
            "openstack token issue " + S,
            "glab auth login " + S,
            "gh auth login " + S,
            "modal token set " + S,
            "runpodctl config " + S,
            "kaggle config set " + S,
            "dvc remote modify x " + S,
            "mlflow server --app-name " + S,
            "clearml-init " + S,
            "ultralytics settings " + S,
            "snyk auth " + S,
            "codecov upload -t " + S,
            "circleci setup " + S,
            "packer build -var " + S,
            "vagrant cloud auth login " + S,
            "aws sso login " + S, "az login " + S,
            "doctl auth init " + S,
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
            j("AIza", "Sy", S), j("ya29", ".", S),
            j("https://hooks.", "slack.com/services/T", S),
            j("https://discord.com/api/webhooks/",
              "123456789/", S),
            j("AK", "IA", S), j("AS", "IA", S),
            j("gh", "p_", S), j("gh", "o_", S),
            j("gh", "s_", S), j("gh", "r_", S),
            j("gl", "rt-", S), j("gl", "soat-", S),
            j("npm", "_", S), j("pypi", "-", S),
            j("oy", "2", S), j("bk", "ua_", S),
            j("pat", ".", S), j("xkeys", "ib-", S),
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Invented brand-underscore shapes, bare discord
        # token.token.token and publishable keys stay
        # unflagged (no distinct real prefix).
        for token in (j("cohere", "_", S),
                      j("mistral", "_", S),
                      S + "." + S[:6] + "." + S,
                      j("pk_", "live_", S),
                      j("sb_", "publishable_", S)):
            self.assertEqual(
                surfaces(token),
                (False, False, False, False), token[:12])

    def test_i18n_names_and_tails(self):
        for name in I18N:
            for tail in ("=", " ", ":", "|", "-", "/"):
                with self.subTest(name=name, tail=tail):
                    self.assertEqual(
                        surfaces(f"{name}{tail}{S}"),
                        (True, True, True, True),
                        f"{name}{tail}")
        # Capitalised labels judge on every tail (the
        # gate compares against lowered text).
        for name in ("geheime Antwort", "Zugangsnummer"):
            for tail in ("=", "-", "/"):
                self.assertEqual(
                    surfaces(f"{name}{tail}{S}"),
                    (True, True, True, True),
                    f"{name}{tail}")
        held = [PW, "passphrase", "passkey",
                "mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi"]
        tails = [
            "\u0250", "\u048c", "\u0591", "\u064b",
            "\u0730", "\u0900", "\u0e31", "\u0f71",
            "\u1ab0", "\ufe20", "\u2060",
            "\U0001bca0", "\U000e0020",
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
            "token_count=42",
            "router_id=DEMO-R001",
            "electricity_bill=DEMO-B001",
            "customer_code=DEMO-C001",
            "school_name=Demo School",
            "survey_number=123",
            "enter code review notes for the team",
            "share code with team members please",
            "the answer is correct for this question",
            "open with care, fragile items inside",
            "access with permission from the manager",
            "hint is available in the help section",
            "location history feature is turned off",
            "login history page shows recent activity",
            "marksheet copies are available at office",
            "appraisal meeting scheduled for Monday",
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
        self.assertFalse(
            _is_credential_payload_key("boarding_pass"))

    def test_mirror_parity(self):
        mods = [audit_mod, scanner_mod, board_mod, jobs_mod]
        for attr in ("_AUDIT28_NAMES", "_AUDIT28_I18N",
                     "_AUDIT28_SEP", "_AUDIT28_VALUE",
                     "_AUDIT28_PROVIDER_TRIGGERS",
                     "_AUDIT28_STRUCTURED_TRIGGERS",
                     "_AUDIT28_I18N_LATIN",
                     "_AUDIT28_I18N_ALL_LOWER"):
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
            "form26as_amount fibroscan_score "
            "germline_panel charlson_index "
            "ration_card_number driving_licence_number "
            "vehicle_rc_number fastag_id "
            "jan_dhan_account girdawari_record "
            "experian_score nach_mandate_id ckyc_number "
            "affidavit_number arbitration_case parole_order "
            "marksheet_number transcript_id location_history "
            "login_history session_history security_key_id "
            "hardware_token_id yubikey_serial duress_code "
            "decoy_password mac_address android_id "
            "advertising_id device_serial_number").split()
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                result = {key: S for key in keys}
                result.update({
                    "note": PW + "\u1ab0" + S,
                    "note2": "entry code " + S,
                    "note3": "security answer " + S,
                    "url": "https://example.invalid/"
                           "fibroscan/" + S,
                    "provider": "AIza" + "Sy" + S,
                    "provider2": "AK" + "IA" + S,
                    "cmd": "bw get item " + S,
                    "ok": "hello",
                })
                return result

            queue.register("demo", handler)
            payloads = [{key: S} for key in keys]
            payloads += [
                {"note": PW + "\u1ab0" + S},
                {"note": "entry code " + S},
                {"note": "security answer " + S},
                {"note": "https://example.invalid/"
                          "fibroscan/" + S},
                {"note": "AIza" + "Sy" + S},
                {"note": "AK" + "IA" + S},
                {"note": "bw get item " + S},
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
                    "sched-fibroscan", "demo", 3600,
                    {"fibroscan_score": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-sep", "demo", 3600,
                    {"note": PW + "\u1ab0" + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
