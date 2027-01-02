"""Audit38 platform Medium M1 (Task 719, Wave 129).

Next-next leak shapes across audit redaction, scanner,
board and jobs: amnioscopy/cholangioscopy/electro-next,
qSOFA/NEWS2/Rankin-class scores, suPAR/copeptin-class
labs, APAAR/eShram/PM-KISAN/MGNREGA/DigiLocker,
browsing/incognito/autofill/EXIF/healthkit,
magic-link/trusted-device/captcha-answer,
security-answer favourites, nominee/biometric-template
names; Coptic/Grantha/Newa/Zanabazar-class combining
and currency/Latin-1 symbol separators;
tap-to-reveal/captcha-answer phrasings;
amnioscopy/qSOFA-class URL paths, query, headers and
CLI forms; next command forms (helm/oras/pulumi/oc/
auth0/stripe-login class); distinct provider prefixes
with a short tail (SendGrid, Resend, PubNub, Grafana,
HubSpot, Slack-config, GitLab-CI, WakaTime,
WooCommerce, GitHub user); next i18n secret-answer/
access labels. Live jobs stored 59/92 next payloads
verbatim; enqueue/schedule now refuse and results are
screened.

Leak counts (Audit38 probes, re-measured on canonical
v124 before the fix, then after): controls-audit37
58 names + 20 shapes 0 -> 0; names 229: 188 imperfect
/ 51 all-leak -> 0/0 (per surface before auditDict/
auditStr/scanner/board/jobsKey/jobsScrub 165/165/57/
187/184/185; after all zero); separators 577:
214/214 -> 0/0; phrasings 58: 35/35 -> 0/0; URL paths
249: 239/36 -> 0/0; query 166: 154/122 -> 0/0;
headers 166: 154/148 -> 0/0; CLI 249: 233/206 ->
0/0; commands 85: 64/64 -> 0/0; providers 52:
15 imperfect / 14 all-leak -> 3/3 deliberate
remainder; i18n 516: 468/466 -> 0/0; held-name flag
tails 3519: 0 -> 0. Live jobs 60/92 accepted, 59
stored verbatim -> 91/92 refused at enqueue,
innocent accepted, result screened, scheduler
refused, innocent schedule accepted.

Deliberate exclusions: bare sk<token> (generic
prefix, Audit31), reCAPTCHA 6L and Turnstile
0x4AAAA shapes (public site-key shapes), plus prior
survey_number, bare discord token.token.token,
router/modem/set_top_box/dth, emp_id/badge_number,
library_fine/meter_reading, utility bills,
sb_publishable_, publishable pk keys, metadata
tails, boarding_pass visible, and generic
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
    'amnioscopy_report', 'cholangioscopy_report',
    'confocal_microscopy_report', 'optical_coherence_tomography',
    'electroretinogram_report', 'brainstem_auditory_response',
    'electromyography_report', 'electroencephalogram_report',
    'magnetoencephalography_report', 'transcranial_doppler_report',
    'carotid_duplex_report', 'ankle_brachial_index', 'toe_brachial_index',
    'pulse_wave_velocity', 'flow_mediated_dilation',
    'coronary_calcium_score', 'fractional_flow_reserve',
    'intravascular_ultrasound_report', 'lymphangiography_report',
    'hysterosalpingography_report', 'impedance_phmetry_report',
    'urea_breath_test', 'hydrogen_breath_test', 'lactose_intolerance_test',
    'sweat_chloride_level', 'newborn_screen_result',
    'tandem_mass_spectrometry', 'fish_panel_result', 'whole_exome_report',
    'rna_sequencing_report', 'methylation_profile', 'resistome_report',
    'virome_report', 'antenatal_record', 'postnatal_record',
    'menopause_status', 'andropause_status', 'puberty_stage',
    'growth_chart_record', 'developmental_screen_result',
    'adhd_screen_result', 'depression_screen_result',
    'anxiety_screen_result', 'alcohol_use_history',
    'gambling_disorder_status', 'qsofa_score', 'news2_score', 'mews_score',
    'pews_score', 'apache_score', 'saps_score', 'nihss_score',
    'rankin_score', 'barthel_index', 'moca_score', 'phq9_score',
    'gad7_score', 'supar_level', 'gdf15_level', 'copeptin_level',
    'presepsin_level', 'mr_proadm_level', 'strem1_level',
    'factory_licence_number', 'annuity_policy_number',
    'mediclaim_policy_number', 'fertilizer_subsidy_id',
    'irrigation_connection_id', 'borewell_registration_id',
    'electricity_connection_id', 'lpg_connection_id', 'awas_yojana_id',
    'samriddhi_account_id', 'posh_case_id', 'child_visitation_order',
    'inheritance_record', 'apaar_id', 'eshram_number', 'pm_kisan_id',
    'vishwakarma_id', 'lakhpati_id', 'mgnrega_job_card', 'nfsa_ration_id',
    'onorc_transaction_id', 'cpgrams_grievance_id',
    'digilocker_document_id', 'umang_service_id', 'abc_credit_id',
    'college_admission_id', 'entrance_exam_roll', 'ncc_certificate_id',
    'nss_certificate_id', 'muster_roll_id', 'duty_roster_id',
    'bank_account_statement', 'passbook_entry', 'bhim_upi_id',
    'kisan_loan_id', 'standup_india_id', 'esim_profile_id',
    'battery_health_status', 'browsing_history', 'incognito_history',
    'autofill_history', 'saved_payment_method', 'exif_gps_location',
    'healthkit_record', 'fitness_record', 'sleep_record',
    'heart_rate_record', 'step_count_record', 'workout_record',
    'menstrual_record', 'cycle_tracking_record', 'widevine_device_id',
    'drm_device_id', 'netflix_esn_id', 'tpm_endorsement_key',
    'secure_enclave_id', 'key_attestation_record', 'safetynet_verdict',
    'attestation_statement', 'magic_link_token', 'email_login_link',
    'sms_login_code', 'voice_login_code', 'whatsapp_login_code',
    'trusted_device_id', 'remembered_device_id', 'recovery_email_id',
    'recovery_phone_id', 'captcha_answer', 'challenge_answer',
    'recovery_answer', 'hint_answer', 'secret_question_answer',
    'childhood_nickname', 'first_school_name', 'first_teacher_name',
    'favourite_book_title', 'favourite_movie_title',
    'favourite_song_title', 'favourite_food_name', 'favourite_pet_name',
    'favourite_teacher_name', 'childhood_street_name',
    'birth_hospital_name', 'grandmother_name', 'grandfather_name',
    'school_friend_name', 'college_friend_name', 'best_friend_name',
    'nickname_value', 'pet_name_value', 'street_grew_up', 'city_born_name',
    'town_born_name', 'village_born_name', 'district_born_name',
    'state_born_name', 'country_born_name', 'hospital_born_name',
    'mother_birth_name', 'father_birth_name', 'sibling_name_value',
    'spouse_birth_name', 'wedding_city_name', 'wedding_date_value',
    'anniversary_date_value', 'engagement_date_value', 'first_job_company',
    'first_salary_amount', 'first_boss_name', 'first_colleague_name',
    'dream_job_title', 'childhood_dream_value', 'favourite_subject_name',
    'favourite_sport_name', 'favourite_team_name', 'favourite_player_name',
    'favourite_actor_name', 'favourite_singer_name',
    'favourite_author_name', 'favourite_poet_name', 'favourite_game_name',
    'favourite_cartoon_name', 'favourite_toy_name',
    'favourite_holiday_place', 'honeymoon_destination_value',
    'travel_dream_place', 'bucket_list_item', 'life_goal_value',
    'personal_motto_value', 'lucky_charm_value', 'superstition_value',
    'phobia_value', 'allergy_record', 'blood_donation_record',
    'organ_donation_pledge', 'eye_donation_pledge', 'body_donation_pledge',
    'living_will_record', 'advance_directive_record',
    'do_not_resuscitate_order', 'power_of_attorney_health',
    'healthcare_proxy_id', 'nominee_name_value', 'nominee_relation_value',
    'nominee_share_percent', 'joint_holder_name',
    'authorized_signatory_name', 'specimen_signature_record',
    'thumb_impression_record', 'left_thumb_impression',
    'right_thumb_impression', 'fingerprint_card_id', 'palm_print_card_id',
    'iris_scan_card_id', 'retina_scan_card_id', 'voice_print_card_id',
    'face_recognition_template', 'gait_recognition_template',
    'vein_recognition_template', 'ear_shape_template',
    'lip_movement_template', 'keystroke_dynamics_template',
    'mouse_movement_template', 'touch_dynamics_template',
    'signature_dynamics_template',
]

I18N = [
    'गोप्य उत्तर', 'पहुँच नम्बर', 'රහස් පිළිතුර', 'ප්\u200dරවේශ අංකය',
    'ចម្លើយសម្ងាត់', 'លេខចូល', 'ຄຳຕອບລັບ', 'ໝາຍເລກເຂົ້າ', 'လျှို့ဝှက်အဖြေ',
    'ဝင်ရောက်နံပါတ်', 'ሚስጥራዊ መልስ', 'የመዳረሻ ቁጥር', 'jawaab sir ah',
    'lambarka gelitaanka', 'mhinduro yakavanzika', 'nhamba yekupinda',
    'valiny miafina', 'laharana fidirana', 'whakautu huna', 'tau uru',
    'ateb cyfrinachol', 'rhif mynediad', 'freagra rúnda',
    'uimhir rochtana', 'erantzun sekretua', 'sarbide zenbakia',
    'resposta secreta catalana', "número d'accés català",
    'tweġiba sigrieta', "numru ta' aċċess", 'leynilegt svar',
    'aðgangsnúmer', 'hemmelig svar', 'tilgangsnummer', 'përgjigje sekrete',
    'numri i hyrjes', 'таен одговор македонски',
    'број за пристап македонски', 'գաղտնի պատասխան', 'մուտքի համար',
    'საიდუმლო პასუხი', 'წვდომის ნომერი', 'gizli cavab', 'giriş nömrəsi',
    'құпия жауап', 'кіру нөмірі', 'maxfiy javob', 'kirish raqami',
    'жашыруун жооп', 'кирүү номери', 'ҷавоби махфӣ', 'рақами дастрасӣ',
    'нууц хариулт', 'нэвтрэх дугаар', 'پټ ځواب', 'د ننوتلو شمېره',
    'bersiva veşartî', 'hejmara gihîştinê', 'ڳجهو جواب', 'رسائي نمبر',
    'goponiya uttor', 'rahasyamaya samadhana', 'gupt jawaab bhojpuri',
    'pravesh number bhojpuri', 'gupt jawaab rajasthani',
    'pravesh number rajasthani', 'gupt jawaab garhwali',
    'pravesh number garhwali', 'awgrym cyfrinair', 'leid focal faire',
    'pasahitzaren iradokizuna', 'pista de contrasenya',
    'ħjiel tal-password', 'vísbending lykilorðs', 'passordhint',
    'këshillë fjalëkalimi', 'գաղտնաբառի հուշում', 'პაროლის მინიშნება',
    'parol ipucu azeri', 'құпия сөз кеңесі', "maxfiy so'z maslahati",
    'сырсөз кеңеши', 'ишораи рамз', 'нууц үгийн зөвлөгөө', 'د پټنوم نښه',
    'şîfreya veşartî',
]

PATHS = [
    'amnioscopy', 'amnioscopy-report', 'cholangioscopy',
    'cholangioscopy-report', 'confocal-microscopy',
    'confocal-microscopy-report', 'electroretinogram',
    'electroretinogram-report', 'electromyography',
    'electromyography-report', 'electroencephalogram',
    'electroencephalogram-report', 'magnetoencephalography',
    'magnetoencephalography-report', 'transcranial-doppler',
    'transcranial-doppler-report', 'carotid-duplex',
    'carotid-duplex-report', 'ankle-brachial', 'ankle-brachial-report',
    'pulse-wave', 'pulse-wave-report', 'coronary-calcium',
    'coronary-calcium-report', 'fractional-flow', 'fractional-flow-report',
    'lymphangiography', 'lymphangiography-report', 'hysterosalpingography',
    'hysterosalpingography-report', 'impedance-phmetry',
    'impedance-phmetry-report', 'urea-breath', 'urea-breath-report',
    'sweat-chloride', 'sweat-chloride-report', 'newborn-screen',
    'newborn-screen-report', 'whole-exome', 'whole-exome-report',
    'rna-sequencing', 'rna-sequencing-report', 'methylation',
    'methylation-report', 'resistome', 'resistome-report', 'virome',
    'virome-report', 'antenatal', 'antenatal-report', 'postnatal',
    'postnatal-report', 'menopause', 'menopause-report', 'growth-chart',
    'growth-chart-report', 'developmental-screen',
    'developmental-screen-report', 'adhd-screen', 'adhd-screen-report',
    'depression-screen', 'depression-screen-report', 'anxiety-screen',
    'anxiety-screen-report', 'alcohol-use', 'alcohol-use-report',
    'gambling-disorder', 'gambling-disorder-report', 'qsofa',
    'qsofa-report', 'news2', 'news2-report', 'mews', 'mews-report', 'pews',
    'pews-report', 'apache', 'apache-report', 'saps', 'saps-report',
    'nihss', 'nihss-report', 'rankin', 'rankin-report', 'barthel',
    'barthel-report', 'moca', 'moca-report', 'phq9', 'phq9-report', 'gad7',
    'gad7-report', 'supar', 'supar-report', 'gdf15', 'gdf15-report',
    'copeptin', 'copeptin-report', 'presepsin', 'presepsin-report',
    'factory-licence', 'factory-licence-report', 'annuity',
    'annuity-report', 'mediclaim', 'mediclaim-report',
    'fertilizer-subsidy', 'fertilizer-subsidy-report', 'borewell',
    'borewell-report', 'apaar', 'apaar-report', 'eshram', 'eshram-report',
    'pm-kisan', 'pm-kisan-report', 'vishwakarma', 'vishwakarma-report',
    'lakhpati', 'lakhpati-report', 'mgnrega', 'mgnrega-report', 'nfsa',
    'nfsa-report', 'onorc', 'onorc-report', 'cpgrams', 'cpgrams-report',
    'digilocker', 'digilocker-report', 'umang', 'umang-report',
    'browsing-history', 'browsing-history-report', 'incognito',
    'incognito-report', 'autofill', 'autofill-report', 'exif-gps',
    'exif-gps-report', 'healthkit', 'healthkit-report', 'sleep-record',
    'sleep-record-report', 'heart-rate', 'heart-rate-report', 'widevine',
    'widevine-report', 'drm-device', 'drm-device-report', 'netflix-esn',
    'netflix-esn-report', 'magic-link', 'magic-link-report',
    'trusted-device', 'trusted-device-report', 'captcha-answer',
    'captcha-answer-report', 'childhood-nickname',
    'childhood-nickname-report', 'first-school', 'first-school-report',
    'favourite-book', 'favourite-book-report', 'grandmother',
    'grandmother-report',
]

QNAMES = [
    'amnioscopy', 'cholangioscopy', 'confocal_microscopy',
    'electroretinogram', 'electromyography', 'electroencephalogram',
    'magnetoencephalography', 'transcranial_doppler', 'carotid_duplex',
    'ankle_brachial', 'pulse_wave', 'coronary_calcium', 'fractional_flow',
    'lymphangiography', 'hysterosalpingography', 'impedance_phmetry',
    'urea_breath', 'sweat_chloride', 'newborn_screen', 'whole_exome',
    'rna_sequencing', 'methylation', 'resistome', 'virome', 'antenatal',
    'postnatal', 'menopause', 'growth_chart', 'developmental_screen',
    'adhd_screen', 'depression_screen', 'anxiety_screen', 'alcohol_use',
    'gambling_disorder', 'qsofa', 'news2', 'mews', 'pews', 'apache',
    'saps', 'nihss', 'rankin', 'barthel', 'moca', 'phq9', 'gad7', 'supar',
    'gdf15', 'copeptin', 'presepsin', 'factory_licence', 'annuity',
    'mediclaim', 'fertilizer_subsidy', 'borewell', 'apaar', 'eshram',
    'pm_kisan', 'vishwakarma', 'lakhpati', 'mgnrega', 'nfsa', 'onorc',
    'cpgrams', 'digilocker', 'umang', 'browsing_history', 'incognito',
    'autofill', 'exif_gps', 'healthkit', 'sleep_record', 'heart_rate',
    'widevine', 'drm_device', 'netflix_esn', 'magic_link',
    'trusted_device', 'captcha_answer', 'childhood_nickname',
    'first_school', 'favourite_book', 'grandmother',
]

PHRASES = [
    'tap to reveal \x00', 'copy this code \x00',
    'valid for ten minutes \x00', 'expires in ten minutes \x00',
    'never share this \x00', 'use code \x00 to verify',
    'your verification is \x00', 'enter the digits \x00',
    'six digit code \x00', 'four digit pin is \x00',
    'temporary password is \x00', 'one time password is \x00',
    'login with code \x00', 'confirm with code \x00',
    'authenticate with \x00', 'prove it is you \x00',
    'security check code \x00', 'captcha answer \x00',
    'challenge answer \x00', 'recovery answer \x00',
    'secret question answer \x00', 'childhood nickname \x00',
    'first school name \x00', 'first teacher name \x00',
    'favourite book \x00', 'favourite movie \x00', 'favourite song \x00',
    'favourite food \x00', 'favourite pet \x00', 'street you grew up \x00',
    'city you were born \x00', 'hospital you were born \x00',
    'grandmother name \x00', 'your temporary code \x00',
    'your login code \x00', 'your verification code \x00',
    'your confirmation code \x00', 'your authentication code \x00',
    'your security code \x00', 'your access code \x00',
    'your entry pin \x00', 'your gate pin \x00', 'your door pin \x00',
    'your alarm pin \x00', 'your safe pin \x00', 'your locker pin \x00',
    'your vault pin \x00', 'code for login \x00', 'code for entry \x00',
    'code for access \x00', 'pin for login \x00', 'pin for access \x00',
    'otp for login \x00', 'otp for access \x00', 'otp for entry \x00',
    'enter pin to continue \x00', 'type pin to continue \x00',
    'key pin to continue \x00',
]

COMMANDS = [
    'age-keygen', 'sops decrypt', 'helm registry login', 'oras login',
    'cosign sign', 'notation login', 'cargo login',
    'poetry config pypi-token.pypi', 'uv publish --token',
    'twine upload -p', 'flit publish', 'hatch publish', 'pdm publish',
    'conda upload --token', 'deno publish --token', 'jsr publish --token',
    'bun publish --token', 'pnpm publish', 'yarn npm login',
    'goreleaser release', 'ko login', 'pack build', 'scw init',
    'upctl account login', 'exo config', 'sf org login web', 'hs auth',
    'shopify auth login', 'stripe login', 'dbxcli account',
    'rclone config create', 'restic -r repo snapshots', 'borg list',
    'kopia repository connect', 'b2' ' authorize-account', 'mc alias set',
    's3cmd --configure', 'pulumi login', 'sls login', 'amplify configure',
    'oc login', 'rancher login', 'talosctl config merge',
    'eksctl create cluster', 'auth0' ' login', 'okta login', 'dcli sync',
    'keeper shell', 'passbolt login', 'appwrite login', 'sanity login',
    'contentful login', 'prisma login', 'turso auth login',
    'pscale auth login', 'neonctl auth', 'atlas auth login',
    'convex login', 'fastlane match', 'xcrun notarytool store-credentials',
    'eas credentials', 'flux bootstrap gitlab --token', 'skaffold run',
    'tilt up', 'garden login', 'devspace login', 'okteto login',
    'telepresence connect', 'mirrord exec', 'loft login',
    'vcluster connect', 'kind create cluster', 'k3d' ' cluster create',
    'minikube' ' start', 'microk8s' ' config', 'git credential fill',
    'ssh-add -l', 'gpg --import', 'minisign -S', 'signify -S',
    'keytool -importkeystore', 'jarsigner -keystore', 'codesign --sign',
    'rad auth', 'gh secret set',
]

SEPS = [
    '⃐', '⳯', '⵿', '꙯', '꙼', 'ꚞ', '꛰', '꣠', 'ꤦ', 'ꥇ', 'ꧥ', 'ꨩ', 'ꪰ', 'ꫬ',
    'ﬞ', '\ufff9', '𐇽', '𐋠', '𐍶', '𐨁', '𐨸', '𐫥', '𐴤', '𐺫', '𐽆', '𑀁', '𑀸',
    '𑁰', '𑂳', '𑂹', '𑄀', '𑄧', '𑅳', '𑆀', '𑆶', '𑇂', '𑈯', '𑈴', '𑋟', '𑋣', '𑌀',
    '𑌼', '𑍦', '𑍰', '𑐸', '𑑂', '𑑆', '𑑞', '𑒳', '𑓂', '𑖲', '𑗜', '𑘳', '𑘽', '𑚫',
    '𑚭', '𑚵', '𑜝', '𑜢', '𑠯', '𑠹', '𑤻', '𑥃', '𑧔', '𑧠', '𑨁', '𑨳', '𑩇', '𑩑',
    '𑪊', '𑪘', '𑰰', '𑰸', '𑰿', '𑲒', '𑲪', '𑴱', '𑴺', '𑴿', '𑵇', '𑶐', '𑶕', '𑻳',
    '𖫰', '𖬰', '𖾏', '𖿤', '𛲝', '𝅧', '𝉂', '𝨀', '𞀀', '󠄀', '€', '£', '¥', '₹',
    '₽', '¢', '¤', '©', 'ª', '¬', '®', '°', '±', '²', '³', 'µ', '¹', 'º',
    '¿',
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


class Audit38PlatformTask719Tests(unittest.TestCase):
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
        for sep in SEPS:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings(self):
        for template in PHRASES:
            text = template.replace("\x00", S)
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
        for cmd in COMMANDS:
            text = cmd + " " + S
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    surfaces(text),
                    (True, True, True, True), cmd)

    def test_providers(self):
        def j(*parts):
            return "".join(parts)

        distinct = [
            j("SG", ".", S), j("re", "_", S),
            j("pub", "-c-", S), j("sub", "-c-", S),
            j("gl", "sa_", S), j("pat", "-", S),
            j("xox", "e-", S), j("gl", "cbt-", S),
            j("waka", "_", S), j("ck", "_", S),
            j("cs", "_", S), j("gh", "u_", S),
            j("sk", "_live_", S), j("rk", "_live_", S),
            j("wh", "sec_", S), j("NRAK", "-", S),
            j("sntrys", "_", S), j("dapi", S),
            j("pplx", "-", S), j("BSA", S),
            j("tvly", "-", S), j("apify", "_api_", S),
            j("lin", "_api_", S), j("ntn", "_", S),
            j("secret", "_", S), j("shpat", "_", S),
            j("shpss", "_", S), j("github", "_pat_", S),
            j("glpat", "-", S), j("gl", "dt-", S),
            j("dckr", "_pat_", S), j("sk", "-ant-", S),
            j("sk", "-proj-", S), j("ABIA", S),
            j("ACCA", S), j("AGPA", S), j("AIDA", S),
            j("AIPA", S), j("ANPA", S), j("ANVA", S),
            j("APKA", S), j("AROA", S), j("ASCA", S),
            j("cfut", "_", S), j("pat", S, ".", S),
            j("pk", "_", S), j("HRKU", "-", S),
            j("sbp", "_", S), j("key", ":", S),
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Generic sk<token> and public site-key shapes
        # stay unflagged (deliberate remainder).
        for token in (j("sk", S), j("6L", S),
                      j("0x4", "AAAA", S),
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
        held = [PW, "passphrase", "passkey",
                "mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi"]
        for name in held:
            for tail in SEPS[:20]:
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
            "tap to reveal the answer in class today",
            "copy this code style guide for the team",
            "valid for ten minutes of discussion time",
            "never share this recipe with anyone else",
            "favourite book club meets on Monday",
            "grandmother name day is celebrated here",
            "the shop opens at 9 in the morning",
            "price is 100 rupees for this item",
            "GET /api/v1/auth/me endpoint",
            "POST /api/v1/backup/schedule endpoint",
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
            "amnioscopy_report electroretinogram_report "
            "urea_breath_test newborn_screen_result "
            "resistome_report puberty_stage mews_score "
            "rankin_score supar_level copeptin_level "
            "irrigation_connection_id awas_yojana_id "
            "posh_case_id apaar_id eshram_number "
            "browsing_history magic_link_token "
            "captcha_answer childhood_nickname "
            "favourite_book_title grandmother_name "
            "nominee_name_value thumb_impression_record "
            "face_recognition_template").split()
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                result = {key: S for key in keys}
                result.update({
                    "note": "tap to reveal " + S,
                    "note2": "captcha answer " + S,
                    "url": "https://example.invalid/"
                           "amnioscopy/" + S,
                    "provider": "SG" + "." + S,
                    "cmd": "stripe login " + S,
                    "ok": "hello",
                })
                return result

            queue.register("demo", handler)
            payloads = [{key: S} for key in keys]
            payloads += [
                {"note": "tap to reveal " + S},
                {"note": "captcha answer " + S},
                {"note": "https://example.invalid/"
                          "amnioscopy/" + S},
                {"note": "SG" + "." + S},
                {"note": "stripe login " + S},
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
                    "sched-amnioscopy", "demo", 3600,
                    {"amnioscopy_report": S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
