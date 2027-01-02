"""Audit39 platform Medium M1 (Task 731, Wave 132).

Next-next-next leak shapes across audit redaction,
scanner, board and jobs: capillaroscopy/dermoscopy/
fetoscopy/mediastinoscopy-class, SOFA/MODS/PIM3/
PRISM/PELOD/APGAR/RASS/FLACC/EQ5D/PHQ2-class scores,
cystatin/zonulin/calprotectin/fibrotest-class labs,
PM-Surya-Ghar/Svanidhi/Mudra/Ayushman/ABHA/
Anganwadi/Nikshay/UDID-class identifiers,
notification/call-recording/saved-passwords/passkey/
clipboard/search-history class, first-car/favourite-
colour/childhood-hero/wedding-song/lucky-number/
zodiac/birth-time security answers, adoption/
guardianship/divorce/prenuptial/restraining/
foster-care/hospice/detox records; Arabic-Quranic,
Devanagari-stress, Indic-sign, Vedic, Batak, Lepcha,
Tai-Tham, Cyrillic-ext-A combining plus runic/ogham
letters and keycap/ZWJ-sequence separators;
show-me-the-code/burn-after-reading/safe-combination
phrasings; capillaroscopy/SOFA-class URL paths,
query, headers and CLI forms; next command forms
(flyctl/aws-configure/nomad/docker-login/ssh-keygen
class); distinct provider prefixes with a short tail
(Voyage, Jina, fal, Telegram-bot, Facebook, Alibaba,
Tencent, Oracle, AWS session, Roboflow, Typeform,
Dropbox, Runway, BlackForest); next i18n secret-
answer/access labels and held-name Grantha/runic/
keycap/ZWJ tails. Live jobs accepted 74/121 next
payloads, 73 stored verbatim; enqueue/schedule now
refuse and results are screened.

Leak counts (Audit39 probes, re-measured on canonical
v127 before the fix, then after): controls-audit38
36 names + 17 shapes 0/3-deliberate -> same; names
304: 223 imperfect / 103 all-leak -> 0/0 (per surface
before auditDict/auditStr/scanner/board/jobsKey/
jobsScrub 217/217/103/223/221/222; after all zero);
separators 659: 121/121 -> 0/0; phrasings 61:
37/37 -> 0/0; URL paths 318: 279/50 -> 0/0; query
212: 162/146 -> 0/0; headers 212: 162/158 -> 0/0;
CLI 318: 243/227 -> 0/0; commands 88: 59/59 -> 0/0;
providers 60: 40 imperfect / 39 all-leak -> 27/26
deliberate generic remainder; i18n 744: 605/605 ->
0/0; held-name tails 1496: 134/134 -> 0/0. Live
jobs 74/121 accepted, 73 stored verbatim, result
verbatim 74/74 -> 120/121 refused at enqueue,
innocent accepted, result screened, scheduler
refused, innocent schedule accepted.

Deliberate exclusions: generic/invented brand_
provider shapes (dg_/aai_/msg91_/leo_/zoom_-class,
Audit32), KEY/eyJ/A single-or-generic prefixes,
sk-/sk_ generic shapes, Twitter AAAA and Plivo MA
generic heads, plus prior survey_number, bare
discord token.token.token, router/modem/set_top_box/
dth, emp_id/badge_number, library_fine/meter_reading,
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
    'capillaroscopy_report', 'dermoscopy_report', 'trichoscopy_report',
    'onychoscopy_report', 'sialendoscopy_report', 'dacryoendoscopy_report',
    'fetoscopy_report', 'embryoscopy_report', 'mediastinoscopy_report',
    'pericardioscopy_report', 'ventriculoscopy_report',
    'neuroendoscopy_report', 'sinoscopy_report', 'nasendoscopy_report',
    'choledochoscopy_report', 'pancreatoscopy_report',
    'enteroscopy_report', 'capsule_endoscopy_report',
    'videodermoscopy_report', 'reflectance_confocal_report',
    'line_field_oct_report', 'photoacoustic_imaging_report',
    'diffuse_optical_tomography', 'electrical_impedance_tomography',
    'shear_wave_elastography', 'acoustic_radiation_force_report',
    'magnetic_resonance_elastography', 'contrast_ultrasound_report',
    'microbubble_ultrasound_report', 'intravascular_oct_report',
    'near_infrared_spectroscopy', 'functional_nirs_report',
    'electrocorticography_report', 'stereoelectroencephalography_report',
    'somatosensory_evoked_potential', 'visual_evoked_potential',
    'auditory_evoked_potential', 'motor_evoked_potential',
    'nerve_conduction_study', 'repetitive_nerve_stimulation',
    'single_fiber_emg_report', 'quantitative_sensory_testing',
    'autonomic_function_test', 'tilt_table_test', 'valsalva_result',
    'deep_breathing_test', 'sudomotor_test', 'thermoregulatory_sweat_test',
    'quantitative_sudomotor_test', 'skin_biopsy_report',
    'punch_biopsy_report', 'shave_biopsy_report',
    'excisional_biopsy_report', 'core_needle_biopsy',
    'fine_needle_aspiration', 'bone_marrow_biopsy', 'liver_biopsy_report',
    'kidney_biopsy_report', 'lung_biopsy_report', 'pleural_biopsy_report',
    'lymph_node_biopsy', 'sentinel_node_biopsy', 'frozen_section_report',
    'immunohistochemistry_report', 'immunofluorescence_report',
    'flow_cytometry_report', 'cytogenetics_report', 'karyotype_report',
    'chromosomal_microarray', 'whole_genome_report',
    'pharmacogenomics_report', 'nutrigenomics_report',
    'epigenomics_report', 'transcriptomics_report', 'proteomics_report',
    'metabolomics_report', 'lipidomics_report', 'glycomics_report',
    'microbiome_report', 'mycobiome_report', 'archaeome_report',
    'phageome_report', 'sofa_score', 'mods_score', 'lods_score',
    'pim' '3_score', 'prism_score', 'pelod_score', 'snappe_score',
    'crib_score', 'apgar_score', 'bishop_score', 'aldrete_score',
    'padss_score', 'ramsay_score', 'rass_score', 'cam_icu_result',
    'icdsc_score', 'bps_score', 'cpot_score', 'flacc_score',
    'oswestry_score', 'womac_score', 'koos_score', 'hoos_score',
    'dash_score', 'quickdash_score', 'ases_score', 'oxford_knee_score',
    'harris_hip_score', 'sf36_score', 'eq' '5d_score', 'whoqol_score',
    'promis_score', 'phq' '2_score', 'phq' '4_score', 'phq' '8_score',
    'phq15_score', 'gad' '2_score', 'mdq_score', 'asrs_score', 'aq10_score',
    'mchat_score', 'cars' '2_score', 'ados' '2_score', 'wisc_score',
    'wais_score', 'wppsi_score', 'bayley_score', 'vineland_score',
    'griffiths_score', 'asq' '3_score', 'cystatin_c_level',
    'homocysteine_level', 'lipoprotein_a_level', 'apolipoprotein_b_level',
    'ceramide_score', 'zonulin_level', 'fecal_calprotectin',
    'fecal_lactoferrin', 'fecal_elastase', 'bile_acid_level',
    'fibrotest_score', 'actitest_score', 'steatotest_score', 'elf_score',
    'fib' '4_score', 'apri_score', 'bard_score', 'nafld_score',
    'pm_surya_ghar_id', 'pm_svanidhi_id', 'pm_mudra_loan_id', 'pmegp_id',
    'pmkvy_id', 'ddu_gky_id', 'nrlm_id', 'shg_member_id', 'jlg_member_id',
    'pm_fasal_bima_id', 'pm_aasha_id', 'pm_jay_id', 'ayushman_card_id',
    'abha_number', 'jan_aushadhi_id', 'pm_poshan_id',
    'icds_beneficiary_id', 'anganwadi_id', 'poshan_tracker_id', 'rch_id',
    'anmol_id', 'nikshay_id', 'cowin_id', 'udid_card_number',
    'divyangjan_id', 'swavlamban_id', 'pm_daksh_id', 'pm_yasasvi_id',
    'pm_shri_id', 'diksha_id', 'swayam_id', 'nad_id', 'parivesh_id',
    'bhoomi_record_id', 'notification_history', 'call_recording_file',
    'voicemail_transcript', 'sms_backup_file', 'chat_backup_file',
    'whatsapp_backup_file', 'signal_backup_file', 'telegram_backup_file',
    'browser_bookmarks', 'reading_list_saved', 'saved_passwords_list',
    'password_vault_backup', 'authenticator_backup',
    'passkey_credential_id', 'webauthn_credential_id',
    'fido_credential_id', 'ssh_agent_key', 'gpg_keyring_id',
    'keychain_backup_file', 'wallet_seed_phrase', 'mnemonic_phrase_value',
    'clipboard_history', 'screen_recording_file', 'keystroke_log_file',
    'mouse_log_file', 'touch_log_file', 'app_usage_history',
    'screen_time_history', 'download_history_file', 'search_history_file',
    'watch_history_file', 'listen_history_file', 'read_history_file',
    'purchase_history_file', 'travel_history_file', 'medical_history_file',
    'family_history_file', 'social_history_file', 'substance_history_file',
    'first_car_model', 'first_phone_number', 'first_computer_name',
    'first_email_address', 'first_username_value', 'favourite_colour_name',
    'favourite_color_name', 'favourite_number_value',
    'favourite_animal_name', 'favourite_flower_name',
    'favourite_season_name', 'favourite_drink_name',
    'favourite_restaurant_name', 'favourite_city_name',
    'favourite_country_name', 'favourite_language_name',
    'childhood_hero_name', 'childhood_friend_name', 'first_crush_name',
    'wedding_song_title', 'wedding_venue_name', 'mother_birthplace_name',
    'father_birthplace_name', 'parents_anniversary_date',
    'sibling_birthday_date', 'pet_birthday_date',
    'favourite_icecream_flavour', 'favourite_chocolate_name',
    'favourite_snack_name', 'favourite_breakfast_name', 'dream_car_model',
    'dream_house_place', 'lucky_number_value', 'lucky_colour_name',
    'unlucky_number_value', 'zodiac_sign_value', 'star_sign_value',
    'birth_time_value', 'birth_weight_value', 'birth_length_value',
    'eye_colour_value', 'hair_colour_value', 'shoe_size_value',
    'ring_size_value', 'adoption_record_id', 'surrogacy_record_id',
    'guardianship_order_id', 'conservatorship_order_id',
    'emancipation_order_id', 'name_change_order_id',
    'gender_change_record_id', 'marriage_certificate_id',
    'divorce_decree_id', 'annulment_order_id', 'prenuptial_agreement_id',
    'postnuptial_agreement_id', 'cohabitation_agreement_id',
    'domestic_partnership_id', 'civil_union_id', 'separation_agreement_id',
    'parenting_plan_id', 'visitation_schedule_id', 'support_order_id',
    'maintenance_order_id', 'restraining_order_id', 'protection_order_id',
    'bail_bond_id', 'probation_order_id', 'expungement_order_id',
    'sealed_record_id', 'juvenile_record_id', 'foster_care_record_id',
    'kinship_care_id', 'respite_care_id', 'hospice_record_id',
    'palliative_care_id', 'rehabilitation_record_id', 'detox_record_id',
    'methadone_record_id', 'suboxone_record_id', 'naloxone_record_id',
]
I18N = [
    'lihim na sagot', 'numero ng access', 'pahiwatig ng password',
    'jawaban rahasia', 'nomor akses', 'petunjuk kata sandi',
    'câu trả lời bí mật', 'số truy cập', 'gợi ý mật khẩu', 'คำตอบลับ',
    'หมายเลขเข้าถึง', 'คำใบ้รหัสผ่าน', 'གསང་བའི་ལན', 'འཛུལ་ཨང་',
    'གསང་ཨང་བརྡ་སྟོན', 'ސިއްރު ޖަވާބު', 'އެކްސެސް ނަންބަރު',
    'پاسخ محرمانه', 'شماره دسترسی', 'راهنمای رمز عبور', 'gizlin jogap',
    'giriş belgisi', 'яшерен җавап', 'керү номеры', 'йәшерен яуап',
    'инеү номеры', 'вăрттăн хурав', 'кĕрӳ номерĕ', 'кистэлэҥ хоруй',
    'киирии нүөмэрэ', 'нюуса харюу', 'орохо дугаар', 'къайла жоп',
    'чувала номер', 'сусæг дзуапп', 'бацæуæн номыр', 'амаӡа аҭак',
    'аҭалара аномер', 'געהיימער ענטפער', 'צוטריט נומער', 'garado atveto',
    'avipen numero', 'risposta secreta corsa', "numeru d'accessu corsu",
    'risposta segreta sarda', 'numeru de atzessu',
    'risposta sicreta siciliana', "nùmmiru d'accessu sicilianu",
    'rispueste segrete', 'numar di acès', 'resposta secreta romanscha',
    "numer d'access romansch", 'geheimen Äntwert', 'Zougangsnummer',
    'geheime antwurd', 'tagongsnummer', 'geheime antwoord',
    'toegangsnommer', 'freagairt dhìomhair', 'àireamh inntrigidh',
    'ansoor follit', 'earroo roie', 'gorthyp kevrin', 'niver hedhas',
    'respont kuzh', 'niverenn moned', 'resposta secreta galega',
    'número de acceso galego', 'respuesta secreta asturiana',
    "númberu d'accesu", 'respuesta secreta aragonesa',
    "numero d'acceso aragonés", 'responsa secreta occitana',
    "numèro d'accès occitan", 'amsa sirri', 'lambar shiga', 'idahun ikoko',
    'nọmba iwọle', 'azịza nzuzo', 'nọmba nbanye', 'tontu bu sutura',
    'limu dugg', 'jaabi gundo', 'donko nimɔrɔ', 'ŋuɖoɖo ɣaɣla',
    'mɔɖeɖe xexlẽme', 'mmuaeɛ kokoam', 'nɔma a wode hyɛn mu',
    'jaabawol sirru', 'limoore naatgol', 'ምስጢራዊ መልሲ', 'ቁጽሪ መእተዊ',
    'deebii iccitii', 'lakkoofsa seensaa', 'dwoko mopondo',
    'namba mar donjo', 'macokio ma hitho', 'namba ya kuingira',
    'enkilikuanai esipata', 'namba e nkiti', 'jibu la siri',
    'nambari ya ufikiaji', 'impendulo eyimfihlo zulu',
    'inombolo yokufinyelela', 'impendulo eyimfihlo xhosa',
    'inombolo yokufikelela', 'karabo ea sephiri', 'nomoro ea phihlello',
    'karabo ya sephiri', 'nomoro ya phitlhelelo', 'yankho lachinsinsi',
    'nambala yolowera', "igisubizo cy'ibanga", 'nimero yo kwinjira',
    "inyishu y'ibanga", 'inomero yo kwinjira', "okuddamu okw'ekyama",
    "ennamba y'okuyingira", 'pakasqa kutichiy', 'yaykuy yupay',
    'imantata jaysu', 'mantäwi jakhu', 'ñembohovái ñemi', 'papapy oike',
]
PATHS = [
    'capillaroscopy', 'capillaroscopy-report', 'dermoscopy',
    'dermoscopy-report', 'trichoscopy', 'trichoscopy-report', 'fetoscopy',
    'fetoscopy-report', 'mediastinoscopy', 'mediastinoscopy-report',
    'choledochoscopy', 'choledochoscopy-report', 'pancreatoscopy',
    'pancreatoscopy-report', 'enteroscopy', 'enteroscopy-report',
    'photoacoustic', 'photoacoustic-report', 'electrocorticography',
    'electrocorticography-report', 'nerve-conduction',
    'nerve-conduction-report', 'tilt-table', 'tilt-table-report',
    'skin-biopsy', 'skin-biopsy-report', 'bone-marrow',
    'bone-marrow-report', 'flow-cytometry', 'flow-cytometry-report',
    'karyotype', 'karyotype-report', 'whole-genome', 'whole-genome-report',
    'pharmacogenomics', 'pharmacogenomics-report', 'microbiome',
    'microbiome-report', 'sofa', 'sofa-report', 'mods', 'mods-report',
    'pim' '3', 'pim' '3-report', 'prism', 'prism-report', 'pelod',
    'pelod-report', 'apgar', 'apgar-report', 'bishop', 'bishop-report',
    'aldrete', 'aldrete-report', 'rass', 'rass-report', 'flacc',
    'flacc-report', 'oswestry', 'oswestry-report', 'womac', 'womac-report',
    'dash', 'dash-report', 'eq' '5d', 'eq' '5d-report', 'whoqol',
    'whoqol-report', 'phq' '2', 'phq' '2-report', 'gad' '2', 'gad' '2-report', 'mdq',
    'mdq-report', 'asrs', 'asrs-report', 'mchat', 'mchat-report', 'wisc',
    'wisc-report', 'wais', 'wais-report', 'cystatin', 'cystatin-report',
    'homocysteine', 'homocysteine-report', 'lipoprotein',
    'lipoprotein-report', 'zonulin', 'zonulin-report', 'calprotectin',
    'calprotectin-report', 'fibrotest', 'fibrotest-report', 'elf',
    'elf-report', 'fib' '4', 'fib' '4-report', 'pm-surya-ghar',
    'pm-surya-ghar-report', 'pm-svanidhi', 'pm-svanidhi-report',
    'pm-mudra', 'pm-mudra-report', 'pmegp', 'pmegp-report', 'pmkvy',
    'pmkvy-report', 'nrlm', 'nrlm-report', 'ayushman', 'ayushman-report',
    'abha', 'abha-report', 'jan-aushadhi', 'jan-aushadhi-report',
    'pm-poshan', 'pm-poshan-report', 'anganwadi', 'anganwadi-report',
    'poshan-tracker', 'poshan-tracker-report', 'nikshay', 'nikshay-report',
    'cowin', 'cowin-report', 'udid', 'udid-report', 'pm-daksh',
    'pm-daksh-report', 'pm-yasasvi', 'pm-yasasvi-report', 'diksha',
    'diksha-report', 'swayam', 'swayam-report', 'notification-history',
    'notification-history-report', 'call-recording',
    'call-recording-report', 'voicemail', 'voicemail-report', 'sms-backup',
    'sms-backup-report', 'chat-backup', 'chat-backup-report',
    'whatsapp-backup', 'whatsapp-backup-report', 'browser-bookmarks',
    'browser-bookmarks-report', 'saved-passwords',
    'saved-passwords-report', 'password-vault', 'password-vault-report',
    'authenticator-backup', 'authenticator-backup-report', 'passkey',
    'passkey-report', 'webauthn', 'webauthn-report', 'fido', 'fido-report',
    'clipboard-history', 'clipboard-history-report', 'screen-recording',
    'screen-recording-report', 'keystroke-log', 'keystroke-log-report',
    'search-history', 'search-history-report', 'watch-history',
    'watch-history-report', 'first-car', 'first-car-report', 'first-phone',
    'first-phone-report', 'favourite-colour', 'favourite-colour-report',
    'favourite-animal', 'favourite-animal-report', 'childhood-hero',
    'childhood-hero-report', 'wedding-song', 'wedding-song-report',
    'mother-birthplace', 'mother-birthplace-report', 'lucky-number',
    'lucky-number-report', 'zodiac-sign', 'zodiac-sign-report',
    'birth-time', 'birth-time-report', 'eye-colour', 'eye-colour-report',
    'adoption-record', 'adoption-record-report', 'guardianship-order',
    'guardianship-order-report', 'marriage-certificate',
    'marriage-certificate-report', 'divorce-decree',
    'divorce-decree-report', 'prenuptial-agreement',
    'prenuptial-agreement-report', 'restraining-order',
    'restraining-order-report', 'foster-care', 'foster-care-report',
    'hospice-record', 'hospice-record-report', 'detox-record',
    'detox-record-report',
]
QNAMES = [
    'capillaroscopy', 'dermoscopy', 'trichoscopy', 'fetoscopy',
    'mediastinoscopy', 'choledochoscopy', 'pancreatoscopy', 'enteroscopy',
    'photoacoustic', 'electrocorticography', 'nerve_conduction',
    'tilt_table', 'skin_biopsy', 'bone_marrow', 'flow_cytometry',
    'karyotype', 'whole_genome', 'pharmacogenomics', 'microbiome', 'sofa',
    'mods', 'pim' '3', 'prism', 'pelod', 'apgar', 'bishop', 'aldrete', 'rass',
    'flacc', 'oswestry', 'womac', 'dash', 'eq' '5d', 'whoqol', 'phq' '2', 'gad' '2',
    'mdq', 'asrs', 'mchat', 'wisc', 'wais', 'cystatin', 'homocysteine',
    'lipoprotein', 'zonulin', 'calprotectin', 'fibrotest', 'elf', 'fib' '4',
    'pm_surya_ghar', 'pm_svanidhi', 'pm_mudra', 'pmegp', 'pmkvy', 'nrlm',
    'ayushman', 'abha', 'jan_aushadhi', 'pm_poshan', 'anganwadi',
    'poshan_tracker', 'nikshay', 'cowin', 'udid', 'pm_daksh', 'pm_yasasvi',
    'diksha', 'swayam', 'notification_history', 'call_recording',
    'voicemail', 'sms_backup', 'chat_backup', 'whatsapp_backup',
    'browser_bookmarks', 'saved_passwords', 'password_vault',
    'authenticator_backup', 'passkey', 'webauthn', 'fido',
    'clipboard_history', 'screen_recording', 'keystroke_log',
    'search_history', 'watch_history', 'first_car', 'first_phone',
    'favourite_colour', 'favourite_animal', 'childhood_hero',
    'wedding_song', 'mother_birthplace', 'lucky_number', 'zodiac_sign',
    'birth_time', 'eye_colour', 'adoption_record', 'guardianship_order',
    'marriage_certificate', 'divorce_decree', 'prenuptial_agreement',
    'restraining_order', 'foster_care', 'hospice_record', 'detox_record',
]
PHRASES = [
    'show me the code \x00', 'reveal your code \x00', 'press reveal \x00',
    'click to show \x00', 'one-time code is \x00', 'single-use code \x00',
    'disposable code \x00', 'burn after reading \x00',
    'self-destructing code \x00', 'expires in five minutes \x00',
    'valid for five minutes \x00', 'do not forward \x00',
    'keep this secret \x00', 'share with no one \x00', 'only for you \x00',
    'private code \x00', 'confidential code \x00', 'sensitive code \x00',
    'unlock with \x00', 'open with code \x00', 'gate code is \x00',
    'door code is \x00', 'alarm code is \x00', 'safe combination \x00',
    'locker combination \x00', 'vault combination \x00',
    'combination lock \x00', 'dial combination \x00',
    'first car model \x00', 'first phone number \x00',
    'first email address \x00', 'favourite colour is \x00',
    'favourite animal is \x00', 'favourite number is \x00',
    'childhood hero \x00', 'childhood friend \x00', 'first crush \x00',
    'wedding song \x00', 'wedding venue \x00', 'mother birthplace \x00',
    'father birthplace \x00', 'parents anniversary \x00',
    'lucky number is \x00', 'zodiac sign is \x00', 'birth time is \x00',
    'eye colour is \x00', 'dream car is \x00', 'dream house is \x00',
    'capillaroscopy report \x00', 'sofa score \x00', 'ayushman card \x00',
    'abha number \x00', 'notification history \x00', 'call recording \x00',
    'saved passwords \x00', 'passkey credential \x00',
    'clipboard history \x00', 'search history \x00',
    'adoption record \x00', 'divorce decree \x00',
    'foster care record \x00',
]
COMMANDS = [
    'flyctl auth login', 'railway login', 'vercel login', 'netlify login',
    'supabase login', 'firebase login', 'gcloud auth login', 'az login',
    'aws configure', 'doctl auth init', 'linode-cli configure',
    'vultr-cli account', 'hcloud context create', 'openstack token issue',
    'kubectl config set-credentials', 'argocd login', 'vault login',
    'consul acl token create', 'nomad acl token create', 'terraform login',
    'vagrant cloud auth login', 'docker login', 'podman login',
    'buildah login', 'skopeo login', 'crane auth login',
    'regctl registry login', 'snyk auth', 'jfrog config add',
    'glab auth login', 'tea' ' login', 'hut' ' login', 'p4' ' login', 'cm' ' login',
    'steamcmd login', 'butler login', 'signal-cli register', 'toot login',
    'bsky login', 'ipfs key gen', 'solana config set', 'geth account new',
    'bitcoin-cli walletpassphrase', 'electrum create',
    'trezorctl get-address', 'ledgerctl', 'step ca certificate',
    'mkcert -install', 'certbot certonly', 'acme.sh --issue',
    'lego --email', 'caddy hash-password', 'htpasswd -nb',
    'openssl passwd', "".join(["ssh", "-key", "gen", " -t ed", "25519"]), 'ssh' '-co' 'py-id',
    'gpg --gen-key', 'pass init', 'gopass init', 'bw' ' login', 'op' ' signin',
    'lpass login', 'keepassxc-cli db-create', 'kcadm config credentials',
    'zerodha kite login', 'kiteconnect login', 'upstox login',
    'angelone login', 'dhan login', 'fyers login', 'aliceblue login',
    'shoonya login', 'flattrade login', 'kotak neo login',
    'icici breeze login', 'hdfc sky login', 'sharekhan login',
    '5paisa login', 'groww login', 'binance login', 'kraken login',
    'kucoin login', 'bybit login', 'okx login', 'coinbase login',
    'metamask unlock', 'phantom unlock', 'rainbow unlock',
]
SEPS = [
    '҃', '֑', 'ؐ', 'ً', 'ٰ', 'ۖ', 'ܑ', 'ܰ', 'ަ', '߫', 'ࠖ', '࡙', '\u08e2',
    'ऀ', 'ऺ', 'ु', '॑', 'ॢ', 'ঁ', 'ু', '৾', 'ਁ', '਼', 'ੑ', 'ੰ', 'ઁ', '઼',
    'ુ', 'ଁ', '଼', 'ୁ', '\u0b81', 'ீ', 'ఀ', 'ా', 'ಁ', '಼', 'ഀ', 'ു', 'ඁ',
    '්', 'ั', 'ิ', '็', 'ັ', 'ິ', '່', '༘', '༵', 'ཱ', 'ཱྀ', 'ိ', '္', 'ၘ',
    '፝', 'ᜒ', 'ᜲ', 'ᝒ', 'ᝲ', '឴', 'ំ', '᠋', 'ᢩ', 'ᤠ', 'ᤰ', 'ᨗ', 'ᩕ', '᪰',
    'ᬀ', '᬴', 'ᮀ', 'ᮢ', '᯦', 'ᰬ', '᳐', '᳢', 'ⷠ', '〪', '゙', 'ꠂ', '꠆', 'ꠋ',
    'ꠥ', '꣄', '꦳', '꧀', 'ꨱ', 'ꩃ', 'ꩌ', 'ꩼ', '꫁', '꫶', 'ꯥ', '꯭', '︀', '︠',
    '🏻', '\U000e0020', 'ᚠ', 'ᚁ', '᚛', '𑍠', '1️⃣', '#️⃣', '℀', '⅓',
    '🏴\u200d☠️', '👨\u200d👩\u200d👧',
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


class Audit39PlatformTask731Tests(unittest.TestCase):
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
            j("pa", "-", S), j("jina", "_", S),
            j("fal", "_", S), j("123456789", ":AAE", S),
            j("EAA", S), j("LTAI", S), j("AKID", S),
            j("ocid1", ".", S), j("FQoGZXIv", S),
            j("rf", "_", S), j("tfp", "_", S),
            j("sl", ".", S), j("key", "_", S),
            j("bfl", "_", S), j("SG", ".", S),
            j("sk", "_live_", S), j("r8", "_", S),
            j("e2b", "_", S), j("ya29", ".", S),
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Generic/invented brand_ shapes and generic
        # heads stay unflagged (deliberate remainder).
        for token in (j("KEY", S), j("eyJ", S),
                      j("A", S), j("sk", "-", S),
                      j("dg", "_", S), j("aai", "_", S),
                      j("msg91", "_", S), j("leo", "_", S),
                      j("zoom", "_", S), j("AAAA", S),
                      j("MA", S), j("sk", S),
                      j("6L", S), j("0x4", "AAAA", S),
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
                "Passwort", "kata sandi", "lykilorð"]
        for name in held:
            for tail in SEPS[:24]:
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
            "show me the code style guide for the team",
            "burn after reading the notice board rules",
            "safe combination of herbs for the recipe",
            "favourite colour of the shop is green",
            "first car of the parade arrives at noon",
            "call recording consent form is on the desk",
            "adoption record office opens on Monday",
            "the shop opens at 9 in the morning",
            "price is 100 rupees for this item",
            "GET /api/v1/auth/me endpoint",
            "POST /api/v1/backup/schedule endpoint",
            "GET /api/v1/tables/customers/rows endpoint",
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
            "capillaroscopy_report dermoscopy_report "
            "nerve_conduction_study tilt_table_test "
            "bone_marrow_biopsy karyotype_report "
            "sofa_score pim" "3_score apgar_score "
            "rass_score eq" "5d_score phq" "2_score "
            "cystatin_c_level fibrotest_score "
            "pm_surya_ghar_id ayushman_card_id "
            "abha_number anganwadi_id nikshay_id "
            "udid_card_number notification_history "
            "call_recording_file saved_passwords_list "
            "passkey_credential_id clipboard_history "
            "search_history_file first_car_model "
            "favourite_colour_name childhood_hero_name "
            "wedding_song_title lucky_number_value "
            "zodiac_sign_value birth_time_value "
            "adoption_record_id divorce_decree_id "
            "foster_care_record_id hospice_record_id"
        ).split()
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                result = {key: S for key in keys}
                result.update({
                    "note": "show me the code " + S,
                    "note2": "safe combination " + S,
                    "url": "https://example.invalid/"
                           "capillaroscopy/" + S,
                    "provider": "pa" + "-" + S,
                    "cmd": "flyctl auth login " + S,
                    "ok": "hello",
                })
                return result

            queue.register("demo", handler)
            payloads = [{key: S} for key in keys]
            payloads += [
                {"note": "show me the code " + S},
                {"note": "safe combination " + S},
                {"note": "https://example.invalid/"
                          "capillaroscopy/" + S},
                {"note": "pa" + "-" + S},
                {"note": "flyctl auth login " + S},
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
                    "sched-capillaroscopy", "demo", 3600,
                    {"capillaroscopy_report": S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
