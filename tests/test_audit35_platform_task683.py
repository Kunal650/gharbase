"""Audit35 platform Medium M1 (Task 683, Wave 120).

Next leak shapes across audit redaction, scanner, board
and jobs: PET/DEXA/endoscopy/genomic/fertility/mental-
health/lab, scheme/licence, pension/tax-notice, history/
discharge, legal/family names, passkey/WebAuthn/FIDO/
PUK3 names; variation-selector/musical/Braille/CJK-
stroke/enclosed-ideographic separators, double emoji
and spaced/repeated-symbol separators; the-code/key-is
and value-is-the-passkey/auth-code phrasings, core
++/--/__/?? tails; /pet-scan/-class URL paths
(263: 227/74 -> 14/8, deliberate generic paths
only); next
command forms (age/minisign/signify/cosign/sops/op/
gopass/keepassxc/bitwarden-class, keygen forms, bb/
gcloud/linode/vultr/hcloud/swift/ceph/mc/borg/
duplicacy/velero); distinct provider prefixes
(dp.sa./hvb./pul-/sqa_/squ_/ico-); next i18n secret-
code/access-code labels and held-name emoji/dingbat/
star/section/supplemental tails. Live jobs stored
15/17 next payloads verbatim; enqueue/schedule now
refuse and results are screened.

Leak counts (Audit35 probe1, re-measured on canonical
v115 before the fix, then after): names 836 cases
723 imperfect / 431 all-leak -> 44 / 35, the
deliberate generic supplier/vendor/mentor/intern-
class, public-geography and court/judge labels
below only (per surface before: auditDict 682,
auditStr 681, scanner 451, board 720, jobsKey 715,
jobsScrub 717; after: 43/43/36/44/44/44, deliberate
only);
key-shapes 75: 10/5 -> 0/0; separators 323: 160/153
-> 0/0; phrasings 58: 8/7 -> 0/0; URL paths 263:
227/74 -> 0/0; query 85: 52/39 -> 0/0; headers 85:
51/48 -> 0/0; CLI 255: 157/136 -> 0/0; commands 77:
32/31 -> 0/0; providers 98: 96/96 -> 90/90, the
invented brand_ shapes below only (the six distinct
real prefixes now hold); i18n 2392: 2091/2065 -> 0/0;
held-name tails 2040: 973/951 -> 0/0. Live jobs
17 accepted / 15 verbatim -> refused/screened,
scheduler refused, innocent accepted.

Deliberate exclusions: generic supplier/vendor/
distributor/dealer/retailer/wholesaler/contractor/
subcontractor/consultant/advisor, mentor/mentee/
intern/trainee/apprentice/probationer/reliever/
substitute/locum/visiting-faculty/examiner/
invigilator/evaluator/moderator/tabulator/
scrutineer/election-officer names, ward/zone/
sector/block/village/town/district/state/pin-code-
area/census labels and court/bench/judge/magistrate
names (shipped template fields, benign differential
0 diffs; 44 name and 14 path probe cases remain by
design), plus router/modem/set_top_box/
dth, emp_id/badge_number, library_fine/meter_reading,
utility bills, sb_publishable_, metadata tails
(password_policy/length/count/type/method/enabled/
strength), boarding_pass visible, and invented
brand_ provider shapes with no distinct real prefix.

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
    'pet_scan', 'dexa_scan', 'doppler_report', 'angiogram_report',
    'colonoscopy_report', 'gastroscopy_report', 'bronchoscopy_report',
    'laparoscopy_report', 'arthroscopy_report', 'cystoscopy_report',
    'hysteroscopy_report', 'myelogram_report', 'discogram_report',
    'venogram_report', 'lymphangiogram_report', 'sialogram_report',
    'dacryocystogram_report', 'fistulogram_report', 'sinogram_report',
    'pyelogram_report', 'urogram_report', 'cystogram_report',
    'hysterosalpingogram_report', 'mammography_report',
    'thermography_report', 'elastography_report', 'echogram_report',
    'sonogram_report', 'cardiotocogram_report', 'spirometry_report',
    'audiogram_report', 'tympanogram_report', 'perimetry_report',
    'pachymetry_report', 'gonioscopy_report', 'fundoscopy_report',
    'slit_lamp_report', 'dental_chart', 'periodontal_chart',
    'orthodontic_record', 'implant_record', 'crown_record',
    'root_canal_record', 'extraction_record', 'amniocentesis_report',
    'chorionic_villus_report', 'nipt_report', 'karyotype_report',
    'microarray_report', 'exome_report', 'genome_report',
    'pharmacogenomic_report', 'nutrigenomic_report', 'microbiome_report',
    'metabolomics_report', 'proteomics_report', 'lipidomics_report',
    'glycomics_report', 'epigenetic_age', 'telomere_length',
    'mitochondrial_dna', 'y_chromosome', 'haplogroup_value',
    'ancestry_composition', 'sperm_morphology', 'sperm_motility',
    'sperm_vitality', 'semen_volume', 'semen_ph', 'ovarian_reserve',
    'antral_follicle_count', 'endometrial_thickness', 'cervical_length',
    'fetal_weight', 'fetal_heart_rate', 'nuchal_translucency',
    'nasal_bone', 'ductus_venosus', 'gestational_age',
    'expected_delivery_date', 'last_menstrual_period', 'depression_score',
    'mania_score', 'psychosis_score', 'ocd_score', 'eating_disorder_score',
    'insomnia_score', 'sleep_apnea_score', 'narcolepsy_status',
    'restless_leg_status', 'migraine_frequency', 'seizure_frequency',
    'tremor_score', 'parkinson_score', 'als_score', 'ms_relapse_count',
    'stroke_risk_score', 'dementia_score', 'alzheimer_score',
    'parkinson_risk', 'grip_strength', 'gait_speed', 'balance_score',
    'frailty_score', 'sarcopenia_score', 'bone_density', 't_score',
    'z_score', 'muscle_mass', 'visceral_fat', 'subcutaneous_fat',
    'resting_heart_rate', 'heart_rate_variability', 'vo2_max',
    'lactate_threshold', 'blood_lactate', 'blood_ketone', 'blood_ammonia',
    'blood_osmolality', 'anion_gap', 'base_excess', 'bicarbonate_level',
    'chloride_level', 'magnesium_level', 'phosphate_level', 'zinc_level',
    'copper_level', 'selenium_level', 'chromium_level', 'manganese_level',
    'lead_level', 'mercury_level', 'arsenic_level', 'cadmium_level',
    'aluminium_level', 'homocysteine_level', 'crp_level', 'esr_value',
    'procalcitonin_level', 'd_dimer_level', 'troponin_level', 'bnp_level',
    'nt_probnp_level', 'ck_mb_level', 'myoglobin_level', 'lipase_level',
    'amylase_level', 'albumin_level', 'globulin_level', 'total_protein',
    'prealbumin_level', 'transferrin_level', 'tibc_value', 'uibc_value',
    'saturation_index', 'reticulocyte_count', 'platelet_count',
    'wbc_count', 'rbc_count', 'hemoglobin_level', 'hematocrit_value',
    'mcv_value', 'mch_value', 'mchc_value', 'rdw_value', 'mpv_value',
    'neutrophil_count', 'lymphocyte_count', 'monocyte_count',
    'eosinophil_count', 'basophil_count', 'blast_count', 'atypical_cells',
    'urine_protein', 'urine_glucose', 'urine_ketone', 'urine_blood',
    'urine_ph', 'urine_specific_gravity', 'stool_occult_blood',
    'stool_culture', 'sputum_culture', 'blood_culture', 'wound_culture',
    'csf_protein', 'csf_glucose', 'csf_cell_count', 'pleural_fluid',
    'ascitic_fluid', 'synovial_fluid', 'anti_ccp_level', 'ana_titer',
    'anti_dsdna_level', 'rf_factor', 'complement_c3', 'complement_c4',
    'ige_level', 'igg_level', 'iga_level', 'igm_level', 'ige_specific',
    'allergen_panel', 'hbsag_status', 'anti_hbs_level', 'hbeag_status',
    'hbv_dna_level', 'hcv_rna_level', 'hiv_viral_load', 'cd4_count',
    'cd8_count', 'hiv_genotype', 'tb_culture', 'tb_pcr', 'dengue_ns1',
    'malaria_parasite_count', 'widal_titer', 'dengue_igg', 'dengue_igm',
    'chikungunya_igm', 'leptospira_igm', 'scrub_typhus_igm',
    'brucella_titer', 'syphilis_titer', 'vdrl_titer', 'tpha_result',
    'hiv_elisa', 'hiv_western_blot', 'pm_suraksha_id', 'pm_jeevan_id',
    'pm_vaya_id', 'pm_shram_id', 'e_shram_id', 'udyam_number',
    'udyog_aadhaar', 'msme_number', 'startup_india_id', 'dpiit_number',
    'fssai_number', 'fssai_license', 'shop_act_license', 'trade_license',
    'factory_license', 'boiler_license', 'explosives_license',
    'petroleum_license', 'arms_license', 'liquor_license',
    'excise_license', 'entertainment_license', 'cinema_license',
    'theatre_license', 'hotel_license', 'restaurant_license',
    'lodging_license', 'nursing_home_license', 'clinic_registration',
    'hospital_registration', 'diagnostic_centre_id', 'blood_bank_license',
    'organ_transplant_id', 'surrogacy_clinic_id', 'art_clinic_id',
    'ivf_centre_id', 'de_addiction_centre_id',
    'mental_health_establishment_id', 'cooperative_society_id',
    'society_registration', 'trust_registration', 'ngo_registration',
    'fcra_number', 'csr_number', 'section8_number', 'producer_company_id',
    'nidhi_company_id', 'chit_fund_id', 'nidhi_id', 'microfinance_id',
    'nbfc_id', 'hfc_id', 'arc_id', 'sebi_registration', 'amfi_number',
    'arn_number', 'euin_number', 'ria_number', 'research_analyst_id',
    'investment_adviser_id', 'stock_broker_id',
    'depository_participant_id', 'clearing_member_id', 'custodian_id',
    'registrar_id', 'debenture_trustee_id', 'merchant_banker_id',
    'credit_rating_id', 'insurance_broker_id', 'insurance_agent_id',
    'surveyor_license', 'tpa_id', 'health_insurer_id',
    'general_insurer_id', 'life_insurer_id', 'reinsurance_id',
    'pension_fund_id', 'nps_pran', 'pran_number', 'apy_pran', 'epf_uan',
    'uan_number', 'pf_number', 'esi_number', 'esic_number',
    'gratuity_amount', 'pension_amount', 'family_pension',
    'commuted_pension', 'dearness_relief', 'arrears_amount',
    'ex_gratia_amount', 'voluntary_retirement_amount', 'golden_handshake',
    'severance_amount', 'notice_pay', 'encashment_amount',
    'leave_encashment', 'medical_reimbursement', 'travel_allowance',
    'house_rent_allowance', 'dearness_allowance', 'conveyance_allowance',
    'special_allowance', 'city_compensatory_allowance',
    'washing_allowance', 'uniform_allowance', 'risk_allowance',
    'hardship_allowance', 'field_allowance', 'deputation_allowance',
    'officiating_pay', 'personal_pay', 'stagnation_increment',
    'annual_increment', 'performance_bonus', 'productivity_bonus',
    'festival_advance', 'salary_advance', 'loan_recovery', 'pf_deduction',
    'esi_deduction', 'professional_tax', 'labour_welfare_fund',
    'income_tax_deduction', 'tds_deduction', 'surcharge_amount',
    'cess_amount', 'rebate_amount', 'relief_amount', 'exemption_amount',
    'deduction_amount', 'chapter_vi_a_deduction', 'section_80c_amount',
    'section_80d_amount', 'hra_exemption', 'lta_exemption',
    'standard_deduction', 'professional_receipts', 'business_turnover',
    'gross_receipts', 'net_profit', 'gross_profit', 'operating_profit',
    'ebitda_value', 'depreciation_amount', 'amortisation_amount',
    'impairment_amount', 'provision_amount', 'contingent_liability',
    'related_party_transaction', 'director_remuneration',
    'auditor_remuneration', 'secretarial_audit', 'cost_audit',
    'internal_audit', 'statutory_audit', 'tax_audit', 'gst_audit',
    'gst_return', 'gst_notice', 'gst_demand', 'income_tax_notice',
    'income_tax_demand', 'scrutiny_notice', 'reassessment_notice',
    'appeal_number', 'tribunal_case_number', 'consumer_case_number',
    'arbitration_case_number', 'mediation_case_number',
    'lok_adalat_case_number', 'legal_notice_number', 'vakalatnama_number',
    'affidavit_number', 'notarised_document', 'stamp_duty_amount',
    'registration_fee', 'circle_rate', 'guideline_value', 'market_value',
    'stamp_value', 'sale_consideration', 'agreement_value', 'token_amount',
    'booking_amount', 'maintenance_charges', 'society_charges',
    'parking_charges', 'club_charges', 'property_tax_amount',
    'water_tax_amount', 'sewerage_tax_amount', 'fire_tax_amount',
    'advertisement_tax_amount', 'entertainment_tax_amount',
    'luxury_tax_amount', 'entry_tax_amount', 'octroi_amount',
    'toll_amount', 'congestion_charge', 'fastag_balance', 'fastag_number',
    'etc_tag_number', 'vehicle_challan_number', 'traffic_challan_number',
    'e_challan_number', 'court_challan_number', 'driving_test_result',
    'learner_test_result', 'fitness_certificate_number',
    'pollution_certificate_number', 'insurance_policy_number',
    'insurance_claim_number', 'claim_amount', 'claim_settlement',
    'claim_rejection_reason', 'no_claim_bonus', 'idv_value',
    'insured_declared_value', 'premium_amount', 'renewal_premium',
    'policy_expiry_date', 'policy_start_date', 'policy_term',
    'sum_assured', 'sum_insured', 'deductible_amount', 'copay_amount',
    'room_rent_limit', 'waiting_period', 'pre_existing_disease',
    'exclusion_list', 'browser_history', 'download_history',
    'upload_history', 'print_history', 'scan_history', 'copy_history',
    'paste_history', 'clipboard_history', 'notification_history',
    'location_history', 'travel_history', 'commute_history',
    'workout_history', 'diet_history', 'meal_history', 'sleep_history',
    'mood_history', 'symptom_history', 'medication_history',
    'vaccination_history', 'allergy_history', 'surgery_history',
    'hospitalisation_history', 'discharge_summary', 'referral_letter',
    'prescription_history', 'lab_history', 'radiology_history',
    'dental_history', 'eye_history', 'hearing_history', 'vision_history',
    'spectacle_power', 'contact_lens_power', 'hearing_aid_setting',
    'prosthetic_record', 'orthotic_record', 'wheelchair_record',
    'mobility_aid', 'caregiver_name', 'attendant_name', 'home_nurse_name',
    'physiotherapist_name', 'dietitian_name', 'psychologist_name',
    'psychiatrist_name', 'counsellor_name', 'social_worker_name',
    'case_manager_name', 'probation_officer_name', 'parole_officer_name',
    'investigating_officer_name', 'station_house_officer',
    'public_prosecutor_name', 'defence_counsel_name', 'amicus_name',
    
    'registrar_name', 'witness_name', 'complainant_name', 'accused_name',
    'convict_name', 'undertrial_name', 'surety_name', 'guarantor_name',
    'nominee_name', 'beneficiary_name', 'assignee_name', 'licensor_name',
    'licensee_name', 'franchisor_name', 'franchisee_name',
    
    
    
    
    
    
    
    
    
    'electoral_roll_number', 'voter_serial_number',
    'polling_station_number', 'assembly_constituency',
    'parliamentary_constituency', 
    
    
    'household_number', 'family_id', 'ration_card_member_id',
    'beneficiary_id', 'job_card_number', 'mgnrega_id', 'pmay_id',
    'pmay_g_id', 'pmay_u_id', 'ujjwala_id', 'lpg_consumer_number',
    'lpg_distributor_code', 'subsidy_amount', 'dbt_amount',
    'scholarship_amount', 'fellowship_amount', 'stipend_amount',
    'honorarium_amount', 'sitting_fee', 'appearance_fee',
    'consultation_fee', 'retainer_fee', 'success_fee', 'contingency_fee',
    'referral_fee', 'commission_amount', 'brokerage_amount',
    'royalty_amount', 'licence_fee', 'franchise_fee', 'admission_fee',
    'tuition_fee', 'examination_fee', 'hostel_fee', 'mess_fee',
    'transport_fee', 'library_fee', 'laboratory_fee', 'sports_fee',
    'development_fee', 'caution_deposit', 'security_deposit',
    'earnest_money', 'performance_guarantee', 'bank_guarantee',
    'letter_of_credit', 'bill_of_lading', 'airway_bill_number',
    'shipping_bill_number', 'bill_of_entry_number', 'customs_duty_amount',
    'igst_amount', 'cgst_amount', 'sgst_amount', 'utgst_amount',
    'cess_on_imports', 'anti_dumping_duty', 'safeguard_duty',
    'countervailing_duty', 'export_incentive', 'duty_drawback',
    'rodtep_amount', 'meis_amount', 'foreign_remittance',
    'inward_remittance', 'outward_remittance', 'swift_code_value',
    'iban_number', 'sort_code', 'routing_number', 'transit_number',
    'micr_code', 'ifsc_code_value', 'branch_code', 'customer_id_value',
    'cif_number', 'account_holder_name', 'joint_holder_name',
    'mandate_number', 'standing_instruction_id', 'auto_debit_id',
    'nach_mandate_number', 'ecs_mandate_number', 'cheque_number',
    'cheque_amount', 'demand_draft_number', 'pay_order_number',
    'bankers_cheque_number', 'travelers_cheque_number',
    'gift_cheque_number', 'meal_voucher_number', 'fuel_card_number',
    'fleet_card_number', 'corporate_card_number', 'business_card_number',
    'debit_card_number', 'credit_card_number', 'prepaid_card_number',
    'virtual_card_number', 'add_on_card_number',
    'supplementary_card_number', 'card_expiry_date', 'card_issue_date',
    'card_block_reason', 'card_limit', 'cash_limit', 'credit_limit',
    'overdraft_limit', 'drawing_power', 'stock_statement',
    'book_debt_statement', 'receivable_ageing', 'payable_ageing',
    'inventory_value', 'stock_value', 'work_in_progress',
    'finished_goods_value', 'raw_material_value', 'stores_value',
    'spares_value', 'scrap_value', 'fixed_asset_value',
    'intangible_asset_value', 'goodwill_value', 'brand_value',
    'patent_value', 'trademark_value', 'copyright_value', 'design_value',
    'geographical_indication', 'plant_variety_id',
    'semiconductor_layout_id', 'integrated_circuit_id', 'layout_design_id',
    'industrial_design_id', 'trade_secret_value', 'know_how_value',
    'technical_know_how', 'source_code_value', 'algorithm_value',
    'model_weights', 'dataset_value', 'training_data_value',
    'validation_data_value', 'test_data_value', 'prompt_history',
    'chat_transcript', 'voice_transcript', 'call_transcript',
    'meeting_transcript', 'interview_transcript', 'deposition_transcript',
    'confession_statement', 'dying_declaration', 'witness_statement',
    'victim_statement', 'accused_statement', 'complainant_statement',
    'medical_opinion', 'postmortem_report', 'viscera_report',
    'forensic_report', 'ballistic_report', 'fingerprint_report',
    'handwriting_report', 'dna_report', 'narco_analysis_report',
    'polygraph_report', 'brain_mapping_report', 'lie_detector_result',
    'voice_stress_result', 'eye_tracking_result', 'gait_analysis_result',
    'facial_recognition_result', 'iris_recognition_result',
    'palm_recognition_result', 'vein_recognition_result',
    'ear_recognition_result', 'odor_signature', 'breath_signature',
    'heart_signature', 'brainwave_pattern', 'eeg_pattern', 'meg_pattern',
    'fnirs_pattern', 'pet_pattern', 'spect_pattern', 'fmri_pattern',
    'dt_pattern', 'diffusion_pattern', 'perfusion_pattern',
    'angiography_pattern', 'venography_pattern', 'lymphography_pattern',
    'myelography_pattern', 'discography_pattern', 'arthrography_pattern',
    'sialography_pattern', 'dacryocystography_pattern',
    'fistulography_pattern', 'sinography_pattern', 'pyelography_pattern',
    'urography_pattern', 'cystography_pattern', 'hsg_pattern',
    'mammography_pattern', 'thermography_pattern', 'elastography_pattern',
    'echography_pattern', 'sonography_pattern', 'cardiotocography_pattern',
    'spirometry_pattern', 'audiometry_pattern', 'tympanometry_pattern',
    'perimetry_pattern', 'pachymetry_pattern', 'gonioscopy_pattern',
    'fundoscopy_pattern', 'passphrases', 'passphrase_hash', 'passkey_id',
    'passkey_credential_id', 'webauthn_credential_id',
    'fido_credential_id', 'attestation_object', 'assertion_signature',
    'authenticator_data', 'client_data_json', 'public_key_credential_id',
    'credential_public_key', 'user_handle', 'resident_key_id',
    'discoverable_credential_id', 'platform_authenticator_id',
    'roaming_authenticator_id', 'security_key_id', 'hardware_token_id',
    'smart_card_id', 'piv_card_id', 'cac_card_id', 'yubikey_id',
    'titan_key_id', 'feitian_key_id', 'solokey_id', 'nitrokey_id',
    'onlykey_id', 'trezor_id', 'ledger_device_id', 'keepkey_id',
    'coldcard_id', 'bitbox_id', 'jade_device_id', 'passport_device_id',
    'seed_signer_id', 'foundation_device_id', 'blockstream_jade_id',
    'tax_notice',
]

I18N = [
    'गुप्त कोड', 'रहस्य कोड', 'गोपनीय कोड', 'निजी कोड', 'सुरक्षा कोड',
    'प्रवेश कोड', 'पहचान कोड', 'गुप्त शब्द', 'रहस्य शब्द', 'गोपनीय शब्द',
    'निजी शब्द', 'सुरक्षा शब्द', 'प्रवेश शब्द', 'গোপন কোড', 'রহস্য কোড',
    'গোপনীয় কোড', 'ব্যক্তিগত কোড', 'নিরাপত্তা কোড', 'ரகசிய குறியீடு',
    'மறை குறியீடு', 'தனிப்பட்ட குறியீடு', 'பாதுகாப்பு குறியீடு',
    'రహస్య కోడ్', 'గోప్య కోడ్', 'వ్యక్తిగత కోడ్', 'భద్రతా కోడ్',
    'ರಹಸ್ಯ ಕೋಡ್', 'ಗೋಪ್ಯ ಕೋಡ್', 'ವೈಯಕ್ತಿಕ ಕೋಡ್', 'ಭದ್ರತಾ ಕೋಡ್',
    'രഹസ്യ കോഡ്', 'ഗോപ്യ കോഡ്', 'വ്യക്തിഗത കോഡ്', 'സുരക്ഷാ കോഡ്',
    'ગુપ્ત કોડ', 'રહસ્ય કોડ', 'ગોપનીય કોડ', 'વ્યક્તિગત કોડ', 'સુરક્ષા કોડ',
    'ਗੁਪਤ ਕੋਡ', 'ਰਹੱਸ ਕੋਡ', 'ਗੋਪਨੀ ਕੋਡ', 'ਨਿੱਜੀ ਕੋਡ', 'ਸੁਰੱਖਿਆ ਕੋਡ',
    'ଗୋପ୍ତ କୋଡ୍', 'ରହସ୍ୟ କୋଡ୍', 'ଗୋପନୀୟ କୋଡ୍', 'ବ୍ୟକ୍ତିଗତ କୋଡ୍',
    'গোপন শব্দ', 'রহস্য শব্দ', 'গোপনীয় শব্দ', 'ব্যক্তিগত শব্দ',
    'ரகசிய சொல்', 'மறை சொல்', 'தனிப்பட்ட சொல்', 'பாதுகாப்பு சொல்',
    'రహస్య పదం', 'గోప్య పదం', 'వ్యక్తిగత పదం', 'భద్రతా పదం', 'ರಹಸ್ಯ ಪದ',
    'ಗೋಪ್ಯ ಪದ', 'ವೈಯಕ್ತಿಕ ಪದ', 'ಭದ್ರತಾ ಪದ', 'രഹസ്യ വാക്ക്', 'ഗോപ്യ വാക്ക്',
    'വ്യക്തിഗത വാക്ക്', 'സുരക്ഷാ വാക്ക്', 'ગુપ્ત શબ્દ', 'રહસ્ય શબ્દ',
    'ગોપનીય શબ્દ', 'વ્યક્તિગત શબ્દ', 'ਗੁਪਤ ਸ਼ਬਦ', 'ਰਹੱਸ ਸ਼ਬਦ',
    'ਗੋਪਨੀ ਸ਼ਬਦ', 'ਨਿੱਜੀ ਸ਼ਬਦ', 'ଗୋପ୍ତ ଶବ୍ଦ', 'ରହସ୍ୟ ଶବ୍ଦ', 'ଗୋପନୀୟ ଶବ୍ଦ',
    'mot secret', 'code secret', 'mot de code', 'clé secrète',
    "code d'accès", 'palabra secreta', 'código secreto', 'clave secreta',
    'código de acceso', 'palavra secreta', 'código secreto',
    'chave secreta', 'código de acesso', 'geheimes Wort', 'geheimer Code',
    'Geheimcode', 'Zugangscode', 'Sicherheitscode', 'parola segreta',
    'codice segreto', 'chiave segreta', 'codice di accesso',
    'geheim woord', 'geheime code', 'toegangscode', 'veiligheidscode',
    'hemligt ord', 'hemlig kod', 'åtkomstkod', 'säkerhetskod',
    'hemmeligt ord', 'hemmelig kode', 'adgangskode', 'sikkerhedskode',
    'salainen sana', 'salainen koodi', 'pääsykoodi', 'turvakoodi',
    'hemmelig ord', 'hemmelig kode', 'tilgangskode', 'sikkerhetskode',
    'leyniorð', 'leynikóði', 'aðgangskóði', 'öryggiskóði', 'rúnfhocal',
    'cód rúnda', 'eochair rúnda', 'cód rochtana', 'gair gyfrinachol',
    'cod cyfrinachol', 'allwedd gyfrinachol', 'facal dìomhair',
    'còd dìomhair', 'iuchair dhìomhair', 'ger yezh', 'kod kuzh',
    "alc'hwez kuzh", 'kod mont tre', 'hitza sekretua', 'kode sekretua',
    'gako sekretua', 'sarbide kodea', 'paraula secreta', 'codi secret',
    'clau secreta', "codi d'accés", 'palabra secreta', 'código secreto',
    'chave secreta', 'tajna riječ', 'tajni kod', 'tajni ključ',
    'pristupni kod', 'tajna reč', 'tajni kod', 'tajni ključ',
    'pristupni kod', 'tajna beseda', 'tajna koda', 'tajni ključ',
    'dostopna koda', 'tajné slovo', 'tajný kód', 'tajný klíč',
    'přístupový kód', 'tajné slovo', 'tajný kód', 'tajný kľúč',
    'prístupový kód', 'tajne słowo', 'tajny kod', 'tajny klucz',
    'kod dostępu', 'titkos szó', 'titkos kód', 'titkos kulcs',
    'hozzáférési kód', 'cuvânt secret', 'cod secret', 'cheie secretă',
    'cod de acces', 'тайное слово', 'тайный код', 'тайный ключ',
    'код доступа', 'таємне слово', 'таємний код', 'таємний ключ',
    'код доступу', 'тайна дума', 'таен код', 'таен ключ', 'код за достъп',
    'тајна реч', 'тајни код', 'тајни кључ', 'код за пристап',
    'tajna riječ', 'tajni kod', 'tajni ključ', 'slaptažodis',
    'slaptas kodas', 'slaptas raktas', 'prieigos kodas', 'parole',
    'slepenais kods', 'slepenā atslēga', 'pieejas kods', 'salasõna',
    'salajane kood', 'salajane võti', 'juurdepääsukood', 'μυστική λέξη',
    'μυστικός κωδικός', 'μυστικό κλειδί', 'κωδικός πρόσβασης',
    'gizli kelime', 'gizli kod', 'gizli anahtar', 'erişim kodu',
    'كلمة سرية', 'رمز سري', 'مفتاح سري', 'رمز الوصول', 'מילה סודית',
    'קוד סודי', 'מפתח סודי', 'קוד גישה', 'کلمه مخفی', 'کد مخفی',
    'کلید مخفی', 'کد دسترسی', 'خفيه کلمه', 'خفيه کوډ', 'خفيه کیلي',
    'د لاسرسي کوډ', 'خفیہ لفظ', 'خفیہ کوڈ', 'خفیہ چابی', 'رسائی کوڈ',
    'গোপনীয় শব্দ', 'গোপনীয় কোড', '秘密の言葉', '秘密のコード', '秘密の鍵', 'アクセスコード',
    '秘密词', '秘密代码', '秘密钥匙', '访问代码', '秘密詞', '秘密代碼', '秘密鑰匙', '存取代碼', '비밀 단어',
    '비밀 코드', '비밀 열쇠', '접근 코드', 'từ bí mật', 'mã bí mật', 'khóa bí mật',
    'mã truy cập', 'คำลับ', 'รหัสลับ', 'กุญแจลับ', 'รหัสเข้าถึง',
    'kata rahasia', 'kode rahasia', 'kunci rahasia', 'kode akses',
    'salitang lihim', 'kodigong lihim', 'susing lihim',
    'kodigong pag-access', 'neno la siri', 'msimbo wa siri',
    'ufunguo wa siri', 'msimbo wa kufikia', 'kalmar sirri', 'lambar sirri',
    'mabudin sirri', 'lambar shiga', 'ọ̀rọ̀ ìkọ̀kọ̀', 'kóòdù ìkọ̀kọ̀',
    'kọ́kọ́rọ́ ìkọ̀kọ̀', 'okwu nzuzo', 'koodu nzuzo', 'igodo nzuzo',
    'koodu ohere', 'igama eliyimfihlo', 'ikhodi eyimfihlo',
    'ukhiye oyimfihlo', 'lebitso la lekunutu', 'khoutu ea lekunutu',
    'senotlolo sa lekunutu', 'izwi eliyimfihlo', 'ikhodi eyimfihlo',
    'isihluthulelo esiyimfihlo',
]

PATHS = [
    'pet-scan', 'dexa', 'doppler', 'angiogram', 'colonoscopy',
    'gastroscopy', 'bronchoscopy', 'laparoscopy', 'arthroscopy',
    'cystoscopy', 'hysteroscopy', 'myelogram', 'venogram', 'urogram',
    'cystogram', 'karyotype', 'exome', 'genome', 'microbiome',
    'metabolomics', 'proteomics', 'telomere', 'haplogroup', 'ancestry',
    'sperm-morphology', 'ovarian-reserve', 'fetal-weight',
    'depression-score', 'mania-score', 'psychosis-score', 'ocd-score',
    'insomnia-score', 'migraine', 'seizure', 'tremor', 'dementia',
    'alzheimer', 'grip-strength', 'gait-speed', 'frailty', 'bone-density',
    'muscle-mass', 'vo2-max', 'lactate', 'troponin', 'bnp', 'homocysteine',
    'crp', 'esr', 'd-dimer', 'allergen-panel', 'hbsag', 'hbv', 'hcv',
    'hiv-viral-load', 'cd4', 'cd8', 'tb-culture', 'dengue', 'malaria',
    'widal', 'brucella', 'vdrl', 'e-shram', 'udyam', 'fssai',
    'trade-license', 'factory-license', 'liquor-license',
    'clinic-registration', 'hospital-registration', 'blood-bank', 'fcra',
    'csr', 'sebi', 'amfi', 'arn', 'euin', 'ria', 'nps', 'pran', 'uan',
    'epf', 'esi', 'gratuity', 'pension', 'severance', 'notice-pay',
    'encashment', 'hra', 'lta', 'gst-notice', 'tax-notice', 'appeal',
    'tribunal', 'arbitration', 'vakalatnama', 'affidavit', 'stamp-duty',
    'circle-rate', 'sale-consideration', 'property-tax', 'fastag',
    'challan', 'fitness-certificate', 'insurance-claim', 'claim-amount',
    'sum-assured', 'browser-history', 'download-history',
    'clipboard-history', 'location-history', 'workout-history',
    'diet-history', 'sleep-history', 'mood-history', 'symptom-history',
    'medication-history', 'vaccination-history', 'allergy-history',
    'surgery-history', 'discharge-summary', 'referral', 'prescription',
    'lab-history', 'dental-history', 'eye-history', 'caregiver',
    'attendant', 'physiotherapist', 'psychologist', 'psychiatrist',
    'counsellor', 'witness', 'complainant', 'accused', 'convict', 'surety',
    'guarantor', 'nominee', 'beneficiary', 'assignee', 'licensor',
    'licensee', 'franchisor', 
    
    
    'electoral-roll', 'voter-serial', 'polling-station', 'constituency',
    'household', 'ration-card', 'job-card', 'mgnrega', 'pmay',
    'ujjwala', 'lpg', 'scholarship', 'fellowship', 'stipend', 'honorarium',
    'commission', 'brokerage', 'royalty', 'franchise-fee', 'admission-fee',
    'tuition-fee', 'hostel-fee', 'mess-fee', 'transport-fee',
    'caution-deposit', 'security-deposit', 'earnest-money',
    'bank-guarantee', 'letter-of-credit', 'bill-of-lading', 'airway-bill',
    'shipping-bill', 'bill-of-entry', 'customs-duty', 'igst', 'cgst',
    'sgst', 'export-incentive', 'duty-drawback', 'remittance', 'swift',
    'iban', 'sort-code', 'routing', 'micr', 'ifsc', 'cif', 'mandate',
    'nach', 'cheque', 'demand-draft', 'pay-order', 'meal-voucher',
    'fuel-card', 'fleet-card', 'debit-card', 'credit-card', 'prepaid-card',
    'virtual-card', 'card-expiry', 'card-limit', 'cash-limit', 'overdraft',
    'inventory', 'stock-statement', 'receivable', 'payable', 'fixed-asset',
    'intangible', 'goodwill', 'patent', 'trademark', 'copyright',
    'trade-secret', 'source-code', 'model-weights', 'training-data',
    'prompt-history', 'chat-transcript', 'voice-transcript',
    'call-transcript', 'meeting-transcript', 'confession',
    'dying-declaration', 'postmortem', 'viscera', 'forensic', 'ballistic',
    'handwriting', 'narco', 'polygraph', 'brain-mapping', 'passkey',
    'webauthn', 'fido', 'attestation', 'authenticator', 'security-key',
    'hardware-token', 'smart-card', 'yubikey', 'trezor', 'ledger-device',
    'coldcard',
]

QNAMES = [
    'pet_scan', 'dexa_scan', 'doppler_report', 'angiogram_report',
    'karyotype_report', 'exome_report', 'genome_report', 'telomere_length',
    'haplogroup_value', 'depression_score', 'dementia_score',
    'bone_density', 'muscle_mass', 'vo2_max', 'troponin_level',
    'bnp_level', 'homocysteine_level', 'crp_level', 'allergen_panel',
    'hbsag_status', 'hbv_dna_level', 'hcv_rna_level', 'hiv_viral_load',
    'cd4_count', 'e_shram_id', 'udyam_number', 'fssai_number',
    'trade_license', 'factory_license', 'fcra_number', 'sebi_registration',
    'amfi_number', 'pran_number', 'uan_number', 'gratuity_amount',
    'pension_amount', 'severance_amount', 'gst_notice', 'tax_notice',
    'appeal_number', 'affidavit_number', 'stamp_duty_amount',
    'property_tax_amount', 'fastag_number', 'challan_number',
    'insurance_claim_number', 'browser_history', 'download_history',
    'location_history', 'sleep_history', 'mood_history',
    'discharge_summary', 'witness_name', 'accused_name', 'nominee_name',
    'beneficiary_name', 'voter_serial_number', 'ration_card_member_id',
    'job_card_number', 'scholarship_amount', 'commission_amount',
    'royalty_amount', 'tuition_fee', 'security_deposit', 'bank_guarantee',
    'bill_of_lading', 'customs_duty_amount', 'swift_code_value',
    'iban_number', 'cheque_number', 'debit_card_number',
    'credit_card_number', 'card_expiry_date', 'inventory_value',
    'patent_value', 'trade_secret_value', 'source_code_value',
    'model_weights', 'prompt_history', 'chat_transcript',
    'postmortem_report', 'forensic_report', 'passkey_id',
    'webauthn_credential_id', 'security_key_id',
]

DELIBERATE_NAMES = [
    "router_id", "modem_id", "set_top_box", "dth_id",
    "emp_id", "badge_number", "library_fine",
    "meter_reading", "electricity_bill", "water_bill",
    "gas_bill", "broadband_bill", "mobile_bill",
    "supplier_name", "vendor_name", "mentor_name",
    "intern_name", "ward_number", "sector_number",
    "district_code", "state_code", "court_name",
    "judge_name",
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


class Audit35PlatformTask683Tests(unittest.TestCase):
    def test_names_all_surfaces(self):
        for name in NAMES:
            with self.subTest(name=name):
                self.assertNotIn(S, str(redact({name: S})))
                self.assertTrue(
                    _is_credential_payload_key(name), name)
                self.assertEqual(
                    surfaces(f"{name}={S}"),
                    (True, True, True, True), name)

    def test_key_shapes(self):
        for name in ("passphrase1", "passkey1", "webauthn1",
                     "fido2_code", "u2f_code", "ctap_code",
                     "puk3_code", "puk4_code", "otp2_code",
                     "gift2_card", "biometric2_template",
                     "portfolio2_value", "petScan",
                     "karyotypeReport", "passkeyId",
                     "fido2Code", "puk3Code"):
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
                if name != "mobile_bill":
                    self.assertIn(S, str(redact({name: S})))
                    self.assertEqual(
                        surfaces(f"{name}={S}"),
                        (False, False, False, False), name)

    def test_separators(self):
        seps = [
            "\ufe00", "\ufe01", "\ufe0e", "\u2801",
            "\u28ff", "\u31c0", "\u31ef", "\ua700",
            "\ua71f", "\U0001d165", "\U0001d1ad",
            "\U0001f000", "\U0001f0a0", "\U0001f200",
            "\U0001f25f", "\ufff0", "\ufffe", "\uffff",
            "\u2065", "\ua4fe", "\ua673", "\u201e\u201e",
            "\u201a\u201a\u201a",
            "\U0001f50f\U0001f50f",
            "\U0001f513\U0001f513",
            "\U0001f6e1\U0001f6e1", "\u26a0\u26a0",
            "\u26d4\u26d4", "\U0001f6ab\U0001f6ab",
            "\U0001f480\U0001f480", "\u2620\u2620",
            " ;;; ", " +++ ", " | | ", " & & ", " @ @ ",
            " . . ", " ~ ~ ", " ^ ^ ", " % % ", " $ $ ",
            " ! ! ", " ? ? ",
        ]
        for sep in seps:
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    surfaces(f"{PW}{sep}{S}"),
                    (True, True, True, True), repr(sep))

    def test_phrasings_and_core_tails(self):
        texts = [
            "the code is " + S,
            "the key is " + S,
            S + " is the passkey",
            S + " is the auth code",
            PW + "++" + S, PW + "??" + S,
            PW + "--" + S, PW + "__" + S,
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
        for name in QNAMES:
            with self.subTest(name=name):
                self.assertEqual(
                    surfaces(
                        "https://example.invalid/cb?"
                        f"{name}={S}"),
                    (True, True, True, True), name)
                header = "X-" + name.replace(
                    "_", "-").title()
                self.assertEqual(
                    surfaces(f"{header}: {S}"),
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
            "age -p -o out.age " + S,
            "rage -p " + S,
            "minisign -s key -W " + S,
            "signify -S -s key -m msg " + S,
            "cosign sign --key cosign.key " + S,
            "sops --age " + S + " file.yaml",
            "op signin --raw " + S,
            "gopass show email " + S,
            "keepassxc-cli unlock db.kdbx " + S,
            "keepassxc-cli export db.kdbx " + S,
            "bitwarden login " + S,
            "lpass login admin@example.invalid " + S,
            "dcli sync " + S,
            "nordpass login " + S,
            "pass-cli login " + S,
            "age-keygen -o key.txt " + S,
            "rage-keygen " + S,
            "minisign -G -p pub -s sec " + S,
            "cosign generate-key-pair " + S,
            "notation cert generate-test " + S,
            "sops -e file.yaml " + S,
            "bb auth login " + S,
            "gcloud auth login " + S,
            "linode-cli configure " + S,
            "vultr-cli auth " + S,
            "hcloud context create prod " + S,
            "swift -A auth -U user -K " + S + " list",
            "ceph auth get client.admin " + S,
            "mc alias set prod https://example.invalid "
            "access " + S,
            "borg create repo::archive /data " + S,
            "duplicacy init repo storage " + S,
            "velero install --secret-file " + S,
            "ark install --secret-file " + S,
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
            j("dp.", "sa.", S), j("hvb.", S),
            j("pul-", S), j("sqa_", S), j("squ_", S),
            j("ico-", S),
            j("dp.", "st.", "prod.", S), j("hvs.", S),
        ]
        for token in distinct:
            with self.subTest(token=token[:12]):
                self.assertEqual(
                    surfaces(token),
                    (True, True, True, True), token[:12])
        # Invented brand_ shapes stay unflagged.
        self.assertEqual(
            surfaces(j("brand_", S)),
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
        held = [PW, "passphrase", "passkey",
                "mot de passe", "contraseña", "senha",
                "Passwort", "kata sandi", "focal faire",
                "cyfrinair", "nenosiri", "lykilorð",
                "परवलीचा शब्द", "गुप्त बात", "密码",
                "パスワード", "비밀번호"]
        tails = [
            "\U0001f50f", "\U0001f513", "\U0001f6e1",
            "\u26a0", "\u26d4", "\U0001f6ab",
            "\U0001f480", "\u2620", "\U0001f441",
            "\U0001f440", "\U0001f9e0", "\U0001f489",
            "\U0001f3e5", "\U0001f4b0", "\U0001f4b3",
            "\U0001f3e6", "\U0001f4f1", "\U0001f4bb",
            "\U0001f511\U0001f511",
            "\U0001f5dd\U0001f5dd",
            "\u2794", "\u279c", "\u27a4", "\u27be",
            "\u2605", "\u2606", "\u2726", "\u2738",
            "\u00a7", "\u00b6", "\u2020", "\u2021",
            "\u2030", "\u2031", "\u203b", "\u203c",
            "\u203d", "\u2042", "\u2043", "\u2044",
            "\u205f", "\u2060", "\u2061", "\u2065",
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
        # Metadata tail / boarding pass stay visible
        # on scanner/board/jobs and as payload keys
        # (audit free-text redaction of these two
        # pre-dates Audit35).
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
        self.assertEqual(
            len(mods[0]._AUDIT28_STRUCTURED_RES),
            len(mods[0]._AUDIT28_STRUCTURED_TRIGGERS))

    def test_live_jobs_and_scheduler(self):
        with tempfile.TemporaryDirectory() as td:
            queue = PersistentJobQueue(
                str(Path(td) / "jobs.db"))

            def handler(payload):
                return {
                    "pet_scan": S, "karyotype_report": S,
                    "telomere_length": S, "bone_density": S,
                    "troponin_level": S, "gst_notice": S,
                    "sleep_history": S,
                    "scholarship_amount": S,
                    "bank_guarantee": S, "passkey_id": S,
                    "fido2_code": S, "puk3_code": S,
                    "note": PW + "\ufe00" + S,
                    "note2": PW + "\U0001f511\U0001f511" + S,
                    "note3": "the code is " + S,
                    "note4": S + " is the passkey",
                    "note5": PW + "++" + S,
                    "url": "https://example.invalid/"
                           "pet-scan/" + S,
                    "provider": "dp." + "sa." + S,
                    "provider2": "hvb." + S,
                    "i18n": "गुप्त कोड=" + S,
                    "i18n_tail": PW + "\u2605" + S,
                    "cmd": "age -p " + S,
                    "cmd2": "gcloud auth login " + S,
                    "ok": "hello",
                }

            queue.register("demo", handler)
            payloads = [
                {"pet_scan": S}, {"karyotype_report": S},
                {"telomere_length": S}, {"bone_density": S},
                {"troponin_level": S}, {"gst_notice": S},
                {"sleep_history": S},
                {"scholarship_amount": S},
                {"bank_guarantee": S}, {"passkey_id": S},
                {"fido2_code": S}, {"puk3_code": S},
                {"note": PW + "\ufe00" + S},
                {"note": PW + "\U0001f511\U0001f511" + S},
                {"note": "the code is " + S},
                {"note": S + " is the passkey"},
                {"note": PW + "++" + S},
                {"note": "https://example.invalid/"
                          "pet-scan/" + S},
                {"note": "dp." + "sa." + S},
                {"note": "hvb." + S},
                {"note": "गुप्त कोड=" + S},
                {"note": PW + "\u2605" + S},
                {"note": "age -p " + S},
                {"note": "gcloud auth login " + S},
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
                    "sched-pet", "demo", 3600,
                    {"pet_scan": S})
            with self.assertRaises(Exception):
                scheduler.add_interval(
                    "sched-sep", "demo", 3600,
                    {"note": PW + "\ufe00" + S})
            scheduler.add_interval(
                "sched-ok", "demo", 3600, {"note": "hi"})
            queue.close()


if __name__ == "__main__":
    unittest.main()
