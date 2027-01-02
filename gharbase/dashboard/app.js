"use strict";
/* GharBase dashboard (Task 18) — vanilla JS, no external framework/build step.
   API envelope: {ok:true,data:...} / {ok:false,error:{code,message_hi,
   message_hinglish,message_en}}. Mutations send X-CSRF-Token.
   SECURITY RULE: user/server data is rendered with textContent and
   createElement only. There is deliberately no HTML-string rendering
   anywhere in this file, so stored data can never become markup. */

var STRINGS = {
  "hi": {
    "skip": "मुख्य भाग पर जाएँ",
    "nav_start": "शुरुआत",
    "nav_data": "डेटा लाओ/ले जाओ", "data_title": "डेटा लाओ / ले जाओ — तीन आसान कदम", "data_note": "Excel/Sheets से CSV लाना हो, CSV ले जाना हो, या पूरा backup download करना हो — यहाँ से एक-एक कदम करके करो। Import से पहले हमेशा जाँच (dry-run) होगी, कुछ लिखा नहीं जाएगा।", "data_step1": "1. काम चुनो", "data_step2": "2. Table या backup चुनो", "data_step3": "3. जाँच करके करो", "data_need_login": "इसके लिए पहले login चाहिए।", "data_task_legend": "क्या करना है?", "data_task_import": "CSV लाओ (Import)", "data_task_import_desc": "Excel/Sheets की CSV किसी table में डालो — पहले जाँच, फिर import", "data_task_export": "CSV ले जाओ (Export)", "data_task_export_desc": "किसी table की rows Excel/Sheets के लिए download करो", "data_task_backup": "पूरा backup download करो", "data_task_backup_desc": "पूरा डेटा एक फ़ाइल में — सिर्फ़ admin, password फिर से लगेगा", "data_table_label": "कौन-सी table?", "data_no_tables": "अभी कोई table नहीं है। पहले शुरुआत से table बनाओ।", "data_backup_title": "पूरा backup", "data_backup_admin_only": "Backup सिर्फ़ admin बना/download कर सकता है। Admin से कहो।", "data_backup_label": "कौन-सा backup download करना है?", "data_backup_download": "चुना backup download करो", "data_backup_page": "Backup page (schedule, encrypted, restore)", "data_pick_table": "पहले table चुनो।", "data_pick_backup": "पहले backup चुनो, या नया बनाओ।", "start_title": "शुरुआत — तीन आसान कदम", "start_note": "पहली बार के लिए: अपने काम जैसा छोटा table-set चुनो, पहली row डालो, फिर backup बनाओ। सब कुछ इसी machine पर रहता है।", "start_step1": "1. काम चुनो — table अपने-आप बनेंगे", "start_step2": "2. पहली row डालो", "start_step3": "3. Backup बनाओ", "start_step_done": "हो गया", "start_need_login": "Table बनाने के लिए पहले admin login चाहिए।", "start_go_login": "Login करो", "start_go_setup": "पहला admin बनाओ", "start_need_admin": "तुम login हो, पर table सिर्फ़ admin बना सकता है। Admin से कहो, या अपनी tables देखो।", "start_pack_legend": "तुम्हारा काम कौन-सा है?", "start_pack_note": "चुने हुए table खाली बनेंगे (कोई नकली data नहीं) और शुरू में सिर्फ़ admin को दिखेंगे। बाद में नाम/column बदल सकते हो, और पूरा template pack pilot से भी लग सकता है।", "start_create_btn": "ये table बनाओ", "start_own_table": "अपनी table खुद बनाओ", "start_row_title": "पहली row डालो", "start_row_note": "Table बन जाए तो उसे खोलकर पहली असली row डालो — जैसे पहला सामान या पहला ग्राहक।", "start_open_tables": "Tables खोलो", "start_open_first": "पहली table खोलो", "start_backup_title": "Backup याद रखो", "start_backup_note": "Data डालने के बाद एक backup ज़रूर बनाओ और उसे pen-drive जैसी निजी जगह रखो। साधारण backup encrypted नहीं होता।", "start_backup_btn": "अभी backup बनाओ", "start_backup_page": "Backup page (schedule भी)", "start_backup_none": "अभी कोई backup नहीं बना है — पहला backup अभी बना लो।", "start_backup_some": "Backup बना हुआ है ({n})। नया data डालो तो नया backup भी बनाओ।", "start_backup_unknown": "Backup की हालत नहीं देख पाए — backup page पर जाँच लो।", "start_done_btn": "हो गया / बाद में करूँगा", "start_pack_kirana": "किराना दुकान", "start_pack_kirana_desc": "सामान, ग्राहक और उधार खाता", "start_pack_chai": "चाय की दुकान", "start_pack_chai_desc": "चाय की चीज़ें और रोज़ की बिक्री", "start_pack_tailor": "दर्ज़ी", "start_pack_tailor_desc": "ग्राहक और सिलाई के order", "start_pack_salon": "सैलून", "start_pack_salon_desc": "सेवाएँ और appointment", "start_pack_coaching": "कोचिंग", "start_pack_coaching_desc": "विद्यार्थी और fees", "start_pack_repair": "मरम्मत की दुकान", "start_pack_repair_desc": "ग्राहक और मरम्मत के काम", "start_tables_word": "table", "start_created": "बन गया", "start_exists": "पहले से है, छोड़ा", "start_exists_warn": "पहले से है, छोड़ा — चेतावनी: यह pack वाली table नहीं है", "start_exists_schema": "इसके column pack से अलग हैं", "start_exists_perms": "यह सिर्फ़ admin के लिए नहीं है — दूसरे लोग भी इसे पढ़/बदल सकते हैं", "start_exists_unknown": "पहले से है, छोड़ा — इसके column/permission जाँच नहीं पाए; data डालने से पहले खुद जाँच लो", "start_result_warn": "कुछ table पहले से थीं और pack से अलग हैं — ऊपर चेतावनी देखो। उनमें data डालने से पहले column और permission जाँच लो।", "start_failed": "नहीं बना", "start_result_ok": "तैयार! अब पहली row डालो।", "start_result_partial": "कुछ table बने, कुछ नहीं — ऊपर सूची देखो, फिर दोबारा कोशिश करो।", "start_choose_first": "पहले अपना काम चुनो।", "start_all_done": "तीनों कदम हो गए। अब tables में अपना काम चलाओ।", "tagline": "एक लैपटॉप, पूरा क्लाउड", "nav_search": "सब खोजो", "gsearch_title": "सब खोजो — हर table में एक साथ", "gsearch_note": "एक शब्द लिखो, तुम्हें दिखने वाली हर table में खोजेंगे। हिंदी समझकर खोज होती है — kitab लिखो तो किताब/पुस्तक भी मिलेगा। जो table तुम्हें नहीं दिखती, उसमें खोज भी नहीं होगी।", "gsearch_need_login": "इसके लिए पहले login चाहिए।", "gsearch_label": "क्या खोजना है?", "gsearch_placeholder": "जैसे: राम, kitab, उधार", "gsearch_searching": "खोज रहे हैं…", "gsearch_none": "कुछ नहीं मिला — शब्द बदलकर देखो।", "gsearch_summary": "{tables} table में {rows} row मिले", "gsearch_more": "और भी हैं — table खोलकर पूरी खोज करो", "gsearch_open": "Table खोलो", "gsearch_no_tables": "अभी कोई table नहीं है — पहले शुरुआत से table बनाओ।", "gsearch_capped": "पहली {n} tables में ही खोजा गया",
    "logout": "लॉगआउट", "nav_board": "सच्चा बोर्ड", "nav_tables": "तालिकाएँ",
    "nav_files": "फ़ाइलें", "nav_backup": "Backup", "nav_login": "लॉगिन",
    "status_title": "Server की हालत", "status_checking": "जाँच हो रही है…",
    "status_ok": "Server चल रहा है। सब ठीक है।", "status_bad": "Server से जवाब नहीं मिला।",
    "board_title": "सच्चा बोर्ड (Honest Board)",
    "board_note": "शून्य मतलब शून्य — कोई झूठा नंबर नहीं।",
    "tasks": "पूरे हुए काम", "users": "उपयोगकर्ता", "revenue": "कमाई", "cost": "खर्च",
    "board_source": "आंकड़ों का स्रोत", "board_generated": "ये आंकड़े ledger.jsonl + open-books.jsonl से बने हैं — हाथ से लिखे नहीं।", "board_unavailable": "बोर्ड के आंकड़े नहीं बन पाए — स्रोत फ़ाइल गायब या खराब है। कोई नंबर नहीं दिखाया जा रहा, झूठा नंबर कभी नहीं।", "board_categories": "श्रेणी के हिसाब से पूरे काम", "board_uncategorised": "बिना श्रेणी (शुरुआती entries)", "board_updated": "आख़िरी entry", "board_fetched_at": "आंकड़े लाए गए", "board_net": "बचत (कमाई − खर्च)", "board_progress": "कुल तरक्की", "board_running": "चल रहे काम", "board_rework": "फिर से करना है (Rework)", "board_rejected": "नामंज़ूर (Rejected)", "board_blocked": "रुके हुए (Blocked)", "board_ever_rejected": "कभी नामंज़ूर हुए (Ever rejected)", "board_ever_blocked": "कभी रुके हुए (Ever blocked)", "board_ever_note": "ऊपर वाले नामंज़ूर/रुके अभी की हालत हैं; \"कभी\" वाले पूरे इतिहास की गिनती हैं — बाद में ठीक हो जाने पर भी पुरानी असफलता छिपती नहीं।", "board_failures_note": "असफल और रुके काम भी यहीं दिखते हैं — छिपाए नहीं जाते। सुधार नई entry से होता है, पुरानी entry चुपचाप नहीं बदलती।", "board_ledger_link": "पूरा ledger देखो (हर काम का सबूत)", "board_md_link": "Board काग़ज़", "board_books_link": "खुला हिसाब (open books)", "ledger_title": "Ledger — पढ़ने लायक रूप में", "ledger_note": "ये वही generated काग़ज़ है जो कच्चा (raw) भी मिलता है — सिर्फ़ पढ़ने में आसान बनाया गया है। नंबर यहाँ हाथ से नहीं लिखे जाते।", "ledger_doc_ledger": "पूरा ledger", "ledger_doc_board": "Board काग़ज़", "ledger_doc_books": "खुला हिसाब", "ledger_raw": "कच्चा markdown देखो", "ledger_loading": "काग़ज़ लाया जा रहा है…", "ledger_failed": "काग़ज़ नहीं आया — कच्चा markdown वाला link फिर भी काम करेगा। कोई नंबर नहीं दिखाया जा रहा।", "ledger_back": "बोर्ड पर वापस", "ledger_truncated": "काग़ज़ बहुत बड़ा है, इसलिए यहाँ शुरुआती हिस्सा ही दिखा है — पूरा कच्चा markdown देखो।", "ledger_page_first": "पहला पेज", "ledger_page_prev": "पिछला पेज", "ledger_page_next": "अगला पेज", "ledger_page_last": "आख़िरी पेज", "ledger_page_info": "पेज {page} / {pages}", "ledger_pager_label": "Ledger के पेज", "ledger_search_label": "इस काग़ज़ में खोजो", "ledger_search_placeholder": "जैसे: audit, templates, BLOCKED…", "ledger_search_clear": "खोज साफ़ करो", "ledger_search_results": "{count} मिले — सिर्फ़ वही दिख रहे हैं", "ledger_search_none": "कुछ नहीं मिला — शब्द बदलकर देखो, या खोज साफ़ करो",
    "login_title": "लॉगिन करो", "email": "ईमेल", "password": "पासवर्ड",
    "login_btn": "लॉगिन", "go_setup": "पहली बार? पहला admin बनाओ",
    "setup_title": "पहला admin बनाओ",
    "setup_note": "Setup token server के console पर एक बार दिखता है। वही यहाँ डालो। Admin बनते ही setup हमेशा के लिए बंद हो जाएगा।",
    "setup_token": "Setup token", "setup_btn": "Admin बनाओ",
    "go_login": "पहले से admin है? लॉगिन करो",
    "tables_title": "तालिकाएँ (Tables)",
    "tables_note": "अपना डेटा रखो, REST API अपने-आप बनेगी। नई तालिका शुरू में सिर्फ़ admin के लिए खुली रहती है।",
    "tables_empty": "अभी कोई तालिका नहीं है। नीचे पहली तालिका बनाओ।",
    "quota_title": "जगह की सीमा (Quota)",
    "quota_note": "तुम्हारे rows कितनी जगह ले रहे हैं। गिनती वाली जगह असली file से थोड़ी ज़्यादा गिनी जाती है — खोज वाला text ज़्यादा गिना जाता है — खोज+सूची (indexed) वाला 16 गुना, सिर्फ़ खोज वाला 12 गुना, सिर्फ़ सूची वाला 4 गुना (खोज की प्रतियाँ) और हर row के 128 bytes। सीमा पूरी होने पर नए rows रुकेंगे, पुराने मिटाना हमेशा चलेगा।",
    "quota_loading": "गिनती लोड हो रही है…", "quota_refresh": "फिर गिनो",
    "quota_own_rows": "तुम्हारे rows", "quota_own_bytes": "तुम्हारी गिनती वाली जगह",
    "quota_of": "में से", "quota_no_cap": "कोई सीमा नहीं",
    "quota_per_table": "तालिका के हिसाब से (तुम्हारे rows)",
    "quota_admin_totals": "सभी तालिकाएँ कुल (सिर्फ़ admin)",
    "quota_all": "सब कुल", "quota_unavailable": "गिनती अभी नहीं मिली — फिर गिनो दबाओ।",
    "quota_rows_word": "rows",
    "create_table_title": "नई तालिका बनाओ",
    "table_name": "तालिका का नाम (छोटे अक्षर, जैसे grahak)",
    "add_column": "+ एक और column", "create_table_btn": "तालिका बनाओ",
    "column_name": "Column का नाम", "column_type": "प्रकार", "column_required": "ज़रूरी है",
    "reference_table": "किस तालिका से जुड़ेगा (reference)", "on_delete": "जुड़ी row मिटे तो", "on_delete_restrict": "मिटाना रोको (restrict)", "on_delete_set_null": "ख़ाना ख़ाली करो (set null)", "reference_hint": "नाम खोजकर जुड़ी row चुनो — सिर्फ़ वही rows दिखेंगी जो तुम्हें दिख सकती हैं",
    "reference_pick": "— चुनो —", "reference_search": "नाम या id खोजो",
    "reference_clear": "चुनाव हटाओ", "reference_loading": "सूची लोड हो रही है…",
    "reference_none": "कोई row नहीं मिली। पहले जुड़ी तालिका में row जोड़ो, या खोज बदलो।",
    "reference_no_match": "इस खोज से कोई row नहीं मिली।",
    "reference_truncated": "सूची लंबी है — खोजकर नाम छोटा करो, फिर चुनो।",
    "reference_selected": "चुना गया:", "reference_load_failed": "सूची लोड नहीं हुई। जुड़ी तालिका देखने की अनुमति जाँचो।",
    "remove_column": "हटाओ", "open_table": "खोलो", "columns_count": "columns",
    "back_tables": "← सभी तालिकाएँ", "rows_empty": "इस तालिका में अभी कोई row नहीं है।",
    "add_row_title": "नई row जोड़ो", "edit_row_title": "Row बदलो",
    "save_row": "Row सहेजो", "cancel_edit": "बदलाव रद्द करो", "confirm_ok": "ठीक है, आगे बढ़ो",
    "edit": "बदलो", "delete": "मिटाओ", "actions": "काम",
    "confirm_delete_row": "ये row हमेशा के लिए मिट जाएगी। पक्का?",
    "force_delete": "ज़बरदस्ती मिटाओ",
    "force_delete_warn": "चेतावनी: ये row दूसरी rows से जुड़ी हो सकती है। ज़बरदस्ती मिटाने पर जुड़ी rows का ये संबंध खाली (null) हो जाएगा — वे rows मिटेंगी नहीं। ज़रूरी (required) संबंध होगा तो server मना कर देगा। ये काम audit log में दर्ज होगा। आगे बढ़ें?",
    "force_delete_confirm2": "आख़िरी पुष्टि: row हमेशा के लिए मिटेगी और जुड़े संबंध खाली हो जाएँगे। पक्का ज़बरदस्ती मिटाएँ?",
    "force_delete_offer": "ये row जुड़ी हुई है, इसलिए सामान्य मिटाना रुका। admin के रूप में ज़बरदस्ती मिटाने का विकल्प देखना है?",
    "force_delete_preview": "असर देखो: {count} जुड़े संबंध खाली होंगे ({tables})। ज़रूरी संबंध: {required}। आगे बढ़ें?",
    "force_deleted": "ज़बरदस्ती मिटा दिया गया। {count} जुड़े संबंध खाली हुए ({tables})। Audit log में दर्ज है।",
    "force_deleted_none": "ज़बरदस्ती मिटा दिया गया। कोई जुड़ा संबंध खाली नहीं हुआ। Audit log में दर्ज है।",
    "confirm_delete_file": "ये फ़ाइल हमेशा के लिए मिट जाएगी। पक्का?",
    "files_title": "फ़ाइलें (Files)",
    "files_note": "फ़ोटो और दस्तावेज़ सुरक्षित जगह पर। खतरनाक फ़ाइलें server रोक देता है।",
    "choose_file": "फ़ाइल चुनो", "upload_btn": "Upload करो",
    "files_empty": "अभी कोई फ़ाइल नहीं है।",
    "preview_btn": "झलक देखो", "preview_title": "फ़ाइल की झलक",
    "preview_close": "झलक बंद करो", "preview_loading": "झलक लोड हो रही है…",
    "preview_unavailable": "इस फ़ाइल की झलक नहीं बन सकती। Download करके देखो।",
    "preview_truncated": "सिर्फ़ शुरुआत दिखाई जा रही है — पूरी फ़ाइल download करो।",
    "preview_dimensions": "आकार (pixels)", "preview_pages": "पेज",
    "preview_format": "प्रकार", "preview_entries": "अंदर की फ़ाइलें",
    "backup_title": "Backup — तुम्हारा डेटा, तुम्हारे पास",
    "backup_note": "पूरा डेटा एक फ़ाइल में। साधारण backup encrypted नहीं है — उसे pen-drive की तरह निजी जगह रखो। नीचे password वाला encrypted backup भी बना सकते हो।",
    "backup_create": "अभी backup बनाओ", "backup_empty": "अभी कोई backup नहीं बना है।",
    "backup_download_confirm": "ये backup encrypted नहीं है। जिसे ये फ़ाइल मिलेगी, उसे पूरा data मिलेगा। फिर भी download करो?",
    "restore_title": "Backup से restore करो",
    "restore_note": "पहले फ़ाइल की जाँच होगी। Restore करने पर अभी का data backup वाले data से बदल जाएगा — उससे पहले server अभी के data का safety backup खुद बनाएगा। Restore के बाद फिर से लॉगिन करना होगा।",
    "restore_file": "Backup फ़ाइल (.zip या .gbenc) चुनो", "restore_verify": "पहले जाँच करो",
    "restore_verifying": "जाँच हो रही है…", "restore_verified": "जाँच ठीक है। ये backup सही है।",
    "restore_created": "बना था", "restore_files_count": "फ़ाइलें", "restore_size": "आकार",
    "restore_confirm_label": "पक्का करने के लिए RESTORE लिखो",
    "restore_btn": "Restore करो — अभी का data बदल जाएगा",
    "restore_done": "Restore हो गया। फिर से लॉगिन करो।",
    "restore_need_verify": "पहले backup फ़ाइल की जाँच करो।",
    "restore_need_confirm": "पक्का करने के लिए RESTORE लिखो।",
    "backup_making": "Backup बन रहा है…", "download": "Download",
    "loading": "लोड हो रहा है…", "saved": "सहेज लिया गया।", "deleted": "मिटा दिया गया।",
    "uploaded": "फ़ाइल upload हो गई।", "backup_done": "Backup बन गया।",
    "backup_skipped_warn": "Backup बन गया, लेकिन {n} फ़ाइलें छूट गईं (backup के समय बदल गईं या साधारण फ़ाइल नहीं थीं): {names}। ये backup पूरा नहीं है — फिर से backup बनाओ।",
    "csv_preview_stale": "Mapping/mode बदल गया है — import से पहले फिर से जाँच करो।",
    "enc_backup_title": "Password वाला encrypted backup",
    "enc_backup_note": "ये backup password से बंद होगा। Password खो गया तो backup हमेशा के लिए गया — कोई recovery नहीं है। Password कहीं सुरक्षित लिखकर रखो।",
    "enc_backup_password": "Backup password (कम से कम 12 अक्षर)",
    "enc_backup_password2": "Password फिर से लिखो",
    "enc_backup_create": "Encrypted backup बनाओ",
    "enc_backup_done": "Encrypted backup बन गया। Password सुरक्षित रखो — खो गया तो backup गया।",
    "enc_backup_unavailable": "इस machine पर encrypted backup नहीं बन सकता (libsodium नहीं मिला)। साधारण backup encrypted नहीं होता — उसे निजी जगह रखो।",
    "enc_backup_confirm": "पक्का? Password खो गया तो ये backup हमेशा के लिए गया — कोई recovery नहीं है। Password सुरक्षित लिख लिया है?",
    "enc_password_weak": "Password कम से कम 12 अक्षर का रखो।",
    "enc_password_mismatch": "दोनों password अलग हैं। फिर से लिखो।",
    "enc_download_confirm": "ये encrypted backup है। Password के बिना ये नहीं खुलेगा — password खो गया तो backup गया। Download करो?",
    "restore_password": "Encrypted backup का password (.gbenc हो तो)",
    "backup_encrypted_badge": "encrypted — password चाहिए",
    "sched_title": "अपने-आप backup (Schedule)",
    "sched_note": "समय तय कर दो, server खुद backup बनाएगा। ये backup password से encrypted नहीं होगा — password machine पर रखना पड़ेगा और रखा हुआ password encryption को बेकार कर देता है। Encrypted backup नीचे से खुद बनाओ।",
    "sched_enabled": "अपने-आप backup चालू करो",
    "sched_cadence": "कितनी बार", "sched_daily": "रोज़", "sched_weekly": "हर हफ़्ते",
    "sched_weekday": "हफ़्ते का दिन (सिर्फ़ हर-हफ़्ते के लिए)",
    "weekday_mon": "सोमवार", "weekday_tue": "मंगलवार", "weekday_wed": "बुधवार",
    "weekday_thu": "गुरुवार", "weekday_fri": "शुक्रवार", "weekday_sat": "शनिवार",
    "weekday_sun": "रविवार",
    "sched_time": "समय (रात का समय अच्छा है, जैसे 02:30)",
    "sched_retention": "कितने scheduled backup रखो (1–100)",
    "sched_retention_note": "इससे ज़्यादा पुराने scheduled backup अपने-आप मिट जाएँगे। Schedule सिर्फ़ scheduled backup मिटाता है; खुद बनाए backup के सबसे नए 20 रखे जाते हैं, encrypted और safety backup नहीं मिटते।",
    "sched_save": "Schedule सहेजो", "sched_saved": "Schedule सहेज लिया गया।",
    "sched_run_now": "अभी एक scheduled backup चलाओ",
    "sched_run_queued": "Backup का काम लाइन में लग गया। थोड़ी देर बाद सूची फिर देखो।",
    "sched_status_on": "चालू है", "sched_status_off": "बंद है",
    "sched_last": "आख़िरी scheduled backup", "sched_next": "अगला backup",
    "sched_none": "अभी कोई नहीं", "sched_count": "रखे हुए scheduled backup",
    "sched_last_run": "आख़िरी कोशिश", "sched_failures": "हाल की नाकामियाँ",
    "sched_no_failures": "कोई नाकामी नहीं है।",
    "sched_pruned": "{n} पुराने scheduled backup मिटाए गए।",
    "sched_invalid": "Schedule की जानकारी सही नहीं है। समय और संख्या जाँचो।",
    "nav_reports": "रिपोर्ट (Reports)",
    "nav_activity": "हाल की गतिविधि", "activity_title": "हाल की गतिविधि (सिर्फ़ admin)", "activity_note": "इस machine पर हाल में क्या हुआ — login, backup, table/row के बदलाव। सिर्फ़ कौन, क्या और कब दिखता है; किसी row का data या छिपी जानकारी नहीं।", "activity_need_login": "गतिविधि देखने के लिए पहले admin login चाहिए।", "activity_need_admin": "तुम login हो, पर गतिविधि सिर्फ़ admin देख सकता है। Admin से कहो।", "activity_summary": "आख़िरी {shown} घटनाएँ (कुल {total}) — इनमें {fail} नहीं हुईं / रोकी गईं।", "activity_report_strip": "आख़िरी रिपोर्ट: {when} बनी, कुल {reports} रिपोर्ट रखी हैं। पूरी गिनती रिपोर्ट page पर है।", "activity_report_none": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "activity_filter_label": "शब्द से खोजो (कौन / क्या)", "activity_filter_result": "नतीजा", "activity_filter_all": "सभी", "activity_ok": "हो गया", "activity_fail": "नहीं हुआ / रोका गया", "activity_showing": "{shown}/{total} दिख रही हैं", "activity_no_match": "कोई घटना नहीं मिली — खोज बदलकर देखो।", "activity_empty": "अभी कोई गतिविधि दर्ज नहीं है। Login या backup जैसा काम होते ही यहाँ दिखेगा।", "activity_refresh": "ताज़ा हालत देखो", "nav_settings": "सेटिंग्स का हाल", "settings_title": "सेटिंग्स का हाल (सिर्फ़ admin)", "settings_note": "एक जगह सारी मुख्य सेटिंग्स का हाल — सिर्फ़ देखने के लिए। बदलना हो तो नीचे दिए page पर जाओ। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है, नंबर नहीं बनाया गया।", "settings_need_login": "इसके लिए पहले login चाहिए।", "settings_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "settings_refresh": "ताज़ा हालत देखो", "settings_unknown": "पता नहीं चला", "settings_on": "चालू", "settings_off": "बंद", "settings_language": "भाषा", "settings_account": "तुम्हारा account", "settings_version": "GharBase version", "settings_bind": "कहाँ से खुलता है", "settings_bind_loopback": "सिर्फ़ इसी machine से", "settings_bind_public": "बाहर से भी (public bind)", "settings_proxy": "Trusted proxy", "settings_disk": "Disk", "settings_disk_ok": "ठीक है", "settings_disk_low": "जगह कम है — backup हटाओ या disk बढ़ाओ", "settings_backup_sched": "अपने-आप backup", "settings_report_sched": "अपने-आप report", "settings_encryption": "Encrypted backup", "settings_encryption_yes": "इस machine पर बन सकता है", "settings_encryption_no": "इस machine पर नहीं बन सकता", "settings_sched_line": "{cadence} {time} बजे · {retention} रखे जाएँगे · अगला: {next}", "settings_change_backup": "Backup page पर बदलो", "settings_change_reports": "Report page पर बदलो", "settings_change_account": "सुरक्षा (Account) page पर बदलो", "nav_uov": "Users का हाल", "uov_title": "Users का हाल (सिर्फ़ admin)", "uov_note": "एक नज़र में कितने users हैं, कितने चालू हैं और कितने admin हैं। यहाँ सिर्फ़ गिनती दिखती है — किसी का email नहीं। User चालू/बंद करना हो तो सुरक्षा (Account) page पर जाओ।", "uov_need_login": "Users का हाल देखने के लिए पहले admin login चाहिए।", "uov_need_admin": "तुम login हो, पर users का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "uov_unknown": "पता नहीं चला", "uov_total": "कुल users", "uov_active": "चालू users", "uov_inactive": "बंद users", "uov_admins": "Admin (चालू/कुल)", "uov_members": "Member (चालू/कुल)", "uov_recent": "पिछले 30 दिन में नए users", "uov_newest": "सबसे नया user कब बना", "uov_none": "अभी कोई user नहीं है", "uov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "uov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "uov_warn_one_admin": "सिर्फ़ एक चालू admin है — वो account बंद हुआ तो कोई admin नहीं बचेगा। दूसरा admin बनाना सोचो।", "uov_warn_inactive": "{n} users बंद हैं — ज़रूरत न हो तो ठीक है, चालू करना हो तो Account page देखो।", "uov_warn_no_member": "अभी कोई member नहीं है — सिर्फ़ admin ही इस machine को इस्तेमाल कर रहा है।", "uov_manage": "सुरक्षा (Account) page पर users संभालो", "uov_refresh": "ताज़ा हालत देखो", "nav_tablesov": "तालिकाओं का हाल", "tablesov_title": "तालिकाओं का हाल (सिर्फ़ admin)", "tablesov_note": "एक नज़र में सारी तालिकाएँ: कितनी हैं, कितने column, कौन पढ़/लिख सकता है। सिर्फ़ गिनती दिखती है — किसी row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "tablesov_need_login": "इसके लिए पहले login चाहिए।", "tablesov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "tablesov_refresh": "ताज़ा हालत देखो", "tablesov_unknown": "पता नहीं चला", "tablesov_total": "कुल तालिकाएँ", "tablesov_described": "जिनका हाल पढ़ा गया", "tablesov_columns": "कुल column (छिपे समेत)", "tablesov_hidden": "छिपे column", "tablesov_public_read": "सबके लिए खुली पढ़ने वाली (public read)", "tablesov_public_write": "सबके लिए खुली लिखने वाली (public write)", "tablesov_member_read": "Member पढ़ सकते हैं", "tablesov_owner_only": "सिर्फ़ मालिक की rows (owner-only)", "tablesov_warnings": "Schema चेतावनियाँ", "tablesov_report_rows": "आख़िरी रिपोर्ट में कुल rows", "tablesov_report_when": "आख़िरी रिपोर्ट कब बनी", "tablesov_open_tables": "तालिकाएँ page खोलो", "tablesov_open_reports": "Report page खोलो", "tablesov_warn_none": "कोई तालिका नहीं है — तालिकाएँ page से पहली बनाओ।", "tablesov_warn_public_write": "{n} तालिका सबके लिए लिखने को खुली है — पक्का करो कि यही चाहिए।", "tablesov_warn_warnings": "{n} schema चेतावनी है — तालिका खोलकर देखो।", "tablesov_warn_partial": "{n} तालिका का हाल नहीं पढ़ा गया (पहली 50 ही पढ़ी जाती हैं, या कोई पढ़ने में रुकी)।", "tablesov_ok_all": "सब ठीक लग रहा है।", "tablesov_warn_count": "{n} बात पर ध्यान दो:", "nav_filesov": "फ़ाइलों का हाल", "filesov_title": "फ़ाइलों का हाल (सिर्फ़ admin)", "filesov_note": "एक नज़र में फ़ाइलें: तुम्हारी कितनी हैं, कितनी जगह लेती हैं, और आख़िरी रिपोर्ट में सब users की कुल फ़ाइलें। सिर्फ़ गिनती दिखती है — किसी फ़ाइल का नाम नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "filesov_need_login": "इसके लिए पहले login चाहिए।", "filesov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "filesov_refresh": "ताज़ा हालत देखो", "filesov_unknown": "पता नहीं चला", "filesov_own_count": "तुम्हारी फ़ाइलें (दिखीं)", "filesov_own_size": "तुम्हारी फ़ाइलों की कुल जगह", "filesov_images": "तस्वीरें (तुम्हारी)", "filesov_docs": "दस्तावेज़ (तुम्हारी)", "filesov_other": "बाकी फ़ाइलें (तुम्हारी)", "filesov_largest": "सबसे बड़ी फ़ाइल (तुम्हारी)", "filesov_newest": "सबसे नई फ़ाइल कब आई (तुम्हारी)", "filesov_report_total": "आख़िरी रिपोर्ट में कुल फ़ाइलें (सब users)", "filesov_report_bytes": "आख़िरी रिपोर्ट में कुल जगह (सब users)", "filesov_report_new": "रिपोर्ट के समय में नई फ़ाइलें", "filesov_report_when": "आख़िरी रिपोर्ट कब बनी", "filesov_open_files": "फ़ाइलें page खोलो", "filesov_open_reports": "Report page खोलो", "filesov_warn_none": "तुम्हारी कोई फ़ाइल नहीं है — फ़ाइलें page से पहली डालो।", "filesov_warn_partial": "सिर्फ़ पहली 100 फ़ाइलें पढ़ी गईं — उससे ज़्यादा हों तो गिनती अधूरी है।", "filesov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी — सब users की कुल गिनती रिपोर्ट बनने पर दिखेगी।", "filesov_ok_all": "सब ठीक लग रहा है।", "filesov_warn_count": "{n} बात पर ध्यान दो:", "activity_by": "किसने: {actor}", "activity_target": "किस पर: {target}", "nav_jobsov": "कामों का हाल", "jobsov_title": "कामों का हाल (सिर्फ़ admin)", "jobsov_note": "एक नज़र में पीछे चलने वाले काम: कितने कतार में हैं, कितने हो गए, कितने अटके/हार गए और तय समय वाले काम चालू हैं या नहीं। सिर्फ़ गिनती दिखती है — किसी काम का data या गलती का ब्योरा नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "jobsov_need_login": "इसके लिए पहले login चाहिए।", "jobsov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "jobsov_refresh": "ताज़ा हालत देखो", "jobsov_unknown": "पता नहीं चला", "jobsov_total": "कुल काम", "jobsov_queued": "कतार में", "jobsov_running": "चल रहे हैं", "jobsov_done": "हो गए", "jobsov_dead": "हार गए (dead)", "jobsov_zombie": "अटके हुए धागे (zombie)", "jobsov_shown": "हाल के काम जिनका हाल पढ़ा गया", "jobsov_with_error": "इनमें गलती दर्ज है", "jobsov_retried": "इनमें दोबारा कोशिश हुई", "jobsov_registered": "दर्ज कामों के प्रकार", "jobsov_schedules": "तय समय वाले काम (कुल)", "jobsov_sched_on": "इनमें चालू", "jobsov_next": "अगला तय काम कब", "jobsov_last_fired": "आख़िरी तय काम कब चला", "jobsov_recovered": "शुरू में ठीक किए गए काम", "jobsov_newest": "सबसे नया काम कब बना", "jobsov_open_jobs": "काम (Jobs) page खोलो", "jobsov_open_health": "मशीन की हालत खोलो", "jobsov_warn_dead": "{n} काम हार गए हैं — Jobs page पर देखो क्यों।", "jobsov_warn_zombie": "{n} धागे अटके हैं — मशीन की हालत page देखो, ज़रूरत हो तो server दोबारा चालू करो।", "jobsov_warn_queued": "{n} काम कतार में हैं पर कोई चल नहीं रहा — थोड़ी देर में फिर देखो, फिर भी रुके हों तो Jobs page देखो।", "jobsov_warn_sched_off": "तय समय वाले काम हैं पर कोई चालू नहीं — backup/report अपने-आप नहीं बनेंगे।", "jobsov_ok_all": "सब ठीक लग रहा है।", "jobsov_warn_count": "{n} बात पर ध्यान दो:", "nav_backupov": "Backup का हाल", "backupov_title": "Backup का हाल (सिर्फ़ admin)", "backupov_note": "एक नज़र में backup: कुल कितने हैं, कितने plain और कितने encrypted हैं, अपने-आप backup चालू है या नहीं और आख़िरी बार कब बना। सिर्फ़ गिनती दिखती है — किसी backup का नाम नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "backupov_need_login": "इसके लिए पहले login चाहिए।", "backupov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "backupov_refresh": "ताज़ा हालत देखो", "backupov_unknown": "पता नहीं चला", "backupov_total": "कुल backup", "backupov_plain": "Plain backup (encrypted नहीं)", "backupov_encrypted": "Encrypted backup", "backupov_scheduled": "अपने-आप बने backup", "backupov_scheduled_size": "अपने-आप बने backup की कुल जगह", "backupov_last_when": "आख़िरी अपने-आप backup कब बना", "backupov_last_size": "आख़िरी अपने-आप backup की जगह", "backupov_sched": "अपने-आप backup", "backupov_on": "चालू", "backupov_off": "बंद", "backupov_cadence": "कितनी बार", "backupov_daily": "रोज़", "backupov_weekly": "हफ़्ते में एक बार", "backupov_retention": "कितने रखे जाएँगे", "backupov_next": "अगला अपने-आप backup कब", "backupov_last_run": "आख़िरी कोशिश का हाल", "backupov_last_run_when": "आख़िरी कोशिश कब हुई", "backupov_failures": "हाल की नाकाम कोशिशें", "backupov_encryption": "Encrypted backup इस machine पर", "backupov_enc_yes": "बन सकता है", "backupov_enc_no": "नहीं बन सकता", "backupov_open_backup": "Backup page खोलो", "backupov_open_health": "मशीन की हालत खोलो", "backupov_warn_none": "कोई backup नहीं है — Backup page से पहला बनाओ।", "backupov_warn_sched_off": "अपने-आप backup बंद है — backup सिर्फ़ हाथ से बनेगा। चालू करना हो तो Backup page देखो।", "backupov_warn_no_scheduled": "अपने-आप backup चालू है पर अभी एक भी नहीं बना — अगली बार का समय नीचे देखो।", "backupov_warn_failures": "{n} हाल की कोशिश नाकाम हुई — Backup page पर ब्योरा देखो।", "backupov_warn_plain_only": "सारे backup plain हैं, कोई encrypted नहीं — plain backup की file जिसके पास हो, वो उसे पढ़ सकता है।", "backupov_ok_all": "सब ठीक लग रहा है।", "backupov_warn_count": "{n} बात पर ध्यान दो:", "nav_whov": "Webhook का हाल", "nav_repov": "रिपोर्ट का हाल", "repov_title": "रिपोर्ट का हाल (सिर्फ़ admin)", "repov_note": "एक नज़र में अपने-आप बनने वाली रिपोर्ट: चालू है या नहीं, कितनी रिपोर्ट रखी हैं, आख़िरी रिपोर्ट कब बनी और उसमें कुल गिनती क्या थी। सिर्फ़ गिनती दिखती है — किसी रिपोर्ट का नाम या गलती का ब्योरा नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "repov_need_login": "इसके लिए पहले admin login चाहिए।", "repov_need_admin": "तुम login हो, पर रिपोर्ट का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "repov_unknown": "पता नहीं चला", "repov_on": "चालू", "repov_off": "बंद", "repov_daily": "रोज़", "repov_weekly": "हर हफ़्ते", "repov_sched": "अपने-आप रिपोर्ट", "repov_cadence": "कितनी बार", "repov_time": "समय", "repov_retention": "कितनी रिपोर्ट रखी जाएँगी", "repov_deliver": "Local outbox में copy", "repov_next": "अगली रिपोर्ट कब बनेगी", "repov_last_fired": "Schedule आख़िरी बार कब चला", "repov_history": "रखी हुई रिपोर्ट (दिख रही)", "repov_hist_daily": "इनमें रोज़ वाली", "repov_hist_weekly": "इनमें हर-हफ़्ते वाली", "repov_hist_size": "इन रिपोर्ट की कुल जगह", "repov_oldest": "सबसे पुरानी दिख रही रिपोर्ट कब की", "repov_newest": "सबसे नई रिपोर्ट कब बनी", "repov_latest_when": "आख़िरी रिपोर्ट कब बनी", "repov_period": "आख़िरी रिपोर्ट का समय-खंड (घंटे)", "repov_tables": "आख़िरी रिपोर्ट: तालिकाएँ", "repov_rows": "आख़िरी रिपोर्ट: कुल rows", "repov_new_rows": "आख़िरी रिपोर्ट: नए rows", "repov_updated_rows": "आख़िरी रिपोर्ट: बदले rows", "repov_skipped": "आख़िरी रिपोर्ट: छूटी तालिकाएँ", "repov_users": "आख़िरी रिपोर्ट: users (चालू/कुल)", "repov_users_new": "आख़िरी रिपोर्ट: नए users", "repov_files": "आख़िरी रिपोर्ट: फ़ाइलें (कुल/जगह)", "repov_files_new": "आख़िरी रिपोर्ट: नई फ़ाइलें", "repov_jobs": "आख़िरी रिपोर्ट: काम (कतार/चल रहे/हो गए/हार गए)", "repov_backup": "आख़िरी रिपोर्ट: अपने-आप backup", "repov_backup_count": "आख़िरी रिपोर्ट: अपने-आप बने backup", "repov_backup_age": "आख़िरी रिपोर्ट: आख़िरी backup कितने घंटे पुराना था", "repov_failures": "हाल की नाकाम कोशिशें", "repov_fail_dead": "इनमें पूरी तरह हार गईं", "repov_fail_attempts": "सबसे ज़्यादा कोशिशें किसी एक पर", "repov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "repov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "repov_warn_none": "अभी कोई रिपोर्ट नहीं बनी है — Report page से पहली रिपोर्ट बनाओ।", "repov_warn_sched_off": "अपने-आप रिपोर्ट बंद है — नई रिपोर्ट अपने-आप नहीं बनेगी।", "repov_warn_no_report_yet": "Schedule चालू है पर अभी एक भी रिपोर्ट नहीं बनी — अगली तय समय पर बनेगी, या Report page से अभी बनाओ।", "repov_warn_failures": "{n} हाल की कोशिशें नाकाम हुईं — ब्योरा Report page पर देखो।", "repov_warn_partial": "सिर्फ़ आख़िरी 20 रिपोर्ट की गिनती है — इससे पुरानी यहाँ नहीं गिनीं।", "repov_warn_retention_full": "रखी रिपोर्ट retention की सीमा पर हैं — नई बनते ही सबसे पुरानी मिट जाएगी।", "repov_open_reports": "Report page खोलो", "repov_open_health": "मशीन की हालत खोलो", "repov_refresh": "ताज़ा हालत देखो", "nav_actov": "गतिविधि का हाल", "actov_title": "गतिविधि का हाल (सिर्फ़ admin)", "actov_note": "एक नज़र में हाल की गतिविधि की गिनती: कितनी घटनाएँ, कितनी नहीं हुईं, किस तरह की। सिर्फ़ गिनती दिखती है — किसी का नाम/email या target नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "actov_need_login": "गतिविधि का हाल देखने के लिए पहले admin login चाहिए।", "actov_need_admin": "तुम login हो, पर गतिविधि का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "actov_refresh": "ताज़ा हालत देखो", "actov_unknown": "पता नहीं चला", "actov_total": "कुल घटनाएँ (audit log)", "actov_shown": "जाँची गई आख़िरी घटनाएँ", "actov_ok": "हो गईं", "actov_fail": "नहीं हुईं / रोकी गईं", "actov_actors": "अलग-अलग लोग (गिनती)", "actov_kinds": "अलग-अलग तरह की घटनाएँ", "actov_last24": "पिछले 24 घंटे में", "actov_last7": "पिछले 7 दिन में", "actov_newest": "सबसे नई घटना कब", "actov_oldest": "जाँची गई सबसे पुरानी घटना कब", "actov_auth": "Login/सुरक्षा घटनाएँ", "actov_backup": "Backup घटनाएँ", "actov_data": "Table/row/data घटनाएँ", "actov_file": "File घटनाएँ", "actov_user": "User/permission घटनाएँ", "actov_report_ev": "Report घटनाएँ", "actov_webhook": "Webhook घटनाएँ", "actov_other": "बाकी घटनाएँ", "actov_reports": "रखी रिपोर्ट", "actov_report_when": "आख़िरी रिपोर्ट कब बनी", "actov_open_activity": "हाल की गतिविधि page खोलो", "actov_open_reports": "रिपोर्ट का हाल खोलो", "actov_warn_none": "अभी कोई गतिविधि दर्ज नहीं है। Login या backup जैसा काम होते ही यहाँ गिनती दिखेगी।", "actov_warn_fail": "{n} घटनाएँ नहीं हुईं / रोकी गईं — गतिविधि page पर देखो कौन-सी।", "actov_warn_partial": "सिर्फ़ आख़िरी {n} घटनाएँ जाँची गईं, कुल इससे ज़्यादा हैं — ये गिनती उसी हिस्से की है।", "actov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "actov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "actov_warn_count": "{n} बातों पर ध्यान दो —", "nav_searchov": "खोज का हाल", "searchov_title": "खोज का हाल (सिर्फ़ admin)", "searchov_note": "एक नज़र में खोज कितनी तैयार है: कितनी tables में खोज चल सकती है, कितने column खोजे जा सकते हैं, और कितनी tables सबको/member को दिखती हैं। सिर्फ़ गिनती दिखती है — किसी table/column का नाम या row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "searchov_need_login": "इसके लिए पहले login चाहिए।", "searchov_need_admin": "खोज का हाल सिर्फ़ admin देख सकता है।", "searchov_unknown": "पता नहीं चला", "searchov_total": "कुल tables", "searchov_described": "जाँची गई tables", "searchov_unread": "नहीं जाँच पाए", "searchov_with": "खोज चल सकने वाली tables", "searchov_without": "बिना खोज वाली tables", "searchov_searchable_cols": "खोजे जा सकने वाले column", "searchov_text_cols": "लिखावट (text) column", "searchov_cols": "कुल column", "searchov_hidden": "छिपे column", "searchov_indexed": "Index वाले column", "searchov_public_read": "सबको दिखने वाली tables", "searchov_member_read": "Member को दिखने वाली tables", "searchov_admin_read": "सिर्फ़ admin को दिखने वाली tables", "searchov_owner_only": "अपनी row ही दिखने वाली tables", "searchov_report_rows": "आख़िरी report में कुल rows", "searchov_report_when": "आख़िरी report कब बनी", "searchov_open_search": "सब खोजो page खोलो", "searchov_open_tables": "तालिकाओं का हाल खोलो", "searchov_refresh": "ताज़ा हालत देखो", "searchov_warn_none": "अभी कोई table नहीं है — खोजने को कुछ नहीं है। पहले table बनाओ।", "searchov_warn_without": "{n} table(s) में खोज चलने वाला कोई column नहीं है — वहाँ खोज धीमी या अधूरी रह सकती है।", "searchov_warn_public": "{n} table(s) सबको दिखती हैं — उनकी खोज भी सबके लिए खुली है, जाँच लो कि यही चाहिए था।", "searchov_warn_partial": "{n} table(s) की जानकारी नहीं पढ़ पाए — ऊपर की गिनती अधूरी है।", "searchov_ok_all": "सब ठीक लग रहा है।", "searchov_warn_count": "{n} बात(ें) देखनी हैं:", "whov_title": "Webhook का हाल (सिर्फ़ admin)", "whov_note": "एक नज़र में बाहर सूचना भेजने वाले webhook: कितने चालू हैं, कितनी delivery लाइन में/पहुँची/हार गईं, और कितना data बाहर जाने को चुना है। सिर्फ़ गिनती दिखती है — किसी webhook का नाम, पता या secret नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "whov_need_login": "इसके लिए पहले login चाहिए।", "whov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "whov_refresh": "ताज़ा हालत देखो", "whov_unknown": "पता नहीं चला", "whov_service": "Webhook सेवा", "whov_on": "चालू", "whov_off": "बंद", "whov_total": "कुल webhook", "whov_enabled": "चालू webhook", "whov_disabled": "बंद webhook", "whov_pending": "लाइन में delivery", "whov_delivered": "पहुँची delivery", "whov_dead": "हार गई delivery", "whov_all_tables": "सभी tables पर सूचना वाले", "whov_scoped": "चुनी tables पर ही सूचना वाले", "whov_only_id": "सिर्फ़ id बाहर भेजने वाले", "whov_with_fields": "fields भी बाहर भेजने वाले", "whov_ev_created": "नई row पर सूचना वाले", "whov_ev_updated": "Row बदलने पर सूचना वाले", "whov_ev_deleted": "Row मिटने पर सूचना वाले", "whov_streak_hooks": "लगातार हार रहे webhook", "whov_streak_max": "सबसे लंबी लगातार हार", "whov_outbox": "लाइन का आकार (outbox)", "whov_outbox_budget": "लाइन की सीमा", "whov_threads": "चल रहे भेजने वाले धागे (सीमा समेत)", "whov_abandoned": "छोड़े गए धागे कुल", "whov_rejected": "रोकी गई कोशिशें कुल", "whov_newest": "सबसे नया webhook कब बना", "whov_open_webhooks": "Webhook page खोलो", "whov_open_health": "मशीन की हालत खोलो", "whov_warn_none": "अभी कोई webhook नहीं है — जब तक कोई webhook नहीं, बाहर कोई call नहीं जाती। बनाना हो तो Webhook page खोलो।", "whov_warn_all_off": "Webhook हैं पर कोई चालू नहीं — बाहर सूचना नहीं जा रही।", "whov_warn_dead": "{n} delivery हार गई हैं — Webhook page पर पता जाँचो।", "whov_warn_streak": "{n} webhook लगातार हार रहे हैं — पता ठीक न हुआ तो वे अपने-आप बंद हो जाएँगे।", "whov_warn_service_off": "Webhook सेवा बंद है पर webhook बने हैं — सूचना नहीं जाएगी।", "whov_warn_outbox": "लाइन (outbox) अपनी सीमा के पास है — हार रही delivery साफ़ करो या पता ठीक करो।", "whov_ok_all": "सब ठीक लग रहा है।", "whov_warn_count": "{n} बात पर ध्यान दो:", "nav_healthov": "सेहत का हाल", "healthov_title": "सेहत का हाल (सिर्फ़ admin)", "healthov_note": "एक नज़र में पूरी machine की सेहत: server, disk, काम, backup और report schedule, webhook और कुल गिनती। सिर्फ़ गिनती दिखती है — किसी का नाम, पता या data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "healthov_need_login": "सेहत का हाल देखने के लिए पहले admin login चाहिए।", "healthov_need_admin": "तुम login हो, पर सेहत का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "healthov_unknown": "पता नहीं चला", "healthov_server": "Server", "healthov_ok": "चल रहा है", "healthov_version": "Version", "healthov_uptime": "कब से चल रहा है", "healthov_uptime_m": "{m} मिनट", "healthov_uptime_h": "{h} घंटे {m} मिनट", "healthov_bind": "कहाँ से खुलता है", "healthov_bind_loopback": "सिर्फ़ इसी machine से", "healthov_bind_public": "बाहर से भी (public bind)", "healthov_disk": "Disk", "healthov_disk_ok": "ठीक है", "healthov_disk_low": "जगह कम है", "healthov_jobs": "काम (लाइन/चल रहे/हो गए/हार गए)", "healthov_zombie": "अटके काम-धागे", "healthov_job_kinds": "तय कामों के प्रकार", "healthov_hooks": "Operator hooks", "healthov_audit": "गतिविधि घटनाएँ", "healthov_webhooks": "Webhook", "healthov_backup_sched": "अपने-आप backup", "healthov_backup_total": "कुल backup", "healthov_backup_age": "आख़िरी backup कितने घंटे पहले", "healthov_report_sched": "अपने-आप report", "healthov_report_when": "आख़िरी report कब बनी", "healthov_totals": "कुल (tables/rows/users/files)", "healthov_on": "चालू", "healthov_off": "बंद", "healthov_open_health": "मशीन की हालत खोलो", "healthov_open_backups": "Backup का हाल खोलो", "healthov_refresh": "ताज़ा हालत देखो", "healthov_warn_setup": "पहला admin अभी बनाना बाकी है।", "healthov_warn_disk": "Disk में जगह कम है — backup हटाओ या disk बढ़ाओ।", "healthov_warn_dead": "{n} काम हार गए हैं — कामों का हाल देखो।", "healthov_warn_zombie": "{n} काम-धागे अटके हैं।", "healthov_warn_public": "Server बाहर से भी खुलता है — ज़रूरत न हो तो सिर्फ़ इसी machine तक रखो।", "healthov_warn_backup_off": "अपने-आप backup बंद है।", "healthov_warn_report_off": "अपने-आप report बंद है।", "healthov_warn_no_report": "अभी कोई report नहीं बनी है।", "healthov_warn_backup_none": "आख़िरी report में कोई backup नहीं दिखा।", "healthov_warn_backup_stale": "आख़िरी backup {n} घंटे पहले का है — नया backup सोचो।", "healthov_warn_failures": "हाल में {n} backup कोशिशें नाकाम हुईं।", "healthov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "healthov_warn_count": "{n} बातों पर ध्यान दो —", "nav_setov": "सुरक्षा-सेटिंग का हाल", "setov_title": "सुरक्षा-सेटिंग का हाल (सिर्फ़ admin)", "setov_note": "एक नज़र में पूरी सुरक्षा-सेटिंग: कहाँ से खुलता है, कितने admin/member चालू हैं, तालिकाएँ कौन पढ़/लिख सकता है, webhook कितने चालू हैं और backup/report schedule। सिर्फ़ गिनती दिखती है — किसी का नाम, email, पता या data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "setov_need_login": "इसके लिए पहले login चाहिए।", "setov_need_admin": "ये हाल सिर्फ़ admin देख सकता है।", "setov_unknown": "पता नहीं चला", "setov_on": "चालू", "setov_off": "बंद", "setov_bind": "कहाँ से खुलता है", "setov_bind_loopback": "सिर्फ़ इसी machine से", "setov_bind_public": "बाहर से भी (public bind)", "setov_proxy": "Trusted proxy", "setov_setup": "पहला setup", "setov_setup_done": "हो गया", "setov_setup_pending": "अभी बाकी है", "setov_users": "Users (चालू/कुल)", "setov_admins": "Admin (चालू/कुल)", "setov_members": "Member (चालू/कुल)", "setov_tables": "तालिकाएँ (जाँची/कुल)", "setov_public_read": "सबके लिए खुली पढ़ने वाली तालिकाएँ", "setov_public_write": "सबके लिए खुली लिखने वाली तालिकाएँ", "setov_member_read": "सिर्फ़ member पढ़ सकें ऐसी तालिकाएँ", "setov_owner_only": "सिर्फ़ मालिक की rows वाली तालिकाएँ", "setov_hidden": "छिपे column", "setov_webhooks": "Webhook (चालू/कुल)", "setov_wh_all": "सारी तालिकाओं पर सूचना भेजने वाले चालू webhook", "setov_wh_fields": "Fields समेत सूचना भेजने वाले चालू webhook", "setov_backup_sched": "अपने-आप backup", "setov_report_sched": "अपने-आप report", "setov_encryption": "Encrypted backup", "setov_enc_yes": "इस machine पर बन सकता है", "setov_enc_no": "इस machine पर नहीं बन सकता", "setov_backups": "Backup (सादा/encrypted)", "setov_refresh": "ताज़ा हालत देखो", "setov_open_settings": "सेटिंग्स का हाल खोलो", "setov_open_account": "सुरक्षा (Account) खोलो", "setov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "setov_warn_count": "{n} बातों पर ध्यान दो —", "setov_warn_setup": "पहला setup अभी बाकी है।", "setov_warn_public": "ये बाहर से भी खुलता है (public bind) — ज़रूरत न हो तो सिर्फ़ इसी machine तक रखो।", "setov_warn_one_admin": "सिर्फ़ एक (या कोई नहीं) चालू admin है — वो account बंद हुआ तो कोई admin नहीं बचेगा।", "setov_warn_public_write": "{n} तालिकाओं में बिना login लिखा जा सकता है — पक्का हो तो ही रखो।", "setov_warn_backup_off": "अपने-आप backup बंद है।", "setov_warn_report_off": "अपने-आप report बंद है।", "setov_warn_plain_only": "सारे backup सादे हैं, एक भी encrypted नहीं — copy कहीं और रखो तो encrypted सोचो।", "setov_warn_wh_all": "{n} चालू webhook सारी तालिकाओं की सूचना भेजते हैं — ज़रूरत भर की तालिकाएँ चुनना सुरक्षित है।", "setov_warn_partial": "सिर्फ़ पहली 50 तालिकाएँ जाँचीं, {n} बाकी हैं — गिनती अधूरी हो सकती है।", "nav_schov": "ढाँचे का हाल", "schov_title": "तालिका-ढाँचे का हाल (सिर्फ़ admin)", "schov_note": "एक नज़र में तालिकाओं का ढाँचा: column किस तरह के हैं, कितने ज़रूरी/अलग (unique) हैं, और तालिकाएँ आपस में कैसे जुड़ी हैं। सिर्फ़ गिनती दिखती है — किसी तालिका या column का नाम और row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "schov_need_login": "ढाँचे का हाल देखने के लिए पहले admin login चाहिए।", "schov_need_admin": "तुम login हो, पर ढाँचे का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "schov_unknown": "पता नहीं चला", "schov_total": "कुल तालिकाएँ", "schov_described": "जाँची गई तालिकाएँ", "schov_columns": "कुल column", "schov_avg_cols": "हर तालिका में औसत column", "schov_widest": "सबसे चौड़ी तालिका के column", "schov_narrowest": "सबसे छोटी तालिका के column", "schov_text": "लिखावट (text) column", "schov_number": "नंबर column", "schov_bool": "हाँ/नहीं (bool) column", "schov_datetime": "तारीख़-समय column", "schov_json": "JSON column", "schov_reference": "दूसरी तालिका से जुड़े column", "schov_required": "ज़रूरी (required) column", "schov_unique": "अलग रहने वाले (unique) column", "schov_indexed": "Index वाले column", "schov_searchable": "खोज में आने वाले column", "schov_hidden": "छिपे column", "schov_managed": "सिर्फ़ server/admin भरने वाले column", "schov_defaults": "अपने-आप भरे जाने वाले (default) column", "schov_ref_tables": "जुड़ाव वाली तालिकाएँ", "schov_self_ref": "खुद से जुड़ी तालिकाएँ", "schov_set_null": "जुड़ाव हटने पर खाली होने वाले column", "schov_restrict": "जुड़ाव हटने से रोकने वाले column", "schov_no_required_tables": "बिना ज़रूरी column वाली तालिकाएँ", "schov_warnings": "ढाँचे की चेतावनियाँ", "schov_report_tables": "आख़िरी रिपोर्ट में तालिकाएँ", "schov_report_when": "आख़िरी रिपोर्ट कब बनी", "schov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "schov_warn_none": "अभी कोई तालिका नहीं है — तालिकाएँ page से पहली तालिका बनाओ।", "schov_warn_partial": "सिर्फ़ पहली 50 तालिकाएँ जाँचीं, {n} बाकी हैं — गिनती अधूरी हो सकती है।", "schov_warn_no_required": "किसी column को ज़रूरी नहीं रखा गया — खाली row भी बन सकती है।", "schov_warn_set_null": "{n} जुड़ाव ऐसे हैं कि जुड़ी row हटने पर column खाली हो जाएगा — ये जानकर रखा है तो ठीक है।", "schov_warn_json": "आधे से ज़्यादा column JSON हैं — उनमें खोज और जाँच मुश्किल होती है।", "schov_warn_warnings": "ढाँचे में {n} चेतावनियाँ हैं — तालिकाएँ page पर हर तालिका खोलकर देखो।", "schov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "schov_open_tables": "तालिकाएँ page खोलो", "schov_open_overview": "तालिकाओं का हाल खोलो", "schov_refresh": "ताज़ा हालत देखो", "nav_usov": "लोगों का हाल", "usov_title": "लोगों का हाल (सिर्फ़ admin)", "usov_note": "एक नज़र में लोग और उनके account की हालत: कितने admin/member चालू या बंद हैं, account कितने पुराने हैं, तुम्हारी API keys, और हाल की login/user गतिविधि। सिर्फ़ गिनती दिखती है — किसी का नाम या email नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "usov_need_login": "लोगों का हाल देखने के लिए पहले admin login चाहिए।", "usov_need_admin": "तुम login हो, पर लोगों का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "usov_unknown": "पता नहीं चला", "usov_total": "कुल लोग", "usov_admins": "Admin (चालू/कुल)", "usov_members": "Member (चालू/कुल)", "usov_inactive_admins": "बंद admin", "usov_inactive_members": "बंद member", "usov_new30": "पिछले 30 दिन में बने account", "usov_mid": "31–90 दिन पुराने account", "usov_old": "90 दिन से पुराने account", "usov_oldest": "सबसे पुराना account बना", "usov_newest": "सबसे नया account बना", "usov_keys_total": "तुम्हारी API keys (कुल)", "usov_keys_live": "उनमें चालू keys", "usov_keys_revoked": "बंद की गई keys", "usov_keys_never_expire": "कभी ख़त्म न होने वाली चालू keys", "usov_keys_admin_scope": "Admin-ताक़त वाली चालू keys", "usov_keys_never_used": "कभी इस्तेमाल न हुई चालू keys", "usov_act_checked": "हाल की घटनाएँ जाँचीं", "usov_act_auth": "उनमें login/security घटनाएँ", "usov_act_user": "उनमें user/permission घटनाएँ", "usov_act_fail": "उनमें नहीं हुईं / रोकी गईं", "usov_act_people": "हाल में सक्रिय अलग-अलग लोग (गिनती)", "usov_report_users": "आख़िरी रिपोर्ट: लोग (चालू/कुल)", "usov_report_admins": "आख़िरी रिपोर्ट: admin", "usov_report_new": "आख़िरी रिपोर्ट: नए लोग", "usov_report_when": "आख़िरी रिपोर्ट बनी", "usov_open_users": "Users का हाल खोलो", "usov_open_account": "सुरक्षा (Account) page खोलो", "usov_refresh": "ताज़ा हालत देखो", "nav_stov": "जगह का हाल", "nav_bhov": "बैकअप की सेहत", "bhov_title": "बैकअप की सेहत (सिर्फ़ admin)", "bhov_note": "एक नज़र में backup कितना ताज़ा और भरोसेमंद है: आख़िरी scheduled backup की उम्र, schedule समय पर है या नहीं, retention कितना भरा है, हाल की नाकामियाँ और आख़िरी रिपोर्ट के backup आँकड़े। सिर्फ़ गिनती, आकार और समय दिखता है — किसी backup का नाम या error का text नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "bhov_need_login": "बैकअप की सेहत देखने के लिए पहले admin login चाहिए।", "bhov_need_admin": "तुम login हो, पर बैकअप की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "bhov_unknown": "पता नहीं चला", "bhov_on": "चालू", "bhov_off": "बंद", "bhov_total": "कुल backup (plain / encrypted)", "bhov_enc_share": "Encrypted हिस्सा", "bhov_manual": "Schedule के अलावा plain backup (अंदाज़ा)", "bhov_scheduled": "Scheduled backup रखे हैं", "bhov_scheduled_size": "Scheduled backup का कुल आकार", "bhov_avg_size": "औसत scheduled आकार", "bhov_retention_fill": "Retention कितना भरा (रखे / सीमा)", "bhov_last_age": "आख़िरी scheduled backup की उम्र (घंटे)", "bhov_last_when": "आख़िरी scheduled backup कब बना", "bhov_last_size": "आख़िरी scheduled backup का आकार", "bhov_freshness": "ताज़गी", "bhov_fresh": "ताज़ा है", "bhov_stale": "पुराना हो गया है", "bhov_sched": "अपने-आप backup", "bhov_cadence": "कितनी बार", "bhov_daily": "रोज़", "bhov_weekly": "हफ़्ते में एक बार", "bhov_daily_at": "रोज़ का समय", "bhov_next": "अगला scheduled backup", "bhov_overdue": "समय निकल गया है", "bhov_last_fired": "Schedule आख़िरी बार कब चला", "bhov_last_run": "आख़िरी run का नतीजा", "bhov_last_run_attempts": "आख़िरी run की कोशिशें", "bhov_last_run_when": "आख़िरी run कब ख़त्म हुआ", "bhov_failures": "हाल की नाकामियाँ (आख़िरी 5 तक)", "bhov_encryption": "Encrypted backup बन सकता है", "bhov_enc_yes": "हाँ, इस machine पर", "bhov_enc_no": "नहीं, इस machine पर नहीं", "bhov_disk": "Disk", "bhov_disk_ok": "ठीक है", "bhov_disk_low": "जगह कम है", "bhov_audit_checked": "हाल की गतिविधि जाँची (आख़िरी 50 तक)", "bhov_audit_backup": "उनमें backup घटनाएँ (हो गईं / नहीं हुईं)", "bhov_audit_actors": "Backup करने वाले अलग-अलग लोग", "bhov_rep_sched": "आख़िरी रिपोर्ट: scheduled backup", "bhov_rep_age": "आख़िरी रिपोर्ट: backup उम्र (घंटे)", "bhov_rep_failures": "आख़िरी रिपोर्ट: नाकामियाँ", "bhov_rep_when": "आख़िरी रिपोर्ट कब बनी", "bhov_open_backup": "Backup page खोलो", "bhov_open_reports": "रिपोर्ट page खोलो", "bhov_refresh": "ताज़ा हालत देखो", "nav_whhov": "Webhook की सेहत", "whhov_title": "Webhook की सेहत (सिर्फ़ admin)", "whhov_note": "एक नज़र में webhook कितने भरोसेमंद हैं: delivery सफलता दर, अटके संदेश, outbox कितना भरा है, भेजने वाले thread की हालत, auto-disable का ख़तरा और हाल की audit घटनाएँ। सिर्फ़ गिनती, आकार और समय दिखता है — किसी webhook का नाम, पता या error का text नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "whhov_need_login": "Webhook की सेहत देखने के लिए पहले admin login चाहिए।", "whhov_need_admin": "तुम login हो, पर Webhook की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "whhov_unknown": "पता नहीं चला", "whhov_on": "चालू", "whhov_off": "बंद", "whhov_service": "Webhook सेवा", "whhov_total": "कुल webhook (चालू/बंद)", "whhov_enabled_share": "चालू webhook का हिस्सा", "whhov_hosts": "अलग-अलग पते (गिनती)", "whhov_success_rate": "Delivery सफलता दर (पहुँचे / पहुँचे+मरे)", "whhov_deliveries": "संदेश (पहुँचे/अटके/मरे)", "whhov_pending_share": "अटके संदेश का हिस्सा", "whhov_outbox_fill": "Outbox कितना भरा है", "whhov_outbox_size": "Outbox आकार", "whhov_threads": "भेजने वाले thread (चल रहे/सीमा)", "whhov_thread_sat": "Thread भराव", "whhov_abandoned": "छोड़े गए प्रयास", "whhov_rejected": "ठुकराए गए प्रयास", "whhov_streak_max": "सबसे लंबी नाकामी की लड़ी", "whhov_at_risk": "Auto-disable के पास (लड़ी 10+)", "whhov_all_tables_fields": "सभी table + fields वाले (ज़्यादा data बाहर)", "whhov_event_coverage": "तीनों घटना वाले webhook", "whhov_oldest_age": "सबसे पुराने webhook की उम्र (दिन)", "whhov_newest": "सबसे नया webhook बना", "whhov_audit_checked": "Audit में देखी घटनाएँ (आख़िरी 50)", "whhov_audit_webhook": "Audit webhook घटनाएँ (ठीक/नाकाम)", "whhov_audit_actors": "Audit में अलग-अलग लोग (गिनती)", "whhov_disk": "Disk की हालत", "whhov_disk_low": "जगह कम है", "whhov_disk_ok": "जगह ठीक है", "whhov_open_webhooks": "Webhook page खोलो", "whhov_open_audit": "गतिविधि page खोलो", "whhov_refresh": "ताज़ा हालत देखो", "whhov_warn_none": "अभी कोई webhook नहीं बना है।", "whhov_warn_service_off": "Webhook सेवा बंद है पर webhook बने हैं — संदेश नहीं जाएँगे।", "whhov_warn_none_enabled": "सारे webhook बंद हैं — कोई संदेश नहीं जाएगा।", "whhov_warn_dead": "{n} संदेश मर चुके हैं — Webhook page पर वजह देखो।", "whhov_warn_low_success": "Delivery सफलता दर 75% से कम है।", "whhov_warn_pending": "बहुत संदेश अटके हैं — receiver या network देखो।", "whhov_warn_outbox": "Outbox 75% से ज़्यादा भरा है — नए संदेश रुक सकते हैं।", "whhov_warn_threads": "भेजने वाले thread पूरे भरे हैं।", "whhov_warn_risk": "{n} webhook auto-disable के पास हैं (नाकामी की लड़ी 10+)।", "whhov_warn_wide": "कुछ webhook सभी table के fields भेजते हैं — ज़रूरत से ज़्यादा data बाहर जा सकता है।", "whhov_warn_audit_fail": "आख़िरी 50 audit घटनाओं में {n} webhook नाकामियाँ हैं।", "whhov_warn_disk": "Disk में जगह कम है।", "whhov_warn_partial": "Audit गिनती सिर्फ़ आख़िरी 50 घटनाओं की है।", "whhov_all_good": "सब ठीक दिख रहा है — कोई चेतावनी नहीं।", "nav_rhov": "रिपोर्ट की सेहत", "rhov_title": "रिपोर्ट की सेहत (सिर्फ़ admin)", "rhov_note": "रिपोर्ट कितनी ताज़ा और भरोसेमंद है: आख़िरी रिपोर्ट की उम्र, schedule समय पर है या नहीं, retention कितना भरा है, नाकामी की दर और आख़िरी रिपोर्ट के आँकड़े कितने पूरे हैं। सिर्फ़ गिनती, आकार और समय दिखता है — किसी रिपोर्ट का नाम या error का text नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "rhov_need_login": "इसके लिए पहले admin login चाहिए।", "rhov_need_admin": "तुम login हो, पर रिपोर्ट की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "rhov_unknown": "पता नहीं चला", "rhov_on": "चालू", "rhov_off": "बंद", "rhov_daily": "रोज़", "rhov_weekly": "हफ़्ते में एक बार", "rhov_sched": "अपने-आप रिपोर्ट", "rhov_cadence": "कितनी बार", "rhov_time": "तय समय", "rhov_next": "अगली रिपोर्ट कब", "rhov_overdue": "समय निकल गया", "rhov_last_fired": "आख़िरी बार schedule कब चला", "rhov_history": "रखी हुई रिपोर्टें", "rhov_mix": "रोज़ / हफ़्तावार रिपोर्टें", "rhov_daily_share": "रोज़ वाली रिपोर्टों का हिस्सा", "rhov_avg_size": "औसत रिपोर्ट आकार", "rhov_retention_fill": "Retention कितना भरा (रिपोर्टें / सीमा)", "rhov_span_days": "सबसे पुरानी से नयी रिपोर्ट तक (दिन)", "rhov_newest_age": "आख़िरी रिपोर्ट की उम्र (घंटे)", "rhov_newest_when": "आख़िरी रिपोर्ट कब बनी", "rhov_freshness": "ताज़गी", "rhov_fresh": "ताज़ा है", "rhov_stale": "पुरानी पड़ गई है", "rhov_period": "आख़िरी रिपोर्ट की अवधि (घंटे)", "rhov_tables": "आख़िरी रिपोर्ट में tables", "rhov_skipped_share": "छूटी tables का हिस्सा", "rhov_rows": "आख़िरी रिपोर्ट में rows", "rhov_new_share": "नए rows का हिस्सा", "rhov_users_active": "सक्रिय users का हिस्सा", "rhov_files_new_share": "नयी files का हिस्सा", "rhov_jobs_dead_share": "हारे कामों का हिस्सा", "rhov_backup_age": "आख़िरी रिपोर्ट में backup की उम्र (घंटे)", "rhov_failures": "हाल की नाकामियाँ", "rhov_failure_rate": "नाकामी की दर (नाकाम / कुल कोशिश)", "rhov_fail_dead": "पूरी तरह हारी कोशिशें", "rhov_max_attempts": "सबसे ज़्यादा कोशिशें (एक बार)", "rhov_deliver": "Outbox में भेजना", "rhov_disk": "Disk की हालत", "rhov_disk_low": "जगह कम है", "rhov_disk_ok": "जगह ठीक है", "rhov_audit_checked": "जाँचे गए हाल के audit events", "rhov_audit_report": "Audit में रिपोर्ट events (ठीक / ग़लत)", "rhov_audit_actors": "अलग-अलग करने वाले (जाँचे गए में)", "rhov_open_reports": "रिपोर्ट page खोलो", "rhov_refresh": "ताज़ा हालत देखो", "nav_shov": "खोज की सेहत", "shov_title": "खोज की सेहत (सिर्फ़ admin)", "shov_note": "खोज कितनी तैयार और सुरक्षित है: कितनी tables में खोज चल सकती है, कितने column खोजे जा सकते हैं, छिपे column कितने हैं, और खोज सबको खुली तो नहीं। सिर्फ़ गिनती और दर दिखती है — किसी table/column का नाम या row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "shov_need_login": "खोज की सेहत देखने के लिए पहले admin login चाहिए।", "shov_need_admin": "तुम login हो, पर खोज की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "shov_unknown": "पता नहीं चला", "shov_total": "कुल tables", "shov_described": "जाँची गई tables (पहली 50 तक)", "shov_unread": "बिना जाँची tables", "shov_coverage": "खोज वाली tables की दर", "shov_with": "खोज चल सकने वाली tables", "shov_without": "बिना खोज वाली tables", "shov_searchable_cols": "खोजे जा सकने वाले column", "shov_searchable_share": "सारे column में खोजे जा सकने वालों की दर", "shov_text_cols": "Text column", "shov_text_searchable": "खोजे जा सकने वाले text column", "shov_text_share": "Text column में खोज की दर", "shov_cols": "कुल column", "shov_avg_cols": "प्रति table औसत खोज-column", "shov_max_cols": "एक table में सबसे ज़्यादा खोज-column", "shov_hidden": "छिपे column", "shov_hidden_share": "छिपे column की दर", "shov_indexed": "Index वाले column", "shov_indexed_share": "खोज-column में index की दर", "shov_public_read": "सबको दिखने वाली tables", "shov_public_share": "सबको दिखने की दर", "shov_member_read": "Member को दिखने वाली tables", "shov_admin_read": "सिर्फ़ admin को दिखने वाली tables", "shov_owner_only": "सिर्फ़ मालिक की tables", "shov_owner_share": "सिर्फ़ मालिक वाली दर", "shov_report_rows": "आख़िरी रिपोर्ट: कुल rows", "shov_rows_per": "प्रति खोज-table औसत rows (अंदाज़ा)", "shov_report_when": "आख़िरी रिपोर्ट कब बनी", "shov_disk": "Disk", "shov_disk_ok": "ठीक है", "shov_disk_low": "जगह कम है", "shov_audit_checked": "हाल की गतिविधि जाँची (आख़िरी 50 तक)", "shov_audit_table": "उनमें table बनाना/मिटाना (हुआ / नाकाम)", "shov_audit_actors": "Table बदलने वाले अलग-अलग लोग", "shov_warn_none": "अभी कोई table नहीं है, इसलिए खोजने को कुछ नहीं।", "shov_warn_without": "{n} tables में खोज नहीं चल सकती — उनमें खोजा जा सकने वाला column नहीं है।", "shov_warn_no_cols": "कोई column खोजा नहीं जा सकता — खोज खाली लौटेगी।", "shov_warn_public": "{n} tables सबको दिखती हैं — उनकी खोज भी सबको खुली हो सकती है, ध्यान दो।", "shov_warn_partial": "{n} tables जाँची नहीं गईं (पहली 50 तक ही देखा) — आँकड़े अधूरे हैं।", "shov_warn_disk": "Disk पर जगह कम है — खोज का index बढ़ने में दिक्कत हो सकती है।", "shov_warn_audit_fail": "हाल में {n} table बदलाव नाकाम हुए — गतिविधि देखो।", "shov_warn_audit_partial": "गतिविधि सिर्फ़ आख़िरी 50 तक देखी — उससे पुरानी नहीं दिखी।", "shov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी — rows का अंदाज़ा नहीं मिला।", "shov_warn_count": "{n} बातों पर ध्यान दो:", "shov_ok_all": "खोज तैयार लगती है — कोई चेतावनी नहीं।", "shov_open_search": "सब खोजो page खोलो", "shov_open_tables": "तालिकाओं का हाल खोलो", "shov_refresh": "ताज़ा हालत देखो", "rhov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "rhov_warn_count": "{n} बातों पर ध्यान दो —", "rhov_warn_none": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली बनाओ या schedule चालू करो।", "rhov_warn_stale": "आख़िरी रिपोर्ट पुरानी पड़ गई है — schedule और Jobs page देखो।", "rhov_warn_sched_off": "अपने-आप रिपोर्ट बंद है।", "rhov_warn_overdue": "अगली रिपोर्ट का समय निकल गया — worker अटका हो सकता है।", "rhov_warn_failures": "हाल में {n} रिपोर्ट कोशिशें नाकाम हुईं — रिपोर्ट page देखो।", "rhov_warn_retention_full": "Retention पूरा भरा है — नयी रिपोर्ट पर पुरानी हटेगी।", "rhov_warn_skipped": "आख़िरी रिपोर्ट में कुछ tables छूट गईं — आँकड़े अधूरे हैं।", "rhov_warn_disk": "Disk पर जगह कम है — पुरानी रिपोर्टें/backup हटाओ या disk बढ़ाओ।", "rhov_warn_audit_fail": "हाल के audit में {n} रिपोर्ट events ग़लत हुए।", "rhov_warn_partial": "सिर्फ़ हाल के 50 audit events जाँचे गए — और भी हो सकते हैं।", "bhov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "bhov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "bhov_warn_none": "अभी एक भी backup नहीं है — Backup page से पहला backup बनाओ।", "bhov_warn_stale": "आख़िरी scheduled backup पुराना हो गया है — schedule और नाकामियाँ जाँचो।", "bhov_warn_sched_off": "अपने-आप backup बंद है — भूल गए तो नया backup नहीं बनेगा।", "bhov_warn_overdue": "अगले scheduled backup का समय निकल गया है — machine/schedule जाँचो।", "bhov_warn_failures": "{n} हाल की backup नाकामियाँ हैं — Backup page पर वजह देखो।", "bhov_warn_plain_only": "सारे backup plain हैं, कोई encrypted नहीं — संवेदनशील data हो तो encrypted backup बनाओ।", "bhov_warn_retention_full": "Retention पूरा भरा है — नए backup पर सबसे पुराना हटेगा, यही तय नियम है।", "bhov_warn_disk": "Disk में जगह कम है — पुराने backup हटाओ या disk बढ़ाओ।", "bhov_warn_audit_fail": "हाल की गतिविधि में {n} backup घटनाएँ नहीं हुईं / रोकी गईं।", "bhov_warn_partial": "गतिविधि की गिनती सिर्फ़ आख़िरी 50 घटनाओं की है — log लंबा हो तो ये हिस्सा ही है।", "bhov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट के backup आँकड़े नहीं मिले।", "stov_title": "जगह का हाल (सिर्फ़ admin)", "stov_note": "एक नज़र में जगह कहाँ जा रही है: rows की गिनती वाली जगह और उसकी सीमा, तुम्हारी फ़ाइलें, backup और disk की हालत। सिर्फ़ गिनती और आकार दिखता है — किसी table, फ़ाइल या backup का नाम नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "stov_need_login": "जगह का हाल देखने के लिए पहले admin login चाहिए।", "stov_need_admin": "तुम login हो, पर जगह का हाल सिर्फ़ admin देख सकता है। Admin से कहो।", "stov_unknown": "पता नहीं चला", "stov_disk": "Disk की जगह", "stov_disk_ok": "ठीक है", "stov_disk_low": "कम है", "stov_own_rows": "तुम्हारे rows (सीमा के साथ)", "stov_own_bytes": "तुम्हारी गिनती वाली जगह (सीमा के साथ)", "stov_no_cap": "कोई सीमा नहीं", "stov_all_rows": "सब users के rows कुल", "stov_all_bytes": "सब की गिनती वाली जगह कुल", "stov_tables_used": "जिन तालिकाओं में जगह लगी है", "stov_largest_table_share": "सबसे बड़ी तालिका का हिस्सा", "stov_table_caps": "एक तालिका की सीमा (rows / जगह)", "stov_max_tables": "तालिकाओं की संख्या-सीमा", "stov_files_checked": "तुम्हारी फ़ाइलें (जाँची गईं)", "stov_files_size": "उन फ़ाइलों का कुल आकार", "stov_files_avg": "औसत फ़ाइल आकार", "stov_files_largest": "सबसे बड़ी फ़ाइल", "stov_files_large": "1 MB या बड़ी फ़ाइलें", "stov_files_zero": "खाली (0 byte) फ़ाइलें", "stov_files_new30": "पिछले 30 दिन की फ़ाइलें", "stov_files_mid": "31–90 दिन पुरानी फ़ाइलें", "stov_files_old": "90 दिन से पुरानी फ़ाइलें", "stov_files_oldest": "सबसे पुरानी फ़ाइल कब आई", "stov_files_newest": "सबसे नई फ़ाइल कब आई", "stov_backup_total": "Backup कुल (plain / encrypted)", "stov_backup_sched": "अपने-आप backup", "stov_on": "चालू", "stov_off": "बंद", "stov_backup_scheduled": "तय-समय वाले backup (गिनती / आकार)", "stov_backup_failures": "हाल की backup नाकामियाँ", "stov_report_files": "आख़िरी रिपोर्ट में फ़ाइलें कुल", "stov_report_bytes": "आख़िरी रिपोर्ट में फ़ाइलों का आकार", "stov_report_new": "रिपोर्ट अवधि में नई फ़ाइलें", "stov_report_when": "आख़िरी रिपोर्ट कब बनी", "stov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "stov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "stov_warn_disk": "Disk पर जगह कम है — पुराने backup/फ़ाइलें हटाओ या disk बढ़ाओ।", "stov_warn_quota_rows": "तुम्हारे rows सीमा के 80% से ऊपर हैं — सीमा पूरी होने पर नए rows रुकेंगे।", "stov_warn_quota_bytes": "तुम्हारी गिनती वाली जगह सीमा के 80% से ऊपर है — सीमा पूरी होने पर नए rows रुकेंगे।", "stov_warn_concentrated": "एक ही तालिका कुल गिनती वाली जगह का 80% से ज़्यादा ले रही है।", "stov_warn_partial": "सिर्फ़ पहली 100 फ़ाइलें जाँची गईं — और भी हो सकती हैं।", "stov_warn_large": "{n} फ़ाइलें 1 MB या बड़ी हैं — जगह वहीं जा रही होगी।", "stov_warn_no_backup": "अभी कोई backup नहीं है — Backup page से पहला बनाओ।", "stov_warn_sched_off": "अपने-आप backup बंद है।", "stov_warn_failures": "हाल में {n} backup नाकाम हुए — Backup page देखो।", "stov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है, इसलिए सब users की फ़ाइलों का कुल नहीं दिख रहा।", "stov_open_files": "फ़ाइलें page खोलो", "stov_open_backup": "Backup page खोलो", "stov_refresh": "ताज़ा हालत देखो", "nav_jhov": "काम की सेहत", "jhov_title": "काम की सेहत (सिर्फ़ admin)", "jhov_note": "पीछे चलने वाले काम कितने स्वस्थ हैं: सफलता की दर, कितनी बार दोबारा कोशिश हुई, कतार में कितनी देर से रुके हैं और तय समय वाले काम समय पर हैं या नहीं। सिर्फ़ गिनती दिखती है — किसी काम का नाम, data या गलती का ब्योरा नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "jhov_need_login": "इसके लिए पहले admin login चाहिए।", "jhov_need_admin": "तुम login हो, पर काम की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "jhov_unknown": "पता नहीं चला", "jhov_checked": "जाँचे गए हाल के काम", "jhov_total": "कुल काम (सभी हालत)", "jhov_success": "सफलता की दर (पूरे / पूरे+हारे)", "jhov_failure": "हार की दर", "jhov_finished": "खत्म हुए काम (पूरे+हारे)", "jhov_open": "खुले काम (कतार+चल रहे)", "jhov_queued_oldest": "कतार का सबसे पुराना काम कब बना", "jhov_queued_hour": "1 घंटे से ज़्यादा कतार में", "jhov_running_long": "1 घंटे से ज़्यादा चल रहे", "jhov_att0": "बिना दोबारा कोशिश वाले", "jhov_att1": "1 बार कोशिश वाले", "jhov_att2": "2 बार कोशिश वाले", "jhov_att3": "3 या ज़्यादा बार कोशिश वाले", "jhov_att_max": "सबसे ज़्यादा कोशिशें (एक काम)", "jhov_kinds": "अलग-अलग तरह के काम (जाँचे गए में)", "jhov_registered": "रजिस्टर की हुई तरहें", "jhov_unregistered": "बिना रजिस्टर वाली तरहें (जाँचे गए में)", "jhov_sched": "तय समय वाले काम (चालू/कुल)", "jhov_sched_overdue": "समय निकल गया फिर भी चालू तय काम", "jhov_sched_invalid": "खराब/अमान्य तय काम", "jhov_sched_daily": "रोज़ तय समय वाले", "jhov_sched_interval": "बीच-बीच में चलने वाले", "jhov_next": "अगला तय काम कब", "jhov_zombie": "अटके हुए धागे (zombie)", "jhov_recovered": "शुरुआत में संभाले गए अटके काम", "jhov_hooks": "रजिस्टर किए hook", "jhov_uptime": "Server कब से चल रहा है (सेकंड)", "jhov_rep_jobs": "आख़िरी रिपोर्ट में काम (पूरे/हारे)", "jhov_rep_when": "आख़िरी रिपोर्ट कब बनी", "jhov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "jhov_warn_count": "{n} बातों पर ध्यान दो —", "jhov_warn_none": "अभी कोई काम दर्ज नहीं है — काम चलने पर यहाँ सेहत दिखेगी।", "jhov_warn_failure": "हार की दर {n}% है — Jobs page पर हारे काम देखो।", "jhov_warn_queued": "{n} काम 1 घंटे से ज़्यादा कतार में हैं — worker अटका हो सकता है।", "jhov_warn_running": "{n} काम 1 घंटे से ज़्यादा चल रहे हैं — अटके हो सकते हैं।", "jhov_warn_retry": "{n} कामों पर 3 या ज़्यादा बार कोशिश हुई — बार-बार हार रहे हैं।", "jhov_warn_unreg": "जाँचे गए कामों में {n} बिना रजिस्टर वाली तरहें हैं — ये कभी नहीं चलेंगी।", "jhov_warn_overdue": "{n} तय कामों का समय निकल गया — scheduler देखो।", "jhov_warn_invalid": "{n} तय काम खराब/अमान्य हैं — वे नहीं चलेंगे।", "jhov_warn_partial": "सिर्फ़ हाल के 50 काम जाँचे गए हैं — पुराने काम इस गिनती में नहीं हैं।", "jhov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "jhov_open_jobs": "काम (Jobs) page खोलो", "jhov_open_health": "मशीन की हालत खोलो", "jhov_refresh": "ताज़ा हालत देखो", "usov_warn_no_admin": "कोई चालू admin नहीं है — admin वाला काम रुकेगा।", "usov_warn_one_admin": "सिर्फ़ एक चालू admin है — वह account बंद हुआ तो कोई admin नहीं बचेगा। दूसरा admin बनाने पर सोचो।", "usov_warn_inactive": "{n} account बंद हैं — जानबूझकर हो तो ठीक; चालू करना हो तो Account page पर जाओ।", "usov_warn_no_member": "अभी कोई member नहीं है — इस machine को सिर्फ़ admin इस्तेमाल करता है।", "usov_warn_never_expire": "{n} चालू API keys कभी ख़त्म नहीं होतीं — ज़रूरत न हो तो उन्हें बंद करके समय-सीमा वाली keys बनाओ।", "usov_warn_admin_scope": "{n} चालू keys के पास admin ताक़त है — ये keys किसी के हाथ लगीं तो पूरा नियंत्रण जा सकता है।", "usov_warn_fail": "हाल की {n} घटनाएँ नहीं हुईं / रोकी गईं — कौन-सी, यह गतिविधि page पर देखो।", "usov_warn_partial": "सिर्फ़ आख़िरी {n} घटनाएँ जाँची गईं; कुल इससे ज़्यादा हैं — ये गिनती उसी हिस्से की है।", "usov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "usov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "usov_warn_count": "{n} बातों पर ध्यान दो —", "nav_ahov": "गतिविधि की सेहत", "ahov_title": "गतिविधि की सेहत (सिर्फ़ admin)", "ahov_note": "हाल की गतिविधि कितनी सेहतमंद है: सफलता/नाकामी की दर, आख़िरी घटना कितनी पुरानी, एक ही user या एक ही तरह के काम का दबदबा, login नाकामियाँ और लगातार नाकामियों की लड़ी। सिर्फ़ गिनती, दर और समय दिखता है — किसी का नाम/email या target नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "ahov_need_login": "गतिविधि की सेहत देखने के लिए पहले admin login चाहिए।", "ahov_need_admin": "तुम login हो, पर गतिविधि की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "ahov_unknown": "पता नहीं चला", "ahov_checked": "जाँची गई आख़िरी घटनाएँ", "ahov_total": "कुल दर्ज घटनाएँ", "ahov_coverage": "जाँच का हिस्सा (जाँची/कुल)", "ahov_success_rate": "सफलता की दर", "ahov_failure_rate": "नाकामी की दर", "ahov_fail_streak": "लगातार नाकामियों की ताज़ा लड़ी", "ahov_newest_age": "आख़िरी घटना की उम्र (घंटे)", "ahov_freshness": "ताज़गी", "ahov_fresh": "ताज़ा (24 घंटे के अंदर घटना हुई)", "ahov_quiet": "शांत (आख़िरी घटना 1–7 दिन पुरानी)", "ahov_stale": "बहुत शांत (7 दिन से कोई घटना नहीं)", "ahov_span_days": "जाँची घटनाओं का फैलाव (दिन)", "ahov_per_day": "रोज़ की औसत घटनाएँ (जाँची खिड़की में)", "ahov_last1h": "पिछले 1 घंटे की घटनाएँ", "ahov_last24_share": "पिछले 24 घंटे का हिस्सा", "ahov_actors": "अलग-अलग users (जाँची घटनाओं में)", "ahov_top_actor_share": "सबसे सक्रिय user का हिस्सा", "ahov_kinds": "अलग-अलग तरह की घटनाएँ", "ahov_top_kind_share": "सबसे आम तरह का हिस्सा", "ahov_auth_share": "Login/account घटनाओं का हिस्सा", "ahov_auth_fail": "Login/account नाकामियाँ", "ahov_data_share": "Table/row घटनाओं का हिस्सा", "ahov_backup_share": "Backup घटनाओं का हिस्सा", "ahov_webhook_share": "Webhook घटनाओं का हिस्सा", "ahov_reports": "रखी हुई रिपोर्ट", "ahov_report_age": "आख़िरी रिपोर्ट की उम्र (घंटे)", "ahov_disk": "Disk", "ahov_disk_ok": "ठीक है", "ahov_disk_low": "जगह कम है — backup हटाओ या disk बढ़ाओ", "ahov_open_activity": "हाल की गतिविधि page खोलो", "ahov_refresh": "ताज़ा हालत देखो", "ahov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "ahov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "ahov_warn_none": "अभी कोई गतिविधि दर्ज नहीं है — login या backup जैसा काम होते ही यहाँ दिखेगा।", "ahov_warn_fail_rate": "नाकामी की दर {n}% है — हाल की गतिविधि page पर देखो क्या रोका जा रहा है।", "ahov_warn_streak": "आख़िरी {n} घटनाएँ लगातार नहीं हुईं — कुछ अटका हो सकता है, जाँच लो।", "ahov_warn_auth_fail": "Login/account की {n} नाकामियाँ हैं — कोई गलत password आज़मा रहा हो सकता है।", "ahov_warn_stale": "7 दिन से कोई घटना दर्ज नहीं — machine बंद थी या कोई काम नहीं हुआ, एक बार जाँच लो।", "ahov_warn_partial": "ये हाल सिर्फ़ आख़िरी {n} घटनाओं का है — उससे पुरानी घटनाएँ इसमें नहीं हैं।", "ahov_warn_disk": "Disk में जगह कम है — backup हटाओ या disk बढ़ाओ, वरना काम रुक सकता है।", "ahov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "nav_mhov": "Machine की सेहत", "mhov_title": "Machine की सेहत (सिर्फ़ admin)", "mhov_note": "पूरी machine कितनी सेहतमंद है, एक नज़र में: server कितनी देर से चालू है, काम (jobs) और webhook सूचना की सफलता दर, backup कितना ताज़ा और कितना encrypted है, रिपोर्ट कितनी ताज़ा है। सिर्फ़ गिनती, दर और समय दिखता है — किसी का नाम, पता या data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "mhov_need_login": "Machine की सेहत देखने के लिए पहले admin login चाहिए।", "mhov_need_admin": "तुम login हो, पर machine की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "mhov_unknown": "पता नहीं चला", "mhov_on": "चालू", "mhov_off": "बंद", "mhov_uptime_hours": "Server चालू हुए (घंटे)", "mhov_uptime_days": "Server चालू हुए (दिन)", "mhov_restart": "हाल में restart हुआ?", "mhov_restart_recent": "हाँ — 1 घंटे के अंदर", "mhov_restart_old": "नहीं — 1 घंटे से ज़्यादा से चालू है", "mhov_bind": "कहाँ से खुलता है", "mhov_bind_loopback": "सिर्फ़ इसी machine से", "mhov_bind_public": "बाहर से भी (public bind)", "mhov_disk": "Disk", "mhov_disk_ok": "ठीक है", "mhov_disk_low": "जगह कम है", "mhov_jobs_total": "कुल काम (jobs)", "mhov_job_success": "काम सफलता दर", "mhov_job_dead_share": "काम नाकामी (dead) हिस्सा", "mhov_job_open_share": "अभी खुले काम का हिस्सा", "mhov_zombie": "अटके हुए काम (zombie threads)", "mhov_recovered": "Restart पर संभाले गए काम", "mhov_job_kinds": "काम की किस्में", "mhov_hooks": "Hook की किस्में", "mhov_wh_endpoints": "Webhook पते", "mhov_wh_success": "सूचना पहुँचने की दर", "mhov_wh_pending_share": "अभी रुकी सूचनाओं का हिस्सा", "mhov_outbox_fill": "सूचना-डिब्बा (outbox) कितना भरा", "mhov_backup_total": "कुल backup", "mhov_backup_enc_share": "Encrypted backup का हिस्सा", "mhov_backup_sched": "अपने-आप backup", "mhov_backup_age": "आख़िरी backup कितना पुराना (घंटे)", "mhov_report_sched": "अपने-आप report", "mhov_report_age": "आख़िरी रिपोर्ट कितनी पुरानी (घंटे)", "mhov_audit_events": "कुल दर्ज घटनाएँ", "mhov_audit_per_day": "रोज़ की घटनाएँ (चालू समय के हिसाब से अंदाज़ा)", "mhov_open_health": "Machine page खोलो", "mhov_refresh": "ताज़ा हालत देखो", "mhov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "mhov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "mhov_warn_setup": "पहला admin अभी बना नहीं है — setup पूरा करो।", "mhov_warn_disk": "Disk में जगह कम है — backup हटाओ या disk बढ़ाओ, वरना काम रुक सकता है।", "mhov_warn_public": "Server बाहर से भी खुलता है (public bind) — ज़रूरत न हो तो सिर्फ़ इसी machine से खोलो।", "mhov_warn_restart": "Server 1 घंटे के अंदर restart हुआ है — बिजली या crash की वजह देख लो।", "mhov_warn_dead": "{n} काम dead हैं — काम page पर वजह देखो।", "mhov_warn_zombie": "{n} काम अटके हुए हैं (zombie) — server restart सोचो।", "mhov_warn_wh_fail": "सूचना नाकामी दर {n}% है — webhook पते जाँचो।", "mhov_warn_outbox": "सूचना-डिब्बा {n}% भर गया है — रुकी सूचनाएँ साफ़ करो।", "mhov_warn_no_backup": "एक भी backup नहीं है — अभी पहला backup बनाओ।", "mhov_warn_backup_stale": "आख़िरी backup {n} घंटे पुराना है — ताज़ा backup बनाओ।", "mhov_warn_backup_off": "अपने-आप backup बंद है — चालू करना सोचो।", "mhov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "mhov_warn_report_stale": "आख़िरी रिपोर्ट {n} घंटे पुरानी है — रिपोर्ट schedule जाँचो।", "nav_sthov": "जगह की सेहत", "sthov_title": "जगह की सेहत (सिर्फ़ admin)", "sthov_note": "जगह कितनी सेहतमंद है: सीमा कितनी भरी है, सबसे बड़ी तालिका का हिस्सा, फ़ाइलों की उम्र और आकार का आकार, backup कितना सुरक्षित है और रिपोर्ट कितनी ताज़ा है। सिर्फ़ गिनती, आकार और समय दिखता है — किसी तालिका, फ़ाइल या backup का नाम नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "sthov_need_login": "जगह की सेहत देखने के लिए पहले admin login चाहिए।", "sthov_need_admin": "तुम login हो, पर जगह की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "sthov_unknown": "पता नहीं चला", "sthov_on": "चालू", "sthov_off": "बंद", "sthov_disk": "Disk की हालत", "sthov_disk_low": "जगह कम है", "sthov_disk_ok": "जगह ठीक है", "sthov_own_rows_cap": "तुम्हारी rows / सीमा", "sthov_own_bytes_cap": "तुम्हारी जगह / सीमा", "sthov_all_rows": "कुल rows (सब लोग)", "sthov_all_bytes": "कुल तालिका-जगह", "sthov_bytes_per_row": "औसत जगह प्रति row", "sthov_tables_used": "Data वाली तालिकाएँ", "sthov_empty_tables": "खाली तालिकाएँ", "sthov_largest_share": "सबसे बड़ी तालिका का हिस्सा", "sthov_avg_table_bytes": "औसत जगह प्रति तालिका", "sthov_avg_table_rows": "औसत rows प्रति तालिका", "sthov_table_cap_use": "तालिका-सीमा का उपयोग", "sthov_files_checked": "जाँची गई फ़ाइलें (पहली 100)", "sthov_files_size": "जाँची फ़ाइलों का कुल आकार", "sthov_files_avg": "औसत फ़ाइल आकार", "sthov_files_largest_share": "सबसे बड़ी फ़ाइल का हिस्सा", "sthov_files_large_share": "बड़ी फ़ाइलें (1 MB+)", "sthov_files_zero_share": "खाली (0 byte) फ़ाइलें", "sthov_files_new_share": "नयी फ़ाइलें (30 दिन के अंदर)", "sthov_files_mid_share": "बीच की फ़ाइलें (31–90 दिन)", "sthov_files_old_share": "पुरानी फ़ाइलें (90 दिन से ज़्यादा)", "sthov_files_span": "फ़ाइल-उम्र का फैलाव (दिन)", "sthov_files_newest_age": "सबसे नयी फ़ाइल की उम्र (घंटे)", "sthov_files_oldest_age": "सबसे पुरानी फ़ाइल की उम्र (दिन)", "sthov_backup_total": "कुल backup", "sthov_backup_enc_share": "Encrypted backup का हिस्सा", "sthov_backup_sched": "अपने-आप backup", "sthov_backup_sched_share": "Schedule वाले backup का हिस्सा", "sthov_backup_sched_avg": "औसत scheduled backup आकार", "sthov_backup_failures": "हाल की backup नाकामियाँ", "sthov_encryption": "Encryption संभव है", "sthov_rep_files_diff": "रिपोर्ट से फ़ाइल-अंतर", "sthov_rep_bytes_diff": "रिपोर्ट से आकार-अंतर", "sthov_rep_new_share": "रिपोर्ट में नयी फ़ाइलों का हिस्सा", "sthov_rep_age": "आख़िरी रिपोर्ट की उम्र (घंटे)", "sthov_open_storage": "जगह का हाल page खोलो", "sthov_refresh": "ताज़ा हालत देखो", "sthov_warn_count": "{n} चेतावनी:", "sthov_ok_all": "सब ठीक दिख रहा है — कोई चेतावनी नहीं।", "sthov_warn_disk": "Disk में जगह कम है।", "sthov_warn_cap_rows": "Rows की सीमा 80% से ज़्यादा भर गई है।", "sthov_warn_cap_bytes": "जगह की सीमा 80% से ज़्यादा भर गई है।", "sthov_warn_concentrated": "एक ही तालिका आधी से ज़्यादा जगह ले रही है।", "sthov_warn_empty": "आधी से ज़्यादा तालिकाएँ खाली हैं।", "sthov_warn_large": "{n} बड़ी फ़ाइलें (1 MB+) हैं।", "sthov_warn_zero": "{n} खाली (0 byte) फ़ाइलें हैं।", "sthov_warn_old": "आधी से ज़्यादा फ़ाइलें 90 दिन से पुरानी हैं।", "sthov_warn_no_backup": "अभी कोई backup नहीं है — Backup page से पहला बनाओ।", "sthov_warn_plain": "सारे backup plain हैं, encrypted एक भी नहीं।", "sthov_warn_sched_off": "अपने-आप backup बंद है।", "sthov_warn_failures": "हाल में {n} backup नाकामियाँ हुई हैं।", "sthov_warn_partial": "फ़ाइल-गिनती सिर्फ़ पहली 100 फ़ाइलों की है।", "sthov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है।", "sthov_warn_report_stale": "आख़िरी रिपोर्ट {n} घंटे पुरानी है।", "nav_schhov": "ढाँचे की सेहत", "schhov_title": "ढाँचे की सेहत (सिर्फ़ admin)", "schhov_note": "तालिका-ढाँचा कितना सेहतमंद है: कितनी तालिकाएँ जाँची गईं, column कितने ज़रूरी/अलग/indexed/searchable हैं, तालिकाएँ आपस में कितनी जुड़ी हैं और चेतावनी कितनी हैं। सिर्फ़ गिनती और दर दिखती है — किसी तालिका या column का नाम और row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "schhov_need_login": "ढाँचे की सेहत देखने के लिए पहले admin login चाहिए।", "schhov_need_admin": "तुम login हो, पर ढाँचे की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "schhov_unknown": "पता नहीं चला", "schhov_refresh": "ताज़ा हालत देखो", "schhov_open_schema": "ढाँचे का हाल page खोलो", "schhov_coverage": "जाँची गई तालिकाएँ (दर समेत)", "schhov_avg_cols": "प्रति तालिका औसत column", "schhov_widest_share": "सबसे चौड़ी तालिका का हिस्सा", "schhov_required_share": "ज़रूरी column की दर", "schhov_unique_share": "अलग (unique) column की दर", "schhov_indexed_share": "Indexed column की दर", "schhov_searchable_share": "Searchable column की दर", "schhov_hidden_share": "छिपे column की दर", "schhov_default_share": "Default वाले column की दर", "schhov_managed_share": "Server-सँभाले column की दर", "schhov_text_share": "Text column की दर", "schhov_number_share": "Number column की दर", "schhov_bool_share": "हाँ/ना column की दर", "schhov_datetime_share": "तारीख़-समय column की दर", "schhov_json_share": "JSON column की दर", "schhov_ref_share": "जोड़ (reference) column की दर", "schhov_tables_required": "ज़रूरी column वाली तालिकाओं की दर", "schhov_tables_unique": "Unique column वाली तालिकाओं की दर", "schhov_tables_indexed": "Indexed column वाली तालिकाओं की दर", "schhov_tables_searchable": "Searchable column वाली तालिकाओं की दर", "schhov_tables_hidden": "छिपे column वाली तालिकाओं की दर", "schhov_tables_ref": "जुड़ी तालिकाओं की दर", "schhov_self_ref": "खुद से जुड़ी तालिकाओं की दर", "schhov_set_null": "मिटने पर खाली होने वाले जोड़ की दर", "schhov_warn_tables": "चेतावनी वाली तालिकाओं की दर", "schhov_warn_per": "प्रति तालिका औसत चेतावनी", "schhov_wide": "चौड़ी तालिकाओं (10+ column) की दर", "schhov_narrow": "सँकरी तालिकाओं (2 या कम column) की दर", "schhov_no_required": "बिना ज़रूरी column वाली तालिकाओं की दर", "schhov_rows_per": "प्रति तालिका औसत rows", "schhov_tables_used": "Data वाली तालिकाओं की दर", "schhov_table_cap": "तालिका-सीमा का इस्तेमाल", "schhov_rep_diff": "Report से तालिका-अंतर", "schhov_rep_age": "आख़िरी report कितने घंटे पुरानी", "schhov_warn_none": "अभी कोई तालिका नहीं है — पहली तालिका बनाओ तो ढाँचा दिखेगा।", "schhov_warn_partial": "{n} तालिकाएँ जाँच से बाहर रह गईं (पहली 50 ही जाँची जाती हैं) — दरें जाँची गई तालिकाओं पर हैं।", "schhov_warn_no_required": "किसी भी तालिका में ज़रूरी column नहीं है — खाली row घुस सकती है।", "schhov_warn_half_no_required": "आधी से ज़्यादा तालिकाओं में ज़रूरी column नहीं है।", "schhov_warn_json": "आधे से ज़्यादा column JSON हैं — ढाँचा column में रखना खोज और जाँच आसान करता है।", "schhov_warn_hidden": "चौथाई से ज़्यादा column छिपे हैं — छिपा data भूलना आसान है, सूची जाँचो।", "schhov_warn_no_searchable": "Text column हैं पर कोई searchable नहीं — खोज काम नहीं करेगी।", "schhov_warn_no_indexed": "कोई column indexed नहीं है — बड़ी तालिका पर खोज धीमी होगी।", "schhov_warn_warnings": "ढाँचे की {n} चेतावनी हैं — तालिकाएँ page पर देखो।", "schhov_warn_set_null": "{n} जोड़ मिटने पर खाली हो जाते हैं — जुड़ी row का मतलब खो सकता है।", "schhov_warn_concentrated": "एक ही तालिका में आधे से ज़्यादा column हैं — उसे बाँटने पर सोचो।", "schhov_warn_cap": "तालिकाएँ अपनी सीमा के पास हैं — पुरानी तालिकाएँ साफ़ करो।", "schhov_warn_no_report": "अभी कोई report नहीं बनी — report schedule चालू करो तो बदलाव दिखेगा।", "schhov_warn_report_stale": "आख़िरी report {n} घंटे पुरानी है — report schedule जाँचो।", "schhov_ok_all": "सब ठीक लग रहा है।", "schhov_warn_count": "{n} बात पर ध्यान दो:", "nav_shhov": "सेटिंग की सेहत", "shhov_title": "सेटिंग की सेहत (सिर्फ़ admin)", "shhov_note": "सेटिंग कितनी सेहतमंद है: कितनी सुरक्षा-सेटिंग चालू हैं, backup/report अपने-आप बनते हैं या नहीं, API key और webhook का दबाव, और तालिकाएँ कितनी खुली हैं। सिर्फ़ गिनती, दर और हालत दिखती है — किसी का नाम, email, पता या row का data नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "shhov_need_login": "सेटिंग की सेहत देखने के लिए पहले admin login चाहिए।", "shhov_need_admin": "तुम login हो, पर सेटिंग की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "shhov_unknown": "पता नहीं चला", "shhov_on": "चालू", "shhov_off": "बंद", "shhov_checks_on": "चालू सुरक्षा-सेटिंग (जाँची हुई में से)", "shhov_checks_share": "चालू सेटिंग का हिस्सा", "shhov_bind": "कहाँ से खुलता है", "shhov_bind_loopback": "सिर्फ़ इसी machine से", "shhov_bind_public": "बाहर से भी (public bind)", "shhov_proxy": "Trusted proxy", "shhov_setup": "पहला setup", "shhov_setup_done": "हो गया", "shhov_setup_pending": "बाकी है", "shhov_disk": "Disk", "shhov_disk_ok": "ठीक है", "shhov_disk_low": "जगह कम है — backup हटाओ या disk बढ़ाओ", "shhov_admins": "चालू admin", "shhov_admin_share": "users में admin का हिस्सा", "shhov_inactive_share": "बंद users का हिस्सा", "shhov_keys_live": "चालू API keys", "shhov_keys_never_expire": "बिना expiry वाली चालू keys", "shhov_keys_admin_scope": "admin-scope वाली चालू keys", "shhov_keys_never_used": "कभी इस्तेमाल न हुई चालू keys", "shhov_backup_sched": "अपने-आप backup", "shhov_backup_retention": "backup कितने रखे जाएँगे", "shhov_backup_failures": "हाल की backup नाकामियाँ", "shhov_encryption": "Encrypted backup बन सकता है", "shhov_enc_share": "encrypted backup का हिस्सा", "shhov_report_sched": "अपने-आप report", "shhov_report_retention": "report कितनी रखी जाएँगी", "shhov_report_failures": "हाल की report नाकामियाँ", "shhov_report_outbox": "report local outbox में जाती है", "shhov_tables_checked": "जाँची हुई तालिकाएँ", "shhov_public_write_share": "सबके लिए खुली लिखने वाली तालिकाओं का हिस्सा", "shhov_owner_share": "सिर्फ़-मालिक तालिकाओं का हिस्सा", "shhov_hidden_share": "छिपे column वाली तालिकाओं का हिस्सा", "shhov_wh_enabled_share": "चालू webhook का हिस्सा", "shhov_wh_all_share": "सारी तालिकाओं पर लगे चालू webhook का हिस्सा", "shhov_open_settings": "सुरक्षा-सेटिंग का हाल page खोलो", "shhov_refresh": "ताज़ा हालत देखो", "shhov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "shhov_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "shhov_warn_setup": "पहला setup बाकी है — admin बनाओ, वरना machine खुली पड़ी है।", "shhov_warn_public": "Machine बाहर से भी खुलती है (public bind) — ज़रूरत न हो तो सिर्फ़ इसी machine तक रखो।", "shhov_warn_disk": "Disk में जगह कम है — backup हटाओ या disk बढ़ाओ, वरना काम रुक सकता है।", "shhov_warn_one_admin": "सिर्फ़ एक चालू admin है — वो account बंद हुआ तो कोई admin नहीं बचेगा। दूसरा admin बनाना सोचो।", "shhov_warn_backup_off": "अपने-आप backup बंद है — machine खराब हुई तो data जा सकता है। Backup page से चालू करो।", "shhov_warn_report_off": "अपने-आप report बंद है — हालत का record नहीं बनेगा। Report page से चालू करो।", "shhov_warn_failures": "हाल में {n} अपने-आप वाले काम नाकाम हुए हैं — backup/report page पर वजह देखो।", "shhov_warn_plain_only": "सारे backup बिना encryption के हैं — फ़ाइल जिसके पास गई, उसके पास पूरा data गया। Encrypted backup भी बनाओ।", "shhov_warn_keys": "{n} चालू API keys बिना expiry या admin-scope के साथ हैं — ज़रूरत न हो तो बंद या सीमित करो।", "shhov_warn_public_write": "{n} तालिकाएँ सबके लिए लिखने को खुली हैं — कोई भी row डाल सकता है; नियम जाँचो।", "shhov_warn_partial": "{n} तालिकाएँ जाँची नहीं गईं — ये हाल सिर्फ़ जाँची हुई तालिकाओं का है।", "nav_phov": "लोगों की सेहत", "phov_title": "लोगों की सेहत (सिर्फ़ admin)", "phov_note": "लोगों के account कितने सेहतमंद हैं: चालू account की दर, admin का सहारा, नए/पुराने account का हिस्सा, login सफलता दर, एक ही user का दबदबा और API key की सफ़ाई। सिर्फ़ गिनती, दर और समय दिखता है — किसी का नाम या email नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "phov_need_login": "लोगों की सेहत देखने के लिए पहले admin login चाहिए।", "phov_need_admin": "तुम login हो, पर लोगों की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "phov_unknown": "पता नहीं चला", "phov_active_share": "चालू account का हिस्सा", "phov_admin_share": "Admin का हिस्सा", "phov_member_share": "Member का हिस्सा", "phov_inactive_share": "बंद account का हिस्सा", "phov_new30_share": "पिछले 30 दिन में बने account का हिस्सा", "phov_old_share": "90 दिन से पुराने account का हिस्सा", "phov_age_span": "सबसे पुराने से नए account का फ़ासला (दिन)", "phov_newest_age": "सबसे नया account कितने दिन पुराना", "phov_login_checked": "हाल की घटनाओं में login/सुरक्षा घटनाएँ", "phov_login_success_rate": "Login/सुरक्षा सफलता दर", "phov_login_failures": "Login/सुरक्षा नाकामियाँ", "phov_login_failure_share": "Login/सुरक्षा नाकामी का हिस्सा", "phov_actor_coverage": "हाल में सक्रिय लोग (चालू account के मुक़ाबले)", "phov_most_active_share": "सबसे सक्रिय user का हिस्सा (हाल की घटनाओं में)", "phov_auth_per_active": "प्रति चालू account login/सुरक्षा घटनाएँ", "phov_events_checked": "जाँची गई हाल की घटनाएँ (कुल में से)", "phov_keys_per_active": "प्रति चालू account चालू API keys (तुम्हारी)", "phov_keys_live_share": "चालू API keys का हिस्सा", "phov_keys_never_expire_share": "कभी खत्म न होने वाली चालू keys का हिस्सा", "phov_keys_admin_share": "Admin-scope वाली चालू keys का हिस्सा", "phov_keys_never_used_share": "कभी इस्तेमाल न हुई चालू keys का हिस्सा", "phov_keys_dead_share": "बंद/खत्म keys का हिस्सा", "phov_report_age": "आख़िरी report कितने घंटे पुरानी", "phov_report_active_share": "आख़िरी report में चालू लोगों का हिस्सा", "phov_report_new_share": "आख़िरी report में नए लोगों का हिस्सा", "phov_open_users": "लोगों का हाल page खोलो", "phov_refresh": "ताज़ा हालत देखो", "phov_warn_no_admin": "कोई चालू admin नहीं है — तुरंत जाँचो।", "phov_warn_one_admin": "सिर्फ़ एक चालू admin है — दूसरा admin बनाओ, ताकि एक के बंद होने पर काम न रुके।", "phov_warn_no_member": "अभी कोई member नहीं है — सिर्फ़ admin ही इस machine को इस्तेमाल कर रहा है।", "phov_warn_inactive": "आधे या ज़्यादा account बंद हैं — बंद account की सूची जाँचो, बेकार हों तो हटाओ।", "phov_warn_login_fail": "हाल में {n} login/सुरक्षा नाकामियाँ हुईं — कोई बार-बार कोशिश तो नहीं कर रहा, गतिविधि page देखो।", "phov_warn_login_rate": "Login/सुरक्षा नाकामी की दर ऊँची है — password भूलने या ग़लत कोशिश की जाँच करो।", "phov_warn_concentration": "हाल की ज़्यादातर घटनाएँ एक ही user की हैं — बाकी लोग शायद इस्तेमाल ही नहीं कर रहे।", "phov_warn_never_expire": "{n} चालू API key कभी खत्म नहीं होंगी — expiry लगाना ज़्यादा सुरक्षित है।", "phov_warn_admin_scope": "{n} चालू API key के पास admin-scope है — ज़रूरत न हो तो scope घटाओ।", "phov_warn_no_report": "अभी कोई report नहीं बनी — लोगों का हाल report से नहीं मिल रहा।", "phov_warn_report_stale": "आख़िरी report बहुत पुरानी है — report schedule जाँचो।", "phov_warn_partial": "हाल की घटनाएँ सिर्फ़ आख़िरी {n} तक जाँची गईं — दरें उसी खिड़की की हैं।", "phov_ok_all": "सब ठीक लग रहा है।", "phov_warn_count": "{n} बात पर ध्यान दो:", "nav_brov": "वापसी की तैयारी", "brov_title": "वापसी की तैयारी (सिर्फ़ admin)", "brov_note": "अगर आज machine बंद हो जाए तो कितनी वापसी तैयार है: कुल copies, encrypted हिस्सा, कितने दिन का cover, आख़िरी copy कितनी पुरानी, अगली copy कब, हाल की नाकामियाँ और restore की कोशिश दर्ज है या नहीं। सिर्फ़ गिनती, दर, आकार और समय दिखता है — किसी backup का नाम या error का text नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "brov_need_login": "वापसी की तैयारी देखने के लिए पहले admin login चाहिए।", "brov_need_admin": "तुम login हो, पर वापसी की तैयारी सिर्फ़ admin देख सकता है। Admin से कहो।", "brov_unknown": "पता नहीं चला", "brov_total": "कुल copies (सादी / encrypted)", "brov_enc_share": "Encrypted हिस्सा", "brov_plain_share": "सादी copies का हिस्सा", "brov_scheduled": "Scheduled copies", "brov_manual": "हाथ से बनाई copies (अंदाज़ा)", "brov_sched_share": "सादी copies में scheduled हिस्सा", "brov_retention": "Retention (रखी जाने वाली copies)", "brov_retention_fill": "Retention कितना भरा", "brov_cover_days": "Cover (दिन, retention × cadence)", "brov_sched": "Schedule", "brov_on": "चालू है", "brov_off": "बंद है", "brov_cadence": "Cadence", "brov_daily": "रोज़", "brov_weekly": "हफ़्ते में एक बार", "brov_last_age": "आख़िरी scheduled copy की उम्र (घंटे)", "brov_age_cadence": "उम्र / cadence (गुना)", "brov_last_size": "आख़िरी scheduled copy का आकार", "brov_sched_bytes": "Scheduled copies का कुल आकार", "brov_avg_size": "औसत scheduled आकार", "brov_next_in": "अगली copy में (घंटे)", "brov_overdue_h": "समय निकल गया (घंटे)", "brov_failures": "हाल की scheduled नाकामियाँ", "brov_last_run": "आख़िरी scheduled run", "brov_last_attempts": "आख़िरी run की कोशिशें", "brov_encryption": "Encrypted backup उपलब्ध", "brov_enc_yes": "हाँ", "brov_enc_no": "नहीं", "brov_disk": "Disk", "brov_disk_ok": "ठीक है", "brov_disk_low": "जगह कम है — पुरानी copies हटाओ या disk बढ़ाओ", "brov_audit_checked": "जाँची गई आख़िरी घटनाएँ", "brov_audit_backup": "Backup घटनाएँ (सफल / नाकाम)", "brov_audit_rate": "Backup सफलता की दर", "brov_restore_events": "Restore घटनाएँ (जाँची खिड़की में)", "brov_restore_ok": "सफल restore घटनाएँ", "brov_actors": "Backup करने वाले अलग users", "brov_rep_sched": "रिपोर्ट में scheduled copies", "brov_rep_diff": "रिपोर्ट से फ़र्क (अभी − रिपोर्ट)", "brov_rep_age": "रिपोर्ट में आख़िरी copy की उम्र (घंटे)", "brov_rep_failures": "रिपोर्ट में हाल की नाकामियाँ", "brov_rep_when": "आख़िरी रिपोर्ट कब बनी", "brov_open_backup": "Backup page खोलो", "brov_refresh": "ताज़ा हालत देखो", "brov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "brov_warn_count": "{n} बातों पर ध्यान दो —", "brov_warn_none": "एक भी backup copy नहीं है — machine गई तो वापसी का कोई रास्ता नहीं। अभी Backup page से पहली copy बनाओ।", "brov_warn_single": "सिर्फ़ एक copy है — वही खराब हुई तो कुछ नहीं बचेगा।", "brov_warn_plain_only": "सारी copies सादी हैं, encrypted एक भी नहीं — copy किसी के हाथ लगी तो data पढ़ा जा सकता है।", "brov_warn_sched_off": "Schedule बंद है — नई copies अपने आप नहीं बनेंगी।", "brov_warn_stale": "आख़िरी scheduled copy cadence से दोगुनी से भी पुरानी है — schedule अटका हो सकता है।", "brov_warn_overdue": "अगली scheduled copy का समय निकल गया है।", "brov_warn_failures": "हाल की {n} scheduled नाकामियाँ दर्ज हैं — Backup page पर वजह देखो।", "brov_warn_audit_fail": "जाँची घटनाओं में {n} backup नाकामियाँ हैं।", "brov_warn_no_restore": "जाँची खिड़की में कोई restore दर्ज नहीं — वापसी कभी आज़माई नहीं गई लगती।", "brov_warn_retention_full": "Retention पूरा भरा है — नई copy पर सबसे पुरानी हटेगी।", "brov_warn_disk": "Disk में जगह कम है — अगली copy फँस सकती है।", "brov_warn_partial": "सिर्फ़ आख़िरी 50 घटनाएँ जाँची गई हैं — restore/backup दरें उसी खिड़की की हैं।", "brov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — रिपोर्ट page से पहली रिपोर्ट बनाओ।", "nav_jqov": "कतार की सेहत", "jqov_title": "कतार की सेहत (सिर्फ़ admin)", "jqov_note": "कामों की कतार कितनी तेज़ चल रही है: कितने काम अभी चलने को तैयार हैं, इंतज़ार कितना लंबा है, काम कितनी देर में पूरे होते हैं, दोबारा कोशिश का बोझ कितना है और तय काम आगे कब-कब चलेंगे। सिर्फ़ गिनती, दर और समय दिखता है — किसी काम का नाम या गलती का ब्योरा नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "jqov_need_login": "इसके लिए पहले admin login चाहिए।", "jqov_need_admin": "तुम login हो, पर कतार की सेहत सिर्फ़ admin देख सकता है। Admin से कहो।", "jqov_unknown": "पता नहीं चला", "jqov_checked": "जाँचे गए काम (आख़िरी 50)", "jqov_total": "कुल काम (सभी हालत)", "jqov_queued_share": "कतार में हिस्सा", "jqov_running_share": "चल रहे हिस्सा", "jqov_done_share": "पूरे हुए हिस्सा", "jqov_dead_share": "हार गए हिस्सा", "jqov_due_now": "अभी चलने को तैयार (समय आ गया)", "jqov_future": "आगे के समय के लिए रखे", "jqov_next_due": "अगला काम कब चलेगा", "jqov_wait_avg": "औसत इंतज़ार (मिनट)", "jqov_wait_max": "सबसे लंबा इंतज़ार (मिनट)", "jqov_running_age_max": "सबसे देर से चल रहा काम (मिनट)", "jqov_finished_1h": "आख़िरी 1 घंटे में पूरे/हार", "jqov_finished_24h": "आख़िरी 24 घंटे में पूरे/हार", "jqov_throughput": "रफ़्तार (पूरे काम प्रति दिन, अंदाज़ा)", "jqov_duration_avg": "औसत लगने वाला समय (मिनट)", "jqov_duration_max": "सबसे ज़्यादा लगने वाला समय (मिनट)", "jqov_attempts_total": "कुल कोशिशें (जाँचे गए कामों में)", "jqov_attempts_per": "प्रति पूरे काम कोशिशें", "jqov_near_limit": "कोशिश-सीमा के पास काम", "jqov_timeout_avg": "औसत समय-सीमा (सेकंड)", "jqov_timeout_max": "सबसे बड़ी समय-सीमा (सेकंड)", "jqov_kinds": "अलग-अलग तरह के काम (गिनती)", "jqov_top_kind_share": "सबसे आम तरह का हिस्सा", "jqov_sched_on": "तय काम चालू / कुल", "jqov_sched_next_1h": "अगले 1 घंटे में तय काम", "jqov_sched_next_24h": "अगले 24 घंटे में तय काम", "jqov_sched_overdue": "समय निकल चुके तय काम", "jqov_interval_min": "सबसे छोटा अंतराल (घंटे)", "jqov_interval_max": "सबसे बड़ा अंतराल (घंटे)", "jqov_daily_share": "रोज़ वाले तय कामों का हिस्सा", "jqov_zombie": "अटके हुए (zombie) काम", "jqov_recovered": "Restart पर बचाए गए काम", "jqov_uptime_h": "Server चालू हुए (घंटे)", "jqov_rep_jobs": "आख़िरी रिपोर्ट में काम (पूरे/हार)", "jqov_rep_when": "आख़िरी रिपोर्ट कब बनी", "jqov_open_jobs": "काम (Jobs) page खोलो", "jqov_refresh": "ताज़ा हालत देखो", "jqov_warn_none": "अभी कोई काम नहीं चला है।", "jqov_warn_due": "{n} काम चलने को तैयार हैं पर कतार में हैं — रफ़्तार देखो।", "jqov_warn_wait": "सबसे लंबा इंतज़ार 1 घंटे से ज़्यादा है।", "jqov_warn_running": "एक काम 1 घंटे से ज़्यादा से चल रहा है।", "jqov_warn_dead": "हार गए कामों का हिस्सा 25% या ज़्यादा है।", "jqov_warn_near": "{n} काम कोशिश-सीमा के पास हैं — एक और नाकामी पर हार जाएँगे।", "jqov_warn_overdue": "{n} तय कामों का समय निकल चुका है।", "jqov_warn_sched_off": "तय काम बने हैं पर कोई चालू नहीं है।", "jqov_warn_zombie": "{n} काम अटके हुए (zombie) हैं।", "jqov_warn_partial": "गिनती सिर्फ़ आख़िरी 50 कामों की है।", "jqov_warn_no_report": "अभी कोई रिपोर्ट नहीं बनी है — मिलान नहीं हो पाया।", "jqov_warn_count": "{n} बात पर ध्यान दो:", "jqov_ok_all": "सब ठीक दिख रहा है — कोई चेतावनी नहीं।", "nav_rrov": "रिपोर्ट की लय", "rrov_title": "रिपोर्ट की लय (सिर्फ़ admin)", "rrov_note": "Report कितनी नियमित लय से बनती है: दो report के बीच का अंतर, छूटे हुए मौके, आकार का रुझान और retention कितने दिन का साथ देगा। सिर्फ़ गिनती, दर, आकार और समय दिखता है — किसी report का नाम या error का text नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "rrov_need_login": "रिपोर्ट की लय देखने के लिए पहले admin login चाहिए।", "rrov_need_admin": "तुम login हो, पर रिपोर्ट की लय सिर्फ़ admin देख सकता है। Admin से कहो।", "rrov_unknown": "पता नहीं चला", "rrov_sched": "Schedule", "rrov_on": "चालू है", "rrov_off": "बंद है", "rrov_cadence": "Cadence", "rrov_daily": "रोज़", "rrov_weekly": "हफ़्ते में एक बार", "rrov_time": "रोज़ का समय", "rrov_next": "अगली report", "rrov_overdue": "समय निकल गया", "rrov_next_in": "अगली report में (घंटे)", "rrov_last_fired": "आख़िरी बार schedule चला", "rrov_last_fired_age": "आख़िरी run की उम्र (घंटे)", "rrov_history": "रखी हुई reports", "rrov_mix": "रोज़ / हफ़्तावार reports", "rrov_daily_share": "रोज़ वाली reports का हिस्सा", "rrov_span_days": "इतिहास का फैलाव (दिन)", "rrov_per_week": "प्रति हफ़्ता reports (दर)", "rrov_avg_gap": "औसत अंतर (घंटे)", "rrov_median_gap": "बीच वाला अंतर (घंटे)", "rrov_min_gap": "सबसे छोटा अंतर (घंटे)", "rrov_max_gap": "सबसे बड़ा अंतर (घंटे)", "rrov_gap_ratio": "लय का उतार-चढ़ाव (सबसे बड़ा / बीच वाला)", "rrov_on_time_share": "समय पर बनी reports का हिस्सा", "rrov_late_gaps": "देर वाले अंतर", "rrov_expected": "फैलाव में अपेक्षित reports", "rrov_missed": "छूटे हुए मौके (अंदाज़ा)", "rrov_size_total": "कुल आकार", "rrov_avg_size": "औसत आकार", "rrov_median_size": "बीच वाला आकार", "rrov_min_size": "सबसे छोटा आकार", "rrov_max_size": "सबसे बड़ा आकार", "rrov_largest_share": "सबसे बड़ी report का हिस्सा", "rrov_oldest_size": "सबसे पुरानी report का आकार", "rrov_newest_size": "सबसे नई report का आकार", "rrov_growth": "आकार का रुझान (नई बनाम पुरानी)", "rrov_retention_fill": "Retention कितना भरा", "rrov_cover_days": "Retention का साथ (दिन, दर से)", "rrov_newest_age": "सबसे नई report की उम्र (घंटे)", "rrov_freshness": "ताज़गी", "rrov_fresh": "ताज़ा है", "rrov_stale": "पुरानी पड़ गई है", "rrov_failures": "हाल की नाकामियाँ", "rrov_failure_rate": "नाकामी की दर", "rrov_fail_dead": "हार मान चुकी नाकामियाँ", "rrov_max_attempts": "सबसे ज़्यादा कोशिशें", "rrov_deliver": "Outbox में भेजना", "rrov_disk": "Disk", "rrov_disk_ok": "ठीक है", "rrov_disk_low": "जगह कम है — पुरानी reports हटाओ या disk बढ़ाओ", "rrov_audit_checked": "जाँची गई हाल की घटनाएँ", "rrov_audit_report": "Report घटनाएँ (सफल / नाकाम)", "rrov_audit_actors": "Report घटनाओं के अलग-अलग लोग", "rrov_audit_last_age": "आख़िरी report घटना की उम्र (घंटे)", "rrov_open_reports": "Reports page खोलो", "rrov_refresh": "ताज़ा हालत देखो", "rrov_warn_none": "अभी कोई report नहीं बनी — लय जाँचने को कुछ नहीं है।", "rrov_warn_single": "सिर्फ़ एक report है — लय समझने के लिए कम से कम दो चाहिए।", "rrov_warn_sched_off": "Schedule बंद है — नई report अपने आप नहीं बनेगी।", "rrov_warn_overdue": "अगली report का समय निकल गया — schedule जाँचो।", "rrov_warn_stale": "सबसे नई report पुरानी पड़ गई है — cadence से काफ़ी पीछे है।", "rrov_warn_late": "{n} अंतर cadence से डेढ़ गुना से ज़्यादा लंबे थे — लय टूटी है।", "rrov_warn_missed": "फैलाव में करीब {n} मौके छूटे लगते हैं।", "rrov_warn_growth": "Report का आकार दोगुना से ज़्यादा बढ़ गया है — data तेज़ी से बढ़ रहा है, retention जाँचो।", "rrov_warn_largest": "एक ही report कुल आकार की आधी से ज़्यादा है।", "rrov_warn_retention_full": "Retention पूरा भर गया है — पुरानी reports अपने आप हटेंगी।", "rrov_warn_failures": "हाल में {n} report नाकामियाँ हुईं — reports page देखो।", "rrov_warn_disk": "Disk में जगह कम है — report बनना रुक सकता है।", "rrov_warn_audit_fail": "हाल की घटनाओं में {n} report नाकामियाँ दर्ज हैं।", "rrov_warn_partial": "हाल की घटनाएँ सिर्फ़ आख़िरी 50 तक जाँची गईं — दरें उसी खिड़की की हैं।", "rrov_warn_count": "{n} बात पर ध्यान दो:", "rrov_ok_all": "सब ठीक दिख रहा है — कोई चेतावनी नहीं।", "nav_whdov": "सूचना पहुँच", "whdov_title": "सूचना पहुँच (सिर्फ़ admin)", "whdov_note": "Webhook सूचना कितनी दूर तक पहुँचती है: कितनी तालिकाएँ घेरे में हैं, कौन-सी घटनाएँ देखी जा रही हैं, कितने fields बाहर जाते हैं और पहुँच का बोझ कितना है। सिर्फ़ गिनती, दर और समय दिखता है — किसी webhook का नाम, पता या secret नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "whdov_need_login": "सूचना पहुँच देखने के लिए पहले admin login चाहिए।", "whdov_need_admin": "तुम login हो, पर सूचना पहुँच सिर्फ़ admin देख सकता है। Admin से कहो।", "whdov_unknown": "पता नहीं चला", "whdov_on": "चालू", "whdov_off": "बंद", "whdov_service": "Webhook सेवा", "whdov_enabled_total": "चालू webhook (चालू/कुल)", "whdov_enabled_share": "चालू webhook का हिस्सा", "whdov_tables_total": "कुल तालिकाएँ", "whdov_tables_covered": "घेरे में आई तालिकाएँ", "whdov_coverage_share": "तालिका घेरा (हिस्सा)", "whdov_tables_uncovered": "घेरे से बाहर तालिकाएँ", "whdov_all_tables_hooks": "सभी तालिकाएँ देखने वाले webhook", "whdov_scoped_hooks": "चुनी तालिकाओं वाले webhook", "whdov_avg_tables_scoped": "चुने webhook पर औसत तालिकाएँ", "whdov_max_tables": "एक webhook पर सबसे ज़्यादा तालिकाएँ", "whdov_distinct_fields": "अलग-अलग fields बाहर जाते हैं", "whdov_avg_fields": "प्रति webhook औसत fields", "whdov_max_fields": "एक webhook पर सबसे ज़्यादा fields", "whdov_only_id_share": "सिर्फ़ id भेजने वालों का हिस्सा", "whdov_ev_created_share": "नया row देखने वालों का हिस्सा", "whdov_ev_updated_share": "बदला row देखने वालों का हिस्सा", "whdov_ev_deleted_share": "मिटा row देखने वालों का हिस्सा", "whdov_avg_events": "प्रति webhook औसत घटनाएँ", "whdov_single_event": "सिर्फ़ एक घटना देखने वाले", "whdov_all_events_share": "तीनों घटनाएँ देखने वालों का हिस्सा", "whdov_deliveries_total": "कुल पहुँच कोशिशें दर्ज", "whdov_dead_share": "पूरी हुई कोशिशों में हार का हिस्सा", "whdov_pending_per_enabled": "प्रति चालू webhook बाकी सूचना", "whdov_delivered_per_enabled": "प्रति चालू webhook पहुँची सूचना", "whdov_outbox_per_pending": "प्रति बाकी सूचना जगह", "whdov_outbox_headroom": "Outbox में बची जगह", "whdov_thread_headroom": "बचे पहुँच धागे", "whdov_thread_trouble": "अटके/रोके गए धागे कुल", "whdov_streak_enabled": "लगातार हार वाले चालू webhook", "whdov_streak_avg_enabled": "चालू webhook पर औसत हार-लड़ी", "whdov_newest_age": "सबसे नए webhook की उम्र (दिन)", "whdov_avg_age": "webhook की औसत उम्र (दिन)", "whdov_recent30_share": "पिछले 30 दिन में बने वालों का हिस्सा", "whdov_audit_checked": "जाँची गई आख़िरी घटनाएँ", "whdov_audit_webhook": "Webhook घटनाएँ (हो गईं/नहीं हुईं)", "whdov_audit_kinds": "Webhook घटना की अलग तरहें", "whdov_audit_last_age": "आख़िरी webhook घटना की उम्र (घंटे)", "whdov_disk": "Disk", "whdov_disk_ok": "जगह ठीक है", "whdov_disk_low": "जगह कम है", "whdov_open_webhooks": "Webhook page खोलो", "whdov_refresh": "ताज़ा हालत देखो", "whdov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "whdov_warn_count": "{n} बातों पर ध्यान दो —", "whdov_warn_none": "अभी कोई webhook नहीं है — Webhook page से पहला बनाओ, तभी सूचना बाहर जाएगी।", "whdov_warn_service_off": "Webhook सेवा बंद है — सूचना बाहर नहीं जाएगी।", "whdov_warn_none_enabled": "कोई webhook चालू नहीं है — सूचना कहीं नहीं पहुँचेगी।", "whdov_warn_uncovered": "{n} तालिकाएँ किसी चालू webhook के घेरे में नहीं हैं — उनमें बदलाव की सूचना नहीं जाएगी।", "whdov_warn_no_delete": "कोई चालू webhook मिटा row नहीं देखता — मिटने की सूचना नहीं जाएगी।", "whdov_warn_dead_share": "पूरी हुई कोशिशों में हार का हिस्सा {n}% है — पते और receiver जाँचो।", "whdov_warn_pending": "प्रति चालू webhook बाकी सूचना ज़्यादा है — पहुँच धीमी पड़ रही है।", "whdov_warn_headroom": "Outbox में जगह कम बची है — पुरानी पहुँच साफ़ करो या बोझ घटाओ।", "whdov_warn_streak": "{n} चालू webhook लगातार हार रहे हैं — उनके पते जाँचो।", "whdov_warn_partial": "सिर्फ़ आख़िरी 50 घटनाएँ जाँची गईं — पुरानी webhook घटनाएँ इस गिनती में नहीं हैं।", "nav_srov": "खोज की पहुँच", "srov_title": "खोज की पहुँच (सिर्फ़ admin)", "srov_note": "खोज किस-किस तक पहुँचती है: कौन-सी तालिकाएँ सबको/member को/admin को खोजने देती हैं, खोजे जा सकने वाले column किसके घेरे में हैं, कितने लोग खोज सकते हैं और rows का बोझ कितना है। सिर्फ़ गिनती और दर दिखती है — किसी तालिका/column का नाम, row का data या किसी का email नहीं। जो जानकारी नहीं मिली, वहाँ 'पता नहीं चला' लिखा है।", "srov_need_login": "इसके लिए पहले login चाहिए।", "srov_need_admin": "खोज की पहुँच सिर्फ़ admin देख सकता है।", "srov_unknown": "पता नहीं चला", "srov_total": "कुल तालिकाएँ", "srov_described": "जाँची गई तालिकाएँ", "srov_unread": "नहीं जाँच पाए", "srov_with": "खोज चल सकने वाली तालिकाएँ", "srov_without": "बिना खोज वाली तालिकाएँ", "srov_reach_share": "खोज-पहुँच का हिस्सा", "srov_public_tables": "सबको खोजने देने वाली तालिकाएँ", "srov_member_tables": "Member को खोजने देने वाली तालिकाएँ", "srov_admin_tables": "सिर्फ़ admin को खोजने देने वाली तालिकाएँ", "srov_owner_tables": "अपनी row ही खोजने देने वाली तालिकाएँ", "srov_public_share": "सबको खुली खोज का हिस्सा", "srov_member_share": "Member तक पहुँची खोज का हिस्सा", "srov_owner_share": "अपनी-row खोज का हिस्सा", "srov_searchable_cols": "खोजे जा सकने वाले column", "srov_public_cols": "सबके घेरे के खोज-column", "srov_member_cols": "Member के घेरे के खोज-column", "srov_admin_cols": "Admin के घेरे के खोज-column", "srov_owner_cols": "अपनी-row घेरे के खोज-column", "srov_text_searchable": "लिखावट के खोज-column", "srov_text_share": "खोज-column में लिखावट का हिस्सा", "srov_indexed_searchable": "सूची (index) वाले खोज-column", "srov_indexed_share": "खोज-column में सूची का हिस्सा", "srov_hidden_searchable": "छिपे खोज-column", "srov_avg_cols": "प्रति खोज-तालिका औसत खोज-column", "srov_max_cols": "एक तालिका में सबसे ज़्यादा खोज-column", "srov_largest_share": "सबसे बड़ी तालिका का खोज-हिस्सा", "srov_single_col": "सिर्फ़ एक खोज-column वाली तालिकाएँ", "srov_wide_tables": "तीन या ज़्यादा खोज-column वाली तालिकाएँ", "srov_users_total": "कुल लोग", "srov_users_active": "चालू लोग", "srov_users_admins": "चालू admin", "srov_users_members": "चालू member", "srov_people_per_table": "प्रति खोज-तालिका चालू लोग", "srov_all_rows": "कुल rows (जगह-गिनती से)", "srov_all_bytes": "कुल गिनती वाली जगह (bytes)", "srov_rows_per": "प्रति खोज-तालिका rows (अंदाज़ा)", "srov_bytes_per_col": "प्रति खोज-column जगह (bytes, अंदाज़ा)", "srov_report_tables": "आख़िरी report में तालिकाएँ", "srov_report_rows": "आख़िरी report में rows", "srov_report_diff": "Report से rows का अंतर", "srov_report_age": "आख़िरी report की उम्र (घंटे)", "srov_audit_checked": "जाँची गई आख़िरी घटनाएँ", "srov_audit_table": "तालिका घटनाएँ (हो गईं/नहीं हुईं)", "srov_audit_actors": "तालिका घटनाओं में अलग लोग", "srov_disk": "Disk", "srov_disk_ok": "जगह ठीक है", "srov_disk_low": "जगह कम है", "srov_open_search": "सब खोजो page खोलो", "srov_refresh": "ताज़ा हालत देखो", "srov_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "srov_warn_count": "{n} बातों पर ध्यान दो —", "srov_warn_none": "अभी कोई तालिका नहीं है — खोजने को कुछ नहीं है। पहले तालिका बनाओ।", "srov_warn_no_reach": "किसी तालिका में खोज नहीं चल सकती — खोजे जा सकने वाला column जोड़ो।", "srov_warn_without": "{n} तालिकाओं में खोज नहीं चल सकती — वहाँ खोज अधूरी रहेगी।", "srov_warn_public": "{n} तालिकाएँ सबको खोजने देती हैं — जाँच लो कि यही चाहिए था, छिपा data खुला न हो।", "srov_warn_hidden": "{n} खोज-column छिपे हैं — खोज से छिपा data झलक सकता है, जाँच लो।", "srov_warn_single": "आधी से ज़्यादा खोज-तालिकाओं में सिर्फ़ एक खोज-column है — खोज पतली रहेगी।", "srov_warn_concentration": "खोज का आधे से ज़्यादा हिस्सा एक ही तालिका में है — बाकी तालिकाएँ खोज में पीछे रहेंगी।", "srov_warn_no_member": "Member हैं पर कोई तालिका member को खोजने नहीं देती — member की खोज खाली रहेगी।", "srov_warn_partial": "सिर्फ़ पहली 50 तालिकाएँ जाँची गईं — बाकी इस गिनती में नहीं हैं।", "srov_warn_audit_partial": "सिर्फ़ आख़िरी 50 घटनाएँ जाँची गईं — पुरानी तालिका घटनाएँ इस गिनती में नहीं हैं।", "srov_warn_audit_fail": "{n} तालिका घटनाएँ नहीं हुईं — हाल की गतिविधि देखो।", "srov_warn_disk": "Disk में जगह कम है — खोज की प्रतियाँ जगह लेती हैं, backup हटाओ या disk बढ़ाओ।", "srov_warn_no_report": "अभी कोई report नहीं बनी — rows का मिलान नहीं हो पाएगा।", "srov_warn_stale_report": "आख़िरी report पुरानी है — rows का अंतर भरोसे का नहीं है।",
    "nav_health": "मशीन की हालत", "health_title": "मशीन की हालत (सिर्फ़ admin)", "health_note": "एक नज़र में: server चल रहा है या नहीं, disk, backup, jobs और report की हालत। सिर्फ़ गिनती दिखती है — किसी row का data नहीं।", "health_need_login": "मशीन की हालत देखने के लिए पहले admin login चाहिए।", "health_need_admin": "तुम login हो, पर मशीन की हालत सिर्फ़ admin देख सकता है। Admin से कहो।", "health_ok_all": "सब ठीक लग रहा है — कोई चेतावनी नहीं।", "health_warn_count": "{n} बातों पर ध्यान दो — नीचे देखो।", "health_server": "Server", "health_version": "Version", "health_uptime": "कब से चल रहा है", "health_uptime_h": "{h} घंटे {m} मिनट", "health_uptime_m": "{m} मिनट", "health_bind": "कहाँ से खुलता है", "health_bind_loopback": "सिर्फ़ इसी machine से", "health_bind_public": "बाहर के network से भी", "health_disk": "Disk", "health_disk_ok": "ठीक है", "health_disk_low": "जगह कम है", "health_jobs": "Jobs (कतार/चल रहे/हो गए/हार गए)", "health_audit": "Audit घटनाएँ कुल", "health_webhooks": "Webhook (चालू पते)", "health_backup_age": "आख़िरी backup (घंटे पहले)", "health_report_sched": "अपने-आप report", "health_totals": "Tables / rows / users / फ़ाइलें", "health_warn_disk": "Disk में जगह कम है — पुराने backup हटाओ या जगह बढ़ाओ।", "health_warn_dead": "{n} jobs हार गए हैं — Jobs पेज देखो।", "health_warn_zombie": "{n} job धागे अटके लग रहे हैं — server restart पर विचार करो।", "health_warn_public": "Server बाहर के network से भी खुलता है — मज़बूत password और HTTPS ज़रूर रखो।", "health_warn_setup": "पहला admin अभी बना नहीं है — शुरुआत पेज से बनाओ।", "health_unknown": "पता नहीं चला", "health_refresh": "ताज़ा हालत देखो",
    "reports_title": "रिपोर्ट — रोज़/हफ़्ते की गिनती (सिर्फ़ admin)",
    "reports_note": "तय समय पर server गिनती वाली रिपोर्ट बनाएगा: तालिकाओं के कुल/नए/बदले rows, users, फ़ाइलें और backup की हालत। इसमें किसी row का data, email या फ़ाइल का नाम नहीं होता। रिपोर्ट इसी machine पर रहती है — अपने-आप बाहर email नहीं जाती।",
    "report_enabled": "अपने-आप रिपोर्ट चालू करो",
    "report_time": "समय (जैसे सुबह 08:00)",
    "report_retention": "कितनी रिपोर्ट रखो (1–100)",
    "report_retention_note": "इससे ज़्यादा पुरानी रिपोर्ट अपने-आप मिट जाएँगी।",
    "report_deliver": "Local outbox में भी copy रखो (.eml, machine से बाहर नहीं जाएगी)",
    "report_save": "Report schedule सहेजो", "report_saved": "Report schedule सहेज लिया गया।",
    "report_run_now": "अभी एक रिपोर्ट बनाओ",
    "report_run_queued": "रिपोर्ट का काम लाइन में लग गया। थोड़ी देर बाद फिर देखो।",
    "report_next": "अगली रिपोर्ट", "report_latest": "आख़िरी रिपोर्ट",
    "report_none": "अभी कोई रिपोर्ट नहीं बनी है।",
    "report_history": "पुरानी रिपोर्ट",
    "report_pruned": "{n} पुरानी रिपोर्ट मिटाई गईं।",
    "report_invalid": "Report schedule की जानकारी सही नहीं है। समय और संख्या जाँचो।",
    "nav_webhooks": "Webhook",
    "webhooks_title": "Webhook — data बदले तो बाहर सूचना (सिर्फ़ admin)",
    "webhooks_note": "Table में row बने/बदले/मिटे तो GharBase तुम्हारे बताए पते पर छोटा संदेश भेजेगा। सिर्फ़ https वाला पूरा public पता चलेगा (port 443) — private/local पते (घर का network, localhost) server रोक देगा। सिर्फ़ चुने हुए fields और row की id बाहर जाएगी; hidden column कभी नहीं जाएगा।",
    "webhook_secret_title": "Signing secret — सिर्फ़ एक बार दिखेगा",
    "webhook_secret_warning": "अभी copy करके receiver के पास सुरक्षित रखो। ये secret दोबारा कभी नहीं दिखेगा — खो गया तो नया बनाना पड़ेगा (rotate), और पुराना तुरंत बंद हो जाएगा।",
    "webhook_secret_label": "Secret (copy करो)",
    "webhook_secret_copy": "Copy करो",
    "webhook_secret_hide": "Copy कर लिया, छिपाओ",
    "webhook_secret_copied": "Secret copy हो गया।",
    "webhook_secret_copy_manual": "Copy नहीं हुआ — secret चुनकर खुद copy करो।",
    "webhook_create_title": "नया webhook बनाओ",
    "webhook_edit_title": "Webhook बदलो",
    "webhook_name": "नाम (जैसे dukaan-suchna)",
    "webhook_address": "पता (https वाला public पता)",
    "webhook_address_placeholder": "hooks.example.com/gharbase",
    "webhook_address_note": "पूरा पता https से शुरू करके लिखो। Private/local पता (जैसे 192.168 वाला या localhost) नहीं चलेगा — delivery रोक दी जाएगी।",
    "webhook_address_keep_note": "पते का गुप्त हिस्सा (? के बाद वाला) छिपा है। पता खाली छोड़ोगे तो पुराना पता वैसा ही रहेगा; नया पता लिखोगे तो वही लगेगा।",
    "webhook_events": "कब सूचना जाए",
    "webhook_event_created": "नई row बने (row.created)",
    "webhook_event_updated": "Row बदले (row.updated)",
    "webhook_event_deleted": "Row मिटे (row.deleted)",
    "webhook_tables": "किन tables पर (comma से अलग करो; खाली = सभी tables)",
    "webhook_fields": "कौन-से fields बाहर जाएँ (comma से अलग करो; खाली = सिर्फ़ id)",
    "webhook_fields_note": "जितने कम fields, उतना सुरक्षित। Hidden column चुन भी लो तो कभी बाहर नहीं जाएगा।",
    "webhook_enabled": "चालू रखो",
    "webhook_create_btn": "Webhook बनाओ",
    "webhook_save_btn": "बदलाव सहेजो",
    "webhook_cancel_edit": "बदलाव रद्द करो",
    "webhooks_list_title": "तुम्हारे webhook",
    "webhooks_empty": "अभी कोई webhook नहीं है। ऊपर पहला बनाओ — जब तक कोई webhook नहीं, बाहर कोई call नहीं जाती।",
    "webhooks_counts": "कुल {n} webhook · लाइन में {pending} delivery · हार गई {dead}",
    "webhook_on": "चालू है",
    "webhook_off": "बंद है",
    "webhook_all_tables": "सभी tables",
    "webhook_only_id": "सिर्फ़ id",
    "webhook_dead_streak": "लगातार {n} delivery हार गईं — पता जाँचो, वरना webhook अपने-आप बंद हो जाएगा।",
    "webhook_edit": "बदलो",
    "webhook_disable": "बंद करो",
    "webhook_enable": "चालू करो",
    "webhook_test": "Test भेजो",
    "webhook_rotate": "नया secret (rotate)",
    "webhook_delete": "मिटाओ",
    "webhook_deliveries": "हाल की delivery",
    "webhook_deliveries_none": "अभी कोई delivery नहीं हुई है।",
    "webhook_confirm_rotate": "पुराना secret तुरंत बंद हो जाएगा और नया सिर्फ़ एक बार दिखेगा। Receiver को नया secret देना पड़ेगा। पक्का?",
    "webhook_confirm_delete": "ये webhook हमेशा के लिए मिट जाएगा और लाइन में लगी delivery भी रुक जाएगी। पक्का?",
    "webhook_confirm_disable": "ये webhook बंद हो जाएगा — सूचना जाना रुक जाएगी। फिर चालू कर सकते हो। पक्का?",
    "webhook_created": "Webhook बन गया। Secret अभी copy कर लो — दोबारा नहीं दिखेगा।",
    "webhook_saved": "Webhook सहेज लिया गया।",
    "webhook_deleted": "Webhook मिटा दिया गया।",
    "webhook_disabled_done": "Webhook बंद कर दिया गया।",
    "webhook_enabled_done": "Webhook चालू कर दिया गया।",
    "webhook_need_event": "कम से कम एक घटना चुनो — कब सूचना जाए।",
    "webhook_test_delivered": "Test पहुँच गया (HTTP {code})।",
    "webhook_test_retry": "Test अभी नहीं पहुँचा — server अपने-आप दोबारा कोशिश करेगा। हाल की delivery में देखो।",
    "webhook_test_dead": "Test हार गया — पता या receiver जाँचो।",
    "webhook_test_other": "Test की हालत: {status}",
    "webhook_delivery_line": "{event} · {status} · कोशिश {attempts}",
    "webhook_status_delivered": "पहुँच गई",
    "webhook_status_pending": "लाइन में",
    "webhook_status_sending": "जा रही है",
    "webhook_status_dead": "हार गई",
    "report_view": "देखो", "report_viewing": "ये रिपोर्ट दिख रही है",
    "report_refresh": "ताज़ा हालत देखो",
    "report_download": "रिपोर्ट .txt में download करो",
    "report_ready": "नई रिपोर्ट बन गई है।",
    "report_waiting": "रिपोर्ट बन रही है…",
    "report_text_label": "पूरी रिपोर्ट (Hindi text)",
    "report_privacy_view": "नीचे सिर्फ़ गिनती है — किसी row का data, email, फ़ाइल का नाम या छिपे column का नाम इसमें नहीं है।",
    "report_period_daily": "पिछले 24 घंटे", "report_period_weekly": "पिछले 7 दिन",
    "report_made_at": "बनी", "report_tables": "तालिकाएँ",
    "report_rows_total": "कुल rows", "report_rows_new": "नए rows",
    "report_rows_updated": "बदले rows", "report_users": "Users (चालू/कुल)",
    "report_users_new": "नए users", "report_files": "फ़ाइलें",
    "report_files_new": "नई फ़ाइलें", "report_jobs": "Jobs (लाइन/चल रहे/पूरे/हार गए)",
    "report_backup_age": "आख़िरी scheduled backup (घंटे पहले)",
    "report_backup_none": "अभी कोई scheduled backup नहीं बना",
    "report_backup_failures": "हाल की backup गलतियाँ",
    "report_table_line": "कुल {total} · नए {new} · बदले {updated}",
    "report_skipped": "{n} तालिका रिपोर्ट में नहीं आई — नाम/ढांचा जाँच में नहीं उतरा।",
    "report_no_tables": "अभी कोई तालिका नहीं है।",
    "report_health": "हालत: {status} · अगली रिपोर्ट: {next} · आख़िरी रिपोर्ट: {last} · रखी रिपोर्ट: {n}",
    "report_health_ok": "सब ठीक लग रहा है — कोई चेतावनी नहीं।",
    "report_warn_off": "अपने-आप रिपोर्ट बंद है — नई रिपोर्ट अपने-आप नहीं बनेगी।",
    "report_warn_no_report": "अभी तक एक भी रिपोर्ट नहीं बनी है।",
    "report_warn_backup_none": "अभी कोई scheduled backup नहीं बना — backup schedule जाँचो।",
    "report_warn_backup_stale": "आख़िरी scheduled backup {n} घंटे पहले का है — backup schedule जाँचो।",
    "report_warn_failures": "हाल में {n} backup गलतियाँ हुईं।",
    "report_warn_dead_jobs": "{n} jobs हार गए हैं — Jobs पेज देखो।",
    "report_preview_off": "ऐसे रहेगा: अपने-आप रिपोर्ट बंद रहेगी; सिर्फ़ हाथ से बनाई रिपोर्ट आएगी।",
    "report_preview_daily": "ऐसे रहेगा: रोज़ {time} बजे रिपोर्ट बनेगी, आख़िरी {n} रिपोर्ट रखी जाएँगी।",
    "report_preview_weekly": "ऐसे रहेगा: हर {weekday} {time} बजे रिपोर्ट बनेगी, आख़िरी {n} रिपोर्ट रखी जाएँगी।",
    "report_copy": "रिपोर्ट copy करो", "report_copied": "रिपोर्ट copy हो गई — जहाँ चाहो चिपका दो।",
    "report_copy_manual": "Copy नहीं हुआ — नीचे पूरी रिपोर्ट खोलकर खुद चुनकर copy करो।",
    "report_filter_label": "तारीख़ से खोजो", "report_filter_cadence": "कितनी बार वाली",
    "report_filter_all": "सभी", "report_showing": "{shown} / {total} रिपोर्ट दिख रही हैं",
    "report_no_match": "इस खोज से कोई रिपोर्ट नहीं मिली।",
    "report_empty_step1": "ऊपर \"अपने-आप रिपोर्ट चालू करो\" चुनो, समय तय करो।",
    "report_empty_step2": "\"Report schedule सहेजो\" दबाओ।",
    "report_empty_step3": "या अभी देखने के लिए \"अभी एक रिपोर्ट बनाओ\" दबाओ।",
    "report_tables_sorted": "तालिकाएँ सबसे ज़्यादा नए/बदले rows वाली पहले हैं।",
    "report_just_now": "अभी-अभी", "report_ago_min": "{n} मिनट पहले",
    "report_ago_hour": "{n} घंटे पहले", "report_ago_day": "{n} दिन पहले",
    "logged_in": "लॉगिन हो गया।", "logged_out": "लॉगआउट हो गया।",
    "need_login": "पहले लॉगिन करो।", "generic_error": "कुछ गड़बड़ हुई। फिर कोशिश करो।",
    "network_error": "Server से संपर्क नहीं हुआ। Server चल रहा है?",
    "fill_required": "ज़रूरी ख़ाने भरो।", "pick_file": "पहले फ़ाइल चुनो।",
    "search_column": "किस column में खोजें", "search_rows": "Rows खोजो",
    "search_btn": "खोजो", "search_clear": "खोज हटाओ",
    "search_mode": "खोज का तरीका", "search_mode_all": "सभी शब्द मिलें",
    "search_mode_phrase": "पूरा वाक्यांश मिले",
    "search_mode_hi": "हिंदी समझकर खोजें (पर्याय/Hinglish)",
    "search_placeholder": "जैसे: किताब मोहल्ला",
    "search_hint": "सभी शब्द: हर शब्द मिलना चाहिए, क्रम कोई भी हो। पूरा वाक्यांश: शब्द उसी क्रम में साथ मिलें। छोटे शब्द (3 अक्षर से कम, जैसे घर) भी चलते हैं; बड़ी तालिका पर थोड़ा धीमा हो सकता है। हिंदी समझकर: किताब=पुस्तक, kitab भी चलेगा, नुक्ता का फ़र्क़ माफ़।",
    "rows_no_results": "इस खोज से कोई row नहीं मिली। खोज हटाकर फिर देखो।",
    "unique_warning": "चेतावनी: unique column सभी owners में unique है — conflict से पता चल सकता है कि वह value किसी और की row में है। Owner-only table में phone/email unique न रखो।",
    "prev_page": "← पिछला पेज", "next_page": "अगला पेज →",
    "page_size": "एक पेज पर rows",
    "page_info": "कुल {total} rows में से {from}–{to} दिख रही हैं (पेज {page}/{pages})",
    "invalid_name": "नाम छोटे अक्षरों से शुरू हो और उसमें सिर्फ़ छोटे अक्षर, अंक या _ हों (जैसे grahak)।",
    "duplicate_column": "एक ही column का नाम दो बार नहीं हो सकता।",
    "err_unauthenticated": "पहले लॉगिन करो।",
    "err_invalid_credentials": "ईमेल या पासवर्ड ग़लत है।",
    "err_step_up_failed": "पुष्टि वाला password ग़लत है। तुम login हो — सही password से फिर कोशिश करो।",
    "err_forbidden": "इस काम की इजाज़त नहीं है।",
    "err_rate_limited": "बहुत ज़्यादा कोशिशें हो गईं। थोड़ी देर बाद फिर कोशिश करो।",
    "err_internal": "Server में गड़बड़ हुई। फिर कोशिश करो।",
    "nav_keys": "API Keys",
    "nav_jobs": "काम (Jobs)",
    "keys_title": "API Keys — app के लिए चाबियाँ",
    "keys_note": "Key password जैसी है: जिसे मिली, वह तुम्हारी tables तक पहुँच सकता है। Key सिर्फ़ एक बार दिखती है — बनते ही copy करके सुरक्षित जगह रखो।",
    "key_reveal_title": "तुम्हारी नई key — सिर्फ़ एक बार दिखेगी",
    "key_reveal_warning": "अभी copy कर लो। ये key दोबारा कभी नहीं दिखाई जाएगी — खो गई तो नई बनानी पड़ेगी। किसी के साथ साझा मत करो।",
    "key_raw_label": "Key (copy करो)",
    "key_copy": "Copy करो",
    "key_hide": "Copy कर लिया, छिपाओ",
    "key_copied": "Key copy हो गई।",
    "key_copy_manual": "Copy नहीं हुआ — key चुनकर खुद copy करो।",
    "key_create_title": "नई key बनाओ",
    "key_name": "Key का नाम (जैसे dukaan-app)",
    "key_scopes": "इजाज़त (scopes) चुनो",
    "key_scope_action": "क्या कर सकती है",
    "scope_read": "सिर्फ़ पढ़ना (read)",
    "scope_write": "पढ़ना + लिखना (write)",
    "scope_admin": "पूरा control (admin)",
    "key_scope_table": "किस table पर",
    "scope_all_tables": "सभी tables",
    "key_scope_add": "+ ये इजाज़त जोड़ो",
    "key_scopes_empty": "अभी कोई इजाज़त नहीं चुनी। कम से कम एक चुनो — जितनी कम, उतना सुरक्षित।",
    "key_admin_scope_note": "Admin इजाज़त वाली key सिर्फ़ admin बना सकता है।",
    "key_ttl": "Key कब तक चलेगी",
    "key_ttl_30": "30 दिन",
    "key_ttl_90": "90 दिन",
    "key_ttl_365": "365 दिन",
    "key_ttl_never": "कभी खत्म नहीं (खतरनाक)",
    "key_ttl_never_warning": "चेतावनी: कभी खत्म न होने वाली key चोरी हो जाए तो हमेशा काम करेगी। समय वाली key सुरक्षित है।",
    "key_rate": "एक minute में ज़्यादा से ज़्यादा requests",
    "key_create_btn": "Key बनाओ",
    "keys_list_title": "तुम्हारी keys",
    "keys_empty": "अभी कोई key नहीं है। ऊपर पहली key बनाओ।",
    "key_created": "बनी",
    "key_expires": "खत्म होगी",
    "key_never_expires": "कभी खत्म नहीं होगी",
    "key_expired": "खत्म हो चुकी है",
    "key_revoked": "बंद कर दी गई",
    "key_active": "चालू है",
    "key_last_used": "आख़िरी इस्तेमाल",
    "key_never_used": "कभी इस्तेमाल नहीं हुई",
    "key_owner": "मालिक",
    "key_rotate": "नई key बनाओ (rotate)",
    "key_revoke": "बंद करो (revoke)",
    "confirm_rotate_key": "पुरानी key तुरंत बंद हो जाएगी और नई key सिर्फ़ एक बार दिखेगी। पक्का?",
    "confirm_revoke_key": "ये key तुरंत बंद हो जाएगी। जो app इसे इस्तेमाल कर रहा है, वह रुक जाएगा। पक्का?",
    "key_revoked_done": "Key बंद कर दी गई।",
    "key_need_scope": "कम से कम एक इजाज़त चुनो।",
    "jobs_title": "काम (Jobs) — पीछे चलने वाले काम",
    "jobs_note": "ये server के अपने काम हैं (पुराने session साफ़ करना, backup, rate-limit सफ़ाई)। ये पेज सिर्फ़ admin के लिए है।",
    "job_queued": "लाइन में",
    "job_running": "चल रहे",
    "job_done": "पूरे हुए",
    "job_dead": "हार गए (dead)",
    "job_zombie": "अटके हुए (zombie)",
    "jobs_zombie_warning": "चेतावनी: {n} काम समय से ज़्यादा अटके हुए हैं। उनका thread अभी भी चल रहा है और रोका नहीं जा सकता — server restart करने से ही साफ़ होगा।",
    "jobs_registered": "Server में दर्ज काम",
    "jobs_refresh": "फिर से देखो",
    "jobs_list_title": "हाल के काम",
    "job_name": "काम",
    "job_status": "हालत",
    "job_attempts": "कोशिशें",
    "job_created": "बना",
    "job_finished": "खत्म",
    "job_error": "आख़िरी गलती",
    "jobs_empty": "अभी कोई काम नहीं चला है।",
    "schedules_title": "समय पर चलने वाले काम (Schedules)",
    "schedules_empty": "कोई schedule नहीं है।",
    "schedule_every": "हर {n} second",
    "schedule_daily": "रोज़ {time} बजे",
    "schedule_next": "अगला",
    "schedule_last": "आख़िरी बार चला",
    "schedule_on": "चालू",
    "schedule_off": "बंद",
    "status_queued": "लाइन में",
    "status_running": "चल रहा है",
    "status_done": "पूरा हुआ",
    "status_dead": "हार गया",
    "pagination_label": "पेज बदलो", "yes": "हाँ", "no": "नहीं",
    "empty_option": "खाली छोड़ो", "required_word": "ज़रूरी",
    "nav_account": "सुरक्षा (Account)",
    "account_title": "सुरक्षा — password, session और MFA",
    "account_note": "Password बदलना या सब जगह से logout करना चोरी हुए session को तुरंत बेकार कर देता है।",
    "change_password_title": "Password बदलो",
    "change_password_warning": "चेतावनी: password बदलते ही सब पुराने session और तुम्हारी सारी API keys बंद हो जाएँगी। यहाँ का session नई cookie के साथ चलता रहेगा। जो app तुम्हारी API key इस्तेमाल कर रहे हैं, वे रुक जाएँगे — ज़रूरी keys दोबारा बनानी होंगी।",
    "current_password": "अभी का password",
    "new_password": "नया password",
    "new_password_again": "नया password फिर से लिखो",
    "change_password_btn": "Password बदलो — पुराने session और keys बंद होंगे",
    "confirm_change_password": "पक्का? सब पुराने session और सारी API keys बंद हो जाएँगी। ज़रूरी keys दोबारा बनानी होंगी।",
    "password_mismatch": "नया password दोनों बार अलग लिखा है। फिर से लिखो।",
    "password_same": "नया password पुराने से अलग रखो।",
    "password_changed_done": "Password बदल गया। सब पुराने session बंद हो गए और {n} API keys बंद हुईं। ज़रूरी keys दोबारा बनाओ।",
    "password_changed_login": "Password बदल गया। फिर से लॉगिन करो।",
    "logout_all_title": "सब जगह से logout करो",
    "logout_all_note": "हर device का session तुरंत खत्म हो जाएगा — इस device का भी। फिर से लॉगिन करना होगा। API keys इससे बंद नहीं होतीं।",
    "logout_all_btn": "सब जगह से logout करो",
    "confirm_logout_all": "पक्का? हर device से logout हो जाएगा, इस device से भी। फिर से लॉगिन करना होगा।",
    "logged_out_all": "सब जगह से logout हो गया ({n} session बंद हुए)। फिर से लॉगिन करो।",
    "users_title": "Users (सिर्फ़ admin)",
    "users_note": "User बंद करते ही उसके session और API keys तुरंत बंद हो जाते हैं और login भी बंद हो जाता है। दोबारा चालू करने पर पुराने session/keys वापस नहीं आते — user नया login करेगा।",
    "users_empty": "कोई user नहीं मिला।",
    "user_role_admin": "admin (मालिक)",
    "user_role_member": "member",
    "user_active": "चालू है",
    "user_inactive": "बंद है",
    "user_you": "ये तुम हो",
    "user_created": "बना",
    "user_deactivate": "बंद करो",
    "user_activate": "चालू करो",
    "confirm_deactivate_user": "पक्का? {email} के session और API keys तुरंत बंद हो जाएँगे और login भी बंद हो जाएगा।",
    "confirm_activate_user": "पक्का? {email} फिर login कर सकेगा, पर पुराने session और API keys वापस नहीं आएँगे।",
    "user_deactivated_done": "{email} बंद हो गया। {n} API keys भी बंद हुईं।",
    "user_activated_done": "{email} चालू हो गया। पुराने session/keys वापस नहीं आए — नया login करना होगा।",
    "csv_import_title": "CSV से import करो",
    "csv_import_note": "Excel/Sheets से CSV UTF-8 save करके चुनो। पहले जाँच (dry-run) होगी — कुछ लिखा नहीं जाएगा। Header को column से जोड़ो, गलत rows की सूची देखो, फिर import करो। सीमा: 5 MiB, 10,000 rows। Formula वाला ख़ाना (= से शुरू) सुरक्षा के लिए upload पर ही रुक जाएगा।",
    "csv_file": "CSV फ़ाइल चुनो (.csv)",
    "csv_preview_btn": "पहले जाँच करो (dry-run)",
    "csv_mapping_title": "Header किस column में जाए?",
    "csv_ignore": "Ignore करो",
    "csv_repreview_btn": "Mapping बदलकर फिर जाँचो",
    "csv_warnings_title": "ध्यान दो",
    "csv_errors_title": "गलत rows — ये import नहीं होंगी",
    "csv_sample_title": "झलक — पहली सही rows",
    "csv_mode": "गलती हो तो क्या हो?",
    "csv_mode_all": "सब या कुछ नहीं — एक भी गलती हो तो कुछ import न हो",
    "csv_mode_skip": "गलत rows छोड़कर बाकी import करो",
    "csv_import_btn": "Import करो",
    "csv_summary": "कुल {total} rows: {valid} सही, {errors} गलतियाँ। ये सिर्फ़ जाँच है — अभी कुछ लिखा नहीं गया।",
    "csv_done": "{n} rows import हो गईं।",
    "csv_none_imported": "कुछ भी import नहीं हुआ। ऊपर गलतियाँ ठीक करके फिर कोशिश करो।",
    "csv_row_word": "Row",
    "csv_need_preview": "पहले CSV फ़ाइल चुनकर जाँच करो।",
    "csv_confirm": "पक्का? सही rows इस table में तुम्हारे नाम से जुड़ जाएँगी।",
    "mfa_status_on": "MFA चालू है।",
    "mfa_status_off": "MFA अभी बंद है।",
    "mfa_status_pending": "MFA शुरू हुआ है, पर confirm नहीं हुआ। नीचे authenticator का code डालकर पूरा करो, या password से नया secret बनाओ।",
    "mfa_recovery_left": "बचे हुए recovery codes: {n}",
    "mfa_enrol_title": "MFA चालू करो",
    "mfa_enrol_note": "पहले अपना password दो। फिर एक secret सिर्फ़ एक बार दिखेगा — उसे authenticator app में हाथ से डालना होगा, QR code नहीं बनता। Secret किसी को मत भेजो।",
    "mfa_password": "तुम्हारा password",
    "mfa_enrol_btn": "Secret बनाओ",
    "mfa_secret_title": "तुम्हारा secret — सिर्फ़ एक बार दिखेगा",
    "mfa_secret_warning": "अभी authenticator app में डाल लो। ये secret दोबारा नहीं दिखेगा। खो गया तो नया secret बनाना पड़ेगा।",
    "mfa_secret_label": "Secret (copy करो)",
    "mfa_uri_label": "otpauth link (app माँगे तो)",
    "mfa_copy": "Copy करो",
    "mfa_copied": "Copy हो गया।",
    "mfa_copy_manual": "Copy नहीं हुआ — खुद चुनकर copy करो।",
    "mfa_hide_secret": "डाल लिया, secret छिपाओ",
    "mfa_confirm_title": "Code डालकर confirm करो",
    "mfa_confirm_note": "Authenticator app में दिख रहा 6-अंक वाला code डालो। Confirm होते ही बाकी सभी session और आपकी सभी API keys बंद हो जाएँगी — नई key बाद में दोबारा बनानी होगी।",
    "mfa_code": "Authenticator का code",
    "mfa_confirm_btn": "Confirm करो — MFA चालू करो",
    "mfa_enabled_done": "MFA चालू हो गया। Recovery codes नीचे हैं — अभी लिख लो।",
    "mfa_recovery_title": "Recovery codes — सिर्फ़ एक बार दिखेंगे",
    "mfa_recovery_warning": "इन्हें कागज़ पर लिखकर सुरक्षित जगह रखो। Phone खो जाए तो यही login का रास्ता है। हर code सिर्फ़ एक बार चलता है, और ये दोबारा नहीं दिखेंगे।",
    "mfa_recovery_label": "Recovery codes (copy करो)",
    "mfa_hide_recovery": "लिख लिया, codes छिपाओ",
    "mfa_disable_title": "MFA बंद करो",
    "mfa_disable_note": "बंद करने के लिए password और सही code दोनों चाहिए। बंद होते ही login सिर्फ़ password से होगा, बाकी session और सारी API keys बंद हो जाएँगी।",
    "mfa_disable_btn": "MFA बंद करो",
    "mfa_disable_confirm": "MFA बंद हो जाएगा और login सिर्फ़ password से होगा। पक्का?",
    "mfa_disabled_done": "MFA बंद हो गया।",
    "mfa_regen_title": "नए recovery codes बनाओ",
    "mfa_regen_note": "Password और सही code चाहिए। नए codes बनते ही पुराने सारे recovery codes, बाकी session और आपकी सभी API keys बंद हो जाएँगी।",
    "mfa_regen_btn": "नए recovery codes बनाओ",
    "mfa_regen_confirm": "पुराने सारे recovery codes और आपकी सभी API keys बंद हो जाएँगी। पक्का?",
    "mfa_regen_done": "नए recovery codes बन गए — नीचे हैं, अभी लिख लो।",
    "mfa_login_title": "दूसरी जाँच — code डालो",
    "mfa_login_note": "Password सही है। अब authenticator app का 6-अंक वाला code डालो, या एक recovery code इस्तेमाल करो।",
    "mfa_login_expires": "ये मौका करीब {n} minute में खत्म होगा।",
    "mfa_login_code": "Code (authenticator या recovery)",
    "mfa_login_btn": "Code से login करो",
    "mfa_login_cancel": "रद्द करो, फिर से login करो",
    "mfa_admin_title": "Admin: किसी का MFA reset करो",
    "mfa_admin_note": "सिर्फ़ तब, जब किसी का phone और recovery codes दोनों खो गए हों। Reset से उसका MFA और सारे session बंद होंगे; password नहीं बदलेगा, इसलिए reset अकेला किसी को login नहीं देता।",
    "mfa_admin_reset": "MFA reset करो",
    "mfa_admin_confirm": "{email} का MFA reset होगा और उसके सारे session बंद होंगे। Password नहीं बदलेगा। पक्का?",
    "mfa_admin_done": "MFA reset हो गया। वह password से login करके नया MFA लगा सकता है।",
    "mfa_admin_self_done": "तुम्हारा MFA reset हो गया और session बंद हो गया। फिर से login करो।",
    "mfa_admin_password_prompt": "पुष्टि के लिए अपना admin password लिखो:",
    "mfa_admin_code_prompt": "अपना MFA reset करने के लिए authenticator या recovery code भी लिखो:",
    "mfa_user_you": "ये तुम हो",
    "mfa_users_empty": "कोई user नहीं मिला।",
    "mfa_role_admin": "admin",
    "mfa_role_member": "member",
    "csv_export_title": "CSV download करो",
    "csv_export_note": "इस table की वे rows जो तुम देख सकते हो, Excel/Sheets के लिए CSV फ़ाइल में मिलेंगी। Formula वाला ख़ाना (= से शुरू) text बनकर जाएगा — spreadsheet उसे चलाएगा नहीं। सीमा: 10,000 rows; ज़्यादा हों तो फ़ाइल अधूरी होगी और नीचे साफ़ लिखा आएगा।",
    "csv_export_btn": "CSV download करो",
    "csv_export_done": "{n} rows download हुईं (कुल {total})।",
    "csv_export_truncated": "ध्यान दो: फ़ाइल अधूरी है — {n} rows आईं, कुल {total} हैं। सीमा 10,000 rows की है।",
    "footer": "GharBase open source है (MIT). तुम्हारा डेटा तुम्हारे laptop पर रहता है — कोई lock-in नहीं, कोई telemetry नहीं।"
  },
  "hinglish": {
    "skip": "Main hisse par jao",
    "nav_start": "Shuruaat",
    "nav_data": "Data lao/le jao", "data_title": "Data lao / le jao — teen aasaan kadam", "data_note": "Excel/Sheets se CSV lana ho, CSV le jana ho, ya poora backup download karna ho — yahan se ek-ek kadam karke karo. Import se pehle hamesha jaanch (dry-run) hogi, kuch likha nahi jayega.", "data_step1": "1. Kaam chuno", "data_step2": "2. Table ya backup chuno", "data_step3": "3. Jaanch karke karo", "data_need_login": "Iske liye pehle login chahiye.", "data_task_legend": "Kya karna hai?", "data_task_import": "CSV lao (Import)", "data_task_import_desc": "Excel/Sheets ki CSV kisi table mein dalo — pehle jaanch, phir import", "data_task_export": "CSV le jao (Export)", "data_task_export_desc": "Kisi table ki rows Excel/Sheets ke liye download karo", "data_task_backup": "Poora backup download karo", "data_task_backup_desc": "Poora data ek file mein — sirf admin, password phir se lagega", "data_table_label": "Kaun-si table?", "data_no_tables": "Abhi koi table nahi hai. Pehle Shuruaat se table banao.", "data_backup_title": "Poora backup", "data_backup_admin_only": "Backup sirf admin bana/download kar sakta hai. Admin se kaho.", "data_backup_label": "Kaun-sa backup download karna hai?", "data_backup_download": "Chuna backup download karo", "data_backup_page": "Backup page (schedule, encrypted, restore)", "data_pick_table": "Pehle table chuno.", "data_pick_backup": "Pehle backup chuno, ya naya banao.", "start_title": "Shuruaat — teen aasaan kadam", "start_note": "Pehli baar ke liye: apne kaam jaisa chhota table-set chuno, pehli row dalo, phir backup banao. Sab kuch isi machine par rehta hai.", "start_step1": "1. Kaam chuno — table apne-aap banenge", "start_step2": "2. Pehli row dalo", "start_step3": "3. Backup banao", "start_step_done": "ho gaya", "start_need_login": "Table banane ke liye pehle admin login chahiye.", "start_go_login": "Login karo", "start_go_setup": "Pehla admin banao", "start_need_admin": "Tum login ho, par table sirf admin bana sakta hai. Admin se kaho, ya apni tables dekho.", "start_pack_legend": "Tumhara kaam kaun-sa hai?", "start_pack_note": "Chune hue table khaali banenge (koi nakli data nahi) aur shuru mein sirf admin ko dikhenge. Baad mein naam/column badal sakte ho, aur poora template pack pilot se bhi lag sakta hai.", "start_create_btn": "Ye table banao", "start_own_table": "Apni table khud banao", "start_row_title": "Pehli row dalo", "start_row_note": "Table ban jaye to use kholkar pehli asli row dalo — jaise pehla saaman ya pehla grahak.", "start_open_tables": "Tables kholo", "start_open_first": "Pehli table kholo", "start_backup_title": "Backup yaad rakho", "start_backup_note": "Data dalne ke baad ek backup zaroor banao aur use pen-drive jaisi niji jagah rakho. Saadhaaran backup encrypted nahi hota.", "start_backup_btn": "Abhi backup banao", "start_backup_page": "Backup page (schedule bhi)", "start_backup_none": "Abhi koi backup nahi bana hai — pehla backup abhi bana lo.", "start_backup_some": "Backup bana hua hai ({n}). Naya data dalo to naya backup bhi banao.", "start_backup_unknown": "Backup ki haalat nahi dekh paye — backup page par jaanch lo.", "start_done_btn": "Ho gaya / baad mein karunga", "start_pack_kirana": "Kirana dukaan", "start_pack_kirana_desc": "Saaman, grahak aur udhaar khata", "start_pack_chai": "Chai ki dukaan", "start_pack_chai_desc": "Chai ki cheezein aur roz ki bikri", "start_pack_tailor": "Darzi", "start_pack_tailor_desc": "Grahak aur silai ke order", "start_pack_salon": "Salon", "start_pack_salon_desc": "Sevaayein aur appointment", "start_pack_coaching": "Coaching", "start_pack_coaching_desc": "Vidyarthi aur fees", "start_pack_repair": "Marammat ki dukaan", "start_pack_repair_desc": "Grahak aur marammat ke kaam", "start_tables_word": "table", "start_created": "ban gaya", "start_exists": "pehle se hai, chhoda", "start_exists_warn": "pehle se hai, chhoda — chetaavni: ye pack wali table nahi hai", "start_exists_schema": "iske column pack se alag hain", "start_exists_perms": "ye sirf admin ke liye nahi hai — doosre log bhi ise padh/badal sakte hain", "start_exists_unknown": "pehle se hai, chhoda — iske column/permission jaanch nahi paaye; data dalne se pehle khud jaanch lo", "start_result_warn": "Kuch table pehle se thi aur pack se alag hain — upar chetaavni dekho. Unmein data dalne se pehle column aur permission jaanch lo.", "start_failed": "nahi bana", "start_result_ok": "Taiyaar! Ab pehli row dalo.", "start_result_partial": "Kuch table bane, kuch nahi — upar soochi dekho, phir dobara koshish karo.", "start_choose_first": "Pehle apna kaam chuno.", "start_all_done": "Teenon kadam ho gaye. Ab tables mein apna kaam chalao.", "tagline": "Ek laptop, pura cloud", "nav_search": "Sab khojo", "gsearch_title": "Sab khojo — har table mein ek saath", "gsearch_note": "Ek shabd likho, tumhein dikhne wali har table mein khojenge. Hindi samajhkar khoj hoti hai — kitab likho to kitaab/pustak bhi milega. Jo table tumhein nahi dikhti, usmein khoj bhi nahi hogi.", "gsearch_need_login": "Iske liye pehle login chahiye.", "gsearch_label": "Kya khojna hai?", "gsearch_placeholder": "Jaise: Ram, kitab, udhaar", "gsearch_searching": "Khoj rahe hain…", "gsearch_none": "Kuch nahi mila — shabd badalkar dekho.", "gsearch_summary": "{tables} table mein {rows} row mile", "gsearch_more": "Aur bhi hain — table kholkar poori khoj karo", "gsearch_open": "Table kholo", "gsearch_no_tables": "Abhi koi table nahi hai — pehle Shuruaat se table banao.", "gsearch_capped": "Pehli {n} tables mein hi khoja gaya",
    "logout": "Logout", "nav_board": "Sachcha Board", "nav_tables": "Tables",
    "nav_files": "Files", "nav_backup": "Backup", "nav_login": "Login",
    "status_title": "Server ki halat", "status_checking": "Jaanch ho rahi hai…",
    "status_ok": "Server chal raha hai. Sab theek hai.", "status_bad": "Server se jawab nahi mila.",
    "board_title": "Sachcha Board (Honest Board)",
    "board_note": "Zero matlab zero — koi jhootha number nahi.",
    "tasks": "Poore hue kaam", "users": "Users", "revenue": "Kamai", "cost": "Kharch",
    "board_source": "Aankdon ka source", "board_generated": "Ye aankde ledger.jsonl + open-books.jsonl se bane hain — haath se likhe nahi.", "board_unavailable": "Board ke aankde nahi ban paye — source file gayab ya kharab hai. Koi number nahi dikhaya ja raha, jhootha number kabhi nahi.", "board_categories": "Category ke hisaab se poore kaam", "board_uncategorised": "Bina category (shuruaati entries)", "board_updated": "Aakhri entry", "board_fetched_at": "Aankde laaye gaye", "board_net": "Bachat (kamai - kharch)", "board_progress": "Kul tarakki", "board_running": "Chal rahe kaam", "board_rework": "Phir se karna hai (Rework)", "board_rejected": "Naamanzoor (Rejected)", "board_blocked": "Ruke hue (Blocked)", "board_ever_rejected": "Kabhi naamanzoor hue (Ever rejected)", "board_ever_blocked": "Kabhi ruke hue (Ever blocked)", "board_ever_note": "Upar wale naamanzoor/ruke abhi ki haalat hain; \"kabhi\" wale poore itihaas ki ginti hain — baad mein theek ho jane par bhi purani asafalta chhipti nahi.", "board_failures_note": "Asafal aur ruke kaam bhi yahin dikhte hain — chhipaye nahi jate. Sudhaar nayi entry se hota hai, purani entry chupchaap nahi badalti.", "board_ledger_link": "Poora ledger dekho (har kaam ka saboot)", "board_md_link": "Board kagaz", "board_books_link": "Khula hisaab (open books)", "ledger_title": "Ledger — padhne layak roop mein", "ledger_note": "Ye wahi generated kagaz hai jo raw bhi milta hai — sirf padhne mein aasaan banaya gaya hai. Number yahan haath se nahi likhe jate.", "ledger_doc_ledger": "Poora ledger", "ledger_doc_board": "Board kagaz", "ledger_doc_books": "Khula hisaab", "ledger_raw": "Raw markdown dekho", "ledger_loading": "Kagaz laya ja raha hai…", "ledger_failed": "Kagaz nahi aaya — raw markdown wala link phir bhi kaam karega. Koi number nahi dikhaya ja raha.", "ledger_back": "Board par wapas", "ledger_truncated": "Kagaz bahut bada hai, isliye yahan shuruaati hissa hi dikha hai — poora raw markdown dekho.", "ledger_page_first": "Pehla page", "ledger_page_prev": "Pichhla page", "ledger_page_next": "Agla page", "ledger_page_last": "Aakhri page", "ledger_page_info": "Page {page} / {pages}", "ledger_pager_label": "Ledger ke page", "ledger_search_label": "Is kagaz mein khojo", "ledger_search_placeholder": "Jaise: audit, templates, BLOCKED…", "ledger_search_clear": "Khoj saaf karo", "ledger_search_results": "{count} mile — sirf wahi dikh rahe hain", "ledger_search_none": "Kuch nahi mila — shabd badalkar dekho, ya khoj saaf karo",
    "login_title": "Login karo", "email": "Email", "password": "Password",
    "login_btn": "Login", "go_setup": "Pehli baar? Pehla admin banao",
    "setup_title": "Pehla admin banao",
    "setup_note": "Setup token server ke console par ek baar dikhta hai. Wahi yahan dalo. Admin bante hi setup hamesha ke liye band ho jayega.",
    "setup_token": "Setup token", "setup_btn": "Admin banao",
    "go_login": "Pehle se admin hai? Login karo",
    "tables_title": "Tables",
    "tables_note": "Apna data rakho, REST API auto banegi. Nayi table shuru me sirf admin ke liye khuli rehti hai.",
    "tables_empty": "Abhi koi table nahi hai. Neeche pehli table banao.",
    "quota_title": "Jagah ki seema (Quota)",
    "quota_note": "Tumhare rows kitni jagah le rahe hain. Ginti wali jagah asli file se thodi zyada gini jati hai — khoj wala text zyada gina jata hai — khoj+suchi (indexed) wala 16 guna, sirf khoj wala 12 guna, sirf suchi wala 4 guna (khoj ki copies) aur har row ke 128 bytes. Seema poori hone par naye rows rukenge, purane mitana hamesha chalega.",
    "quota_loading": "Ginti load ho rahi hai…", "quota_refresh": "Phir gino",
    "quota_own_rows": "Tumhare rows", "quota_own_bytes": "Tumhari ginti wali jagah",
    "quota_of": "mein se", "quota_no_cap": "koi seema nahi",
    "quota_per_table": "Table ke hisaab se (tumhare rows)",
    "quota_admin_totals": "Saari tables kul (sirf admin)",
    "quota_all": "Sab kul", "quota_unavailable": "Ginti abhi nahi mili — phir gino dabao.",
    "quota_rows_word": "rows",
    "create_table_title": "Nayi table banao",
    "table_name": "Table ka naam (chhote akshar, jaise grahak)",
    "add_column": "+ Ek aur column", "create_table_btn": "Table banao",
    "column_name": "Column ka naam", "column_type": "Type", "column_required": "Zaroori hai",
    "reference_table": "Kis table se judega (reference)", "on_delete": "Judi row mite to", "on_delete_restrict": "Mitana roko (restrict)", "on_delete_set_null": "Khaana khaali karo (set null)", "reference_hint": "Naam khojkar judi row chuno — sirf wahi rows dikhengi jo tumhe dikh sakti hain",
    "reference_pick": "— Chuno —", "reference_search": "Naam ya id khojo",
    "reference_clear": "Chunav hatao", "reference_loading": "List load ho rahi hai…",
    "reference_none": "Koi row nahi mili. Pehle judi table mein row jodo, ya khoj badlo.",
    "reference_no_match": "Is khoj se koi row nahi mili.",
    "reference_truncated": "List lambi hai — khojkar naam chhota karo, phir chuno.",
    "reference_selected": "Chuna gaya:", "reference_load_failed": "List load nahi hui. Judi table dekhne ki permission jaancho.",
    "remove_column": "Hatao", "open_table": "Kholo", "columns_count": "columns",
    "back_tables": "← Saari tables", "rows_empty": "Is table me abhi koi row nahi hai.",
    "add_row_title": "Nayi row jodo", "edit_row_title": "Row badlo",
    "save_row": "Row save karo", "cancel_edit": "Badlav radd karo", "confirm_ok": "Theek hai, aage badho",
    "edit": "Badlo", "delete": "Mitao", "actions": "Kaam",
    "confirm_delete_row": "Ye row hamesha ke liye mit jayegi. Pakka?",
    "force_delete": "Zabardasti mitao",
    "force_delete_warn": "Chetavni: ye row dusri rows se judi ho sakti hai. Zabardasti mitane par judi rows ka ye sambandh khaali (null) ho jayega — ve rows mitengi nahi. Zaroori (required) sambandh hoga to server mana kar dega. Ye kaam audit log me darj hoga. Aage badhen?",
    "force_delete_confirm2": "Aakhiri pushti: row hamesha ke liye mitegi aur jude sambandh khaali ho jayenge. Pakka zabardasti mitayen?",
    "force_delete_offer": "Ye row judi hui hai, isliye aam mitana ruka. Admin ke roop me zabardasti mitane ka vikalp dekhna hai?",
    "force_delete_preview": "Asar dekho: {count} jude sambandh khaali honge ({tables}). Zaroori sambandh: {required}. Aage badhen?",
    "force_deleted": "Zabardasti mita diya gaya. {count} jude sambandh khaali hue ({tables}). Audit log me darj hai.",
    "force_deleted_none": "Zabardasti mita diya gaya. Koi juda sambandh khaali nahi hua. Audit log me darj hai.",
    "confirm_delete_file": "Ye file hamesha ke liye mit jayegi. Pakka?",
    "files_title": "Files",
    "files_note": "Photo aur documents surakshit jagah par. Khatarnak files server rok deta hai.",
    "choose_file": "File chuno", "upload_btn": "Upload karo",
    "files_empty": "Abhi koi file nahi hai.",
    "preview_btn": "Jhalak dekho", "preview_title": "File ki jhalak",
    "preview_close": "Jhalak band karo", "preview_loading": "Jhalak load ho rahi hai…",
    "preview_unavailable": "Is file ki jhalak nahi ban sakti. Download karke dekho.",
    "preview_truncated": "Sirf shuruaat dikhai ja rahi hai — poori file download karo.",
    "preview_dimensions": "Size (pixels)", "preview_pages": "Pages",
    "preview_format": "Type", "preview_entries": "Andar ki files",
    "backup_title": "Backup — tumhara data, tumhare paas",
    "backup_note": "Pura data ek file me. Saadhaaran backup encrypted nahi hai — use pen-drive ki tarah private jagah rakho. Neeche password wala encrypted backup bhi bana sakte ho.",
    "backup_create": "Abhi backup banao", "backup_empty": "Abhi koi backup nahi bana hai.",
    "backup_download_confirm": "Ye backup encrypted nahi hai. Jise ye file milegi, use pura data milega. Phir bhi download karo?",
    "restore_title": "Backup se restore karo",
    "restore_note": "Pehle file ki jaanch hogi. Restore karne par abhi ka data backup wale data se badal jayega — usse pehle server abhi ke data ka safety backup khud banayega. Restore ke baad phir se login karna hoga.",
    "restore_file": "Backup file (.zip ya .gbenc) chuno", "restore_verify": "Pehle jaanch karo",
    "restore_verifying": "Jaanch ho rahi hai…", "restore_verified": "Jaanch theek hai. Ye backup sahi hai.",
    "restore_created": "Bana tha", "restore_files_count": "Files", "restore_size": "Size",
    "restore_confirm_label": "Pakka karne ke liye RESTORE likho",
    "restore_btn": "Restore karo — abhi ka data badal jayega",
    "restore_done": "Restore ho gaya. Phir se login karo.",
    "restore_need_verify": "Pehle backup file ki jaanch karo.",
    "restore_need_confirm": "Pakka karne ke liye RESTORE likho.",
    "backup_making": "Backup ban raha hai…", "download": "Download",
    "loading": "Load ho raha hai…", "saved": "Save ho gaya.", "deleted": "Mita diya gaya.",
    "uploaded": "File upload ho gayi.", "backup_done": "Backup ban gaya.",
    "backup_skipped_warn": "Backup ban gaya, lekin {n} files chhoot gayin (backup ke samay badal gayin ya normal file nahi thin): {names}. Ye backup pura nahi hai — phir se backup banao.",
    "csv_preview_stale": "Mapping/mode badal gaya hai — import se pehle phir se jaanch karo.",
    "enc_backup_title": "Password wala encrypted backup",
    "enc_backup_note": "Ye backup password se band hoga. Password kho gaya to backup hamesha ke liye gaya — koi recovery nahi hai. Password kahin surakshit likhkar rakho.",
    "enc_backup_password": "Backup password (kam se kam 12 akshar)",
    "enc_backup_password2": "Password phir se likho",
    "enc_backup_create": "Encrypted backup banao",
    "enc_backup_done": "Encrypted backup ban gaya. Password surakshit rakho — kho gaya to backup gaya.",
    "enc_backup_unavailable": "Is machine par encrypted backup nahi ban sakta (libsodium nahi mila). Saadhaaran backup encrypted nahi hota — use private jagah rakho.",
    "enc_backup_confirm": "Pakka? Password kho gaya to ye backup hamesha ke liye gaya — koi recovery nahi hai. Password surakshit likh liya hai?",
    "enc_password_weak": "Password kam se kam 12 akshar ka rakho.",
    "enc_password_mismatch": "Dono password alag hain. Phir se likho.",
    "enc_download_confirm": "Ye encrypted backup hai. Password ke bina ye nahi khulega — password kho gaya to backup gaya. Download karo?",
    "restore_password": "Encrypted backup ka password (.gbenc ho to)",
    "backup_encrypted_badge": "encrypted — password chahiye",
    "sched_title": "Apne-aap backup (Schedule)",
    "sched_note": "Samay tay kar do, server khud backup banayega. Ye backup password se encrypted nahi hoga — password machine par rakhna padega aur rakha hua password encryption ko bekaar kar deta hai. Encrypted backup neeche se khud banao.",
    "sched_enabled": "Apne-aap backup chaalu karo",
    "sched_cadence": "Kitni baar", "sched_daily": "Roz", "sched_weekly": "Har hafte",
    "sched_weekday": "Hafte ka din (sirf har-hafte ke liye)",
    "weekday_mon": "Somvaar", "weekday_tue": "Mangalvaar", "weekday_wed": "Budhvaar",
    "weekday_thu": "Guruvaar", "weekday_fri": "Shukrvaar", "weekday_sat": "Shanivaar",
    "weekday_sun": "Ravivaar",
    "sched_time": "Samay (raat ka samay achha hai, jaise 02:30)",
    "sched_retention": "Kitne scheduled backup rakho (1-100)",
    "sched_retention_note": "Isse zyada purane scheduled backup apne-aap mit jayenge. Schedule sirf scheduled backup mitata hai; khud banaye backup ke sabse naye 20 rakhe jate hain, encrypted aur safety backup nahi mitte.",
    "sched_save": "Schedule sahejo", "sched_saved": "Schedule sahej liya gaya.",
    "sched_run_now": "Abhi ek scheduled backup chalao",
    "sched_run_queued": "Backup ka kaam line me lag gaya. Thodi der baad soochi phir dekho.",
    "sched_status_on": "Chaalu hai", "sched_status_off": "Band hai",
    "sched_last": "Aakhiri scheduled backup", "sched_next": "Agla backup",
    "sched_none": "Abhi koi nahi", "sched_count": "Rakhe hue scheduled backup",
    "sched_last_run": "Aakhiri koshish", "sched_failures": "Haal ki naakaamiyan",
    "sched_no_failures": "Koi naakaami nahi hai.",
    "sched_pruned": "{n} purane scheduled backup mitaye gaye.",
    "sched_invalid": "Schedule ki jaankari sahi nahi hai. Samay aur sankhya jaancho.",
    "nav_reports": "Report (Reports)",
    "nav_activity": "Haal ki gatividhi", "activity_title": "Haal ki gatividhi (sirf admin)", "activity_note": "Is machine par haal mein kya hua — login, backup, table/row ke badlav. Sirf kaun, kya aur kab dikhta hai; kisi row ka data ya chhipi jaankari nahi.", "activity_need_login": "Gatividhi dekhne ke liye pehle admin login chahiye.", "activity_need_admin": "Tum login ho, par gatividhi sirf admin dekh sakta hai. Admin se kaho.", "activity_summary": "Aakhri {shown} ghatnaayein (kul {total}) — inmein {fail} nahi hui / roki gayi.", "activity_report_strip": "Aakhri report: {when} bani, kul {reports} report rakhi hain. Poori ginti report page par hai.", "activity_report_none": "Abhi koi report nahi bani hai — report page se pehli report banao.", "activity_filter_label": "Shabd se khojo (kaun / kya)", "activity_filter_result": "Nateeja", "activity_filter_all": "Sabhi", "activity_ok": "Ho gaya", "activity_fail": "Nahi hua / roka gaya", "activity_showing": "{shown}/{total} dikh rahi hain", "activity_no_match": "Koi ghatna nahi mili — khoj badalkar dekho.", "activity_empty": "Abhi koi ghatna darj nahi hai. Login ya backup jaisa kaam hote hi yahan dikhega.", "activity_refresh": "Taaza haalat dekho", "nav_settings": "Settings ka haal", "settings_title": "Settings ka haal (sirf admin)", "settings_note": "Ek jagah saari mukhya settings ka haal — sirf dekhne ke liye. Badalna ho to neeche diye page par jao. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai, number nahi banaya gaya.", "settings_need_login": "Iske liye pehle login chahiye.", "settings_need_admin": "Ye haal sirf admin dekh sakta hai.", "settings_refresh": "Taaza haalat dekho", "settings_unknown": "Pata nahi chala", "settings_on": "Chalu", "settings_off": "Band", "settings_language": "Bhasha", "settings_account": "Tumhara account", "settings_version": "GharBase version", "settings_bind": "Kahan se khulta hai", "settings_bind_loopback": "Sirf isi machine se", "settings_bind_public": "Bahar se bhi (public bind)", "settings_proxy": "Trusted proxy", "settings_disk": "Disk", "settings_disk_ok": "Theek hai", "settings_disk_low": "Jagah kam hai — backup hatao ya disk badhao", "settings_backup_sched": "Apne-aap backup", "settings_report_sched": "Apne-aap report", "settings_encryption": "Encrypted backup", "settings_encryption_yes": "Is machine par ban sakta hai", "settings_encryption_no": "Is machine par nahi ban sakta", "settings_sched_line": "{cadence} {time} baje · {retention} rakhe jayenge · agla: {next}", "settings_change_backup": "Backup page par badlo", "settings_change_reports": "Report page par badlo", "settings_change_account": "Suraksha (Account) page par badlo", "nav_uov": "Users ka haal", "uov_title": "Users ka haal (sirf admin)", "uov_note": "Ek nazar mein kitne users hain, kitne chaalu hain aur kitne admin hain. Yahan sirf ginti dikhti hai — kisi ka email nahi. User chaalu/band karna ho to Suraksha (Account) page par jao.", "uov_need_login": "Users ka haal dekhne ke liye pehle admin login chahiye.", "uov_need_admin": "Tum login ho, par users ka haal sirf admin dekh sakta hai. Admin se kaho.", "uov_unknown": "Pata nahi chala", "uov_total": "Kul users", "uov_active": "Chaalu users", "uov_inactive": "Band users", "uov_admins": "Admin (chaalu/kul)", "uov_members": "Member (chaalu/kul)", "uov_recent": "Pichhle 30 din mein naye users", "uov_newest": "Sabse naya user kab bana", "uov_none": "Abhi koi user nahi hai", "uov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "uov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "uov_warn_one_admin": "Sirf ek chaalu admin hai — wo account band hua to koi admin nahi bachega. Doosra admin banana socho.", "uov_warn_inactive": "{n} users band hain — zaroorat na ho to theek hai, chaalu karna ho to Account page dekho.", "uov_warn_no_member": "Abhi koi member nahi hai — sirf admin hi is machine ko istemaal kar raha hai.", "uov_manage": "Suraksha (Account) page par users sambhalo", "uov_refresh": "Taaza haalat dekho", "nav_tablesov": "Talikaon ka haal", "tablesov_title": "Talikaon ka haal (sirf admin)", "tablesov_note": "Ek nazar mein saari talikaayein: kitni hain, kitne column, kaun padh/likh sakta hai. Sirf ginti dikhti hai — kisi row ka data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "tablesov_need_login": "Iske liye pehle login chahiye.", "tablesov_need_admin": "Ye haal sirf admin dekh sakta hai.", "tablesov_refresh": "Taaza haalat dekho", "tablesov_unknown": "Pata nahi chala", "tablesov_total": "Kul talikaayein", "tablesov_described": "Jinka haal padha gaya", "tablesov_columns": "Kul column (chhipe samet)", "tablesov_hidden": "Chhipe column", "tablesov_public_read": "Sabke liye khuli padhne wali (public read)", "tablesov_public_write": "Sabke liye khuli likhne wali (public write)", "tablesov_member_read": "Member padh sakte hain", "tablesov_owner_only": "Sirf malik ki rows (owner-only)", "tablesov_warnings": "Schema chetaavniyaan", "tablesov_report_rows": "Aakhri report mein kul rows", "tablesov_report_when": "Aakhri report kab bani", "tablesov_open_tables": "Talikaayein page kholo", "tablesov_open_reports": "Report page kholo", "tablesov_warn_none": "Koi talika nahi hai — talikaayein page se pehli banao.", "tablesov_warn_public_write": "{n} talika sabke liye likhne ko khuli hai — pakka karo ki yahi chahiye.", "tablesov_warn_warnings": "{n} schema chetaavni hai — talika kholkar dekho.", "tablesov_warn_partial": "{n} talika ka haal nahi padha gaya (pehli 50 hi padhi jaati hain, ya koi padhne mein ruki).", "tablesov_ok_all": "Sab theek lag raha hai.", "tablesov_warn_count": "{n} baat par dhyaan do:", "nav_filesov": "Files ka haal", "filesov_title": "Files ka haal (sirf admin)", "filesov_note": "Ek nazar mein files: tumhari kitni hain, kitni jagah leti hain, aur aakhri report mein sab users ki kul files. Sirf ginti dikhti hai — kisi file ka naam nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "filesov_need_login": "Iske liye pehle login chahiye.", "filesov_need_admin": "Ye haal sirf admin dekh sakta hai.", "filesov_refresh": "Taaza haalat dekho", "filesov_unknown": "Pata nahi chala", "filesov_own_count": "Tumhari files (dikhi)", "filesov_own_size": "Tumhari files ki kul jagah", "filesov_images": "Tasveerein (tumhari)", "filesov_docs": "Dastavej (tumhari)", "filesov_other": "Baaki files (tumhari)", "filesov_largest": "Sabse badi file (tumhari)", "filesov_newest": "Sabse nayi file kab aayi (tumhari)", "filesov_report_total": "Aakhri report mein kul files (sab users)", "filesov_report_bytes": "Aakhri report mein kul jagah (sab users)", "filesov_report_new": "Report ke samay mein nayi files", "filesov_report_when": "Aakhri report kab bani", "filesov_open_files": "Files page kholo", "filesov_open_reports": "Report page kholo", "filesov_warn_none": "Tumhari koi file nahi hai — Files page se pehli daalo.", "filesov_warn_partial": "Sirf pehli 100 files padhi gayin — usse zyada hon to ginti adhoori hai.", "filesov_warn_no_report": "Abhi koi report nahi bani — sab users ki kul ginti report banne par dikhegi.", "filesov_ok_all": "Sab theek lag raha hai.", "filesov_warn_count": "{n} baat par dhyaan do:", "activity_by": "Kisne: {actor}", "activity_target": "Kis par: {target}", "nav_jobsov": "Kaamon ka haal", "jobsov_title": "Kaamon ka haal (sirf admin)", "jobsov_note": "Ek nazar mein peeche chalne wale kaam: kitne kataar mein hain, kitne ho gaye, kitne atke/haar gaye aur tay samay wale kaam chaalu hain ya nahi. Sirf ginti dikhti hai — kisi kaam ka data ya galti ka byora nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "jobsov_need_login": "Iske liye pehle login chahiye.", "jobsov_need_admin": "Ye haal sirf admin dekh sakta hai.", "jobsov_refresh": "Taaza haalat dekho", "jobsov_unknown": "Pata nahi chala", "jobsov_total": "Kul kaam", "jobsov_queued": "Kataar mein", "jobsov_running": "Chal rahe hain", "jobsov_done": "Ho gaye", "jobsov_dead": "Haar gaye (dead)", "jobsov_zombie": "Atke hue dhaage (zombie)", "jobsov_shown": "Haal ke kaam jinka haal padha gaya", "jobsov_with_error": "Inmein galti darj hai", "jobsov_retried": "Inmein dobara koshish hui", "jobsov_registered": "Darj kaamon ke prakaar", "jobsov_schedules": "Tay samay wale kaam (kul)", "jobsov_sched_on": "Inmein chaalu", "jobsov_next": "Agla tay kaam kab", "jobsov_last_fired": "Aakhri tay kaam kab chala", "jobsov_recovered": "Shuru mein theek kiye gaye kaam", "jobsov_newest": "Sabse naya kaam kab bana", "jobsov_open_jobs": "Kaam (Jobs) page kholo", "jobsov_open_health": "Machine ki haalat kholo", "jobsov_warn_dead": "{n} kaam haar gaye hain — Jobs page par dekho kyun.", "jobsov_warn_zombie": "{n} dhaage atke hain — machine ki haalat page dekho, zaroorat ho to server dobara chaalu karo.", "jobsov_warn_queued": "{n} kaam kataar mein hain par koi chal nahi raha — thodi der mein phir dekho, phir bhi ruke hon to Jobs page dekho.", "jobsov_warn_sched_off": "Tay samay wale kaam hain par koi chaalu nahi — backup/report apne-aap nahi banenge.", "jobsov_ok_all": "Sab theek lag raha hai.", "jobsov_warn_count": "{n} baat par dhyaan do:", "nav_backupov": "Backup ka haal", "backupov_title": "Backup ka haal (sirf admin)", "backupov_note": "Ek nazar mein backup: kul kitne hain, kitne plain aur kitne encrypted hain, apne-aap backup chaalu hai ya nahi aur aakhri baar kab bana. Sirf ginti dikhti hai — kisi backup ka naam nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "backupov_need_login": "Iske liye pehle login chahiye.", "backupov_need_admin": "Ye haal sirf admin dekh sakta hai.", "backupov_refresh": "Taaza haalat dekho", "backupov_unknown": "Pata nahi chala", "backupov_total": "Kul backup", "backupov_plain": "Plain backup (encrypted nahi)", "backupov_encrypted": "Encrypted backup", "backupov_scheduled": "Apne-aap bane backup", "backupov_scheduled_size": "Apne-aap bane backup ki kul jagah", "backupov_last_when": "Aakhri apne-aap backup kab bana", "backupov_last_size": "Aakhri apne-aap backup ki jagah", "backupov_sched": "Apne-aap backup", "backupov_on": "Chaalu", "backupov_off": "Band", "backupov_cadence": "Kitni baar", "backupov_daily": "Roz", "backupov_weekly": "Hafte mein ek baar", "backupov_retention": "Kitne rakhe jayenge", "backupov_next": "Agla apne-aap backup kab", "backupov_last_run": "Aakhri koshish ka haal", "backupov_last_run_when": "Aakhri koshish kab hui", "backupov_failures": "Haal ki naakaam koshishein", "backupov_encryption": "Encrypted backup is machine par", "backupov_enc_yes": "Ban sakta hai", "backupov_enc_no": "Nahi ban sakta", "backupov_open_backup": "Backup page kholo", "backupov_open_health": "Machine ki haalat kholo", "backupov_warn_none": "Koi backup nahi hai — Backup page se pehla banao.", "backupov_warn_sched_off": "Apne-aap backup band hai — backup sirf haath se banega. Chaalu karna ho to Backup page dekho.", "backupov_warn_no_scheduled": "Apne-aap backup chaalu hai par abhi ek bhi nahi bana — agli baar ka samay neeche dekho.", "backupov_warn_failures": "{n} haal ki koshish naakaam hui — Backup page par byora dekho.", "backupov_warn_plain_only": "Saare backup plain hain, koi encrypted nahi — plain backup ki file jiske paas ho, wo use padh sakta hai.", "backupov_ok_all": "Sab theek lag raha hai.", "backupov_warn_count": "{n} baat par dhyaan do:", "nav_whov": "Webhook ka haal", "nav_repov": "Report ka haal", "repov_title": "Report ka haal (sirf admin)", "repov_note": "Ek nazar me apne-aap banne wali report: chaalu hai ya nahi, kitni report rakhi hain, aakhiri report kab bani aur usme kul ginti kya thi. Sirf ginti dikhti hai — kisi report ka naam ya galti ka byora nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "repov_need_login": "Iske liye pehle admin login chahiye.", "repov_need_admin": "Tum login ho, par report ka haal sirf admin dekh sakta hai. Admin se kaho.", "repov_unknown": "Pata nahi chala", "repov_on": "Chaalu", "repov_off": "Band", "repov_daily": "Roz", "repov_weekly": "Har hafte", "repov_sched": "Apne-aap report", "repov_cadence": "Kitni baar", "repov_time": "Samay", "repov_retention": "Kitni report rakhi jayengi", "repov_deliver": "Local outbox me copy", "repov_next": "Agli report kab banegi", "repov_last_fired": "Schedule aakhiri baar kab chala", "repov_history": "Rakhi hui report (dikh rahi)", "repov_hist_daily": "Inme roz wali", "repov_hist_weekly": "Inme har-hafte wali", "repov_hist_size": "In report ki kul jagah", "repov_oldest": "Sabse purani dikh rahi report kab ki", "repov_newest": "Sabse nayi report kab bani", "repov_latest_when": "Aakhiri report kab bani", "repov_period": "Aakhiri report ka samay-khand (ghante)", "repov_tables": "Aakhiri report: talikayein", "repov_rows": "Aakhiri report: kul rows", "repov_new_rows": "Aakhiri report: naye rows", "repov_updated_rows": "Aakhiri report: badle rows", "repov_skipped": "Aakhiri report: chhooti talikayein", "repov_users": "Aakhiri report: users (chaalu/kul)", "repov_users_new": "Aakhiri report: naye users", "repov_files": "Aakhiri report: files (kul/jagah)", "repov_files_new": "Aakhiri report: nayi files", "repov_jobs": "Aakhiri report: kaam (kataar/chal rahe/ho gaye/haar gaye)", "repov_backup": "Aakhiri report: apne-aap backup", "repov_backup_count": "Aakhiri report: apne-aap bane backup", "repov_backup_age": "Aakhiri report: aakhiri backup kitne ghante purana tha", "repov_failures": "Haal ki naakaam koshishein", "repov_fail_dead": "Inme poori tarah haar gayin", "repov_fail_attempts": "Sabse zyada koshishein kisi ek par", "repov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "repov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "repov_warn_none": "Abhi koi report nahi bani hai — Report page se pehli report banao.", "repov_warn_sched_off": "Apne-aap report band hai — nayi report apne-aap nahi banegi.", "repov_warn_no_report_yet": "Schedule chaalu hai par abhi ek bhi report nahi bani — agli tay samay par banegi, ya Report page se abhi banao.", "repov_warn_failures": "{n} haal ki koshishein naakaam huin — byora Report page par dekho.", "repov_warn_partial": "Sirf aakhiri 20 report ki ginti hai — isse purani yahan nahi ginin.", "repov_warn_retention_full": "Rakhi report retention ki seema par hain — nayi bante hi sabse purani mit jayegi.", "repov_open_reports": "Report page kholo", "repov_open_health": "Machine ki haalat kholo", "repov_refresh": "Taaza haalat dekho", "nav_actov": "Gatividhi ka haal", "actov_title": "Gatividhi ka haal (sirf admin)", "actov_note": "Ek nazar mein haal ki gatividhi ki ginti: kitni ghatnayein, kitni nahi hui, kis tarah ki. Sirf ginti dikhti hai — kisi ka naam/email ya target nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "actov_need_login": "Gatividhi ka haal dekhne ke liye pehle admin login chahiye.", "actov_need_admin": "Tum login ho, par gatividhi ka haal sirf admin dekh sakta hai. Admin se kaho.", "actov_refresh": "Taaza haalat dekho", "actov_unknown": "Pata nahi chala", "actov_total": "Kul ghatnayein (audit log)", "actov_shown": "Jaanchi gayi aakhiri ghatnayein", "actov_ok": "Ho gayi", "actov_fail": "Nahi hui / roki gayi", "actov_actors": "Alag-alag log (ginti)", "actov_kinds": "Alag-alag tarah ki ghatnayein", "actov_last24": "Pichhle 24 ghante mein", "actov_last7": "Pichhle 7 din mein", "actov_newest": "Sabse nayi ghatna kab", "actov_oldest": "Jaanchi gayi sabse puraani ghatna kab", "actov_auth": "Login/suraksha ghatnayein", "actov_backup": "Backup ghatnayein", "actov_data": "Table/row/data ghatnayein", "actov_file": "File ghatnayein", "actov_user": "User/permission ghatnayein", "actov_report_ev": "Report ghatnayein", "actov_webhook": "Webhook ghatnayein", "actov_other": "Baaki ghatnayein", "actov_reports": "Rakhi report", "actov_report_when": "Aakhiri report kab bani", "actov_open_activity": "Haal ki gatividhi page kholo", "actov_open_reports": "Report ka haal kholo", "actov_warn_none": "Abhi koi gatividhi darj nahi hai. Login ya backup jaisa kaam hote hi yahaan ginti dikhegi.", "actov_warn_fail": "{n} ghatnayein nahi hui / roki gayi — gatividhi page par dekho kaun-si.", "actov_warn_partial": "Sirf aakhiri {n} ghatnayein jaanchi gayi, kul isse zyada hain — ye ginti usi hisse ki hai.", "actov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "actov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "actov_warn_count": "{n} baaton par dhyaan do —", "nav_searchov": "Khoj ka haal", "searchov_title": "Khoj ka haal (sirf admin)", "searchov_note": "Ek nazar mein khoj kitni taiyaar hai: kitni tables mein khoj chal sakti hai, kitne column khoje ja sakte hain, aur kitni tables sabko/member ko dikhti hain. Sirf ginti dikhti hai — kisi table/column ka naam ya row ka data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "searchov_need_login": "Iske liye pehle login chahiye.", "searchov_need_admin": "Khoj ka haal sirf admin dekh sakta hai.", "searchov_unknown": "Pata nahi chala", "searchov_total": "Kul tables", "searchov_described": "Jaanchi gayi tables", "searchov_unread": "Nahi jaanch paaye", "searchov_with": "Khoj chal sakne wali tables", "searchov_without": "Bina khoj wali tables", "searchov_searchable_cols": "Khoje ja sakne wale column", "searchov_text_cols": "Likhawat (text) column", "searchov_cols": "Kul column", "searchov_hidden": "Chhipe column", "searchov_indexed": "Index wale column", "searchov_public_read": "Sabko dikhne wali tables", "searchov_member_read": "Member ko dikhne wali tables", "searchov_admin_read": "Sirf admin ko dikhne wali tables", "searchov_owner_only": "Apni row hi dikhne wali tables", "searchov_report_rows": "Aakhiri report mein kul rows", "searchov_report_when": "Aakhiri report kab bani", "searchov_open_search": "Sab khojo page kholo", "searchov_open_tables": "Taalikaon ka haal kholo", "searchov_refresh": "Taaza haalat dekho", "searchov_warn_none": "Abhi koi table nahi hai — khojne ko kuch nahi hai. Pehle table banao.", "searchov_warn_without": "{n} table(s) mein khoj chalne wala koi column nahi hai — wahan khoj dheemi ya adhoori reh sakti hai.", "searchov_warn_public": "{n} table(s) sabko dikhti hain — unki khoj bhi sabke liye khuli hai, jaanch lo ki yahi chahiye tha.", "searchov_warn_partial": "{n} table(s) ki jaankari nahi padh paaye — upar ki ginti adhoori hai.", "searchov_ok_all": "Sab theek lag raha hai.", "searchov_warn_count": "{n} baat(en) dekhni hain:", "whov_title": "Webhook ka haal (sirf admin)", "whov_note": "Ek nazar mein bahar soochna bhejne wale webhook: kitne chaalu hain, kitni delivery line mein/pahunchi/haar gayin, aur kitna data bahar jaane ko chuna hai. Sirf ginti dikhti hai — kisi webhook ka naam, pata ya secret nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "whov_need_login": "Iske liye pehle login chahiye.", "whov_need_admin": "Ye haal sirf admin dekh sakta hai.", "whov_refresh": "Taaza haalat dekho", "whov_unknown": "Pata nahi chala", "whov_service": "Webhook seva", "whov_on": "Chaalu", "whov_off": "Band", "whov_total": "Kul webhook", "whov_enabled": "Chaalu webhook", "whov_disabled": "Band webhook", "whov_pending": "Line mein delivery", "whov_delivered": "Pahunchi delivery", "whov_dead": "Haar gayi delivery", "whov_all_tables": "Sabhi tables par soochna wale", "whov_scoped": "Chuni tables par hi soochna wale", "whov_only_id": "Sirf id bahar bhejne wale", "whov_with_fields": "Fields bhi bahar bhejne wale", "whov_ev_created": "Nayi row par soochna wale", "whov_ev_updated": "Row badalne par soochna wale", "whov_ev_deleted": "Row mitne par soochna wale", "whov_streak_hooks": "Lagataar haar rahe webhook", "whov_streak_max": "Sabse lambi lagataar haar", "whov_outbox": "Line ka aakaar (outbox)", "whov_outbox_budget": "Line ki seema", "whov_threads": "Chal rahe bhejne wale dhaage (seema samet)", "whov_abandoned": "Chhode gaye dhaage kul", "whov_rejected": "Roki gayi koshishein kul", "whov_newest": "Sabse naya webhook kab bana", "whov_open_webhooks": "Webhook page kholo", "whov_open_health": "Machine ki haalat kholo", "whov_warn_none": "Abhi koi webhook nahi hai — jab tak koi webhook nahi, bahar koi call nahi jaati. Banana ho to Webhook page kholo.", "whov_warn_all_off": "Webhook hain par koi chaalu nahi — bahar soochna nahi ja rahi.", "whov_warn_dead": "{n} delivery haar gayi hain — Webhook page par pata jaancho.", "whov_warn_streak": "{n} webhook lagataar haar rahe hain — pata theek na hua to ve apne-aap band ho jayenge.", "whov_warn_service_off": "Webhook seva band hai par webhook bane hain — soochna nahi jayegi.", "whov_warn_outbox": "Line (outbox) apni seema ke paas hai — haar rahi delivery saaf karo ya pata theek karo.", "whov_ok_all": "Sab theek lag raha hai.", "whov_warn_count": "{n} baat par dhyaan do:", "nav_healthov": "Sehat ka haal", "healthov_title": "Sehat ka haal (sirf admin)", "healthov_note": "Ek nazar mein poori machine ki sehat: server, disk, kaam, backup aur report schedule, webhook aur kul ginti. Sirf ginti dikhti hai — kisi ka naam, pata ya data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "healthov_need_login": "Sehat ka haal dekhne ke liye pehle admin login chahiye.", "healthov_need_admin": "Tum login ho, par sehat ka haal sirf admin dekh sakta hai. Admin se kaho.", "healthov_unknown": "Pata nahi chala", "healthov_server": "Server", "healthov_ok": "Chal raha hai", "healthov_version": "Version", "healthov_uptime": "Kab se chal raha hai", "healthov_uptime_m": "{m} minute", "healthov_uptime_h": "{h} ghante {m} minute", "healthov_bind": "Kahan se khulta hai", "healthov_bind_loopback": "Sirf isi machine se", "healthov_bind_public": "Bahar se bhi (public bind)", "healthov_disk": "Disk", "healthov_disk_ok": "Theek hai", "healthov_disk_low": "Jagah kam hai", "healthov_jobs": "Kaam (line/chal rahe/ho gaye/haar gaye)", "healthov_zombie": "Atke kaam-dhaage", "healthov_job_kinds": "Tay kaamon ke prakaar", "healthov_hooks": "Operator hooks", "healthov_audit": "Gatividhi ghatnayein", "healthov_webhooks": "Webhook", "healthov_backup_sched": "Apne-aap backup", "healthov_backup_total": "Kul backup", "healthov_backup_age": "Aakhri backup kitne ghante pehle", "healthov_report_sched": "Apne-aap report", "healthov_report_when": "Aakhri report kab bani", "healthov_totals": "Kul (tables/rows/users/files)", "healthov_on": "Chaalu", "healthov_off": "Band", "healthov_open_health": "Machine ki haalat kholo", "healthov_open_backups": "Backup ka haal kholo", "healthov_refresh": "Taaza haalat dekho", "healthov_warn_setup": "Pehla admin abhi banana baaki hai.", "healthov_warn_disk": "Disk mein jagah kam hai — backup hatao ya disk badhao.", "healthov_warn_dead": "{n} kaam haar gaye hain — kaamon ka haal dekho.", "healthov_warn_zombie": "{n} kaam-dhaage atke hain.", "healthov_warn_public": "Server bahar se bhi khulta hai — zaroorat na ho to sirf isi machine tak rakho.", "healthov_warn_backup_off": "Apne-aap backup band hai.", "healthov_warn_report_off": "Apne-aap report band hai.", "healthov_warn_no_report": "Abhi koi report nahi bani hai.", "healthov_warn_backup_none": "Aakhri report mein koi backup nahi dikha.", "healthov_warn_backup_stale": "Aakhri backup {n} ghante pehle ka hai — naya backup socho.", "healthov_warn_failures": "Haal mein {n} backup koshishein naakaam huin.", "healthov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "healthov_warn_count": "{n} baaton par dhyaan do —", "nav_setov": "Suraksha-setting ka haal", "setov_title": "Suraksha-setting ka haal (sirf admin)", "setov_note": "Ek nazar mein poori suraksha-setting: kahan se khulta hai, kitne admin/member chaalu hain, taalikaayein kaun padh/likh sakta hai, webhook kitne chaalu hain aur backup/report schedule. Sirf ginti dikhti hai — kisi ka naam, email, pata ya data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "setov_need_login": "Iske liye pehle login chahiye.", "setov_need_admin": "Ye haal sirf admin dekh sakta hai.", "setov_unknown": "Pata nahi chala", "setov_on": "Chaalu", "setov_off": "Band", "setov_bind": "Kahan se khulta hai", "setov_bind_loopback": "Sirf isi machine se", "setov_bind_public": "Baahar se bhi (public bind)", "setov_proxy": "Trusted proxy", "setov_setup": "Pehla setup", "setov_setup_done": "Ho gaya", "setov_setup_pending": "Abhi baaki hai", "setov_users": "Users (chaalu/kul)", "setov_admins": "Admin (chaalu/kul)", "setov_members": "Member (chaalu/kul)", "setov_tables": "Taalikaayein (jaanchi/kul)", "setov_public_read": "Sabke liye khuli padhne wali taalikaayein", "setov_public_write": "Sabke liye khuli likhne wali taalikaayein", "setov_member_read": "Sirf member padh sakein aisi taalikaayein", "setov_owner_only": "Sirf maalik ki rows wali taalikaayein", "setov_hidden": "Chhipe column", "setov_webhooks": "Webhook (chaalu/kul)", "setov_wh_all": "Saari taalikaon par suchna bhejne wale chaalu webhook", "setov_wh_fields": "Fields samet suchna bhejne wale chaalu webhook", "setov_backup_sched": "Apne-aap backup", "setov_report_sched": "Apne-aap report", "setov_encryption": "Encrypted backup", "setov_enc_yes": "Is machine par ban sakta hai", "setov_enc_no": "Is machine par nahi ban sakta", "setov_backups": "Backup (saada/encrypted)", "setov_refresh": "Taaza haalat dekho", "setov_open_settings": "Settings ka haal kholo", "setov_open_account": "Suraksha (Account) kholo", "setov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "setov_warn_count": "{n} baaton par dhyaan do —", "setov_warn_setup": "Pehla setup abhi baaki hai.", "setov_warn_public": "Ye baahar se bhi khulta hai (public bind) — zaroorat na ho to sirf isi machine tak rakho.", "setov_warn_one_admin": "Sirf ek (ya koi nahi) chaalu admin hai — wo account band hua to koi admin nahi bachega.", "setov_warn_public_write": "{n} taalikaon mein bina login likha ja sakta hai — pakka ho to hi rakho.", "setov_warn_backup_off": "Apne-aap backup band hai.", "setov_warn_report_off": "Apne-aap report band hai.", "setov_warn_plain_only": "Saare backup saade hain, ek bhi encrypted nahi — copy kahin aur rakho to encrypted socho.", "setov_warn_wh_all": "{n} chaalu webhook saari taalikaon ki suchna bhejte hain — zaroorat bhar ki taalikaayein chunna surakshit hai.", "setov_warn_partial": "Sirf pehli 50 taalikaayein jaanchi, {n} baaki hain — ginti adhoori ho sakti hai.", "nav_schov": "Dhanche ka haal", "schov_title": "Table-dhanche ka haal (sirf admin)", "schov_note": "Ek nazar mein tables ka dhancha: column kis tarah ke hain, kitne zaroori/alag (unique) hain, aur tables aapas mein kaise judi hain. Sirf ginti dikhti hai — kisi table ya column ka naam aur row ka data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "schov_need_login": "Dhanche ka haal dekhne ke liye pehle admin login chahiye.", "schov_need_admin": "Tum login ho, par dhanche ka haal sirf admin dekh sakta hai. Admin se kaho.", "schov_unknown": "pata nahi chala", "schov_total": "Kul tables", "schov_described": "Jaanchi gayi tables", "schov_columns": "Kul column", "schov_avg_cols": "Har table mein ausat column", "schov_widest": "Sabse chaudi table ke column", "schov_narrowest": "Sabse chhoti table ke column", "schov_text": "Likhaawat (text) column", "schov_number": "Number column", "schov_bool": "Haan/nahi (bool) column", "schov_datetime": "Taareekh-samay column", "schov_json": "JSON column", "schov_reference": "Dusri table se jude column", "schov_required": "Zaroori (required) column", "schov_unique": "Alag rehne wale (unique) column", "schov_indexed": "Index wale column", "schov_searchable": "Khoj mein aane wale column", "schov_hidden": "Chhipe column", "schov_managed": "Sirf server/admin bharne wale column", "schov_defaults": "Apne-aap bhare jaane wale (default) column", "schov_ref_tables": "Judaav wali tables", "schov_self_ref": "Khud se judi tables", "schov_set_null": "Judaav hatne par khaali hone wale column", "schov_restrict": "Judaav hatne se rokne wale column", "schov_no_required_tables": "Bina zaroori column wali tables", "schov_warnings": "Dhanche ki chetaavniyaan", "schov_report_tables": "Aakhiri report mein tables", "schov_report_when": "Aakhiri report kab bani", "schov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "schov_warn_none": "Abhi koi table nahi hai — Tables page se pehli table banao.", "schov_warn_partial": "Sirf pehli 50 tables jaanchi, {n} baaki hain — ginti adhoori ho sakti hai.", "schov_warn_no_required": "Kisi column ko zaroori nahi rakha gaya — khaali row bhi ban sakti hai.", "schov_warn_set_null": "{n} judaav aise hain ki judi row hatne par column khaali ho jayega — ye jaankar rakha hai to theek hai.", "schov_warn_json": "Aadhe se zyada column JSON hain — unmein khoj aur jaanch mushkil hoti hai.", "schov_warn_warnings": "Dhanche mein {n} chetaavniyaan hain — Tables page par har table kholkar dekho.", "schov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "schov_open_tables": "Tables page kholo", "schov_open_overview": "Tables ka haal kholo", "schov_refresh": "Taaza haalat dekho", "nav_usov": "Logon ka haal", "usov_title": "Logon ka haal (sirf admin)", "usov_note": "Ek nazar mein log aur unke account ki haalat: kitne admin/member chalu ya band hain, account kitne purane hain, tumhari API keys, aur haal ki login/user gatividhi. Sirf ginti dikhti hai — kisi ka naam ya email nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "usov_need_login": "Logon ka haal dekhne ke liye pehle admin login chahiye.", "usov_need_admin": "Tum login ho, par logon ka haal sirf admin dekh sakta hai. Admin se kaho.", "usov_unknown": "Pata nahi chala", "usov_total": "Kul log", "usov_admins": "Admin (chalu/kul)", "usov_members": "Member (chalu/kul)", "usov_inactive_admins": "Band admin", "usov_inactive_members": "Band member", "usov_new30": "Pichhle 30 din mein bane account", "usov_mid": "31-90 din purane account", "usov_old": "90 din se purane account", "usov_oldest": "Sabse purana account bana", "usov_newest": "Sabse naya account bana", "usov_keys_total": "Tumhari API keys (kul)", "usov_keys_live": "Unmein chalu keys", "usov_keys_revoked": "Band ki gayi keys", "usov_keys_never_expire": "Kabhi khatm na hone wali chalu keys", "usov_keys_admin_scope": "Admin-taakat wali chalu keys", "usov_keys_never_used": "Kabhi istemal na hui chalu keys", "usov_act_checked": "Haal ki ghatnayein jaanchi", "usov_act_auth": "Unmein login/security ghatnayein", "usov_act_user": "Unmein user/permission ghatnayein", "usov_act_fail": "Unmein nahi hui / roki gayi", "usov_act_people": "Haal mein sakriya alag-alag log (ginti)", "usov_report_users": "Aakhiri report: log (chalu/kul)", "usov_report_admins": "Aakhiri report: admin", "usov_report_new": "Aakhiri report: naye log", "usov_report_when": "Aakhiri report bani", "usov_open_users": "Users ka haal kholo", "usov_open_account": "Suraksha (Account) page kholo", "usov_refresh": "Taaza haalat dekho", "nav_stov": "Jagah ka haal", "nav_bhov": "Backup ki sehat", "bhov_title": "Backup ki sehat (sirf admin)", "bhov_note": "Ek nazar mein backup kitna taaza aur bharosemand hai: aakhiri scheduled backup ki umar, schedule samay par hai ya nahi, retention kitna bhara hai, haal ki naakaamiyaan aur aakhiri report ke backup aankde. Sirf ginti, aakaar aur samay dikhta hai — kisi backup ka naam ya error ka text nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "bhov_need_login": "Backup ki sehat dekhne ke liye pehle admin login chahiye.", "bhov_need_admin": "Tum login ho, par backup ki sehat sirf admin dekh sakta hai. Admin se kaho.", "bhov_unknown": "Pata nahi chala", "bhov_on": "Chaalu", "bhov_off": "Band", "bhov_total": "Kul backup (plain / encrypted)", "bhov_enc_share": "Encrypted hissa", "bhov_manual": "Schedule ke alaava plain backup (andaaza)", "bhov_scheduled": "Scheduled backup rakhe hain", "bhov_scheduled_size": "Scheduled backup ka kul aakaar", "bhov_avg_size": "Ausat scheduled aakaar", "bhov_retention_fill": "Retention kitna bhara (rakhe / seema)", "bhov_last_age": "Aakhiri scheduled backup ki umar (ghante)", "bhov_last_when": "Aakhiri scheduled backup kab bana", "bhov_last_size": "Aakhiri scheduled backup ka aakaar", "bhov_freshness": "Taazgi", "bhov_fresh": "Taaza hai", "bhov_stale": "Puraana ho gaya hai", "bhov_sched": "Apne-aap backup", "bhov_cadence": "Kitni baar", "bhov_daily": "Roz", "bhov_weekly": "Hafte mein ek baar", "bhov_daily_at": "Roz ka samay", "bhov_next": "Agla scheduled backup", "bhov_overdue": "Samay nikal gaya hai", "bhov_last_fired": "Schedule aakhiri baar kab chala", "bhov_last_run": "Aakhiri run ka nateeja", "bhov_last_run_attempts": "Aakhiri run ki koshishein", "bhov_last_run_when": "Aakhiri run kab khatm hua", "bhov_failures": "Haal ki naakaamiyaan (aakhiri 5 tak)", "bhov_encryption": "Encrypted backup ban sakta hai", "bhov_enc_yes": "Haan, is machine par", "bhov_enc_no": "Nahi, is machine par nahi", "bhov_disk": "Disk", "bhov_disk_ok": "Theek hai", "bhov_disk_low": "Jagah kam hai", "bhov_audit_checked": "Haal ki gatividhi jaanchi (aakhiri 50 tak)", "bhov_audit_backup": "Unmein backup ghatnayein (ho gayin / nahi huin)", "bhov_audit_actors": "Backup karne wale alag-alag log", "bhov_rep_sched": "Aakhiri report: scheduled backup", "bhov_rep_age": "Aakhiri report: backup umar (ghante)", "bhov_rep_failures": "Aakhiri report: naakaamiyaan", "bhov_rep_when": "Aakhiri report kab bani", "bhov_open_backup": "Backup page kholo", "bhov_open_reports": "Report page kholo", "bhov_refresh": "Taaza haalat dekho", "nav_whhov": "Webhook ki sehat", "whhov_title": "Webhook ki sehat (sirf admin)", "whhov_note": "Ek nazar mein webhook kitne bharosemand hain: delivery safalta dar, atke sandesh, outbox kitna bhara hai, thread ki haalat, auto-disable ka khatra aur haal ki audit ghatnayein. Sirf ginti, aakaar aur samay dikhta hai — kisi webhook ka naam, pata ya error text nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "whhov_need_login": "Webhook ki sehat dekhne ke liye pehle admin login chahiye.", "whhov_need_admin": "Tum login ho, par Webhook ki sehat sirf admin dekh sakta hai. Admin se kaho.", "whhov_unknown": "pata nahi chala", "whhov_on": "chaalu", "whhov_off": "band", "whhov_service": "Webhook सेवा", "whhov_total": "कुल webhook (चालू/बंद)", "whhov_enabled_share": "चालू webhook का हिस्सा", "whhov_hosts": "अलग-अलग पते (गिनती)", "whhov_success_rate": "Delivery सफलता दर (पहुँचे / पहुँचे+मरे)", "whhov_deliveries": "संदेश (पहुँचे/अटके/मरे)", "whhov_pending_share": "अटके संदेश का हिस्सा", "whhov_outbox_fill": "Outbox कितना भरा है", "whhov_outbox_size": "Outbox आकार", "whhov_threads": "भेजने वाले thread (चल रहे/सीमा)", "whhov_thread_sat": "Thread भराव", "whhov_abandoned": "छोड़े गए प्रयास", "whhov_rejected": "ठुकराए गए प्रयास", "whhov_streak_max": "सबसे लंबी नाकामी की लड़ी", "whhov_at_risk": "Auto-disable के पास (लड़ी 10+)", "whhov_all_tables_fields": "सभी table + fields वाले (ज़्यादा data बाहर)", "whhov_event_coverage": "तीनों घटना वाले webhook", "whhov_oldest_age": "सबसे पुराने webhook की उम्र (दिन)", "whhov_newest": "सबसे नया webhook बना", "whhov_audit_checked": "Audit में देखी घटनाएँ (आख़िरी 50)", "whhov_audit_webhook": "Audit webhook घटनाएँ (ठीक/नाकाम)", "whhov_audit_actors": "Audit में अलग-अलग लोग (गिनती)", "whhov_disk": "Disk की हालत", "whhov_disk_low": "जगह कम है", "whhov_disk_ok": "जगह ठीक है", "whhov_open_webhooks": "Webhook page kholo", "whhov_open_audit": "Gatividhi page kholo", "whhov_refresh": "Taaza haalat dekho", "whhov_warn_none": "अभी कोई webhook नहीं बना है।", "whhov_warn_service_off": "Webhook सेवा बंद है पर webhook बने हैं — संदेश नहीं जाएँगे।", "whhov_warn_none_enabled": "सारे webhook बंद हैं — कोई संदेश नहीं जाएगा।", "whhov_warn_dead": "{n} संदेश मर चुके हैं — Webhook page पर वजह देखो।", "whhov_warn_low_success": "Delivery सफलता दर 75% से कम है।", "whhov_warn_pending": "बहुत संदेश अटके हैं — receiver या network देखो।", "whhov_warn_outbox": "Outbox 75% से ज़्यादा भरा है — नए संदेश रुक सकते हैं।", "whhov_warn_threads": "भेजने वाले thread पूरे भरे हैं।", "whhov_warn_risk": "{n} webhook auto-disable के पास हैं (नाकामी की लड़ी 10+)।", "whhov_warn_wide": "कुछ webhook सभी table के fields भेजते हैं — ज़रूरत से ज़्यादा data बाहर जा सकता है।", "whhov_warn_audit_fail": "आख़िरी 50 audit घटनाओं में {n} webhook नाकामियाँ हैं।", "whhov_warn_disk": "Disk में जगह कम है।", "whhov_warn_partial": "Audit गिनती सिर्फ़ आख़िरी 50 घटनाओं की है।", "whhov_all_good": "Sab theek dikh raha hai — koi chetaavni nahi.", "nav_rhov": "Report ki sehat", "rhov_title": "Report ki sehat (sirf admin)", "rhov_note": "Report kitni taaza aur bharosemand hai: aakhiri report ki umar, schedule samay par hai ya nahi, retention kitna bhara hai, naakaami ki dar aur aakhiri report ke aankde kitne poore hain. Sirf ginti, aakaar aur samay dikhta hai — kisi report ka naam ya error ka text nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "rhov_need_login": "Iske liye pehle admin login chahiye.", "rhov_need_admin": "Tum login ho, par report ki sehat sirf admin dekh sakta hai. Admin se kaho.", "rhov_unknown": "pata nahi chala", "rhov_on": "chaalu", "rhov_off": "band", "rhov_daily": "roz", "rhov_weekly": "hafte mein ek baar", "rhov_sched": "Apne-aap report", "rhov_cadence": "Kitni baar", "rhov_time": "Tay samay", "rhov_next": "Agli report kab", "rhov_overdue": "samay nikal gaya", "rhov_last_fired": "Aakhiri baar schedule kab chala", "rhov_history": "Rakhi hui reporten", "rhov_mix": "Roz / haftawaar reporten", "rhov_daily_share": "Roz wali reporton ka hissa", "rhov_avg_size": "Ausat report aakaar", "rhov_retention_fill": "Retention kitna bhara (reporten / seema)", "rhov_span_days": "Sabse puraani se nayi report tak (din)", "rhov_newest_age": "Aakhiri report ki umar (ghante)", "rhov_newest_when": "Aakhiri report kab bani", "rhov_freshness": "Taazgi", "rhov_fresh": "taaza hai", "rhov_stale": "puraani pad gayi hai", "rhov_period": "Aakhiri report ki avadhi (ghante)", "rhov_tables": "Aakhiri report mein tables", "rhov_skipped_share": "Chhooti tables ka hissa", "rhov_rows": "Aakhiri report mein rows", "rhov_new_share": "Naye rows ka hissa", "rhov_users_active": "Sakriya users ka hissa", "rhov_files_new_share": "Nayi files ka hissa", "rhov_jobs_dead_share": "Haare kaamon ka hissa", "rhov_backup_age": "Aakhiri report mein backup ki umar (ghante)", "rhov_failures": "Haal ki naakaamiyan", "rhov_failure_rate": "Naakaami ki dar (naakaam / kul koshish)", "rhov_fail_dead": "Poori tarah haari koshishen", "rhov_max_attempts": "Sabse zyaada koshishen (ek baar)", "rhov_deliver": "Outbox mein bhejna", "rhov_disk": "Disk ki haalat", "rhov_disk_low": "jagah kam hai", "rhov_disk_ok": "jagah theek hai", "rhov_audit_checked": "Jaanche gaye haal ke audit events", "rhov_audit_report": "Audit mein report events (theek / galat)", "rhov_audit_actors": "Alag-alag karne wale (jaanche gaye mein)", "rhov_open_reports": "Report page kholo", "rhov_refresh": "Taaza haalat dekho", "nav_shov": "Search ki sehat", "shov_title": "Search ki sehat (sirf admin)", "shov_note": "Search kitni taiyaar aur surakshit hai: kitni tables mein search chal sakti hai, kitne column search ho sakte hain, chhupe column kitne hain, aur search sabko khuli to nahi. Sirf ginti aur rate dikhti hai — kisi table/column ka naam ya row ka data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "shov_need_login": "Search ki sehat dekhne ke liye pehle admin login chahiye.", "shov_need_admin": "Tum login ho, par search ki sehat sirf admin dekh sakta hai. Admin se kaho.", "shov_unknown": "Pata nahi chala", "shov_total": "Kul tables", "shov_described": "Jaanchi gayi tables (pehli 50 tak)", "shov_unread": "Bina jaanchi tables", "shov_coverage": "Search wali tables ki rate", "shov_with": "Search chal sakne wali tables", "shov_without": "Bina search wali tables", "shov_searchable_cols": "Search ho sakne wale column", "shov_searchable_share": "Saare column mein search ho sakne walon ki rate", "shov_text_cols": "Text column", "shov_text_searchable": "Search ho sakne wale text column", "shov_text_share": "Text column mein search ki rate", "shov_cols": "Kul column", "shov_avg_cols": "Prati table ausat search-column", "shov_max_cols": "Ek table mein sabse zyada search-column", "shov_hidden": "Chhupe column", "shov_hidden_share": "Chhupe column ki rate", "shov_indexed": "Index wale column", "shov_indexed_share": "Search-column mein index ki rate", "shov_public_read": "Sabko dikhne wali tables", "shov_public_share": "Sabko dikhne ki rate", "shov_member_read": "Member ko dikhne wali tables", "shov_admin_read": "Sirf admin ko dikhne wali tables", "shov_owner_only": "Sirf malik ki tables", "shov_owner_share": "Sirf malik wali rate", "shov_report_rows": "Aakhiri report: kul rows", "shov_rows_per": "Prati search-table ausat rows (andaaza)", "shov_report_when": "Aakhiri report kab bani", "shov_disk": "Disk", "shov_disk_ok": "Theek hai", "shov_disk_low": "Jagah kam hai", "shov_audit_checked": "Haal ki gatividhi jaanchi (aakhiri 50 tak)", "shov_audit_table": "Unmein table banana/mitana (hua / naakaam)", "shov_audit_actors": "Table badalne wale alag-alag log", "shov_warn_none": "Abhi koi table nahi hai, isliye search karne ko kuch nahi.", "shov_warn_without": "{n} tables mein search nahi chal sakti — unmein search ho sakne wala column nahi hai.", "shov_warn_no_cols": "Koi column search nahi ho sakta — search khaali lautegi.", "shov_warn_public": "{n} tables sabko dikhti hain — unki search bhi sabko khuli ho sakti hai, dhyaan do.", "shov_warn_partial": "{n} tables jaanchi nahi gayin (pehli 50 tak hi dekha) — aankde adhoore hain.", "shov_warn_disk": "Disk par jagah kam hai — search ka index badhne mein dikkat ho sakti hai.", "shov_warn_audit_fail": "Haal mein {n} table badlaav naakaam hue — gatividhi dekho.", "shov_warn_audit_partial": "Gatividhi sirf aakhiri 50 tak dekhi — usse purani nahi dikhi.", "shov_warn_no_report": "Abhi koi report nahi bani — rows ka andaaza nahi mila.", "shov_warn_count": "{n} baaton par dhyaan do:", "shov_ok_all": "Search taiyaar lagti hai — koi chetaavni nahi.", "shov_open_search": "Sab search page kholo", "shov_open_tables": "Tables ka haal kholo", "shov_refresh": "Taaza haalat dekho", "rhov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "rhov_warn_count": "{n} baaton par dhyaan do —", "rhov_warn_none": "Abhi koi report nahi bani hai — report page se pehli banao ya schedule chaalu karo.", "rhov_warn_stale": "Aakhiri report puraani pad gayi hai — schedule aur Jobs page dekho.", "rhov_warn_sched_off": "Apne-aap report band hai.", "rhov_warn_overdue": "Agli report ka samay nikal gaya — worker atka ho sakta hai.", "rhov_warn_failures": "Haal mein {n} report koshishen naakaam huin — report page dekho.", "rhov_warn_retention_full": "Retention poora bhara hai — nayi report par puraani hategi.", "rhov_warn_skipped": "Aakhiri report mein kuchh tables chhoot gayin — aankde adhoore hain.", "rhov_warn_disk": "Disk par jagah kam hai — puraani reporten/backup hatao ya disk badhao.", "rhov_warn_audit_fail": "Haal ke audit mein {n} report events galat hue.", "rhov_warn_partial": "Sirf haal ke 50 audit events jaanche gaye — aur bhi ho sakte hain.", "bhov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "bhov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "bhov_warn_none": "Abhi ek bhi backup nahi hai — Backup page se pehla backup banao.", "bhov_warn_stale": "Aakhiri scheduled backup puraana ho gaya hai — schedule aur naakaamiyaan jaancho.", "bhov_warn_sched_off": "Apne-aap backup band hai — bhool gaye to naya backup nahi banega.", "bhov_warn_overdue": "Agle scheduled backup ka samay nikal gaya hai — machine/schedule jaancho.", "bhov_warn_failures": "{n} haal ki backup naakaamiyaan hain — Backup page par wajah dekho.", "bhov_warn_plain_only": "Saare backup plain hain, koi encrypted nahi — samvedansheel data ho to encrypted backup banao.", "bhov_warn_retention_full": "Retention poora bhara hai — naye backup par sabse puraana hatega, yahi tay niyam hai.", "bhov_warn_disk": "Disk mein jagah kam hai — puraane backup hatao ya disk badhao.", "bhov_warn_audit_fail": "Haal ki gatividhi mein {n} backup ghatnayein nahi huin / roki gayin.", "bhov_warn_partial": "Gatividhi ki ginti sirf aakhiri 50 ghatnaon ki hai — log lamba ho to ye hissa hi hai.", "bhov_warn_no_report": "Abhi koi report nahi bani hai — report ke backup aankde nahi mile.", "stov_title": "Jagah ka haal (sirf admin)", "stov_note": "Ek nazar mein jagah kahan ja rahi hai: rows ki ginti wali jagah aur uski seema, tumhari files, backup aur disk ki haalat. Sirf ginti aur size dikhta hai — kisi table, file ya backup ka naam nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "stov_need_login": "Jagah ka haal dekhne ke liye pehle admin login chahiye.", "stov_need_admin": "Tum login ho, par jagah ka haal sirf admin dekh sakta hai. Admin se kaho.", "stov_unknown": "pata nahi chala", "stov_disk": "Disk ki jagah", "stov_disk_ok": "theek hai", "stov_disk_low": "kam hai", "stov_own_rows": "Tumhare rows (seema ke saath)", "stov_own_bytes": "Tumhari ginti wali jagah (seema ke saath)", "stov_no_cap": "koi seema nahi", "stov_all_rows": "Sab users ke rows kul", "stov_all_bytes": "Sab ki ginti wali jagah kul", "stov_tables_used": "Jin tables mein jagah lagi hai", "stov_largest_table_share": "Sabse badi table ka hissa", "stov_table_caps": "Ek table ki seema (rows / jagah)", "stov_max_tables": "Tables ki sankhya-seema", "stov_files_checked": "Tumhari files (jaanchi gayin)", "stov_files_size": "Un files ka kul size", "stov_files_avg": "Ausat file size", "stov_files_largest": "Sabse badi file", "stov_files_large": "1 MB ya badi files", "stov_files_zero": "Khaali (0 byte) files", "stov_files_new30": "Pichhle 30 din ki files", "stov_files_mid": "31-90 din purani files", "stov_files_old": "90 din se purani files", "stov_files_oldest": "Sabse purani file kab aayi", "stov_files_newest": "Sabse nayi file kab aayi", "stov_backup_total": "Backup kul (plain / encrypted)", "stov_backup_sched": "Apne-aap backup", "stov_on": "chalu", "stov_off": "band", "stov_backup_scheduled": "Tay-samay wale backup (ginti / size)", "stov_backup_failures": "Haal ki backup naakaamiyan", "stov_report_files": "Aakhiri report mein files kul", "stov_report_bytes": "Aakhiri report mein files ka size", "stov_report_new": "Report avadhi mein nayi files", "stov_report_when": "Aakhiri report kab bani", "stov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "stov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "stov_warn_disk": "Disk par jagah kam hai — purane backup/files hatao ya disk badhao.", "stov_warn_quota_rows": "Tumhare rows seema ke 80% se upar hain — seema poori hone par naye rows rukenge.", "stov_warn_quota_bytes": "Tumhari ginti wali jagah seema ke 80% se upar hai — seema poori hone par naye rows rukenge.", "stov_warn_concentrated": "Ek hi table kul ginti wali jagah ka 80% se zyada le rahi hai.", "stov_warn_partial": "Sirf pehli 100 files jaanchi gayin — aur bhi ho sakti hain.", "stov_warn_large": "{n} files 1 MB ya badi hain — jagah wahin ja rahi hogi.", "stov_warn_no_backup": "Abhi koi backup nahi hai — Backup page se pehla banao.", "stov_warn_sched_off": "Apne-aap backup band hai.", "stov_warn_failures": "Haal mein {n} backup naakaam hue — Backup page dekho.", "stov_warn_no_report": "Abhi koi report nahi bani hai, isliye sab users ki files ka kul nahi dikh raha.", "stov_open_files": "Files page kholo", "stov_open_backup": "Backup page kholo", "stov_refresh": "Taaza haalat dekho", "nav_jhov": "Kaam ki sehat", "jhov_title": "Kaam ki sehat (sirf admin)", "jhov_note": "Peeche chalne wale kaam kitne swasth hain: safalta ki dar, kitni baar dobara koshish hui, kataar mein kitni der se ruke hain aur tay samay wale kaam samay par hain ya nahi. Sirf ginti dikhti hai — kisi kaam ka naam, data ya galti ka byora nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "jhov_need_login": "Iske liye pehle admin login chahiye.", "jhov_need_admin": "Tum login ho, par kaam ki sehat sirf admin dekh sakta hai. Admin se kaho.", "jhov_unknown": "pata nahi chala", "jhov_checked": "Jaanche gaye haal ke kaam", "jhov_total": "Kul kaam (sabhi haalat)", "jhov_success": "Safalta ki dar (poore / poore+haare)", "jhov_failure": "Haar ki dar", "jhov_finished": "Khatm hue kaam (poore+haare)", "jhov_open": "Khule kaam (kataar+chal rahe)", "jhov_queued_oldest": "Kataar ka sabse puraana kaam kab bana", "jhov_queued_hour": "1 ghante se zyaada kataar mein", "jhov_running_long": "1 ghante se zyaada chal rahe", "jhov_att0": "Bina dobara koshish wale", "jhov_att1": "1 baar koshish wale", "jhov_att2": "2 baar koshish wale", "jhov_att3": "3 ya zyaada baar koshish wale", "jhov_att_max": "Sabse zyaada koshishein (ek kaam)", "jhov_kinds": "Alag-alag tarah ke kaam (jaanche gaye mein)", "jhov_registered": "Register ki hui tarahen", "jhov_unregistered": "Bina register wali tarahen (jaanche gaye mein)", "jhov_sched": "Tay samay wale kaam (chaalu/kul)", "jhov_sched_overdue": "Samay nikal gaya phir bhi chaalu tay kaam", "jhov_sched_invalid": "Kharaab/amaanya tay kaam", "jhov_sched_daily": "Roz tay samay wale", "jhov_sched_interval": "Beech-beech mein chalne wale", "jhov_next": "Agla tay kaam kab", "jhov_zombie": "Atke hue dhaage (zombie)", "jhov_recovered": "Shuruaat mein sambhaale gaye atke kaam", "jhov_hooks": "Register kiye hook", "jhov_uptime": "Server kab se chal raha hai (second)", "jhov_rep_jobs": "Aakhri report mein kaam (poore/haare)", "jhov_rep_when": "Aakhri report kab bani", "jhov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "jhov_warn_count": "{n} baaton par dhyaan do —", "jhov_warn_none": "Abhi koi kaam darj nahi hai — kaam chalne par yahaan sehat dikhegi.", "jhov_warn_failure": "Haar ki dar {n}% hai — Jobs page par haare kaam dekho.", "jhov_warn_queued": "{n} kaam 1 ghante se zyaada kataar mein hain — worker atka ho sakta hai.", "jhov_warn_running": "{n} kaam 1 ghante se zyaada chal rahe hain — atke ho sakte hain.", "jhov_warn_retry": "{n} kaamon par 3 ya zyaada baar koshish hui — baar-baar haar rahe hain.", "jhov_warn_unreg": "Jaanche gaye kaamon mein {n} bina register wali tarahen hain — ye kabhi nahi chalengi.", "jhov_warn_overdue": "{n} tay kaamon ka samay nikal gaya — scheduler dekho.", "jhov_warn_invalid": "{n} tay kaam kharaab/amaanya hain — ve nahi chalenge.", "jhov_warn_partial": "Sirf haal ke 50 kaam jaanche gaye hain — puraane kaam is ginti mein nahi hain.", "jhov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "jhov_open_jobs": "Kaam (Jobs) page kholo", "jhov_open_health": "Machine ki haalat kholo", "jhov_refresh": "Taaza haalat dekho", "usov_warn_no_admin": "Koi chalu admin nahi hai — admin wala kaam rukega.", "usov_warn_one_admin": "Sirf ek chalu admin hai — woh account band hua to koi admin nahi bachega. Dusra admin banane par socho.", "usov_warn_inactive": "{n} account band hain — jaanboojhkar ho to theek; chalu karna ho to Account page par jao.", "usov_warn_no_member": "Abhi koi member nahi hai — is machine ko sirf admin istemal karta hai.", "usov_warn_never_expire": "{n} chalu API keys kabhi khatm nahi hoti — zaroorat na ho to unhe band karke samay-seema wali keys banao.", "usov_warn_admin_scope": "{n} chalu keys ke paas admin taakat hai — ye keys kisi ke haath lagi to poora niyantran ja sakta hai.", "usov_warn_fail": "Haal ki {n} ghatnayein nahi hui / roki gayi — kaun-si, ye gatividhi page par dekho.", "usov_warn_partial": "Sirf aakhiri {n} ghatnayein jaanchi gayi; kul isse zyada hain — ye ginti usi hisse ki hai.", "usov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "usov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "usov_warn_count": "{n} baaton par dhyaan do —", "nav_ahov": "Gatividhi ki sehat", "ahov_title": "Gatividhi ki sehat (sirf admin)", "ahov_note": "Haal ki gatividhi kitni sehatmand hai: safalta/naakaami ki dar, aakhri ghatna kitni puraani, ek hi user ya ek hi tarah ke kaam ka dabdaba, login naakaamiyaan aur lagaataar naakaamiyon ki ladi. Sirf ginti, dar aur samay dikhta hai — kisi ka naam/email ya target nahi. Jo jaankaari nahi mili, wahaan 'pata nahi chala' likha hai.", "ahov_need_login": "Gatividhi ki sehat dekhne ke liye pehle admin login chahiye.", "ahov_need_admin": "Tum login ho, par gatividhi ki sehat sirf admin dekh sakta hai. Admin se kaho.", "ahov_unknown": "pata nahi chala", "ahov_checked": "Jaanchi gayi aakhri ghatnaayein", "ahov_total": "Kul darj ghatnaayein", "ahov_coverage": "Jaanch ka hissa (jaanchi/kul)", "ahov_success_rate": "Safalta ki dar", "ahov_failure_rate": "Naakaami ki dar", "ahov_fail_streak": "Lagaataar naakaamiyon ki taaza ladi", "ahov_newest_age": "Aakhri ghatna ki umr (ghante)", "ahov_freshness": "Taazgi", "ahov_fresh": "taaza (24 ghante ke andar ghatna hui)", "ahov_quiet": "shaant (aakhri ghatna 1–7 din puraani)", "ahov_stale": "bahut shaant (7 din se koi ghatna nahi)", "ahov_span_days": "Jaanchi ghatnaaon ka phailaav (din)", "ahov_per_day": "Roz ki ausat ghatnaayein (jaanchi khidki mein)", "ahov_last1h": "Pichhle 1 ghante ki ghatnaayein", "ahov_last24_share": "Pichhle 24 ghante ka hissa", "ahov_actors": "Alag-alag users (jaanchi ghatnaaon mein)", "ahov_top_actor_share": "Sabse sakriya user ka hissa", "ahov_kinds": "Alag-alag tarah ki ghatnaayein", "ahov_top_kind_share": "Sabse aam tarah ka hissa", "ahov_auth_share": "Login/account ghatnaaon ka hissa", "ahov_auth_fail": "Login/account naakaamiyaan", "ahov_data_share": "Table/row ghatnaaon ka hissa", "ahov_backup_share": "Backup ghatnaaon ka hissa", "ahov_webhook_share": "Webhook ghatnaaon ka hissa", "ahov_reports": "Rakhi hui report", "ahov_report_age": "Aakhri report ki umr (ghante)", "ahov_disk": "Disk", "ahov_disk_ok": "theek hai", "ahov_disk_low": "jagah kam hai — backup hatao ya disk badhao", "ahov_open_activity": "Haal ki gatividhi page kholo", "ahov_refresh": "Taaza haalat dekho", "ahov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "ahov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "ahov_warn_none": "Abhi koi gatividhi darj nahi hai — login ya backup jaisa kaam hote hi yahaan dikhega.", "ahov_warn_fail_rate": "Naakaami ki dar {n}% hai — haal ki gatividhi page par dekho kya roka ja raha hai.", "ahov_warn_streak": "Aakhri {n} ghatnaayein lagaataar nahi huin — kuch atka ho sakta hai, jaanch lo.", "ahov_warn_auth_fail": "Login/account ki {n} naakaamiyaan hain — koi galat password aazma raha ho sakta hai.", "ahov_warn_stale": "7 din se koi ghatna darj nahi — machine band thi ya koi kaam nahi hua, ek baar jaanch lo.", "ahov_warn_partial": "Ye haal sirf aakhri {n} ghatnaaon ka hai — usse puraani ghatnaayein ismein nahi hain.", "ahov_warn_disk": "Disk mein jagah kam hai — backup hatao ya disk badhao, varna kaam ruk sakta hai.", "ahov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "nav_mhov": "Machine ki sehat", "mhov_title": "Machine ki sehat (sirf admin)", "mhov_note": "Poori machine kitni sehatmand hai, ek nazar mein: server kitni der se chalu hai, kaam (jobs) aur webhook suchna ki safalta dar, backup kitna taaza aur kitna encrypted hai, report kitni taaza hai. Sirf ginti, dar aur samay dikhta hai — kisi ka naam, pata ya data nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "mhov_need_login": "Machine ki sehat dekhne ke liye pehle admin login chahiye.", "mhov_need_admin": "Tum login ho, par machine ki sehat sirf admin dekh sakta hai. Admin se kaho.", "mhov_unknown": "Pata nahi chala", "mhov_on": "Chalu", "mhov_off": "Band", "mhov_uptime_hours": "Server chalu hue (ghante)", "mhov_uptime_days": "Server chalu hue (din)", "mhov_restart": "Haal mein restart hua?", "mhov_restart_recent": "Haan — 1 ghante ke andar", "mhov_restart_old": "Nahi — 1 ghante se zyada se chalu hai", "mhov_bind": "Kahan se khulta hai", "mhov_bind_loopback": "Sirf isi machine se", "mhov_bind_public": "Bahar se bhi (public bind)", "mhov_disk": "Disk", "mhov_disk_ok": "Theek hai", "mhov_disk_low": "Jagah kam hai", "mhov_jobs_total": "Kul kaam (jobs)", "mhov_job_success": "Kaam safalta dar", "mhov_job_dead_share": "Kaam nakami (dead) hissa", "mhov_job_open_share": "Abhi khule kaam ka hissa", "mhov_zombie": "Atke hue kaam (zombie threads)", "mhov_recovered": "Restart par sambhale gaye kaam", "mhov_job_kinds": "Kaam ki kismein", "mhov_hooks": "Hook ki kismein", "mhov_wh_endpoints": "Webhook pate", "mhov_wh_success": "Suchna pahunchne ki dar", "mhov_wh_pending_share": "Abhi ruki suchnaon ka hissa", "mhov_outbox_fill": "Suchna-dibba (outbox) kitna bhara", "mhov_backup_total": "Kul backup", "mhov_backup_enc_share": "Encrypted backup ka hissa", "mhov_backup_sched": "Apne-aap backup", "mhov_backup_age": "Aakhri backup kitna purana (ghante)", "mhov_report_sched": "Apne-aap report", "mhov_report_age": "Aakhri report kitni purani (ghante)", "mhov_audit_events": "Kul darj ghatnayein", "mhov_audit_per_day": "Roz ki ghatnayein (chalu samay ke hisaab se andaaza)", "mhov_open_health": "Machine page kholo", "mhov_refresh": "Taaza haalat dekho", "mhov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "mhov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "mhov_warn_setup": "Pehla admin abhi bana nahi hai — setup poora karo.", "mhov_warn_disk": "Disk mein jagah kam hai — backup hatao ya disk badhao, varna kaam ruk sakta hai.", "mhov_warn_public": "Server bahar se bhi khulta hai (public bind) — zaroorat na ho to sirf isi machine se kholo.", "mhov_warn_restart": "Server 1 ghante ke andar restart hua hai — bijli ya crash ki wajah dekh lo.", "mhov_warn_dead": "{n} kaam dead hain — kaam page par wajah dekho.", "mhov_warn_zombie": "{n} kaam atke hue hain (zombie) — server restart socho.", "mhov_warn_wh_fail": "Suchna nakami dar {n}% hai — webhook pate jaancho.", "mhov_warn_outbox": "Suchna-dibba {n}% bhar gaya hai — ruki suchnayein saaf karo.", "mhov_warn_no_backup": "Ek bhi backup nahi hai — abhi pehla backup banao.", "mhov_warn_backup_stale": "Aakhri backup {n} ghante purana hai — taaza backup banao.", "mhov_warn_backup_off": "Apne-aap backup band hai — chalu karna socho.", "mhov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "mhov_warn_report_stale": "Aakhri report {n} ghante purani hai — report schedule jaancho.", "nav_sthov": "Jagah ki sehat", "sthov_title": "Jagah ki sehat (sirf admin)", "sthov_note": "Jagah kitni sehatmand hai: seema kitni bhari hai, sabse badi table ka hissa, files ki umar aur size ka aakaar, backup kitna surakshit hai aur report kitni taaza hai. Sirf ginti, size aur samay dikhta hai — kisi table, file ya backup ka naam nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "sthov_need_login": "Jagah ki sehat dekhne ke liye pehle admin login chahiye.", "sthov_need_admin": "Tum login ho, par jagah ki sehat sirf admin dekh sakta hai. Admin se kaho.", "sthov_unknown": "Pata nahi chala", "sthov_on": "Chaalu", "sthov_off": "Band", "sthov_disk": "Disk ki haalat", "sthov_disk_low": "Jagah kam hai", "sthov_disk_ok": "Jagah theek hai", "sthov_own_rows_cap": "Tumhaari rows / seema", "sthov_own_bytes_cap": "Tumhaari jagah / seema", "sthov_all_rows": "Kul rows (sab log)", "sthov_all_bytes": "Kul table-jagah", "sthov_bytes_per_row": "Ausat jagah prati row", "sthov_tables_used": "Data waali tables", "sthov_empty_tables": "Khaali tables", "sthov_largest_share": "Sabse badi table ka hissa", "sthov_avg_table_bytes": "Ausat jagah prati table", "sthov_avg_table_rows": "Ausat rows prati table", "sthov_table_cap_use": "Table-seema ka upyog", "sthov_files_checked": "Jaanchi gayi files (pehli 100)", "sthov_files_size": "Jaanchi files ka kul size", "sthov_files_avg": "Ausat file size", "sthov_files_largest_share": "Sabse badi file ka hissa", "sthov_files_large_share": "Badi files (1 MB+)", "sthov_files_zero_share": "Khaali (0 byte) files", "sthov_files_new_share": "Nayi files (30 din ke andar)", "sthov_files_mid_share": "Beech ki files (31-90 din)", "sthov_files_old_share": "Puraani files (90 din se zyaada)", "sthov_files_span": "File-umar ka phailaav (din)", "sthov_files_newest_age": "Sabse nayi file ki umar (ghante)", "sthov_files_oldest_age": "Sabse puraani file ki umar (din)", "sthov_backup_total": "Kul backup", "sthov_backup_enc_share": "Encrypted backup ka hissa", "sthov_backup_sched": "Apne-aap backup", "sthov_backup_sched_share": "Schedule waale backup ka hissa", "sthov_backup_sched_avg": "Ausat scheduled backup size", "sthov_backup_failures": "Haal ki backup naakaamiyaan", "sthov_encryption": "Encryption sambhav hai", "sthov_rep_files_diff": "Report se file-antar", "sthov_rep_bytes_diff": "Report se size-antar", "sthov_rep_new_share": "Report mein nayi files ka hissa", "sthov_rep_age": "Aakhri report ki umar (ghante)", "sthov_open_storage": "Jagah ka haal page kholo", "sthov_refresh": "Taaza haalat dekho", "sthov_warn_count": "{n} chetaavni:", "sthov_ok_all": "Sab theek dikh raha hai — koi chetaavni nahi.", "sthov_warn_disk": "Disk mein jagah kam hai.", "sthov_warn_cap_rows": "Rows ki seema 80% se zyaada bhar gayi hai.", "sthov_warn_cap_bytes": "Jagah ki seema 80% se zyaada bhar gayi hai.", "sthov_warn_concentrated": "Ek hi table aadhi se zyaada jagah le rahi hai.", "sthov_warn_empty": "Aadhi se zyaada tables khaali hain.", "sthov_warn_large": "{n} badi files (1 MB+) hain.", "sthov_warn_zero": "{n} khaali (0 byte) files hain.", "sthov_warn_old": "Aadhi se zyaada files 90 din se puraani hain.", "sthov_warn_no_backup": "Abhi koi backup nahi hai — Backup page se pehla banao.", "sthov_warn_plain": "Saare backup plain hain, encrypted ek bhi nahi.", "sthov_warn_sched_off": "Apne-aap backup band hai.", "sthov_warn_failures": "Haal mein {n} backup naakaamiyaan hui hain.", "sthov_warn_partial": "File-ginti sirf pehli 100 files ki hai.", "sthov_warn_no_report": "Abhi koi report nahi bani hai.", "sthov_warn_report_stale": "Aakhri report {n} ghante puraani hai.", "nav_schhov": "Dhaanche ki sehat", "schhov_title": "Dhaanche ki sehat (sirf admin)", "schhov_note": "Table-dhaancha kitna sehatmand hai: kitni tables jaanchi gayin, column kitne zaroori/alag/indexed/searchable hain, tables aapas mein kitni judi hain aur chetaavni kitni hain. Sirf ginti aur dar dikhti hai — kisi table ya column ka naam aur row ka data nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "schhov_need_login": "Dhaanche ki sehat dekhne ke liye pehle admin login chahiye.", "schhov_need_admin": "Tum login ho, par dhaanche ki sehat sirf admin dekh sakta hai. Admin se kaho.", "schhov_unknown": "Pata nahi chala", "schhov_refresh": "Taaza haalat dekho", "schhov_open_schema": "Dhaanche ka haal page kholo", "schhov_coverage": "Jaanchi gayi tables (dar samet)", "schhov_avg_cols": "Prati table ausat column", "schhov_widest_share": "Sabse chaudi table ka hissa", "schhov_required_share": "Zaroori column ki dar", "schhov_unique_share": "Alag (unique) column ki dar", "schhov_indexed_share": "Indexed column ki dar", "schhov_searchable_share": "Searchable column ki dar", "schhov_hidden_share": "Chhipe column ki dar", "schhov_default_share": "Default waale column ki dar", "schhov_managed_share": "Server-sanbhaale column ki dar", "schhov_text_share": "Text column ki dar", "schhov_number_share": "Number column ki dar", "schhov_bool_share": "Haan/na column ki dar", "schhov_datetime_share": "Taareekh-samay column ki dar", "schhov_json_share": "JSON column ki dar", "schhov_ref_share": "Jod (reference) column ki dar", "schhov_tables_required": "Zaroori column waali tables ki dar", "schhov_tables_unique": "Unique column waali tables ki dar", "schhov_tables_indexed": "Indexed column waali tables ki dar", "schhov_tables_searchable": "Searchable column waali tables ki dar", "schhov_tables_hidden": "Chhipe column waali tables ki dar", "schhov_tables_ref": "Judi tables ki dar", "schhov_self_ref": "Khud se judi tables ki dar", "schhov_set_null": "Mitne par khaali hone waale jod ki dar", "schhov_warn_tables": "Chetaavni waali tables ki dar", "schhov_warn_per": "Prati table ausat chetaavni", "schhov_wide": "Chaudi tables (10+ column) ki dar", "schhov_narrow": "Sankari tables (2 ya kam column) ki dar", "schhov_no_required": "Bina zaroori column waali tables ki dar", "schhov_rows_per": "Prati table ausat rows", "schhov_tables_used": "Data waali tables ki dar", "schhov_table_cap": "Table-seema ka istemaal", "schhov_rep_diff": "Report se table-antar", "schhov_rep_age": "Aakhri report kitne ghante purani", "schhov_warn_none": "Abhi koi table nahi hai — pehli table banao to dhaancha dikhega.", "schhov_warn_partial": "{n} tables jaanch se baahar reh gayin (pehli 50 hi jaanchi jaati hain) — darein jaanchi gayi tables par hain.", "schhov_warn_no_required": "Kisi bhi table mein zaroori column nahi hai — khaali row ghus sakti hai.", "schhov_warn_half_no_required": "Aadhi se zyada tables mein zaroori column nahi hai.", "schhov_warn_json": "Aadhe se zyada column JSON hain — dhaancha column mein rakhna khoj aur jaanch aasaan karta hai.", "schhov_warn_hidden": "Chauthaai se zyada column chhipe hain — chhipa data bhoolna aasaan hai, soochi jaancho.", "schhov_warn_no_searchable": "Text column hain par koi searchable nahi — khoj kaam nahi karegi.", "schhov_warn_no_indexed": "Koi column indexed nahi hai — badi table par khoj dheemi hogi.", "schhov_warn_warnings": "Dhaanche ki {n} chetaavni hain — tables page par dekho.", "schhov_warn_set_null": "{n} jod mitne par khaali ho jaate hain — judi row ka matlab kho sakta hai.", "schhov_warn_concentrated": "Ek hi table mein aadhe se zyada column hain — use baantne par socho.", "schhov_warn_cap": "Tables apni seema ke paas hain — purani tables saaf karo.", "schhov_warn_no_report": "Abhi koi report nahi bani — report schedule chaalu karo to badlaav dikhega.", "schhov_warn_report_stale": "Aakhri report {n} ghante purani hai — report schedule jaancho.", "schhov_ok_all": "Sab theek lag raha hai.", "schhov_warn_count": "{n} baat par dhyaan do:", "nav_shhov": "Setting ki sehat", "shhov_title": "Setting ki sehat (sirf admin)", "shhov_note": "Setting kitni sehatmand hai: kitni suraksha-setting chaalu hain, backup/report apne-aap bante hain ya nahi, API key aur webhook ka dabaav, aur taalikaayein kitni khuli hain. Sirf ginti, dar aur haalat dikhti hai — kisi ka naam, email, pata ya row ka data nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "shhov_need_login": "Setting ki sehat dekhne ke liye pehle admin login chaahiye.", "shhov_need_admin": "Tum login ho, par setting ki sehat sirf admin dekh sakta hai. Admin se kaho.", "shhov_unknown": "pata nahi chala", "shhov_on": "chaalu", "shhov_off": "band", "shhov_checks_on": "Chaalu suraksha-setting (jaanchi hui mein se)", "shhov_checks_share": "Chaalu setting ka hissa", "shhov_bind": "Kahaan se khulta hai", "shhov_bind_loopback": "sirf isi machine se", "shhov_bind_public": "baahar se bhi (public bind)", "shhov_proxy": "Trusted proxy", "shhov_setup": "Pehla setup", "shhov_setup_done": "ho gaya", "shhov_setup_pending": "baaki hai", "shhov_disk": "Disk", "shhov_disk_ok": "theek hai", "shhov_disk_low": "jagah kam hai — backup hataao ya disk badhaao", "shhov_admins": "Chaalu admin", "shhov_admin_share": "users mein admin ka hissa", "shhov_inactive_share": "Band users ka hissa", "shhov_keys_live": "Chaalu API keys", "shhov_keys_never_expire": "Bina expiry waali chaalu keys", "shhov_keys_admin_scope": "Admin-scope waali chaalu keys", "shhov_keys_never_used": "Kabhi istemaal na hui chaalu keys", "shhov_backup_sched": "Apne-aap backup", "shhov_backup_retention": "Backup kitne rakhe jaayenge", "shhov_backup_failures": "Haal ki backup naakaamiyaan", "shhov_encryption": "Encrypted backup ban sakta hai", "shhov_enc_share": "Encrypted backup ka hissa", "shhov_report_sched": "Apne-aap report", "shhov_report_retention": "Report kitni rakhi jaayengi", "shhov_report_failures": "Haal ki report naakaamiyaan", "shhov_report_outbox": "Report local outbox mein jaati hai", "shhov_tables_checked": "Jaanchi hui taalikaayein", "shhov_public_write_share": "Sabke liye khuli likhne waali taalikaon ka hissa", "shhov_owner_share": "Sirf-maalik taalikaon ka hissa", "shhov_hidden_share": "Chhipe column waali taalikaon ka hissa", "shhov_wh_enabled_share": "Chaalu webhook ka hissa", "shhov_wh_all_share": "Saari taalikaon par lage chaalu webhook ka hissa", "shhov_open_settings": "Suraksha-setting ka haal page kholo", "shhov_refresh": "Taaza haalat dekho", "shhov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "shhov_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "shhov_warn_setup": "Pehla setup baaki hai — admin banaao, varna machine khuli padi hai.", "shhov_warn_public": "Machine baahar se bhi khulti hai (public bind) — zaroorat na ho to sirf isi machine tak rakho.", "shhov_warn_disk": "Disk mein jagah kam hai — backup hataao ya disk badhaao, varna kaam ruk sakta hai.", "shhov_warn_one_admin": "Sirf ek chaalu admin hai — wo account band hua to koi admin nahi bachega. Doosra admin banaana socho.", "shhov_warn_backup_off": "Apne-aap backup band hai — machine kharaab hui to data ja sakta hai. Backup page se chaalu karo.", "shhov_warn_report_off": "Apne-aap report band hai — haalat ka record nahi banega. Report page se chaalu karo.", "shhov_warn_failures": "Haal mein {n} apne-aap waale kaam naakaam hue hain — backup/report page par vajah dekho.", "shhov_warn_plain_only": "Saare backup bina encryption ke hain — file jiske paas gayi, uske paas pura data gaya. Encrypted backup bhi banaao.", "shhov_warn_keys": "{n} chaalu API keys bina expiry ya admin-scope ke saath hain — zaroorat na ho to band ya seemit karo.", "shhov_warn_public_write": "{n} taalikaayein sabke liye likhne ko khuli hain — koi bhi row daal sakta hai; niyam jaancho.", "shhov_warn_partial": "{n} taalikaayein jaanchi nahi gayin — ye haal sirf jaanchi hui taalikaon ka hai.", "nav_phov": "Logon ki sehat", "phov_title": "Logon ki sehat (sirf admin)", "phov_note": "Logon ke account kitne sehatmand hain: chaalu account ki dar, admin ka sahaara, naye/puraane account ka hissa, login safalta dar, ek hi user ka dabdaba aur API key ki safai. Sirf ginti, dar aur samay dikhta hai — kisi ka naam ya email nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "phov_need_login": "Logon ki sehat dekhne ke liye pehle admin login chahiye.", "phov_need_admin": "Tum login ho, par logon ki sehat sirf admin dekh sakta hai. Admin se kaho.", "phov_unknown": "pata nahi chala", "phov_active_share": "Chaalu account ka hissa", "phov_admin_share": "Admin ka hissa", "phov_member_share": "Member ka hissa", "phov_inactive_share": "Band account ka hissa", "phov_new30_share": "Pichhle 30 din mein bane account ka hissa", "phov_old_share": "90 din se puraane account ka hissa", "phov_age_span": "Sabse puraane se naye account ka faasla (din)", "phov_newest_age": "Sabse naya account kitne din puraana", "phov_login_checked": "Haal ki ghatnaon mein login/suraksha ghatnayein", "phov_login_success_rate": "Login/suraksha safalta dar", "phov_login_failures": "Login/suraksha naakaamiyaan", "phov_login_failure_share": "Login/suraksha naakaami ka hissa", "phov_actor_coverage": "Haal mein sakriya log (chaalu account ke muqaable)", "phov_most_active_share": "Sabse sakriya user ka hissa (haal ki ghatnaon mein)", "phov_auth_per_active": "Prati chaalu account login/suraksha ghatnayein", "phov_events_checked": "Jaanchi gayi haal ki ghatnayein (kul mein se)", "phov_keys_per_active": "Prati chaalu account chaalu API keys (tumhaari)", "phov_keys_live_share": "Chaalu API keys ka hissa", "phov_keys_never_expire_share": "Kabhi khatm na hone waali chaalu keys ka hissa", "phov_keys_admin_share": "Admin-scope waali chaalu keys ka hissa", "phov_keys_never_used_share": "Kabhi istemaal na hui chaalu keys ka hissa", "phov_keys_dead_share": "Band/khatm keys ka hissa", "phov_report_age": "Aakhiri report kitne ghante puraani", "phov_report_active_share": "Aakhiri report mein chaalu logon ka hissa", "phov_report_new_share": "Aakhiri report mein naye logon ka hissa", "phov_open_users": "Logon ka haal page kholo", "phov_refresh": "Taaza haalat dekho", "phov_warn_no_admin": "Koi chaalu admin nahi hai — turant jaancho.", "phov_warn_one_admin": "Sirf ek chaalu admin hai — dusra admin banao, taaki ek ke band hone par kaam na ruke.", "phov_warn_no_member": "Abhi koi member nahi hai — sirf admin hi is machine ko istemaal kar raha hai.", "phov_warn_inactive": "Aadhe ya zyaada account band hain — band account ki soochi jaancho, bekaar hon to hatao.", "phov_warn_login_fail": "Haal mein {n} login/suraksha naakaamiyaan huin — koi baar-baar koshish to nahi kar raha, gatividhi page dekho.", "phov_warn_login_rate": "Login/suraksha naakaami ki dar unchi hai — password bhoolne ya galat koshish ki jaanch karo.", "phov_warn_concentration": "Haal ki zyaadatar ghatnayein ek hi user ki hain — baaki log shaayad istemaal hi nahi kar rahe.", "phov_warn_never_expire": "{n} chaalu API key kabhi khatm nahi hongi — expiry lagaana zyaada surakshit hai.", "phov_warn_admin_scope": "{n} chaalu API key ke paas admin-scope hai — zaroorat na ho to scope ghatao.", "phov_warn_no_report": "Abhi koi report nahi bani — logon ka haal report se nahi mil raha.", "phov_warn_report_stale": "Aakhiri report bahut puraani hai — report schedule jaancho.", "phov_warn_partial": "Haal ki ghatnayein sirf aakhiri {n} tak jaanchi gayin — darein usi khidki ki hain.", "phov_ok_all": "Sab theek lag raha hai.", "phov_warn_count": "{n} baat par dhyaan do:", "nav_brov": "Waapsi ki taiyaari", "brov_title": "Waapsi ki taiyaari (sirf admin)", "brov_note": "Agar aaj machine band ho jaye to kitni waapsi taiyaar hai: kul copies, encrypted hissa, kitne din ka cover, aakhiri copy kitni purani, agli copy kab, haal ki naakaamiyaan aur restore ki koshish darj hai ya nahi. Sirf ginti, dar, aakaar aur samay dikhta hai — kisi backup ka naam ya error ka text nahi. Jo jaankari nahi mili, wahan 'pata nahi chala' likha hai.", "brov_need_login": "Waapsi ki taiyaari dekhne ke liye pehle admin login chahiye.", "brov_need_admin": "Tum login ho, par waapsi ki taiyaari sirf admin dekh sakta hai. Admin se kaho.", "brov_unknown": "Pata nahi chala", "brov_total": "Kul copies (saadi / encrypted)", "brov_enc_share": "Encrypted hissa", "brov_plain_share": "Saadi copies ka hissa", "brov_scheduled": "Scheduled copies", "brov_manual": "Haath se banayi copies (andaaza)", "brov_sched_share": "Saadi copies mein scheduled hissa", "brov_retention": "Retention (rakhi jaane wali copies)", "brov_retention_fill": "Retention kitna bhara", "brov_cover_days": "Cover (din, retention x cadence)", "brov_sched": "Schedule", "brov_on": "Chaalu hai", "brov_off": "Band hai", "brov_cadence": "Cadence", "brov_daily": "Roz", "brov_weekly": "Hafte mein ek baar", "brov_last_age": "Aakhiri scheduled copy ki umar (ghante)", "brov_age_cadence": "Umar / cadence (guna)", "brov_last_size": "Aakhiri scheduled copy ka aakaar", "brov_sched_bytes": "Scheduled copies ka kul aakaar", "brov_avg_size": "Ausat scheduled aakaar", "brov_next_in": "Agli copy mein (ghante)", "brov_overdue_h": "Samay nikal gaya (ghante)", "brov_failures": "Haal ki scheduled naakaamiyaan", "brov_last_run": "Aakhiri scheduled run", "brov_last_attempts": "Aakhiri run ki koshishein", "brov_encryption": "Encrypted backup uplabdh", "brov_enc_yes": "Haan", "brov_enc_no": "Nahi", "brov_disk": "Disk", "brov_disk_ok": "Theek hai", "brov_disk_low": "Jagah kam hai — puraani copies hatao ya disk badhao", "brov_audit_checked": "Jaanchi gayi aakhiri ghatnayein", "brov_audit_backup": "Backup ghatnayein (safal / naakaam)", "brov_audit_rate": "Backup safalta ki dar", "brov_restore_events": "Restore ghatnayein (jaanchi khidki mein)", "brov_restore_ok": "Safal restore ghatnayein", "brov_actors": "Backup karne wale alag users", "brov_rep_sched": "Report mein scheduled copies", "brov_rep_diff": "Report se fark (abhi - report)", "brov_rep_age": "Report mein aakhiri copy ki umar (ghante)", "brov_rep_failures": "Report mein haal ki naakaamiyaan", "brov_rep_when": "Aakhiri report kab bani", "brov_open_backup": "Backup page kholo", "brov_refresh": "Taaza haalat dekho", "brov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "brov_warn_count": "{n} baaton par dhyaan do —", "brov_warn_none": "Ek bhi backup copy nahi hai — machine gayi to waapsi ka koi raasta nahi. Abhi Backup page se pehli copy banao.", "brov_warn_single": "Sirf ek copy hai — wahi kharaab hui to kuch nahi bachega.", "brov_warn_plain_only": "Saari copies saadi hain, encrypted ek bhi nahi — copy kisi ke haath lagi to data padha ja sakta hai.", "brov_warn_sched_off": "Schedule band hai — nayi copies apne aap nahi banengi.", "brov_warn_stale": "Aakhiri scheduled copy cadence se doguni se bhi purani hai — schedule atka ho sakta hai.", "brov_warn_overdue": "Agli scheduled copy ka samay nikal gaya hai.", "brov_warn_failures": "Haal ki {n} scheduled naakaamiyaan darj hain — Backup page par wajah dekho.", "brov_warn_audit_fail": "Jaanchi ghatnaon mein {n} backup naakaamiyaan hain.", "brov_warn_no_restore": "Jaanchi khidki mein koi restore darj nahi — waapsi kabhi aazmaayi nahi gayi lagti.", "brov_warn_retention_full": "Retention poora bhara hai — nayi copy par sabse puraani hategi.", "brov_warn_disk": "Disk mein jagah kam hai — agli copy phans sakti hai.", "brov_warn_partial": "Sirf aakhiri 50 ghatnayein jaanchi gayi hain — restore/backup darein usi khidki ki hain.", "brov_warn_no_report": "Abhi koi report nahi bani hai — report page se pehli report banao.", "nav_jqov": "Kataar ki sehat", "jqov_title": "Kataar ki sehat (sirf admin)", "jqov_note": "Kaamon ki kataar kitni tez chal rahi hai: kitne kaam abhi chalne ko taiyaar hain, intzaar kitna lamba hai, kaam kitni der mein poore hote hain, dobaara koshish ka bojh kitna hai aur tay kaam aage kab-kab chalenge. Sirf ginti, dar aur samay dikhta hai — kisi kaam ka naam ya galti ka byora nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "jqov_need_login": "Iske liye pehle admin login chahiye.", "jqov_need_admin": "Tum login ho, par kataar ki sehat sirf admin dekh sakta hai. Admin se kaho.", "jqov_unknown": "Pata nahi chala", "jqov_checked": "Jaanche gaye kaam (aakhiri 50)", "jqov_total": "Kul kaam (sabhi haalat)", "jqov_queued_share": "Kataar mein hissa", "jqov_running_share": "Chal rahe hissa", "jqov_done_share": "Poore hue hissa", "jqov_dead_share": "Haar gaye hissa", "jqov_due_now": "Abhi chalne ko taiyaar (samay aa gaya)", "jqov_future": "Aage ke samay ke liye rakhe", "jqov_next_due": "Agla kaam kab chalega", "jqov_wait_avg": "Ausat intzaar (minute)", "jqov_wait_max": "Sabse lamba intzaar (minute)", "jqov_running_age_max": "Sabse der se chal raha kaam (minute)", "jqov_finished_1h": "Aakhiri 1 ghante mein poore/haar", "jqov_finished_24h": "Aakhiri 24 ghante mein poore/haar", "jqov_throughput": "Raftaar (poore kaam prati din, andaaza)", "jqov_duration_avg": "Ausat lagne wala samay (minute)", "jqov_duration_max": "Sabse zyaada lagne wala samay (minute)", "jqov_attempts_total": "Kul koshishein (jaanche gaye kaamon mein)", "jqov_attempts_per": "Prati poore kaam koshishein", "jqov_near_limit": "Koshish-seema ke paas kaam", "jqov_timeout_avg": "Ausat samay-seema (second)", "jqov_timeout_max": "Sabse badi samay-seema (second)", "jqov_kinds": "Alag-alag tarah ke kaam (ginti)", "jqov_top_kind_share": "Sabse aam tarah ka hissa", "jqov_sched_on": "Tay kaam chaalu / kul", "jqov_sched_next_1h": "Agle 1 ghante mein tay kaam", "jqov_sched_next_24h": "Agle 24 ghante mein tay kaam", "jqov_sched_overdue": "Samay nikal chuke tay kaam", "jqov_interval_min": "Sabse chhota antaraal (ghante)", "jqov_interval_max": "Sabse bada antaraal (ghante)", "jqov_daily_share": "Roz wale tay kaamon ka hissa", "jqov_zombie": "Atke hue (zombie) kaam", "jqov_recovered": "Restart par bachaaye gaye kaam", "jqov_uptime_h": "Server chaalu hue (ghante)", "jqov_rep_jobs": "Aakhiri report mein kaam (poore/haar)", "jqov_rep_when": "Aakhiri report kab bani", "jqov_open_jobs": "Kaam (Jobs) page kholo", "jqov_refresh": "Taaza haalat dekho", "jqov_warn_none": "Abhi koi kaam nahi chala hai.", "jqov_warn_due": "{n} kaam chalne ko taiyaar hain par kataar mein hain — raftaar dekho.", "jqov_warn_wait": "Sabse lamba intzaar 1 ghante se zyaada hai.", "jqov_warn_running": "Ek kaam 1 ghante se zyaada se chal raha hai.", "jqov_warn_dead": "Haar gaye kaamon ka hissa 25% ya zyaada hai.", "jqov_warn_near": "{n} kaam koshish-seema ke paas hain — ek aur naakaami par haar jaayenge.", "jqov_warn_overdue": "{n} tay kaamon ka samay nikal chuka hai.", "jqov_warn_sched_off": "Tay kaam bane hain par koi chaalu nahi hai.", "jqov_warn_zombie": "{n} kaam atke hue (zombie) hain.", "jqov_warn_partial": "Ginti sirf aakhiri 50 kaamon ki hai.", "jqov_warn_no_report": "Abhi koi report nahi bani hai — milaan nahi ho paaya.", "jqov_warn_count": "{n} baat par dhyaan do:", "jqov_ok_all": "Sab theek dikh raha hai — koi chetaavni nahi.", "nav_rrov": "Report ki lay", "rrov_title": "Report ki lay (sirf admin)", "rrov_note": "Report kitni niyamit lay se banti hai: do report ke beech ka antar, chhoote hue mauke, aakaar ka rujhaan aur retention kitne din ka saath dega. Sirf ginti, dar, aakaar aur samay dikhta hai — kisi report ka naam ya error ka text nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "rrov_need_login": "Report ki lay dekhne ke liye pehle admin login chahiye.", "rrov_need_admin": "Tum login ho, par report ki lay sirf admin dekh sakta hai. Admin se kaho.", "rrov_unknown": "Pata nahi chala", "rrov_sched": "Schedule", "rrov_on": "Chalu hai", "rrov_off": "Band hai", "rrov_cadence": "Cadence", "rrov_daily": "Roz", "rrov_weekly": "Hafte mein ek baar", "rrov_time": "Roz ka samay", "rrov_next": "Agli report", "rrov_overdue": "Samay nikal gaya", "rrov_next_in": "Agli report mein (ghante)", "rrov_last_fired": "Aakhiri baar schedule chala", "rrov_last_fired_age": "Aakhiri run ki umr (ghante)", "rrov_history": "Rakhi hui reports", "rrov_mix": "Roz / haftaawaar reports", "rrov_daily_share": "Roz waali reports ka hissa", "rrov_span_days": "Itihaas ka phailaav (din)", "rrov_per_week": "Prati hafta reports (dar)", "rrov_avg_gap": "Ausat antar (ghante)", "rrov_median_gap": "Beech waala antar (ghante)", "rrov_min_gap": "Sabse chhota antar (ghante)", "rrov_max_gap": "Sabse bada antar (ghante)", "rrov_gap_ratio": "Lay ka utaar-chadhaav (sabse bada / beech waala)", "rrov_on_time_share": "Samay par bani reports ka hissa", "rrov_late_gaps": "Der waale antar", "rrov_expected": "Phailaav mein apekshit reports", "rrov_missed": "Chhoote hue mauke (andaaza)", "rrov_size_total": "Kul aakaar", "rrov_avg_size": "Ausat aakaar", "rrov_median_size": "Beech waala aakaar", "rrov_min_size": "Sabse chhota aakaar", "rrov_max_size": "Sabse bada aakaar", "rrov_largest_share": "Sabse badi report ka hissa", "rrov_oldest_size": "Sabse puraani report ka aakaar", "rrov_newest_size": "Sabse nayi report ka aakaar", "rrov_growth": "Aakaar ka rujhaan (nayi banaam puraani)", "rrov_retention_fill": "Retention kitna bhara", "rrov_cover_days": "Retention ka saath (din, dar se)", "rrov_newest_age": "Sabse nayi report ki umr (ghante)", "rrov_freshness": "Taazgi", "rrov_fresh": "Taaza hai", "rrov_stale": "Puraani pad gayi hai", "rrov_failures": "Haal ki naakaamiyaan", "rrov_failure_rate": "Naakaami ki dar", "rrov_fail_dead": "Haar maan chuki naakaamiyaan", "rrov_max_attempts": "Sabse zyaada koshishein", "rrov_deliver": "Outbox mein bhejna", "rrov_disk": "Disk", "rrov_disk_ok": "Theek hai", "rrov_disk_low": "Jagah kam hai — puraani reports hatao ya disk badhao", "rrov_audit_checked": "Jaanchi gayi haal ki ghatnaayein", "rrov_audit_report": "Report ghatnaayein (safal / naakaam)", "rrov_audit_actors": "Report ghatnaaon ke alag-alag log", "rrov_audit_last_age": "Aakhiri report ghatna ki umr (ghante)", "rrov_open_reports": "Reports page kholo", "rrov_refresh": "Taaza haalat dekho", "rrov_warn_none": "Abhi koi report nahi bani — lay jaanchne ko kuch nahi hai.", "rrov_warn_single": "Sirf ek report hai — lay samajhne ke liye kam se kam do chahiye.", "rrov_warn_sched_off": "Schedule band hai — nayi report apne aap nahi banegi.", "rrov_warn_overdue": "Agli report ka samay nikal gaya — schedule jaancho.", "rrov_warn_stale": "Sabse nayi report puraani pad gayi hai — cadence se kaafi peeche hai.", "rrov_warn_late": "{n} antar cadence se dedh guna se zyaada lambe the — lay tooti hai.", "rrov_warn_missed": "Phailaav mein kareeb {n} mauke chhoote lagte hain.", "rrov_warn_growth": "Report ka aakaar doguna se zyaada badh gaya hai — data tezi se badh raha hai, retention jaancho.", "rrov_warn_largest": "Ek hi report kul aakaar ki aadhi se zyaada hai.", "rrov_warn_retention_full": "Retention poora bhar gaya hai — puraani reports apne aap hatengi.", "rrov_warn_failures": "Haal mein {n} report naakaamiyaan hui — reports page dekho.", "rrov_warn_disk": "Disk mein jagah kam hai — report banna ruk sakta hai.", "rrov_warn_audit_fail": "Haal ki ghatnaaon mein {n} report naakaamiyaan darj hain.", "rrov_warn_partial": "Haal ki ghatnaayein sirf aakhiri 50 tak jaanchi gayi — darein usi khidki ki hain.", "rrov_warn_count": "{n} baat par dhyaan do:", "rrov_ok_all": "Sab theek dikh raha hai — koi chetaavni nahi.", "nav_whdov": "Suchna pahunch", "whdov_title": "Suchna pahunch (sirf admin)", "whdov_note": "Webhook suchna kitni door tak pahunchti hai: kitni tables ghere mein hain, kaun-si ghatnaayein dekhi ja rahi hain, kitne fields baahar jaate hain aur pahunch ka bojh kitna hai. Sirf ginti, dar aur samay dikhta hai — kisi webhook ka naam, pata ya secret nahi. Jo jaankari nahi mili, wahaan 'Pata nahi chala' likha hai.", "whdov_need_login": "Suchna pahunch dekhne ke liye pehle admin login chahiye.", "whdov_need_admin": "Tum login ho, par suchna pahunch sirf admin dekh sakta hai. Admin se kaho.", "whdov_unknown": "Pata nahi chala", "whdov_on": "Chaalu", "whdov_off": "Band", "whdov_service": "Webhook seva", "whdov_enabled_total": "Chaalu webhook (chaalu/kul)", "whdov_enabled_share": "Chaalu webhook ka hissa", "whdov_tables_total": "Kul tables", "whdov_tables_covered": "Ghere mein aayi tables", "whdov_coverage_share": "Table ghera (hissa)", "whdov_tables_uncovered": "Ghere se baahar tables", "whdov_all_tables_hooks": "Sabhi tables dekhne wale webhook", "whdov_scoped_hooks": "Chuni tables wale webhook", "whdov_avg_tables_scoped": "Chune webhook par ausat tables", "whdov_max_tables": "Ek webhook par sabse zyaada tables", "whdov_distinct_fields": "Alag-alag fields baahar jaate hain", "whdov_avg_fields": "Prati webhook ausat fields", "whdov_max_fields": "Ek webhook par sabse zyaada fields", "whdov_only_id_share": "Sirf id bhejne waalon ka hissa", "whdov_ev_created_share": "Naya row dekhne waalon ka hissa", "whdov_ev_updated_share": "Badla row dekhne waalon ka hissa", "whdov_ev_deleted_share": "Mita row dekhne waalon ka hissa", "whdov_avg_events": "Prati webhook ausat ghatnaayein", "whdov_single_event": "Sirf ek ghatna dekhne wale", "whdov_all_events_share": "Teenon ghatnaayein dekhne waalon ka hissa", "whdov_deliveries_total": "Kul pahunch koshishein darj", "whdov_dead_share": "Poori hui koshishon mein haar ka hissa", "whdov_pending_per_enabled": "Prati chaalu webhook baaki suchna", "whdov_delivered_per_enabled": "Prati chaalu webhook pahunchi suchna", "whdov_outbox_per_pending": "Prati baaki suchna jagah", "whdov_outbox_headroom": "Outbox mein bachi jagah", "whdov_thread_headroom": "Bache pahunch dhaage", "whdov_thread_trouble": "Atke/roke gaye dhaage kul", "whdov_streak_enabled": "Lagaataar haar wale chaalu webhook", "whdov_streak_avg_enabled": "Chaalu webhook par ausat haar-ladi", "whdov_newest_age": "Sabse naye webhook ki umr (din)", "whdov_avg_age": "webhook ki ausat umr (din)", "whdov_recent30_share": "Pichhle 30 din mein bane waalon ka hissa", "whdov_audit_checked": "Jaanchi gayi aakhri ghatnaayein", "whdov_audit_webhook": "Webhook ghatnaayein (ho gayin/nahi huin)", "whdov_audit_kinds": "Webhook ghatna ki alag tarahein", "whdov_audit_last_age": "Aakhri webhook ghatna ki umr (ghante)", "whdov_disk": "Disk", "whdov_disk_ok": "Jagah theek hai", "whdov_disk_low": "Jagah kam hai", "whdov_open_webhooks": "Webhook page kholo", "whdov_refresh": "Taaza haalat dekho", "whdov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "whdov_warn_count": "{n} baaton par dhyaan do —", "whdov_warn_none": "Abhi koi webhook nahi hai — Webhook page se pehla banao, tabhi suchna baahar jaayegi.", "whdov_warn_service_off": "Webhook seva band hai — suchna baahar nahi jaayegi.", "whdov_warn_none_enabled": "Koi webhook chaalu nahi hai — suchna kahin nahi pahunchegi.", "whdov_warn_uncovered": "{n} tables kisi chaalu webhook ke ghere mein nahi hain — unmein badlaav ki suchna nahi jaayegi.", "whdov_warn_no_delete": "Koi chaalu webhook mita row nahi dekhta — mitne ki suchna nahi jaayegi.", "whdov_warn_dead_share": "Poori hui koshishon mein haar ka hissa {n}% hai — pate aur receiver jaancho.", "whdov_warn_pending": "Prati chaalu webhook baaki suchna zyaada hai — pahunch dheemi pad rahi hai.", "whdov_warn_headroom": "Outbox mein jagah kam bachi hai — puraani pahunch saaf karo ya bojh ghataao.", "whdov_warn_streak": "{n} chaalu webhook lagaataar haar rahe hain — unke pate jaancho.", "whdov_warn_partial": "Sirf aakhri 50 ghatnaayein jaanchi gayin — puraani webhook ghatnaayein is ginti mein nahi hain.", "nav_srov": "Khoj ki pahunch", "srov_title": "Khoj ki pahunch (sirf admin)", "srov_note": "Khoj kis-kis tak pahunchti hai: kaun-si taalikaayein sabko/member ko/admin ko khojne deti hain, khoje ja sakne wale column kiske ghere mein hain, kitne log khoj sakte hain aur rows ka bojh kitna hai. Sirf ginti aur dar dikhti hai — kisi taalika/column ka naam, row ka data ya kisi ka email nahi. Jo jaankari nahi mili, wahaan 'pata nahi chala' likha hai.", "srov_need_login": "Iske liye pehle login chaahiye.", "srov_need_admin": "Khoj ki pahunch sirf admin dekh sakta hai.", "srov_unknown": "Pata nahi chala", "srov_total": "Kul taalikaayein", "srov_described": "Jaanchi gayi taalikaayein", "srov_unread": "Nahi jaanch paaye", "srov_with": "Khoj chal sakne wali taalikaayein", "srov_without": "Bina khoj wali taalikaayein", "srov_reach_share": "Khoj-pahunch ka hissa", "srov_public_tables": "Sabko khojne dene wali taalikaayein", "srov_member_tables": "Member ko khojne dene wali taalikaayein", "srov_admin_tables": "Sirf admin ko khojne dene wali taalikaayein", "srov_owner_tables": "Apni row hi khojne dene wali taalikaayein", "srov_public_share": "Sabko khuli khoj ka hissa", "srov_member_share": "Member tak pahunchi khoj ka hissa", "srov_owner_share": "Apni-row khoj ka hissa", "srov_searchable_cols": "Khoje ja sakne wale column", "srov_public_cols": "Sabke ghere ke khoj-column", "srov_member_cols": "Member ke ghere ke khoj-column", "srov_admin_cols": "Admin ke ghere ke khoj-column", "srov_owner_cols": "Apni-row ghere ke khoj-column", "srov_text_searchable": "Likhaavat ke khoj-column", "srov_text_share": "Khoj-column mein likhaavat ka hissa", "srov_indexed_searchable": "Soochi (index) wale khoj-column", "srov_indexed_share": "Khoj-column mein soochi ka hissa", "srov_hidden_searchable": "Chhipe khoj-column", "srov_avg_cols": "Prati khoj-taalika ausat khoj-column", "srov_max_cols": "Ek taalika mein sabse zyaada khoj-column", "srov_largest_share": "Sabse badi taalika ka khoj-hissa", "srov_single_col": "Sirf ek khoj-column wali taalikaayein", "srov_wide_tables": "Teen ya zyaada khoj-column wali taalikaayein", "srov_users_total": "Kul log", "srov_users_active": "Chaalu log", "srov_users_admins": "Chaalu admin", "srov_users_members": "Chaalu member", "srov_people_per_table": "Prati khoj-taalika chaalu log", "srov_all_rows": "Kul rows (jagah-ginti se)", "srov_all_bytes": "Kul ginti wali jagah (bytes)", "srov_rows_per": "Prati khoj-taalika rows (andaaza)", "srov_bytes_per_col": "Prati khoj-column jagah (bytes, andaaza)", "srov_report_tables": "Aakhri report mein taalikaayein", "srov_report_rows": "Aakhri report mein rows", "srov_report_diff": "Report se rows ka antar", "srov_report_age": "Aakhri report ki umr (ghante)", "srov_audit_checked": "Jaanchi gayi aakhri ghatnaayein", "srov_audit_table": "Taalika ghatnaayein (ho gayin/nahi huin)", "srov_audit_actors": "Taalika ghatnaaon mein alag log", "srov_disk": "Disk", "srov_disk_ok": "Jagah theek hai", "srov_disk_low": "Jagah kam hai", "srov_open_search": "Sab khojo page kholo", "srov_refresh": "Taaza haalat dekho", "srov_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "srov_warn_count": "{n} baaton par dhyaan do —", "srov_warn_none": "Abhi koi taalika nahi hai — khojne ko kuch nahi hai. Pehle taalika banao.", "srov_warn_no_reach": "Kisi taalika mein khoj nahi chal sakti — khoje ja sakne wala column jodo.", "srov_warn_without": "{n} taalikaaon mein khoj nahi chal sakti — wahaan khoj adhoori rahegi.", "srov_warn_public": "{n} taalikaayein sabko khojne deti hain — jaanch lo ki yahi chaahiye tha, chhipa data khula na ho.", "srov_warn_hidden": "{n} khoj-column chhipe hain — khoj se chhipa data jhalak sakta hai, jaanch lo.", "srov_warn_single": "Aadhi se zyaada khoj-taalikaaon mein sirf ek khoj-column hai — khoj patli rahegi.", "srov_warn_concentration": "Khoj ka aadhe se zyaada hissa ek hi taalika mein hai — baaki taalikaayein khoj mein peeche rahengi.", "srov_warn_no_member": "Member hain par koi taalika member ko khojne nahi deti — member ki khoj khaali rahegi.", "srov_warn_partial": "Sirf pehli 50 taalikaayein jaanchi gayin — baaki is ginti mein nahi hain.", "srov_warn_audit_partial": "Sirf aakhri 50 ghatnaayein jaanchi gayin — puraani taalika ghatnaayein is ginti mein nahi hain.", "srov_warn_audit_fail": "{n} taalika ghatnaayein nahi huin — haal ki gatividhi dekho.", "srov_warn_disk": "Disk mein jagah kam hai — khoj ki pratiyaan jagah leti hain, backup hataao ya disk badhaao.", "srov_warn_no_report": "Abhi koi report nahi bani — rows ka milaan nahi ho paayega.", "srov_warn_stale_report": "Aakhri report puraani hai — rows ka antar bharose ka nahi hai.",
    "nav_health": "Machine ki haalat", "health_title": "Machine ki haalat (sirf admin)", "health_note": "Ek nazar mein: server chal raha hai ya nahi, disk, backup, jobs aur report ki haalat. Sirf ginti dikhti hai — kisi row ka data nahi.", "health_need_login": "Machine ki haalat dekhne ke liye pehle admin login chahiye.", "health_need_admin": "Tum login ho, par machine ki haalat sirf admin dekh sakta hai. Admin se kaho.", "health_ok_all": "Sab theek lag raha hai — koi chetaavni nahi.", "health_warn_count": "{n} baaton par dhyaan do — neeche dekho.", "health_server": "Server", "health_version": "Version", "health_uptime": "Kab se chal raha hai", "health_uptime_h": "{h} ghante {m} minute", "health_uptime_m": "{m} minute", "health_bind": "Kahan se khulta hai", "health_bind_loopback": "Sirf isi machine se", "health_bind_public": "Baahar ke network se bhi", "health_disk": "Disk", "health_disk_ok": "Theek hai", "health_disk_low": "Jagah kam hai", "health_jobs": "Jobs (kataar/chal rahe/ho gaye/haar gaye)", "health_audit": "Audit ghatnaayein kul", "health_webhooks": "Webhook (chaalu pate)", "health_backup_age": "Aakhri backup (ghante pehle)", "health_report_sched": "Apne-aap report", "health_totals": "Tables / rows / users / files", "health_warn_disk": "Disk mein jagah kam hai — purane backup hatao ya jagah badhao.", "health_warn_dead": "{n} jobs haar gaye hain — Jobs page dekho.", "health_warn_zombie": "{n} job dhaage atke lag rahe hain — server restart par vichaar karo.", "health_warn_public": "Server baahar ke network se bhi khulta hai — mazboot password aur HTTPS zaroor rakho.", "health_warn_setup": "Pehla admin abhi bana nahi hai — Shuruaat page se banao.", "health_unknown": "Pata nahi chala", "health_refresh": "Taaza haalat dekho",
    "reports_title": "Report — roz/hafte ki ginti (sirf admin)",
    "reports_note": "Tay samay par server ginti wali report banayega: tables ke kul/naye/badle rows, users, files aur backup ki halat. Isme kisi row ka data, email ya file ka naam nahi hota. Report isi machine par rehti hai — apne-aap bahar email nahi jati.",
    "report_enabled": "Apne-aap report chalu karo",
    "report_time": "Samay (jaise subah 08:00)",
    "report_retention": "Kitni report rakho (1-100)",
    "report_retention_note": "Isse zyada purani report apne-aap mit jayengi.",
    "report_deliver": "Local outbox me bhi copy rakho (.eml, machine se bahar nahi jayegi)",
    "report_save": "Report schedule save karo", "report_saved": "Report schedule save ho gaya.",
    "report_run_now": "Abhi ek report banao",
    "report_run_queued": "Report ka kaam line me lag gaya. Thodi der baad phir dekho.",
    "report_next": "Agli report", "report_latest": "Aakhri report",
    "report_none": "Abhi koi report nahi bani hai.",
    "report_history": "Purani report",
    "report_pruned": "{n} purani report mitayi gayin.",
    "report_invalid": "Report schedule ki jaankari sahi nahi hai. Samay aur sankhya jaancho.",
    "nav_webhooks": "Webhook",
    "webhooks_title": "Webhook — data badle to bahar suchna (sirf admin)",
    "webhooks_note": "Table me row bane/badle/mite to GharBase tumhare bataye pate par chhota sandesh bhejega. Sirf https wala poora public pata chalega (port 443) — private/local pate (ghar ka network, localhost) server rok dega. Sirf chune hue fields aur row ki id bahar jayegi; hidden column kabhi nahi jayega.",
    "webhook_secret_title": "Signing secret — sirf ek baar dikhega",
    "webhook_secret_warning": "Abhi copy karke receiver ke paas surakshit rakho. Ye secret dobara kabhi nahi dikhega — kho gaya to naya banana padega (rotate), aur purana turant band ho jayega.",
    "webhook_secret_label": "Secret (copy karo)",
    "webhook_secret_copy": "Copy karo",
    "webhook_secret_hide": "Copy kar liya, chhipao",
    "webhook_secret_copied": "Secret copy ho gaya.",
    "webhook_secret_copy_manual": "Copy nahi hua — secret chuno aur khud copy karo.",
    "webhook_create_title": "Naya webhook banao",
    "webhook_edit_title": "Webhook badlo",
    "webhook_name": "Naam (jaise dukaan-suchna)",
    "webhook_address": "Pata (https wala public pata)",
    "webhook_address_placeholder": "hooks.example.com/gharbase",
    "webhook_address_note": "Poora pata https se shuru karke likho. Private/local pata (jaise 192.168 wala ya localhost) nahi chalega — delivery rok di jayegi.",
    "webhook_address_keep_note": "Pate ka gupt hissa (? ke baad wala) chhipa hai. Pata khali chhodoge to purana pata vaisa hi rahega; naya pata likhoge to wahi lagega.",
    "webhook_events": "Kab suchna jaye",
    "webhook_event_created": "Nayi row bane (row.created)",
    "webhook_event_updated": "Row badle (row.updated)",
    "webhook_event_deleted": "Row mite (row.deleted)",
    "webhook_tables": "Kin tables par (comma se alag karo; khali = sabhi tables)",
    "webhook_fields": "Kaun-se fields bahar jayen (comma se alag karo; khali = sirf id)",
    "webhook_fields_note": "Jitne kam fields, utna surakshit. Hidden column chun bhi lo to kabhi bahar nahi jayega.",
    "webhook_enabled": "Chaalu rakho",
    "webhook_create_btn": "Webhook banao",
    "webhook_save_btn": "Badlav save karo",
    "webhook_cancel_edit": "Badlav radd karo",
    "webhooks_list_title": "Tumhare webhook",
    "webhooks_empty": "Abhi koi webhook nahi hai. Upar pehla banao — jab tak koi webhook nahi, bahar koi call nahi jati.",
    "webhooks_counts": "Kul {n} webhook · line me {pending} delivery · haar gayi {dead}",
    "webhook_on": "Chaalu hai",
    "webhook_off": "Band hai",
    "webhook_all_tables": "Sabhi tables",
    "webhook_only_id": "Sirf id",
    "webhook_dead_streak": "Lagatar {n} delivery haar gayin — pata jaancho, varna webhook apne-aap band ho jayega.",
    "webhook_edit": "Badlo",
    "webhook_disable": "Band karo",
    "webhook_enable": "Chaalu karo",
    "webhook_test": "Test bhejo",
    "webhook_rotate": "Naya secret (rotate)",
    "webhook_delete": "Mitao",
    "webhook_deliveries": "Haal ki delivery",
    "webhook_deliveries_none": "Abhi koi delivery nahi hui hai.",
    "webhook_confirm_rotate": "Purana secret turant band ho jayega aur naya sirf ek baar dikhega. Receiver ko naya secret dena padega. Pakka?",
    "webhook_confirm_delete": "Ye webhook hamesha ke liye mit jayega aur line me lagi delivery bhi ruk jayegi. Pakka?",
    "webhook_confirm_disable": "Ye webhook band ho jayega — suchna jana ruk jayegi. Phir chaalu kar sakte ho. Pakka?",
    "webhook_created": "Webhook ban gaya. Secret abhi copy kar lo — dobara nahi dikhega.",
    "webhook_saved": "Webhook save ho gaya.",
    "webhook_deleted": "Webhook mita diya gaya.",
    "webhook_disabled_done": "Webhook band kar diya gaya.",
    "webhook_enabled_done": "Webhook chaalu kar diya gaya.",
    "webhook_need_event": "Kam se kam ek ghatna chuno — kab suchna jaye.",
    "webhook_test_delivered": "Test pahunch gaya (HTTP {code}).",
    "webhook_test_retry": "Test abhi nahi pahuncha — server apne-aap dobara koshish karega. Haal ki delivery me dekho.",
    "webhook_test_dead": "Test haar gaya — pata ya receiver jaancho.",
    "webhook_test_other": "Test ki halat: {status}",
    "webhook_delivery_line": "{event} · {status} · koshish {attempts}",
    "webhook_status_delivered": "Pahunch gayi",
    "webhook_status_pending": "Line me",
    "webhook_status_sending": "Ja rahi hai",
    "webhook_status_dead": "Haar gayi",
    "report_view": "Dekho", "report_viewing": "Ye report dikh rahi hai",
    "report_refresh": "Taaza halat dekho",
    "report_download": "Report .txt me download karo",
    "report_ready": "Nayi report ban gayi hai.",
    "report_waiting": "Report ban rahi hai…",
    "report_text_label": "Poori report (Hindi text)",
    "report_privacy_view": "Neeche sirf ginti hai — kisi row ka data, email, file ka naam ya chhipe column ka naam isme nahi hai.",
    "report_period_daily": "Pichhle 24 ghante", "report_period_weekly": "Pichhle 7 din",
    "report_made_at": "Bani", "report_tables": "Tables",
    "report_rows_total": "Kul rows", "report_rows_new": "Naye rows",
    "report_rows_updated": "Badle rows", "report_users": "Users (chalu/kul)",
    "report_users_new": "Naye users", "report_files": "Files",
    "report_files_new": "Nayi files", "report_jobs": "Jobs (line/chal rahe/poore/haar gaye)",
    "report_backup_age": "Aakhri scheduled backup (ghante pehle)",
    "report_backup_none": "Abhi koi scheduled backup nahi bana",
    "report_backup_failures": "Haal ki backup galtiyan",
    "report_table_line": "Kul {total} · naye {new} · badle {updated}",
    "report_skipped": "{n} table report me nahi aayi — naam/dhancha jaanch me nahi utra.",
    "report_no_tables": "Abhi koi table nahi hai.",
    "report_health": "Haalat: {status} · agli report: {next} · aakhri report: {last} · rakhi report: {n}",
    "report_health_ok": "Sab theek lag raha hai — koi chetaavni nahi.",
    "report_warn_off": "Apne-aap report band hai — nayi report apne-aap nahi banegi.",
    "report_warn_no_report": "Abhi tak ek bhi report nahi bani hai.",
    "report_warn_backup_none": "Abhi koi scheduled backup nahi bana — backup schedule jaancho.",
    "report_warn_backup_stale": "Aakhri scheduled backup {n} ghante pehle ka hai — backup schedule jaancho.",
    "report_warn_failures": "Haal me {n} backup galtiyan huin.",
    "report_warn_dead_jobs": "{n} jobs haar gaye hain — Jobs page dekho.",
    "report_preview_off": "Aise rahega: apne-aap report band rahegi; sirf haath se banayi report aayegi.",
    "report_preview_daily": "Aise rahega: roz {time} baje report banegi, aakhri {n} report rakhi jayengi.",
    "report_preview_weekly": "Aise rahega: har {weekday} {time} baje report banegi, aakhri {n} report rakhi jayengi.",
    "report_copy": "Report copy karo", "report_copied": "Report copy ho gayi — jahan chaho chipka do.",
    "report_copy_manual": "Copy nahi hua — neeche poori report kholkar khud chunkar copy karo.",
    "report_filter_label": "Taareekh se khojo", "report_filter_cadence": "Kitni baar wali",
    "report_filter_all": "Sabhi", "report_showing": "{shown} / {total} report dikh rahi hain",
    "report_no_match": "Is khoj se koi report nahi mili.",
    "report_empty_step1": "Upar \"Apne-aap report chalu karo\" chuno, samay tay karo.",
    "report_empty_step2": "\"Report schedule save karo\" dabao.",
    "report_empty_step3": "Ya abhi dekhne ke liye \"Abhi ek report banao\" dabao.",
    "report_tables_sorted": "Tables sabse zyada naye/badle rows wali pehle hain.",
    "report_just_now": "Abhi-abhi", "report_ago_min": "{n} minute pehle",
    "report_ago_hour": "{n} ghante pehle", "report_ago_day": "{n} din pehle",
    "logged_in": "Login ho gaya.", "logged_out": "Logout ho gaya.",
    "need_login": "Pehle login karo.", "generic_error": "Kuch gadbar hui. Phir koshish karo.",
    "network_error": "Server se sampark nahi hua. Server chal raha hai?",
    "fill_required": "Zaroori khane bharo.", "pick_file": "Pehle file chuno.",
    "search_column": "Kis column me khojen", "search_rows": "Rows khojo",
    "search_btn": "Khojo", "search_clear": "Khoj hatao",
    "search_mode": "Khoj ka tareeka", "search_mode_all": "Sabhi shabd milen",
    "search_mode_phrase": "Poora vaakyaansh mile",
    "search_mode_hi": "Hindi samajhkar khojen (paryay/Hinglish)",
    "search_placeholder": "Jaise: kitab mohalla",
    "search_hint": "Sabhi shabd: har shabd milna chahiye, kram koi bhi ho. Poora vaakyaansh: shabd usi kram me saath milen. Chhote shabd (3 akshar se kam, jaise ghar) bhi chalte hain; badi table par thoda dheema ho sakta hai. Hindi samajhkar: kitab=pustak, nukta ka farq maaf.",
    "rows_no_results": "Is khoj se koi row nahi mili. Khoj hata kar phir dekho.",
    "unique_warning": "Chetavni: unique column sab owners me unique hai — conflict se pata chal sakta hai ki woh value kisi aur ki row me hai. Owner-only table me phone/email unique mat rakho.",
    "prev_page": "← Pichhla page", "next_page": "Agla page →",
    "page_size": "Ek page par rows",
    "page_info": "Kul {total} rows me se {from}–{to} dikh rahi hain (page {page}/{pages})",
    "invalid_name": "Naam chhote aksharon se shuru ho aur usme sirf chhote akshar, ank ya _ hon (jaise grahak).",
    "duplicate_column": "Ek hi column ka naam do baar nahi ho sakta.",
    "err_unauthenticated": "Pehle login karo.",
    "err_invalid_credentials": "Email ya password galat hai.",
    "err_step_up_failed": "Pushti wala password galat hai. Tum login ho -- sahi password se phir koshish karo.",
    "err_forbidden": "Is kaam ki ijazat nahi hai.",
    "err_rate_limited": "Bahut zyada koshishen ho gayin. Thodi der baad phir koshish karo.",
    "err_internal": "Server me gadbar hui. Phir koshish karo.",
    "nav_keys": "API Keys",
    "nav_jobs": "Kaam (Jobs)",
    "keys_title": "API Keys — app ke liye chabiyan",
    "keys_note": "Key password jaisi hai: jise mili, woh tumhari tables tak pahunch sakta hai. Key sirf ek baar dikhti hai — bante hi copy karke surakshit jagah rakho.",
    "key_reveal_title": "Tumhari nayi key — sirf ek baar dikhegi",
    "key_reveal_warning": "Abhi copy kar lo. Ye key dobara kabhi nahi dikhayi jayegi — kho gayi to nayi banani padegi. Kisi ke saath share mat karo.",
    "key_raw_label": "Key (copy karo)",
    "key_copy": "Copy karo",
    "key_hide": "Copy kar liya, chhipao",
    "key_copied": "Key copy ho gayi.",
    "key_copy_manual": "Copy nahi hua — key chun kar khud copy karo.",
    "key_create_title": "Nayi key banao",
    "key_name": "Key ka naam (jaise dukaan-app)",
    "key_scopes": "Ijazat (scopes) chuno",
    "key_scope_action": "Kya kar sakti hai",
    "scope_read": "Sirf padhna (read)",
    "scope_write": "Padhna + likhna (write)",
    "scope_admin": "Pura control (admin)",
    "key_scope_table": "Kis table par",
    "scope_all_tables": "Saari tables",
    "key_scope_add": "+ Ye ijazat jodo",
    "key_scopes_empty": "Abhi koi ijazat nahi chuni. Kam se kam ek chuno — jitni kam, utna surakshit.",
    "key_admin_scope_note": "Admin ijazat wali key sirf admin bana sakta hai.",
    "key_ttl": "Key kab tak chalegi",
    "key_ttl_30": "30 din",
    "key_ttl_90": "90 din",
    "key_ttl_365": "365 din",
    "key_ttl_never": "Kabhi khatm nahi (khatarnak)",
    "key_ttl_never_warning": "Chetavni: kabhi khatm na hone wali key chori ho jaye to hamesha kaam karegi. Samay wali key surakshit hai.",
    "key_rate": "Ek minute me zyada se zyada requests",
    "key_create_btn": "Key banao",
    "keys_list_title": "Tumhari keys",
    "keys_empty": "Abhi koi key nahi hai. Upar pehli key banao.",
    "key_created": "Bani",
    "key_expires": "Khatm hogi",
    "key_never_expires": "Kabhi khatm nahi hogi",
    "key_expired": "Khatm ho chuki hai",
    "key_revoked": "Band kar di gayi",
    "key_active": "Chalu hai",
    "key_last_used": "Aakhri istemal",
    "key_never_used": "Kabhi istemal nahi hui",
    "key_owner": "Malik",
    "key_rotate": "Nayi key banao (rotate)",
    "key_revoke": "Band karo (revoke)",
    "confirm_rotate_key": "Purani key turant band ho jayegi aur nayi key sirf ek baar dikhegi. Pakka?",
    "confirm_revoke_key": "Ye key turant band ho jayegi. Jo app ise istemal kar raha hai, woh ruk jayega. Pakka?",
    "key_revoked_done": "Key band kar di gayi.",
    "key_need_scope": "Kam se kam ek ijazat chuno.",
    "jobs_title": "Kaam (Jobs) — peeche chalne wale kaam",
    "jobs_note": "Ye server ke apne kaam hain (purane session saaf karna, backup, rate-limit safai). Ye page sirf admin ke liye hai.",
    "job_queued": "Line me",
    "job_running": "Chal rahe",
    "job_done": "Poore hue",
    "job_dead": "Haar gaye (dead)",
    "job_zombie": "Atke hue (zombie)",
    "jobs_zombie_warning": "Chetavni: {n} kaam samay se zyada atke hue hain. Unka thread abhi bhi chal raha hai aur roka nahi ja sakta — server restart karne se hi saaf hoga.",
    "jobs_registered": "Server me darj kaam",
    "jobs_refresh": "Phir se dekho",
    "jobs_list_title": "Haal ke kaam",
    "job_name": "Kaam",
    "job_status": "Halat",
    "job_attempts": "Koshishen",
    "job_created": "Bana",
    "job_finished": "Khatm",
    "job_error": "Aakhri galti",
    "jobs_empty": "Abhi koi kaam nahi chala hai.",
    "schedules_title": "Samay par chalne wale kaam (Schedules)",
    "schedules_empty": "Koi schedule nahi hai.",
    "schedule_every": "Har {n} second",
    "schedule_daily": "Roz {time} baje",
    "schedule_next": "Agla",
    "schedule_last": "Aakhri baar chala",
    "schedule_on": "Chalu",
    "schedule_off": "Band",
    "status_queued": "Line me",
    "status_running": "Chal raha hai",
    "status_done": "Pura hua",
    "status_dead": "Haar gaya",
    "pagination_label": "Page badlo", "yes": "Haan", "no": "Nahi",
    "empty_option": "Khali chhodo", "required_word": "Zaroori",
    "nav_account": "Suraksha (Account)",
    "account_title": "Suraksha — password, session aur MFA",
    "account_note": "Password badalna ya sab jagah se logout karna chori hue session ko turant bekaar kar deta hai.",
    "change_password_title": "Password badlo",
    "change_password_warning": "Chetavni: password badalte hi sab purane session aur tumhari saari API keys band ho jayengi. Yahan ka session nayi cookie ke saath chalta rahega. Jo app tumhari API key istemal kar rahe hain, woh ruk jayenge — zaroori keys dobara banani hongi.",
    "current_password": "Abhi ka password",
    "new_password": "Naya password",
    "new_password_again": "Naya password phir se likho",
    "change_password_btn": "Password badlo — purane session aur keys band honge",
    "confirm_change_password": "Pakka? Sab purane session aur saari API keys band ho jayengi. Zaroori keys dobara banani hongi.",
    "password_mismatch": "Naya password dono baar alag likha hai. Phir se likho.",
    "password_same": "Naya password purane se alag rakho.",
    "password_changed_done": "Password badal gaya. Sab purane session band ho gaye aur {n} API keys band huin. Zaroori keys dobara banao.",
    "password_changed_login": "Password badal gaya. Phir se login karo.",
    "logout_all_title": "Sab jagah se logout karo",
    "logout_all_note": "Har device ka session turant khatm ho jayega — is device ka bhi. Phir se login karna hoga. API keys isse band nahi hotin.",
    "logout_all_btn": "Sab jagah se logout karo",
    "confirm_logout_all": "Pakka? Har device se logout ho jayega, is device se bhi. Phir se login karna hoga.",
    "logged_out_all": "Sab jagah se logout ho gaya ({n} session band hue). Phir se login karo.",
    "users_title": "Users (sirf admin)",
    "users_note": "User band karte hi uske session aur API keys turant band ho jate hain aur login bhi band ho jata hai. Dobara chalu karne par purane session/keys wapas nahi aate — user naya login karega.",
    "users_empty": "Koi user nahi mila.",
    "user_role_admin": "admin (malik)",
    "user_role_member": "member",
    "user_active": "Chalu hai",
    "user_inactive": "Band hai",
    "user_you": "Ye tum ho",
    "user_created": "Bana",
    "user_deactivate": "Band karo",
    "user_activate": "Chalu karo",
    "confirm_deactivate_user": "Pakka? {email} ke session aur API keys turant band ho jayenge aur login bhi band ho jayega.",
    "confirm_activate_user": "Pakka? {email} phir login kar sakega, par purane session aur API keys wapas nahi aayenge.",
    "user_deactivated_done": "{email} band ho gaya. {n} API keys bhi band huin.",
    "user_activated_done": "{email} chalu ho gaya. Purane session/keys wapas nahi aaye — naya login karna hoga.",
    "csv_import_title": "CSV se import karo",
    "csv_import_note": "Excel/Sheets se CSV UTF-8 save karke chuno. Pehle jaanch (dry-run) hogi — kuch likha nahi jayega. Header ko column se jodo, galat rows ki list dekho, phir import karo. Seema: 5 MiB, 10,000 rows. Formula wala khana (= se shuru) suraksha ke liye upload par hi ruk jayega.",
    "csv_file": "CSV file chuno (.csv)",
    "csv_preview_btn": "Pehle jaanch karo (dry-run)",
    "csv_mapping_title": "Header kis column me jaye?",
    "csv_ignore": "Ignore karo",
    "csv_repreview_btn": "Mapping badalkar phir jaancho",
    "csv_warnings_title": "Dhyaan do",
    "csv_errors_title": "Galat rows — ye import nahi hongi",
    "csv_sample_title": "Jhalak — pehli sahi rows",
    "csv_mode": "Galti ho to kya ho?",
    "csv_mode_all": "Sab ya kuch nahi — ek bhi galti ho to kuch import na ho",
    "csv_mode_skip": "Galat rows chhodkar baaki import karo",
    "csv_import_btn": "Import karo",
    "csv_summary": "Kul {total} rows: {valid} sahi, {errors} galtiyaan. Ye sirf jaanch hai — abhi kuch likha nahi gaya.",
    "csv_done": "{n} rows import ho gayin.",
    "csv_none_imported": "Kuch bhi import nahi hua. Upar galtiyaan theek karke phir koshish karo.",
    "csv_row_word": "Row",
    "csv_need_preview": "Pehle CSV file chunkar jaanch karo.",
    "csv_confirm": "Pakka? Sahi rows is table me tumhare naam se jud jayengi.",
    "mfa_status_on": "MFA chalu hai.",
    "mfa_status_off": "MFA abhi band hai.",
    "mfa_status_pending": "MFA shuru hua hai, par confirm nahi hua. Neeche authenticator ka code dalkar pura karo, ya password se naya secret banao.",
    "mfa_recovery_left": "Bache hue recovery codes: {n}",
    "mfa_enrol_title": "MFA chalu karo",
    "mfa_enrol_note": "Pehle apna password do. Phir ek secret sirf ek baar dikhega — use authenticator app me haath se dalna hoga, QR code nahi banta. Secret kisi ko mat bhejo.",
    "mfa_password": "Tumhara password",
    "mfa_enrol_btn": "Secret banao",
    "mfa_secret_title": "Tumhara secret — sirf ek baar dikhega",
    "mfa_secret_warning": "Abhi authenticator app me dal lo. Ye secret dobara nahi dikhega. Kho gaya to naya secret banana padega.",
    "mfa_secret_label": "Secret (copy karo)",
    "mfa_uri_label": "otpauth link (app mange to)",
    "mfa_copy": "Copy karo",
    "mfa_copied": "Copy ho gaya.",
    "mfa_copy_manual": "Copy nahi hua — khud chankar copy karo.",
    "mfa_hide_secret": "Dal liya, secret chhipao",
    "mfa_confirm_title": "Code dalkar confirm karo",
    "mfa_confirm_note": "Authenticator app me dikh raha 6-ank wala code dalo. Confirm hote hi baaki sabhi session aur aapki sabhi API keys band ho jayengi — nayi key baad me dobara banani hogi.",
    "mfa_code": "Authenticator ka code",
    "mfa_confirm_btn": "Confirm karo — MFA chalu karo",
    "mfa_enabled_done": "MFA chalu ho gaya. Recovery codes neeche hain — abhi likh lo.",
    "mfa_recovery_title": "Recovery codes — sirf ek baar dikhenge",
    "mfa_recovery_warning": "Inhe kagaz par likhkar surakshit jagah rakho. Phone kho jaye to yahi login ka raasta hai. Har code sirf ek baar chalta hai, aur ye dobara nahi dikhenge.",
    "mfa_recovery_label": "Recovery codes (copy karo)",
    "mfa_hide_recovery": "Likh liya, codes chhipao",
    "mfa_disable_title": "MFA band karo",
    "mfa_disable_note": "Band karne ke liye password aur sahi code dono chahiye. Band hote hi login sirf password se hoga, baaki session aur saari API keys band ho jayengi.",
    "mfa_disable_btn": "MFA band karo",
    "mfa_disable_confirm": "MFA band ho jayega aur login sirf password se hoga. Pakka?",
    "mfa_disabled_done": "MFA band ho gaya.",
    "mfa_regen_title": "Naye recovery codes banao",
    "mfa_regen_note": "Password aur sahi code chahiye. Naye codes bante hi purane saare recovery codes, baaki session aur aapki sabhi API keys band ho jayengi.",
    "mfa_regen_btn": "Naye recovery codes banao",
    "mfa_regen_confirm": "Purane saare recovery codes aur aapki sabhi API keys band ho jayengi. Pakka?",
    "mfa_regen_done": "Naye recovery codes ban gaye — neeche hain, abhi likh lo.",
    "mfa_login_title": "Dusri jaanch — code dalo",
    "mfa_login_note": "Password sahi hai. Ab authenticator app ka 6-ank wala code dalo, ya ek recovery code istemal karo.",
    "mfa_login_expires": "Ye mauka kareeb {n} minute me khatm hoga.",
    "mfa_login_code": "Code (authenticator ya recovery)",
    "mfa_login_btn": "Code se login karo",
    "mfa_login_cancel": "Radd karo, phir se login karo",
    "mfa_admin_title": "Admin: kisi ka MFA reset karo",
    "mfa_admin_note": "Sirf tab, jab kisi ka phone aur recovery codes dono kho gaye hon. Reset se uska MFA aur saare session band honge; password nahi badlega, isliye reset akela kisi ko login nahi deta.",
    "mfa_admin_reset": "MFA reset karo",
    "mfa_admin_confirm": "{email} ka MFA reset hoga aur uske saare session band honge. Password nahi badlega. Pakka?",
    "mfa_admin_done": "MFA reset ho gaya. Woh password se login karke naya MFA laga sakta hai.",
    "mfa_admin_self_done": "Tumhara MFA reset ho gaya aur session band ho gaya. Phir se login karo.",
    "mfa_admin_password_prompt": "Pushti ke liye apna admin password likho:",
    "mfa_admin_code_prompt": "Apna MFA reset karne ke liye authenticator ya recovery code bhi likho:",
    "mfa_user_you": "Ye tum ho",
    "mfa_users_empty": "Koi user nahi mila.",
    "mfa_role_admin": "admin",
    "mfa_role_member": "member",
    "csv_export_title": "CSV download karo",
    "csv_export_note": "Is table ki ve rows jo tum dekh sakte ho, Excel/Sheets ke liye CSV file me milengi. Formula wala khana (= se shuru) text bankar jayega — spreadsheet use chalayega nahi. Seema: 10,000 rows; zyada hon to file adhoori hogi aur neeche saaf likha aayega.",
    "csv_export_btn": "CSV download karo",
    "csv_export_done": "{n} rows download huin (kul {total}).",
    "csv_export_truncated": "Dhyaan do: file adhoori hai — {n} rows aayin, kul {total} hain. Seema 10,000 rows ki hai.",
    "footer": "GharBase open source hai (MIT). Tumhara data tumhare laptop par rehta hai — koi lock-in nahi, koi telemetry nahi."
  },
  "en": {
    "skip": "Skip to main content",
    "nav_start": "Get started",
    "nav_data": "Import / Export", "data_title": "Bring data in / take it out — three easy steps", "data_note": "Import a CSV from Excel/Sheets, export a CSV, or download a full backup — one step at a time here. Import always starts with a dry-run check; nothing is written.", "data_step1": "1. Pick the job", "data_step2": "2. Pick a table or backup", "data_step3": "3. Check, then do it", "data_need_login": "This needs a login first.", "data_task_legend": "What do you want to do?", "data_task_import": "Bring a CSV in (Import)", "data_task_import_desc": "Put an Excel/Sheets CSV into a table — check first, then import", "data_task_export": "Take a CSV out (Export)", "data_task_export_desc": "Download a table's rows for Excel/Sheets", "data_task_backup": "Download a full backup", "data_task_backup_desc": "All data in one file — admin only, password asked again", "data_table_label": "Which table?", "data_no_tables": "There is no table yet. Create one from Get started first.", "data_backup_title": "Full backup", "data_backup_admin_only": "Only an admin can create/download a backup. Ask your admin.", "data_backup_label": "Which backup do you want to download?", "data_backup_download": "Download the chosen backup", "data_backup_page": "Backup page (schedule, encrypted, restore)", "data_pick_table": "Pick a table first.", "data_pick_backup": "Pick a backup first, or make a new one.", "start_title": "Get started — three easy steps", "start_note": "First time here: pick a small table set for your work, add your first row, then make a backup. Everything stays on this machine.", "start_step1": "1. Pick your work — tables are created for you", "start_step2": "2. Add your first row", "start_step3": "3. Make a backup", "start_step_done": "done", "start_need_login": "Creating tables needs an admin login first.", "start_go_login": "Log in", "start_go_setup": "Create the first admin", "start_need_admin": "You are logged in, but only an admin can create tables. Ask your admin, or look at your tables.", "start_pack_legend": "What is your work?", "start_pack_note": "The chosen tables are created empty (no fake data) and are visible only to the admin at first. You can change names/columns later, and the full template pack can also be applied through the pilot.", "start_create_btn": "Create these tables", "start_own_table": "Make your own table", "start_row_title": "Add your first row", "start_row_note": "Once a table exists, open it and add your first real row — like your first item or first customer.", "start_open_tables": "Open tables", "start_open_first": "Open the first table", "start_backup_title": "Remember your backup", "start_backup_note": "After adding data, always make a backup and keep it somewhere private, like a pen drive. A plain backup is not encrypted.", "start_backup_btn": "Make a backup now", "start_backup_page": "Backup page (schedules too)", "start_backup_none": "No backup exists yet — make the first one now.", "start_backup_some": "A backup exists ({n}). When you add new data, make a new backup too.", "start_backup_unknown": "Could not check backup status — check on the backup page.", "start_done_btn": "Done / I will do it later", "start_pack_kirana": "Kirana shop", "start_pack_kirana_desc": "Items, customers and the udhaar (credit) ledger", "start_pack_chai": "Tea stall", "start_pack_chai_desc": "Tea items and daily sales", "start_pack_tailor": "Tailor", "start_pack_tailor_desc": "Customers and stitching orders", "start_pack_salon": "Salon", "start_pack_salon_desc": "Services and appointments", "start_pack_coaching": "Coaching", "start_pack_coaching_desc": "Students and fees", "start_pack_repair": "Repair shop", "start_pack_repair_desc": "Customers and repair jobs", "start_tables_word": "tables", "start_created": "created", "start_exists": "already exists, skipped", "start_exists_warn": "already exists, skipped — warning: this is not the pack table", "start_exists_schema": "its columns differ from the pack", "start_exists_perms": "it is not admin-only — other people can read/write it", "start_exists_unknown": "already exists, skipped — could not check its columns/permissions; check them yourself before adding data", "start_result_warn": "Some tables already existed and differ from the pack — see the warnings above. Check their columns and permissions before adding data to them.", "start_failed": "could not create", "start_result_ok": "Ready! Now add your first row.", "start_result_partial": "Some tables were created, some were not — see the list above and try again.", "start_choose_first": "Pick your work first.", "start_all_done": "All three steps are done. Run your work from the tables page.", "tagline": "One laptop, a whole cloud", "nav_search": "Search all", "gsearch_title": "Search everywhere — all tables at once", "gsearch_note": "Type one word and we search every table you can see. Hindi-aware: kitab also finds किताब/पुस्तक. Tables you cannot see are never searched.", "gsearch_need_login": "This needs a login first.", "gsearch_label": "What are you looking for?", "gsearch_placeholder": "e.g. Ram, kitab, udhaar", "gsearch_searching": "Searching…", "gsearch_none": "Nothing found — try another word.", "gsearch_summary": "{rows} rows found in {tables} tables", "gsearch_more": "There are more — open the table for the full search", "gsearch_open": "Open table", "gsearch_no_tables": "There is no table yet — create one from Get started first.", "gsearch_capped": "Only the first {n} tables were searched",
    "logout": "Log out", "nav_board": "Honest Board", "nav_tables": "Tables",
    "nav_files": "Files", "nav_backup": "Backup", "nav_login": "Log in",
    "status_title": "Server status", "status_checking": "Checking…",
    "status_ok": "Server is running. All good.", "status_bad": "No response from the server.",
    "board_title": "Honest Board",
    "board_note": "Zero means zero — no fake numbers.",
    "tasks": "Tasks passed", "users": "Users", "revenue": "Revenue", "cost": "Cost",
    "board_source": "Source of figures", "board_generated": "Generated from ledger.jsonl + open-books.jsonl — never hand-typed.", "board_unavailable": "Board figures could not be generated — a source file is missing or corrupt. No numbers are shown rather than invented ones.", "board_categories": "Tasks passed by category", "board_uncategorised": "Uncategorised (pre-tooling seed entries)", "board_updated": "Latest entry", "board_fetched_at": "Figures fetched at", "board_net": "Net (revenue - cost)", "board_progress": "Overall progress", "board_running": "Running now", "board_rework": "Rework", "board_rejected": "Rejected", "board_blocked": "Blocked", "board_ever_rejected": "Ever rejected", "board_ever_blocked": "Ever blocked", "board_ever_note": "Rejected/blocked above are the current state; the ever counts cover the whole history — a later fix never hides an earlier failure.", "board_failures_note": "Failed and blocked work stays visible here too — never hidden. Corrections are new entries; old entries are never silently edited.", "board_ledger_link": "See the full ledger (proof of every task)", "board_md_link": "Board document", "board_books_link": "Open books", "ledger_title": "Ledger — readable view", "ledger_note": "This is the same generated document that is also served raw — only made easier to read. No numbers are hand-typed here.", "ledger_doc_ledger": "Full ledger", "ledger_doc_board": "Board document", "ledger_doc_books": "Open books", "ledger_raw": "See raw markdown", "ledger_loading": "Fetching the document…", "ledger_failed": "The document did not load — the raw markdown link will still work. No numbers are being shown.", "ledger_back": "Back to the board", "ledger_truncated": "The document is very large, so only the first part is shown here — see the full raw markdown.", "ledger_page_first": "First page", "ledger_page_prev": "Previous page", "ledger_page_next": "Next page", "ledger_page_last": "Last page", "ledger_page_info": "Page {page} / {pages}", "ledger_pager_label": "Ledger pages", "ledger_search_label": "Search this document", "ledger_search_placeholder": "e.g. audit, templates, BLOCKED…", "ledger_search_clear": "Clear search", "ledger_search_results": "{count} matches — showing only those", "ledger_search_none": "No matches — try another word, or clear the search",
    "login_title": "Log in", "email": "Email", "password": "Password",
    "login_btn": "Log in", "go_setup": "First time? Create the first admin",
    "setup_title": "Create the first admin",
    "setup_note": "The setup token is shown once in the server console. Paste it here. Once an admin exists, setup closes forever.",
    "setup_token": "Setup token", "setup_btn": "Create admin",
    "go_login": "Already have an admin? Log in",
    "tables_title": "Tables",
    "tables_note": "Store your data; a REST API is generated for you. New tables start admin-only.",
    "tables_empty": "No tables yet. Create the first one below.",
    "quota_title": "Space limit (Quota)",
    "quota_note": "How much space your rows take. Accounted space counts a bit more than the raw file — searchable text counts more — searchable+indexed 16 times, searchable-only 12 times, indexed-only 4 times (search copies) plus 128 bytes per row. When the limit fills, new rows stop; deleting old rows always works.",
    "quota_loading": "Loading counts…", "quota_refresh": "Count again",
    "quota_own_rows": "Your rows", "quota_own_bytes": "Your accounted space",
    "quota_of": "of", "quota_no_cap": "no limit",
    "quota_per_table": "By table (your rows)",
    "quota_admin_totals": "All tables total (admin only)",
    "quota_all": "Grand total", "quota_unavailable": "Counts unavailable right now — press Count again.",
    "quota_rows_word": "rows",
    "create_table_title": "Create a new table",
    "table_name": "Table name (lowercase, e.g. grahak)",
    "add_column": "+ Another column", "create_table_btn": "Create table",
    "column_name": "Column name", "column_type": "Type", "column_required": "Required",
    "reference_table": "Linked table (reference)", "on_delete": "When the linked row is deleted", "on_delete_restrict": "Block deletion (restrict)", "on_delete_set_null": "Clear this field (set null)", "reference_hint": "Search by name and pick a linked row — only rows you may see are listed",
    "reference_pick": "— Pick one —", "reference_search": "Search name or id",
    "reference_clear": "Clear choice", "reference_loading": "Loading list…",
    "reference_none": "No rows found. Add a row to the linked table first, or change the search.",
    "reference_no_match": "No row matches this search.",
    "reference_truncated": "The list is long — search to narrow it, then pick.",
    "reference_selected": "Selected:", "reference_load_failed": "The list did not load. Check permission to view the linked table.",
    "remove_column": "Remove", "open_table": "Open", "columns_count": "columns",
    "back_tables": "← All tables", "rows_empty": "This table has no rows yet.",
    "add_row_title": "Add a new row", "edit_row_title": "Edit row",
    "save_row": "Save row", "cancel_edit": "Cancel edit", "confirm_ok": "OK, continue",
    "edit": "Edit", "delete": "Delete", "actions": "Actions",
    "confirm_delete_row": "This row will be deleted forever. Sure?",
    "force_delete": "Force delete",
    "force_delete_warn": "Warning: other rows may reference this row. Force-deleting clears (nulls) those references — the other rows are not deleted. Required references will make the server refuse. This action is written to the audit log. Continue?",
    "force_delete_confirm2": "Final confirmation: the row will be deleted forever and referencing links will be cleared. Force-delete for sure?",
    "force_delete_offer": "This row is referenced, so normal delete was refused. As admin, see the force-delete option?",
    "force_delete_preview": "Impact: {count} referencing link(s) will be cleared ({tables}). Required references: {required}. Continue?",
    "force_deleted": "Force-deleted. {count} referencing link(s) cleared ({tables}). Recorded in the audit log.",
    "force_deleted_none": "Force-deleted. No referencing links were cleared. Recorded in the audit log.",
    "confirm_delete_file": "This file will be deleted forever. Sure?",
    "files_title": "Files",
    "files_note": "Photos and documents in a safe place. The server blocks dangerous files.",
    "choose_file": "Choose a file", "upload_btn": "Upload",
    "files_empty": "No files yet.",
    "preview_btn": "Preview", "preview_title": "File preview",
    "preview_close": "Close preview", "preview_loading": "Loading preview…",
    "preview_unavailable": "No preview for this file. Download it instead.",
    "preview_truncated": "Showing only the beginning — download for the full file.",
    "preview_dimensions": "Dimensions (pixels)", "preview_pages": "Pages",
    "preview_format": "Format", "preview_entries": "Entries inside",
    "backup_title": "Backup — your data, owned by you",
    "backup_note": "All your data in one file. Plain backups are not encrypted — keep the file somewhere private, like a pen drive. You can also make a password-encrypted backup below.",
    "backup_create": "Create a backup now", "backup_empty": "No backups yet.",
    "backup_download_confirm": "This backup is NOT encrypted. Whoever gets this file gets the whole data. Download anyway?",
    "restore_title": "Restore from a backup",
    "restore_note": "The file is verified first. Restoring replaces the current data with the backup data — before that, the server makes a safety backup of the current data itself. You will have to log in again after restore.",
    "restore_file": "Choose a backup file (.zip or .gbenc)", "restore_verify": "Verify first",
    "restore_verifying": "Verifying…", "restore_verified": "Verification passed. This backup is valid.",
    "restore_created": "Created", "restore_files_count": "Files", "restore_size": "Size",
    "restore_confirm_label": "Type RESTORE to confirm",
    "restore_btn": "Restore — current data will be replaced",
    "restore_done": "Restore done. Please log in again.",
    "restore_need_verify": "Verify the backup file first.",
    "restore_need_confirm": "Type RESTORE to confirm.",
    "backup_making": "Creating backup…", "download": "Download",
    "loading": "Loading…", "saved": "Saved.", "deleted": "Deleted.",
    "uploaded": "File uploaded.", "backup_done": "Backup created.",
    "backup_skipped_warn": "Backup created, but {n} file(s) were skipped (changed during backup or not regular files): {names}. This backup is incomplete — create it again.",
    "csv_preview_stale": "Mapping/mode changed — re-check before importing.",
    "enc_backup_title": "Password-encrypted backup",
    "enc_backup_note": "This backup will be locked with a password. A lost password means a lost backup — there is no recovery. Write the password down somewhere safe.",
    "enc_backup_password": "Backup password (at least 12 characters)",
    "enc_backup_password2": "Type the password again",
    "enc_backup_create": "Create encrypted backup",
    "enc_backup_done": "Encrypted backup created. Keep the password safe — lose it and the backup is gone.",
    "enc_backup_unavailable": "Encrypted backup cannot be made on this machine (libsodium not found). Plain backups are not encrypted — keep them somewhere private.",
    "enc_backup_confirm": "Sure? A lost password means this backup is gone forever — there is no recovery. Have you written the password down safely?",
    "enc_password_weak": "Use a password of at least 12 characters.",
    "enc_password_mismatch": "The two passwords differ. Type them again.",
    "enc_download_confirm": "This is an encrypted backup. Without the password it will not open — lose the password, lose the backup. Download?",
    "restore_password": "Encrypted backup password (for .gbenc)",
    "backup_encrypted_badge": "encrypted — password needed",
    "sched_title": "Automatic backup (Schedule)",
    "sched_note": "Pick a time and the server backs up by itself. This backup will NOT be password-encrypted — the password would have to be stored on this machine, which defeats the encryption. Make encrypted backups manually below.",
    "sched_enabled": "Turn on automatic backup",
    "sched_cadence": "How often", "sched_daily": "Daily", "sched_weekly": "Weekly",
    "sched_weekday": "Day of week (weekly only)",
    "weekday_mon": "Monday", "weekday_tue": "Tuesday", "weekday_wed": "Wednesday",
    "weekday_thu": "Thursday", "weekday_fri": "Friday", "weekday_sat": "Saturday",
    "weekday_sun": "Sunday",
    "sched_time": "Time (night is good, e.g. 02:30)",
    "sched_retention": "Scheduled backups to keep (1-100)",
    "sched_retention_note": "Older scheduled backups beyond this are deleted automatically. The schedule only deletes scheduled backups; manual backups keep the newest 20, encrypted and safety backups are not deleted.",
    "sched_save": "Save schedule", "sched_saved": "Schedule saved.",
    "sched_run_now": "Run one scheduled backup now",
    "sched_run_queued": "Backup job queued. Check the list again shortly.",
    "sched_status_on": "On", "sched_status_off": "Off",
    "sched_last": "Last scheduled backup", "sched_next": "Next backup",
    "sched_none": "None yet", "sched_count": "Scheduled backups kept",
    "sched_last_run": "Last attempt", "sched_failures": "Recent failures",
    "sched_no_failures": "No failures.",
    "sched_pruned": "{n} old scheduled backups deleted.",
    "sched_invalid": "Schedule settings are not valid. Check the time and count.",
    "nav_reports": "Reports",
    "nav_health": "Machine health", "health_title": "Machine health (admin only)", "health_note": "At a glance: is the server running, disk, backup, jobs and report state. Counts only — no row data.", "health_need_login": "Log in as admin first to see machine health.", "health_need_admin": "You are logged in, but only an admin can see machine health. Ask the admin.", "health_ok_all": "All looks well — no warnings.", "health_warn_count": "{n} things need attention — see below.", "health_server": "Server", "health_version": "Version", "health_uptime": "Running for", "health_uptime_h": "{h} hours {m} minutes", "health_uptime_m": "{m} minutes", "health_bind": "Reachable from", "health_bind_loopback": "This machine only", "health_bind_public": "Outside network too", "health_disk": "Disk", "health_disk_ok": "OK", "health_disk_low": "Low space", "health_jobs": "Jobs (queued/running/done/dead)", "health_audit": "Audit events total", "health_webhooks": "Webhooks (endpoints)", "health_backup_age": "Last backup (hours ago)", "health_report_sched": "Automatic reports", "health_totals": "Tables / rows / users / files", "health_warn_disk": "Disk space is low — remove old backups or add space.", "health_warn_dead": "{n} jobs have died — see the Jobs page.", "health_warn_zombie": "{n} job threads look stuck — consider restarting the server.", "health_warn_public": "The server is reachable from the outside network — keep a strong password and HTTPS.", "health_warn_setup": "The first admin is not created yet — create it from Get started.", "health_unknown": "Could not tell", "health_refresh": "Refresh",
    "nav_activity": "Recent activity", "activity_title": "Recent activity (admin only)", "activity_note": "What happened recently on this machine — logins, backups, table/row changes. Only who, what and when; no row data or hidden information.", "activity_need_login": "Log in as admin first to see activity.", "activity_need_admin": "You are logged in, but only an admin can see activity. Ask the admin.", "activity_summary": "Latest {shown} events (of {total}) — {fail} of them failed / were refused.", "activity_report_strip": "Latest report: made {when}, {reports} reports kept. Full counts are on the Reports page.", "activity_report_none": "No report yet — make the first one from the Reports page.", "activity_filter_label": "Search by word (who / what)", "activity_filter_result": "Result", "activity_filter_all": "All", "activity_ok": "Succeeded", "activity_fail": "Failed / refused", "activity_showing": "Showing {shown}/{total}", "activity_no_match": "No event matched — try a different search.", "activity_empty": "No activity recorded yet. Logins, backups and similar work will appear here.", "activity_refresh": "Refresh", "nav_settings": "Settings overview", "settings_title": "Settings overview (admin only)", "settings_note": "The main settings in one place — read-only. To change anything, use the pages linked below. Anything we could not read says 'unknown'; no number is invented.", "settings_need_login": "Please log in first.", "settings_need_admin": "Only an admin can see this overview.", "settings_refresh": "Refresh", "settings_unknown": "Unknown", "settings_on": "On", "settings_off": "Off", "settings_language": "Language", "settings_account": "Your account", "settings_version": "GharBase version", "settings_bind": "Reachable from", "settings_bind_loopback": "This machine only", "settings_bind_public": "Outside too (public bind)", "settings_proxy": "Trusted proxy", "settings_disk": "Disk", "settings_disk_ok": "OK", "settings_disk_low": "Low space — remove backups or grow the disk", "settings_backup_sched": "Automatic backup", "settings_report_sched": "Automatic report", "settings_encryption": "Encrypted backup", "settings_encryption_yes": "Available on this machine", "settings_encryption_no": "Not available on this machine", "settings_sched_line": "{cadence} at {time} · keep {retention} · next: {next}", "settings_change_backup": "Change on the Backup page", "settings_change_reports": "Change on the Reports page", "settings_change_account": "Change on the Account page", "nav_uov": "Users overview", "uov_title": "Users overview (admin only)", "uov_note": "At a glance: how many users there are, how many are active, and how many are admins. Counts only here — no email addresses. To activate or deactivate a user, use the Account page.", "uov_need_login": "Log in as admin first to see the users overview.", "uov_need_admin": "You are logged in, but only an admin can see the users overview. Ask the admin.", "uov_unknown": "Could not tell", "uov_total": "Total users", "uov_active": "Active users", "uov_inactive": "Inactive users", "uov_admins": "Admins (active/total)", "uov_members": "Members (active/total)", "uov_recent": "New users in the last 30 days", "uov_newest": "Newest user created", "uov_none": "No users yet", "uov_ok_all": "All looks well — no warnings.", "uov_warn_count": "{n} things need attention — see below.", "uov_warn_one_admin": "Only one active admin — if that account is deactivated, no admin remains. Consider adding a second admin.", "uov_warn_inactive": "{n} users are inactive — fine if intended; use the Account page to reactivate.", "uov_warn_no_member": "No members yet — only the admin uses this machine.", "uov_manage": "Manage users on the Account page", "uov_refresh": "Refresh", "nav_tablesov": "Tables overview", "tablesov_title": "Tables overview (admin only)", "tablesov_note": "All tables at a glance: how many, how many columns, who can read/write. Counts only — no row data. Anything we could not read says 'unknown'.", "tablesov_need_login": "Please log in first.", "tablesov_need_admin": "Only an admin can see this overview.", "tablesov_refresh": "Refresh", "tablesov_unknown": "Unknown", "tablesov_total": "Total tables", "tablesov_described": "Tables read in detail", "tablesov_columns": "Total columns (incl. hidden)", "tablesov_hidden": "Hidden columns", "tablesov_public_read": "Open for anyone to read (public read)", "tablesov_public_write": "Open for anyone to write (public write)", "tablesov_member_read": "Members can read", "tablesov_owner_only": "Owner-only rows", "tablesov_warnings": "Schema warnings", "tablesov_report_rows": "Total rows in latest report", "tablesov_report_when": "Latest report made", "tablesov_open_tables": "Open the Tables page", "tablesov_open_reports": "Open the Reports page", "tablesov_warn_none": "No tables yet — create the first one on the Tables page.", "tablesov_warn_public_write": "{n} table(s) are open for anyone to write — make sure that is intended.", "tablesov_warn_warnings": "{n} schema warning(s) — open the table to see.", "tablesov_warn_partial": "{n} table(s) were not read in detail (only the first 50 are read, or one failed).", "tablesov_ok_all": "Everything looks fine.", "tablesov_warn_count": "{n} thing(s) to look at:", "nav_filesov": "Files overview", "filesov_title": "Files overview (admin only)", "filesov_note": "Files at a glance: how many are yours, how much space they take, and total files for all users in the latest report. Counts only — no file names. Anything we could not read says 'unknown'.", "filesov_need_login": "Please log in first.", "filesov_need_admin": "Only an admin can see this overview.", "filesov_refresh": "Refresh", "filesov_unknown": "Unknown", "filesov_own_count": "Your files (shown)", "filesov_own_size": "Your files, total size", "filesov_images": "Images (yours)", "filesov_docs": "Documents (yours)", "filesov_other": "Other files (yours)", "filesov_largest": "Largest file (yours)", "filesov_newest": "Newest file added (yours)", "filesov_report_total": "Total files in latest report (all users)", "filesov_report_bytes": "Total size in latest report (all users)", "filesov_report_new": "New files in the report period", "filesov_report_when": "Latest report made", "filesov_open_files": "Open the Files page", "filesov_open_reports": "Open the Reports page", "filesov_warn_none": "You have no files yet — add the first one on the Files page.", "filesov_warn_partial": "Only the first 100 files were read — if there are more, these counts are partial.", "filesov_warn_no_report": "No report yet — the all-users total appears once a report is made.", "filesov_ok_all": "Everything looks fine.", "filesov_warn_count": "{n} thing(s) to look at:", "activity_by": "By: {actor}", "activity_target": "On: {target}", "nav_jobsov": "Jobs overview", "jobsov_title": "Jobs overview (admin only)", "jobsov_note": "Background jobs at a glance: queued, done, stuck/failed, and whether scheduled jobs are on. Counts only — no job data or error details. Anything we could not read says 'unknown'.", "jobsov_need_login": "Please log in first.", "jobsov_need_admin": "Only an admin can see this overview.", "jobsov_refresh": "Refresh", "jobsov_unknown": "Unknown", "jobsov_total": "Total jobs", "jobsov_queued": "Queued", "jobsov_running": "Running", "jobsov_done": "Done", "jobsov_dead": "Dead (gave up)", "jobsov_zombie": "Stuck threads (zombie)", "jobsov_shown": "Recent jobs read in detail", "jobsov_with_error": "Of those, with an error recorded", "jobsov_retried": "Of those, retried", "jobsov_registered": "Registered job types", "jobsov_schedules": "Scheduled jobs (total)", "jobsov_sched_on": "Of those, enabled", "jobsov_next": "Next scheduled run", "jobsov_last_fired": "Last scheduled run", "jobsov_recovered": "Jobs recovered at startup", "jobsov_newest": "Newest job created", "jobsov_open_jobs": "Open the Jobs page", "jobsov_open_health": "Open machine health", "jobsov_warn_dead": "{n} job(s) gave up — see the Jobs page for why.", "jobsov_warn_zombie": "{n} thread(s) are stuck — check machine health; restart the server if needed.", "jobsov_warn_queued": "{n} job(s) are queued but none is running — check again shortly; if still stuck, see the Jobs page.", "jobsov_warn_sched_off": "Scheduled jobs exist but none is enabled — backups/reports will not run by themselves.", "jobsov_ok_all": "Everything looks fine.", "jobsov_warn_count": "{n} thing(s) to look at:", "nav_backupov": "Backups overview", "backupov_title": "Backups overview (admin only)", "backupov_note": "Backups at a glance: how many there are, how many are plain vs encrypted, whether automatic backup is on and when it last ran. Counts only — no backup names. Anything we could not read says 'unknown'.", "backupov_need_login": "Please log in first.", "backupov_need_admin": "Only an admin can see this overview.", "backupov_refresh": "Refresh", "backupov_unknown": "Unknown", "backupov_total": "Total backups", "backupov_plain": "Plain backups (not encrypted)", "backupov_encrypted": "Encrypted backups", "backupov_scheduled": "Automatic backups kept", "backupov_scheduled_size": "Automatic backups, total size", "backupov_last_when": "Last automatic backup made", "backupov_last_size": "Last automatic backup size", "backupov_sched": "Automatic backup", "backupov_on": "On", "backupov_off": "Off", "backupov_cadence": "How often", "backupov_daily": "Daily", "backupov_weekly": "Weekly", "backupov_retention": "How many are kept", "backupov_next": "Next automatic backup", "backupov_last_run": "Last attempt result", "backupov_last_run_when": "Last attempt at", "backupov_failures": "Recent failed attempts", "backupov_encryption": "Encrypted backup on this machine", "backupov_enc_yes": "Available", "backupov_enc_no": "Not available", "backupov_open_backup": "Open the Backup page", "backupov_open_health": "Open machine health", "backupov_warn_none": "No backups yet — make the first one on the Backup page.", "backupov_warn_sched_off": "Automatic backup is off — backups only happen by hand. Turn it on from the Backup page if you want it.", "backupov_warn_no_scheduled": "Automatic backup is on but none has been made yet — see the next run time below.", "backupov_warn_failures": "{n} recent attempt(s) failed — see the Backup page for details.", "backupov_warn_plain_only": "All backups are plain, none encrypted — anyone who gets a plain backup file can read it.", "backupov_ok_all": "Everything looks fine.", "backupov_warn_count": "{n} thing(s) to look at:", "nav_whov": "Webhooks overview", "nav_repov": "Reports overview", "repov_title": "Reports overview (admin only)", "repov_note": "Scheduled reports at a glance: whether they are on, how many are kept, when the last one was made and its total counts. Counts only — no report name or error detail. Anything not found reads 'unknown'.", "repov_need_login": "Admin login is needed first.", "repov_need_admin": "You are logged in, but only an admin can see the reports overview. Ask an admin.", "repov_unknown": "Unknown", "repov_on": "On", "repov_off": "Off", "repov_daily": "Daily", "repov_weekly": "Weekly", "repov_sched": "Automatic reports", "repov_cadence": "How often", "repov_time": "Time", "repov_retention": "Reports kept (retention)", "repov_deliver": "Copy in local outbox", "repov_next": "Next report due", "repov_last_fired": "Schedule last ran", "repov_history": "Kept reports (shown)", "repov_hist_daily": "Of these, daily", "repov_hist_weekly": "Of these, weekly", "repov_hist_size": "Size of these reports", "repov_oldest": "Oldest shown report from", "repov_newest": "Newest report made", "repov_latest_when": "Last report made", "repov_period": "Last report period (hours)", "repov_tables": "Last report: tables", "repov_rows": "Last report: total rows", "repov_new_rows": "Last report: new rows", "repov_updated_rows": "Last report: updated rows", "repov_skipped": "Last report: skipped tables", "repov_users": "Last report: users (active/total)", "repov_users_new": "Last report: new users", "repov_files": "Last report: files (total/size)", "repov_files_new": "Last report: new files", "repov_jobs": "Last report: jobs (queued/running/done/dead)", "repov_backup": "Last report: automatic backup", "repov_backup_count": "Last report: scheduled backups", "repov_backup_age": "Last report: last backup age (hours)", "repov_failures": "Recent failed attempts", "repov_fail_dead": "Of these, fully dead", "repov_fail_attempts": "Most attempts on one", "repov_ok_all": "All looks fine — no warnings.", "repov_warn_count": "{n} things need attention — see below.", "repov_warn_none": "No report has been made yet — make the first one from the Reports page.", "repov_warn_sched_off": "Automatic reports are off — no new report will be made by itself.", "repov_warn_no_report_yet": "The schedule is on but no report exists yet — the next one is due at the set time, or make one now from the Reports page.", "repov_warn_failures": "{n} recent attempts failed — see the Reports page for detail.", "repov_warn_partial": "Only the latest 20 reports are counted here — older ones are not included.", "repov_warn_retention_full": "Kept reports are at the retention limit — the oldest will be deleted when a new one is made.", "repov_open_reports": "Open the Reports page", "repov_open_health": "Open machine health", "repov_refresh": "Refresh", "nav_actov": "Activity overview", "actov_title": "Activity overview (admin only)", "actov_note": "Recent activity counts at a glance: how many events, how many failed, and of what kind. Counts only — no names/emails or targets. Anything we could not read says 'unknown'.", "actov_need_login": "Please log in as admin first.", "actov_need_admin": "Only an admin can see this overview.", "actov_refresh": "Refresh", "actov_unknown": "Unknown", "actov_total": "Total events (audit log)", "actov_shown": "Latest events checked", "actov_ok": "Succeeded", "actov_fail": "Failed / refused", "actov_actors": "Different people (count)", "actov_kinds": "Different event kinds", "actov_last24": "In the last 24 hours", "actov_last7": "In the last 7 days", "actov_newest": "Newest event", "actov_oldest": "Oldest event checked", "actov_auth": "Login/security events", "actov_backup": "Backup events", "actov_data": "Table/row/data events", "actov_file": "File events", "actov_user": "User/permission events", "actov_report_ev": "Report events", "actov_webhook": "Webhook events", "actov_other": "Other events", "actov_reports": "Reports kept", "actov_report_when": "Latest report made", "actov_open_activity": "Open recent activity", "actov_open_reports": "Open reports overview", "actov_warn_none": "No activity recorded yet. Counts will appear after a login, backup or similar act.", "actov_warn_fail": "{n} event(s) failed / were refused — see the activity page for which.", "actov_warn_partial": "Only the latest {n} events were checked; there are more in total — these counts cover that window.", "actov_warn_no_report": "No report yet — make the first one on the Reports page.", "actov_ok_all": "Everything looks fine.", "actov_warn_count": "{n} thing(s) to look at:", "nav_searchov": "Search overview", "searchov_title": "Search overview (admin only)", "searchov_note": "How ready search is at a glance: how many tables can be searched, how many columns are searchable, and how many tables are visible to everyone or members. Counts only — no table or column names and no row data. Where information was not available it says 'unknown'.", "searchov_need_login": "Login first to see this.", "searchov_need_admin": "Only an admin can see the search overview.", "searchov_unknown": "unknown", "searchov_total": "Total tables", "searchov_described": "Tables checked", "searchov_unread": "Could not check", "searchov_with": "Tables where search can run", "searchov_without": "Tables without searchable columns", "searchov_searchable_cols": "Searchable columns", "searchov_text_cols": "Text columns", "searchov_cols": "Total columns", "searchov_hidden": "Hidden columns", "searchov_indexed": "Indexed columns", "searchov_public_read": "Tables visible to everyone", "searchov_member_read": "Tables visible to members", "searchov_admin_read": "Tables visible to admin only", "searchov_owner_only": "Tables showing own rows only", "searchov_report_rows": "Total rows in latest report", "searchov_report_when": "Latest report generated", "searchov_open_search": "Open search-everywhere", "searchov_open_tables": "Open tables overview", "searchov_refresh": "Refresh", "searchov_warn_none": "No tables yet — there is nothing to search. Create a table first.", "searchov_warn_without": "{n} table(s) have no searchable column — search there may be slow or incomplete.", "searchov_warn_public": "{n} table(s) are visible to everyone — their search is open to everyone too; check that is intended.", "searchov_warn_partial": "Could not read {n} table(s) — the counts above are partial.", "searchov_ok_all": "Everything looks fine.", "searchov_warn_count": "{n} thing(s) to look at:", "whov_title": "Webhooks overview (admin only)", "whov_note": "Outbound webhooks at a glance: how many are on, how many deliveries are queued/delivered/dead, and how much data is chosen to leave. Counts only — no webhook name, address or secret. Anything we could not read says 'unknown'.", "whov_need_login": "Please log in first.", "whov_need_admin": "Only an admin can see this overview.", "whov_refresh": "Refresh", "whov_unknown": "Unknown", "whov_service": "Webhook service", "whov_on": "On", "whov_off": "Off", "whov_total": "Total webhooks", "whov_enabled": "Enabled webhooks", "whov_disabled": "Disabled webhooks", "whov_pending": "Deliveries queued", "whov_delivered": "Deliveries delivered", "whov_dead": "Deliveries dead", "whov_all_tables": "Watching all tables", "whov_scoped": "Watching chosen tables only", "whov_only_id": "Sending only the id", "whov_with_fields": "Also sending fields", "whov_ev_created": "Notifying on new rows", "whov_ev_updated": "Notifying on row changes", "whov_ev_deleted": "Notifying on row deletes", "whov_streak_hooks": "Webhooks on a dead streak", "whov_streak_max": "Longest dead streak", "whov_outbox": "Outbox size", "whov_outbox_budget": "Outbox budget", "whov_threads": "Sending threads active (with limit)", "whov_abandoned": "Abandoned threads total", "whov_rejected": "Refused attempts total", "whov_newest": "Newest webhook created", "whov_open_webhooks": "Open the Webhooks page", "whov_open_health": "Open machine health", "whov_warn_none": "No webhooks yet — until one exists, no call leaves this machine. Create one on the Webhooks page if needed.", "whov_warn_all_off": "Webhooks exist but none is enabled — nothing is being sent out.", "whov_warn_dead": "{n} deliver(ies) are dead — check the address on the Webhooks page.", "whov_warn_streak": "{n} webhook(s) keep failing — they will switch themselves off if the address stays broken.", "whov_warn_service_off": "The webhook service is off but webhooks exist — nothing will be sent.", "whov_warn_outbox": "The outbox is near its budget — clear dead deliveries or fix the address.", "whov_ok_all": "Everything looks fine.", "whov_warn_count": "{n} thing(s) to look at:", "nav_healthov": "Health overview", "healthov_title": "Health overview (admin only)", "healthov_note": "The whole machine's health at a glance: server, disk, jobs, backup and report schedules, webhooks and totals. Counts only — no names, addresses or data. Anything not found says 'unknown', never an invented number.", "healthov_need_login": "Log in as admin first to see the health overview.", "healthov_need_admin": "You are logged in, but only an admin can see the health overview. Ask an admin.", "healthov_unknown": "Unknown", "healthov_server": "Server", "healthov_ok": "Running", "healthov_version": "Version", "healthov_uptime": "Running for", "healthov_uptime_m": "{m} minutes", "healthov_uptime_h": "{h} hours {m} minutes", "healthov_bind": "Reachable from", "healthov_bind_loopback": "This machine only", "healthov_bind_public": "Outside too (public bind)", "healthov_disk": "Disk", "healthov_disk_ok": "OK", "healthov_disk_low": "Low on space", "healthov_jobs": "Jobs (queued/running/done/dead)", "healthov_zombie": "Stuck job threads", "healthov_job_kinds": "Registered job kinds", "healthov_hooks": "Operator hooks", "healthov_audit": "Activity events", "healthov_webhooks": "Webhooks", "healthov_backup_sched": "Automatic backup", "healthov_backup_total": "Total backups", "healthov_backup_age": "Hours since last backup", "healthov_report_sched": "Automatic report", "healthov_report_when": "Last report made", "healthov_totals": "Totals (tables/rows/users/files)", "healthov_on": "On", "healthov_off": "Off", "healthov_open_health": "Open machine health", "healthov_open_backups": "Open backups overview", "healthov_refresh": "Refresh", "healthov_warn_setup": "The first admin still needs to be created.", "healthov_warn_disk": "Disk space is low — remove backups or grow the disk.", "healthov_warn_dead": "{n} jobs have died — see the jobs overview.", "healthov_warn_zombie": "{n} job threads are stuck.", "healthov_warn_public": "The server is reachable from outside — keep it to this machine if you do not need that.", "healthov_warn_backup_off": "Automatic backup is off.", "healthov_warn_report_off": "Automatic report is off.", "healthov_warn_no_report": "No report has been made yet.", "healthov_warn_backup_none": "The last report shows no backup.", "healthov_warn_backup_stale": "The last backup was {n} hours ago — consider a new one.", "healthov_warn_failures": "{n} recent backup attempts failed.", "healthov_ok_all": "All looks fine — no warnings.", "healthov_warn_count": "{n} things need attention —", "nav_setov": "Security settings overview", "setov_title": "Security settings overview (admin only)", "setov_note": "The whole security setup at a glance: where it can be opened from, how many admins/members are active, who can read/write tables, how many webhooks are on, and the backup/report schedules. Counts only — no names, emails, addresses or data. Anything not loaded says unknown, never invented.", "setov_need_login": "Log in first to see this.", "setov_need_admin": "Only an admin can see this overview.", "setov_unknown": "Unknown", "setov_on": "On", "setov_off": "Off", "setov_bind": "Reachable from", "setov_bind_loopback": "This machine only", "setov_bind_public": "Outside too (public bind)", "setov_proxy": "Trusted proxy", "setov_setup": "First setup", "setov_setup_done": "Done", "setov_setup_pending": "Still pending", "setov_users": "Users (active/total)", "setov_admins": "Admins (active/total)", "setov_members": "Members (active/total)", "setov_tables": "Tables (checked/total)", "setov_public_read": "Tables anyone can read", "setov_public_write": "Tables anyone can write", "setov_member_read": "Tables only members can read", "setov_owner_only": "Owner-only-row tables", "setov_hidden": "Hidden columns", "setov_webhooks": "Webhooks (on/total)", "setov_wh_all": "On webhooks sending for all tables", "setov_wh_fields": "On webhooks sending fields too", "setov_backup_sched": "Automatic backup", "setov_report_sched": "Automatic report", "setov_encryption": "Encrypted backup", "setov_enc_yes": "Can be made on this machine", "setov_enc_no": "Cannot be made on this machine", "setov_backups": "Backups (plain/encrypted)", "setov_refresh": "Refresh", "setov_open_settings": "Open settings overview", "setov_open_account": "Open security (Account)", "setov_ok_all": "All looks fine — no warnings.", "setov_warn_count": "{n} things need attention —", "setov_warn_setup": "First setup is still pending.", "setov_warn_public": "This is reachable from outside too (public bind) — keep it to this machine unless needed.", "setov_warn_one_admin": "Only one (or no) active admin — if that account is closed, no admin remains.", "setov_warn_public_write": "{n} tables can be written without login — keep that only if certain.", "setov_warn_backup_off": "Automatic backup is off.", "setov_warn_report_off": "Automatic report is off.", "setov_warn_plain_only": "All backups are plain, none encrypted — think encrypted for copies kept elsewhere.", "setov_warn_wh_all": "{n} on webhooks send for all tables — choosing only needed tables is safer.", "setov_warn_partial": "Only the first 50 tables were checked, {n} remain — counts may be partial.", "nav_schov": "Schema overview", "schov_title": "Table schema overview (admin only)", "schov_note": "The shape of your tables at a glance: what kinds of columns they have, how many are required or unique, and how tables link to each other. Counts only — no table or column names and no row data. Anything that could not be read says 'unknown', never an invented number.", "schov_need_login": "Log in as admin first to see the schema overview.", "schov_need_admin": "You are logged in, but only an admin can see the schema overview. Ask an admin.", "schov_unknown": "unknown", "schov_total": "Tables in total", "schov_described": "Tables checked", "schov_columns": "Columns in total", "schov_avg_cols": "Average columns per table", "schov_widest": "Columns in the widest table", "schov_narrowest": "Columns in the narrowest table", "schov_text": "Text columns", "schov_number": "Number columns", "schov_bool": "Yes/no (bool) columns", "schov_datetime": "Date-time columns", "schov_json": "JSON columns", "schov_reference": "Columns linking to another table", "schov_required": "Required columns", "schov_unique": "Unique columns", "schov_indexed": "Indexed columns", "schov_searchable": "Searchable columns", "schov_hidden": "Hidden columns", "schov_managed": "Server/admin-filled columns", "schov_defaults": "Columns with a default value", "schov_ref_tables": "Tables with links", "schov_self_ref": "Tables linked to themselves", "schov_set_null": "Link columns emptied when the linked row is deleted", "schov_restrict": "Link columns blocking deletion of the linked row", "schov_no_required_tables": "Tables with no required column", "schov_warnings": "Schema warnings", "schov_report_tables": "Tables in the latest report", "schov_report_when": "Latest report made", "schov_warn_count": "{n} things need attention — see below.", "schov_warn_none": "There are no tables yet — create the first one on the Tables page.", "schov_warn_partial": "Only the first 50 tables were checked, {n} remain — counts may be partial.", "schov_warn_no_required": "No column is required — completely empty rows can be created.", "schov_warn_set_null": "{n} links empty the column when the linked row is deleted — fine if that was deliberate.", "schov_warn_json": "More than half the columns are JSON — those are hard to search and check.", "schov_warn_warnings": "The schema has {n} warnings — open each table on the Tables page to see them.", "schov_ok_all": "Everything looks fine — no warnings.", "schov_open_tables": "Open the Tables page", "schov_open_overview": "Open the tables overview", "schov_refresh": "Refresh", "nav_usov": "People overview", "usov_title": "People overview (admin only)", "usov_note": "People and their accounts at a glance: how many admins/members are active or inactive, how old accounts are, your API keys, and recent login/user activity. Counts only — no names or emails. Anything not found says 'unknown'.", "usov_need_login": "Log in as admin first to see the people overview.", "usov_need_admin": "You are logged in, but only an admin can see the people overview. Ask an admin.", "usov_unknown": "Unknown", "usov_total": "Total people", "usov_admins": "Admins (active/total)", "usov_members": "Members (active/total)", "usov_inactive_admins": "Inactive admins", "usov_inactive_members": "Inactive members", "usov_new30": "Accounts created in the last 30 days", "usov_mid": "Accounts 31-90 days old", "usov_old": "Accounts older than 90 days", "usov_oldest": "Oldest account created", "usov_newest": "Newest account created", "usov_keys_total": "Your API keys (total)", "usov_keys_live": "Of those, live keys", "usov_keys_revoked": "Revoked keys", "usov_keys_never_expire": "Live keys that never expire", "usov_keys_admin_scope": "Live keys with admin scope", "usov_keys_never_used": "Live keys never used", "usov_act_checked": "Recent events checked", "usov_act_auth": "Of those, login/security events", "usov_act_user": "Of those, user/permission events", "usov_act_fail": "Of those, failed / refused", "usov_act_people": "Different people active recently (count)", "usov_report_users": "Last report: people (active/total)", "usov_report_admins": "Last report: admins", "usov_report_new": "Last report: new people", "usov_report_when": "Last report made", "usov_open_users": "Open users overview", "usov_open_account": "Open the Account page", "usov_refresh": "Refresh", "nav_stov": "Storage overview", "nav_bhov": "Backup health", "bhov_title": "Backup health (admin only)", "bhov_note": "At a glance, how fresh and reliable backups are: age of the last scheduled backup, whether the schedule is on time, how full retention is, recent failures, and the latest report's backup figures. Only counts, sizes and times are shown — no backup names or error text. Where information was not found it says 'not known'.", "bhov_need_login": "Admin login is needed first to see backup health.", "bhov_need_admin": "You are logged in, but only an admin can see backup health. Ask the admin.", "bhov_unknown": "Not known", "bhov_on": "On", "bhov_off": "Off", "bhov_total": "Total backups (plain / encrypted)", "bhov_enc_share": "Encrypted share", "bhov_manual": "Plain backups besides scheduled (estimate)", "bhov_scheduled": "Scheduled backups kept", "bhov_scheduled_size": "Total scheduled backup size", "bhov_avg_size": "Average scheduled size", "bhov_retention_fill": "Retention fill (kept / limit)", "bhov_last_age": "Age of last scheduled backup (hours)", "bhov_last_when": "Last scheduled backup made", "bhov_last_size": "Last scheduled backup size", "bhov_freshness": "Freshness", "bhov_fresh": "Fresh", "bhov_stale": "Stale", "bhov_sched": "Automatic backup", "bhov_cadence": "How often", "bhov_daily": "Daily", "bhov_weekly": "Once a week", "bhov_daily_at": "Daily time", "bhov_next": "Next scheduled backup", "bhov_overdue": "Overdue", "bhov_last_fired": "Schedule last fired", "bhov_last_run": "Last run result", "bhov_last_run_attempts": "Last run attempts", "bhov_last_run_when": "Last run finished", "bhov_failures": "Recent failures (up to last 5)", "bhov_encryption": "Encrypted backup can be made", "bhov_enc_yes": "Yes, on this machine", "bhov_enc_no": "No, not on this machine", "bhov_disk": "Disk", "bhov_disk_ok": "OK", "bhov_disk_low": "Low on space", "bhov_audit_checked": "Recent activity checked (up to last 50)", "bhov_audit_backup": "Backup events among them (done / failed)", "bhov_audit_actors": "Distinct people who backed up", "bhov_rep_sched": "Latest report: scheduled backups", "bhov_rep_age": "Latest report: backup age (hours)", "bhov_rep_failures": "Latest report: failures", "bhov_rep_when": "Latest report made", "bhov_open_backup": "Open the Backup page", "bhov_open_reports": "Open the Reports page", "bhov_refresh": "See the latest state", "nav_whhov": "Webhook health", "whhov_title": "Webhook health (admin only)", "whhov_note": "How reliable webhooks are at a glance: delivery success rate, stuck messages, outbox fill, sender-thread state, auto-disable risk and recent audit events. Only counts, sizes and times are shown — never a webhook name, address or error text. Missing information says 'could not tell'.", "whhov_need_login": "Admin login is needed to see webhook health.", "whhov_need_admin": "You are logged in, but only an admin can see webhook health. Ask the admin.", "whhov_unknown": "could not tell", "whhov_on": "on", "whhov_off": "off", "whhov_service": "Webhook service", "whhov_total": "Webhooks (on/off)", "whhov_enabled_share": "Share of webhooks on", "whhov_hosts": "Distinct addresses (count)", "whhov_success_rate": "Delivery success rate (delivered / delivered+dead)", "whhov_deliveries": "Messages (delivered/pending/dead)", "whhov_pending_share": "Share of messages pending", "whhov_outbox_fill": "Outbox fill", "whhov_outbox_size": "Outbox size", "whhov_threads": "Sender threads (active/limit)", "whhov_thread_sat": "Thread saturation", "whhov_abandoned": "Abandoned attempts", "whhov_rejected": "Rejected attempts", "whhov_streak_max": "Longest failure streak", "whhov_at_risk": "Near auto-disable (streak 10+)", "whhov_all_tables_fields": "All tables + fields (more data leaves)", "whhov_event_coverage": "Webhooks with all three events", "whhov_oldest_age": "Age of oldest webhook (days)", "whhov_newest": "Newest webhook created", "whhov_audit_checked": "Audit events checked (latest 50)", "whhov_audit_webhook": "Audit webhook events (ok/failed)", "whhov_audit_actors": "Distinct audit actors (count)", "whhov_disk": "Disk state", "whhov_disk_low": "space is low", "whhov_disk_ok": "space is fine", "whhov_open_webhooks": "Open webhooks page", "whhov_open_audit": "Open activity page", "whhov_refresh": "Refresh", "whhov_warn_none": "No webhook exists yet.", "whhov_warn_service_off": "Webhook service is off but webhooks exist — nothing will be sent.", "whhov_warn_none_enabled": "All webhooks are off — nothing will be sent.", "whhov_warn_dead": "{n} messages are dead — check the webhooks page.", "whhov_warn_low_success": "Delivery success rate is below 75%.", "whhov_warn_pending": "Many messages are pending — check receivers or network.", "whhov_warn_outbox": "Outbox is over 75% full — new messages may be refused.", "whhov_warn_threads": "Sender threads are saturated.", "whhov_warn_risk": "{n} webhooks are near auto-disable (failure streak 10+).", "whhov_warn_wide": "Some webhooks send fields from all tables — more data may leave than needed.", "whhov_warn_audit_fail": "{n} webhook failures in the latest 50 audit events.", "whhov_warn_disk": "Disk space is low.", "whhov_warn_partial": "Audit counts cover only the latest 50 events.", "whhov_all_good": "All looks fine — no warnings.", "nav_rhov": "Report health", "rhov_title": "Report health (admin only)", "rhov_note": "How fresh and trustworthy reporting is: age of the latest report, whether the schedule is on time, how full retention is, the failure rate and how complete the latest figures are. Only counts, sizes and times are shown — no report names or error text. Anything not found says 'not known'.", "rhov_need_login": "Admin login is needed first.", "rhov_need_admin": "You are logged in, but only an admin can see report health. Ask the admin.", "rhov_unknown": "not known", "rhov_on": "on", "rhov_off": "off", "rhov_daily": "daily", "rhov_weekly": "weekly", "rhov_sched": "Automatic reports", "rhov_cadence": "How often", "rhov_time": "Set time", "rhov_next": "Next report when", "rhov_overdue": "overdue", "rhov_last_fired": "Schedule last fired", "rhov_history": "Reports kept", "rhov_mix": "Daily / weekly reports", "rhov_daily_share": "Share of daily reports", "rhov_avg_size": "Average report size", "rhov_retention_fill": "Retention fill (reports / limit)", "rhov_span_days": "Oldest to newest report span (days)", "rhov_newest_age": "Latest report age (hours)", "rhov_newest_when": "Latest report made when", "rhov_freshness": "Freshness", "rhov_fresh": "fresh", "rhov_stale": "gone stale", "rhov_period": "Latest report period (hours)", "rhov_tables": "Tables in latest report", "rhov_skipped_share": "Share of skipped tables", "rhov_rows": "Rows in latest report", "rhov_new_share": "Share of new rows", "rhov_users_active": "Share of active users", "rhov_files_new_share": "Share of new files", "rhov_jobs_dead_share": "Share of dead jobs", "rhov_backup_age": "Backup age in latest report (hours)", "rhov_failures": "Recent failures", "rhov_failure_rate": "Failure rate (failed / all attempts)", "rhov_fail_dead": "Fully dead attempts", "rhov_max_attempts": "Most attempts (one run)", "rhov_deliver": "Deliver to outbox", "rhov_disk": "Disk state", "rhov_disk_low": "space low", "rhov_disk_ok": "space fine", "rhov_audit_checked": "Recent audit events checked", "rhov_audit_report": "Report events in audit (ok / failed)", "rhov_audit_actors": "Distinct actors (in checked)", "rhov_open_reports": "Open the reports page", "rhov_refresh": "See the latest state", "nav_shov": "Search health", "shov_title": "Search health (admin only)", "shov_note": "How ready and safe search is: how many tables can be searched, how many columns are searchable, how many columns are hidden, and whether search is open to everyone. Only counts and rates are shown — no table/column names or row data. Where information was not found it says 'not known'.", "shov_need_login": "Admin login is needed first to see search health.", "shov_need_admin": "You are logged in, but only an admin can see search health. Ask the admin.", "shov_unknown": "Not known", "shov_total": "Total tables", "shov_described": "Tables checked (first 50)", "shov_unread": "Tables not checked", "shov_coverage": "Share of tables that can be searched", "shov_with": "Tables where search can run", "shov_without": "Tables without search", "shov_searchable_cols": "Searchable columns", "shov_searchable_share": "Searchable share of all columns", "shov_text_cols": "Text columns", "shov_text_searchable": "Searchable text columns", "shov_text_share": "Searchable share of text columns", "shov_cols": "Total columns", "shov_avg_cols": "Average searchable columns per table", "shov_max_cols": "Most searchable columns in one table", "shov_hidden": "Hidden columns", "shov_hidden_share": "Hidden share of columns", "shov_indexed": "Indexed columns", "shov_indexed_share": "Indexed share of searchable columns", "shov_public_read": "Tables everyone can read", "shov_public_share": "Public-read share", "shov_member_read": "Tables members can read", "shov_admin_read": "Tables only admins can read", "shov_owner_only": "Owner-only tables", "shov_owner_share": "Owner-only share", "shov_report_rows": "Latest report: total rows", "shov_rows_per": "Average rows per searchable table (estimate)", "shov_report_when": "Latest report made", "shov_disk": "Disk", "shov_disk_ok": "OK", "shov_disk_low": "Low on space", "shov_audit_checked": "Recent activity checked (up to last 50)", "shov_audit_table": "Table create/delete among them (done / failed)", "shov_audit_actors": "Distinct people who changed tables", "shov_warn_none": "There are no tables yet, so there is nothing to search.", "shov_warn_without": "{n} tables cannot be searched — they have no searchable column.", "shov_warn_no_cols": "No column is searchable — search will come back empty.", "shov_warn_public": "{n} tables are readable by everyone — their search may be open to everyone too, take care.", "shov_warn_partial": "{n} tables were not checked (only the first 50) — figures are partial.", "shov_warn_disk": "Disk space is low — the search index may struggle to grow.", "shov_warn_audit_fail": "{n} recent table changes failed — check activity.", "shov_warn_audit_partial": "Activity was only checked up to the last 50 — older events were not seen.", "shov_warn_no_report": "No report has been made yet — no row estimate available.", "shov_warn_count": "{n} things need attention:", "shov_ok_all": "Search looks ready — no warnings.", "shov_open_search": "Open the search page", "shov_open_tables": "Open the tables overview", "shov_refresh": "See the latest state", "rhov_ok_all": "All looks fine — no warnings.", "rhov_warn_count": "Pay attention to {n} things —", "rhov_warn_none": "No report has been made yet — make the first on the reports page or turn the schedule on.", "rhov_warn_stale": "The latest report has gone stale — check the schedule and Jobs page.", "rhov_warn_sched_off": "Automatic reports are off.", "rhov_warn_overdue": "The next report is overdue — the worker may be stuck.", "rhov_warn_failures": "{n} recent report attempts failed — see the reports page.", "rhov_warn_retention_full": "Retention is full — a new report will drop the oldest.", "rhov_warn_skipped": "Some tables were skipped in the latest report — figures are incomplete.", "rhov_warn_disk": "Disk space is low — remove old reports/backups or grow the disk.", "rhov_warn_audit_fail": "{n} report events failed in recent audit.", "rhov_warn_partial": "Only the latest 50 audit events were checked — there may be more.", "bhov_ok_all": "All looks fine — no warnings.", "bhov_warn_count": "Pay attention to {n} things — see below.", "bhov_warn_none": "There is no backup yet — make the first backup from the Backup page.", "bhov_warn_stale": "The last scheduled backup is stale — check the schedule and failures.", "bhov_warn_sched_off": "Automatic backup is off — if you forget, no new backup will be made.", "bhov_warn_overdue": "The next scheduled backup is overdue — check the machine/schedule.", "bhov_warn_failures": "There are {n} recent backup failures — see the reason on the Backup page.", "bhov_warn_plain_only": "All backups are plain, none encrypted — make an encrypted backup if the data is sensitive.", "bhov_warn_retention_full": "Retention is full — the oldest will be removed on the next backup, as configured.", "bhov_warn_disk": "Disk space is low — remove old backups or grow the disk.", "bhov_warn_audit_fail": "{n} backup events in recent activity failed / were refused.", "bhov_warn_partial": "Activity counts cover only the last 50 events — if the log is longer, this is a part.", "bhov_warn_no_report": "No report has been made yet — report backup figures were not found.", "stov_title": "Storage overview (admin only)", "stov_note": "Where space is going at a glance: accounted row space and its limit, your files, backups and disk state. Only counts and sizes are shown — no table, file or backup names. Anything not loaded reads 'could not tell'.", "stov_need_login": "Log in as admin first to see the storage overview.", "stov_need_admin": "You are logged in, but only an admin can see the storage overview. Ask an admin.", "stov_unknown": "could not tell", "stov_disk": "Disk space", "stov_disk_ok": "OK", "stov_disk_low": "low", "stov_own_rows": "Your rows (with limit)", "stov_own_bytes": "Your accounted space (with limit)", "stov_no_cap": "no limit", "stov_all_rows": "All users' rows total", "stov_all_bytes": "All accounted space total", "stov_tables_used": "Tables using space", "stov_largest_table_share": "Largest table's share", "stov_table_caps": "Per-table limit (rows / space)", "stov_max_tables": "Table count limit", "stov_files_checked": "Your files (checked)", "stov_files_size": "Those files' total size", "stov_files_avg": "Average file size", "stov_files_largest": "Largest file", "stov_files_large": "Files of 1 MB or more", "stov_files_zero": "Empty (0 byte) files", "stov_files_new30": "Files from the last 30 days", "stov_files_mid": "Files 31-90 days old", "stov_files_old": "Files over 90 days old", "stov_files_oldest": "Oldest file arrived", "stov_files_newest": "Newest file arrived", "stov_backup_total": "Backups total (plain / encrypted)", "stov_backup_sched": "Automatic backup", "stov_on": "on", "stov_off": "off", "stov_backup_scheduled": "Scheduled backups (count / size)", "stov_backup_failures": "Recent backup failures", "stov_report_files": "Files total in last report", "stov_report_bytes": "File size in last report", "stov_report_new": "New files in report period", "stov_report_when": "Last report made", "stov_ok_all": "Everything looks fine — no warnings.", "stov_warn_count": "{n} things need attention — see below.", "stov_warn_disk": "Disk space is low — remove old backups/files or grow the disk.", "stov_warn_quota_rows": "Your rows are over 80% of the limit — new rows will stop when it fills.", "stov_warn_quota_bytes": "Your accounted space is over 80% of the limit — new rows will stop when it fills.", "stov_warn_concentrated": "One table takes over 80% of all accounted space.", "stov_warn_partial": "Only the first 100 files were checked — there may be more.", "stov_warn_large": "{n} files are 1 MB or more — space is likely going there.", "stov_warn_no_backup": "There is no backup yet — make the first one on the Backup page.", "stov_warn_sched_off": "Automatic backup is off.", "stov_warn_failures": "{n} backups failed recently — check the Backup page.", "stov_warn_no_report": "No report has been made yet, so the all-users file total is not shown.", "stov_open_files": "Open the Files page", "stov_open_backup": "Open the Backup page", "stov_refresh": "Refresh", "nav_jhov": "Jobs health", "jhov_title": "Jobs health (admin only)", "jhov_note": "How healthy background jobs are: success rate, how often jobs were retried, how long they have waited in the queue, and whether scheduled jobs are on time. Counts only — no job name, data or error detail. Anything not found says 'unknown'.", "jhov_need_login": "Admin login is needed first.", "jhov_need_admin": "You are logged in, but only an admin can see jobs health. Ask an admin.", "jhov_unknown": "unknown", "jhov_checked": "Recent jobs checked", "jhov_total": "All jobs (every state)", "jhov_success": "Success rate (done / done+dead)", "jhov_failure": "Failure rate", "jhov_finished": "Finished jobs (done+dead)", "jhov_open": "Open jobs (queued+running)", "jhov_queued_oldest": "Oldest queued job created", "jhov_queued_hour": "Queued over 1 hour", "jhov_running_long": "Running over 1 hour", "jhov_att0": "No retry yet", "jhov_att1": "Retried once", "jhov_att2": "Retried twice", "jhov_att3": "Retried 3+ times", "jhov_att_max": "Most retries (one job)", "jhov_kinds": "Distinct job kinds (checked)", "jhov_registered": "Registered kinds", "jhov_unregistered": "Unregistered kinds (checked)", "jhov_sched": "Scheduled jobs (on/total)", "jhov_sched_overdue": "Enabled schedules past due", "jhov_sched_invalid": "Invalid schedules", "jhov_sched_daily": "Daily-at schedules", "jhov_sched_interval": "Interval schedules", "jhov_next": "Next scheduled run", "jhov_zombie": "Stuck threads (zombie)", "jhov_recovered": "Stuck jobs recovered at start", "jhov_hooks": "Registered hooks", "jhov_uptime": "Server uptime (seconds)", "jhov_rep_jobs": "Jobs in last report (done/dead)", "jhov_rep_when": "Last report made", "jhov_ok_all": "All looks fine — no warnings.", "jhov_warn_count": "{n} things need attention —", "jhov_warn_none": "No jobs recorded yet — health will show here once jobs run.", "jhov_warn_failure": "Failure rate is {n}% — check dead jobs on the Jobs page.", "jhov_warn_queued": "{n} jobs have queued over 1 hour — the worker may be stuck.", "jhov_warn_running": "{n} jobs have run over 1 hour — they may be stuck.", "jhov_warn_retry": "{n} jobs were retried 3+ times — they keep failing.", "jhov_warn_unreg": "Checked jobs include {n} unregistered kinds — those will never run.", "jhov_warn_overdue": "{n} schedules are past due — check the scheduler.", "jhov_warn_invalid": "{n} schedules are invalid — they will not run.", "jhov_warn_partial": "Only the latest 50 jobs were checked — older jobs are not in these counts.", "jhov_warn_no_report": "No report yet — make the first one on the Reports page.", "jhov_open_jobs": "Open Jobs page", "jhov_open_health": "Open machine health", "jhov_refresh": "Refresh", "usov_warn_no_admin": "No active admin — admin work will be stuck.", "usov_warn_one_admin": "Only one active admin — if that account is deactivated, no admin remains. Consider adding a second admin.", "usov_warn_inactive": "{n} accounts are inactive — fine if intended; use the Account page to reactivate.", "usov_warn_no_member": "No members yet — only the admin uses this machine.", "usov_warn_never_expire": "{n} live API keys never expire — revoke them and make time-limited keys if they are not needed.", "usov_warn_admin_scope": "{n} live keys have admin scope — anyone who gets one could take full control.", "usov_warn_fail": "{n} recent events failed / were refused — see the activity page for which.", "usov_warn_partial": "Only the latest {n} events were checked; there are more in total — these counts cover that window.", "usov_warn_no_report": "No report has been made yet — make the first one from the Reports page.", "usov_ok_all": "All looks fine — no warnings.", "usov_warn_count": "{n} things need attention —", "nav_ahov": "Activity health", "ahov_title": "Activity health (admin only)", "ahov_note": "How healthy recent activity is: success/failure rates, how old the newest event is, whether one user or one kind of action dominates, login failures and the current failure streak. Only counts, rates and times are shown — no names/emails or targets. Where data is missing it says 'could not tell', never an invented number.", "ahov_need_login": "Admin login is needed first to see activity health.", "ahov_need_admin": "You are logged in, but only an admin can see activity health. Ask an admin.", "ahov_unknown": "could not tell", "ahov_checked": "Latest events checked", "ahov_total": "Total recorded events", "ahov_coverage": "Checked share (checked/total)", "ahov_success_rate": "Success rate", "ahov_failure_rate": "Failure rate", "ahov_fail_streak": "Current consecutive-failure streak", "ahov_newest_age": "Newest event age (hours)", "ahov_freshness": "Freshness", "ahov_fresh": "fresh (an event within 24 hours)", "ahov_quiet": "quiet (newest event 1–7 days old)", "ahov_stale": "very quiet (no event for 7 days)", "ahov_span_days": "Span of checked events (days)", "ahov_per_day": "Average events per day (checked window)", "ahov_last1h": "Events in the last hour", "ahov_last24_share": "Share from the last 24 hours", "ahov_actors": "Distinct users (in checked events)", "ahov_top_actor_share": "Most active user's share", "ahov_kinds": "Distinct event kinds", "ahov_top_kind_share": "Most common kind's share", "ahov_auth_share": "Login/account events share", "ahov_auth_fail": "Login/account failures", "ahov_data_share": "Table/row events share", "ahov_backup_share": "Backup events share", "ahov_webhook_share": "Webhook events share", "ahov_reports": "Reports kept", "ahov_report_age": "Latest report age (hours)", "ahov_disk": "Disk", "ahov_disk_ok": "fine", "ahov_disk_low": "low space — remove backups or grow the disk", "ahov_open_activity": "Open the recent activity page", "ahov_refresh": "Check the latest state", "ahov_ok_all": "All looks fine — no warnings.", "ahov_warn_count": "{n} things need attention — see below.", "ahov_warn_none": "No activity recorded yet — it will show here once something like a login or backup happens.", "ahov_warn_fail_rate": "Failure rate is {n}% — check the recent activity page for what is being refused.", "ahov_warn_streak": "The last {n} events failed in a row — something may be stuck; check it.", "ahov_warn_auth_fail": "There are {n} login/account failures — someone may be trying wrong passwords.", "ahov_warn_stale": "No event recorded for 7 days — the machine was off or unused; check once.", "ahov_warn_partial": "This covers only the latest {n} events — older events are not included.", "ahov_warn_disk": "Disk space is low — remove backups or grow the disk, or work may stop.", "ahov_warn_no_report": "No report made yet — make the first one from the reports page.", "nav_mhov": "Machine health", "mhov_title": "Machine health (admin only)", "mhov_note": "How healthy the whole machine is, at a glance: how long the server has been up, job and webhook delivery success rates, how fresh and how encrypted backups are, how fresh the report is. Only counts, rates and times — no names, addresses or data. Where information is missing it says 'could not tell', never an invented number.", "mhov_need_login": "Log in as admin first to see machine health.", "mhov_need_admin": "You are logged in, but only an admin can see machine health. Ask the admin.", "mhov_unknown": "Could not tell", "mhov_on": "On", "mhov_off": "Off", "mhov_uptime_hours": "Server up for (hours)", "mhov_uptime_days": "Server up for (days)", "mhov_restart": "Restarted recently?", "mhov_restart_recent": "Yes — within the last hour", "mhov_restart_old": "No — up for over an hour", "mhov_bind": "Reachable from", "mhov_bind_loopback": "This machine only", "mhov_bind_public": "Outside too (public bind)", "mhov_disk": "Disk", "mhov_disk_ok": "Fine", "mhov_disk_low": "Space is low", "mhov_jobs_total": "Total jobs", "mhov_job_success": "Job success rate", "mhov_job_dead_share": "Dead job share", "mhov_job_open_share": "Still-open job share", "mhov_zombie": "Stuck jobs (zombie threads)", "mhov_recovered": "Jobs recovered at restart", "mhov_job_kinds": "Job kinds", "mhov_hooks": "Hook kinds", "mhov_wh_endpoints": "Webhook endpoints", "mhov_wh_success": "Delivery success rate", "mhov_wh_pending_share": "Still-pending delivery share", "mhov_outbox_fill": "Outbox fill", "mhov_backup_total": "Total backups", "mhov_backup_enc_share": "Encrypted backup share", "mhov_backup_sched": "Automatic backup", "mhov_backup_age": "Last backup age (hours)", "mhov_report_sched": "Automatic report", "mhov_report_age": "Last report age (hours)", "mhov_audit_events": "Recorded events", "mhov_audit_per_day": "Events per day (estimate from uptime)", "mhov_open_health": "Open the machine page", "mhov_refresh": "Check the latest state", "mhov_ok_all": "All looks fine — no warnings.", "mhov_warn_count": "{n} things need attention — see below.", "mhov_warn_setup": "The first admin is not set up yet — finish setup.", "mhov_warn_disk": "Disk space is low — remove backups or grow the disk, or work may stop.", "mhov_warn_public": "The server is reachable from outside (public bind) — if not needed, keep it to this machine only.", "mhov_warn_restart": "The server restarted within the last hour — check for a power cut or crash.", "mhov_warn_dead": "{n} jobs are dead — check the jobs page for why.", "mhov_warn_zombie": "{n} jobs are stuck (zombie) — consider restarting the server.", "mhov_warn_wh_fail": "Delivery failure rate is {n}% — check the webhook addresses.", "mhov_warn_outbox": "The outbox is {n}% full — clear stuck deliveries.", "mhov_warn_no_backup": "There is no backup at all — make the first one now.", "mhov_warn_backup_stale": "The last backup is {n} hours old — make a fresh one.", "mhov_warn_backup_off": "Automatic backup is off — consider turning it on.", "mhov_warn_no_report": "No report made yet — make the first one from the reports page.", "mhov_warn_report_stale": "The last report is {n} hours old — check the report schedule.", "nav_sthov": "Storage health", "sthov_title": "Storage health (admin only)", "sthov_note": "How healthy storage is: how full the caps are, the largest table's share, file age and size shape, how safe backups are and how fresh the report is. Counts, sizes and times only — no table, file or backup names. Missing data says so plainly.", "sthov_need_login": "Log in as admin first to see storage health.", "sthov_need_admin": "You are logged in, but only an admin can see storage health. Ask the admin.", "sthov_unknown": "Not known", "sthov_on": "On", "sthov_off": "Off", "sthov_disk": "Disk state", "sthov_disk_low": "Low space", "sthov_disk_ok": "Space OK", "sthov_own_rows_cap": "Your rows / cap", "sthov_own_bytes_cap": "Your bytes / cap", "sthov_all_rows": "All rows (everyone)", "sthov_all_bytes": "All table bytes", "sthov_bytes_per_row": "Average bytes per row", "sthov_tables_used": "Tables holding data", "sthov_empty_tables": "Empty tables", "sthov_largest_share": "Largest table share", "sthov_avg_table_bytes": "Average bytes per table", "sthov_avg_table_rows": "Average rows per table", "sthov_table_cap_use": "Table-limit use", "sthov_files_checked": "Files checked (first 100)", "sthov_files_size": "Checked files total size", "sthov_files_avg": "Average file size", "sthov_files_largest_share": "Largest file share", "sthov_files_large_share": "Large files (1 MB+)", "sthov_files_zero_share": "Empty (0 byte) files", "sthov_files_new_share": "New files (within 30 days)", "sthov_files_mid_share": "Mid-age files (31-90 days)", "sthov_files_old_share": "Old files (over 90 days)", "sthov_files_span": "File age span (days)", "sthov_files_newest_age": "Newest file age (hours)", "sthov_files_oldest_age": "Oldest file age (days)", "sthov_backup_total": "Total backups", "sthov_backup_enc_share": "Encrypted backup share", "sthov_backup_sched": "Scheduled backups", "sthov_backup_sched_share": "Scheduled backup share", "sthov_backup_sched_avg": "Average scheduled backup size", "sthov_backup_failures": "Recent backup failures", "sthov_encryption": "Encryption available", "sthov_rep_files_diff": "File difference vs report", "sthov_rep_bytes_diff": "Size difference vs report", "sthov_rep_new_share": "New-file share in report", "sthov_rep_age": "Latest report age (hours)", "sthov_open_storage": "Open storage overview", "sthov_refresh": "Refresh", "sthov_warn_count": "{n} warning(s):", "sthov_ok_all": "All looks fine — no warnings.", "sthov_warn_disk": "Disk space is low.", "sthov_warn_cap_rows": "Row cap is over 80% full.", "sthov_warn_cap_bytes": "Byte cap is over 80% full.", "sthov_warn_concentrated": "One table holds over half the bytes.", "sthov_warn_empty": "Over half the tables are empty.", "sthov_warn_large": "{n} large files (1 MB+).", "sthov_warn_zero": "{n} empty (0 byte) files.", "sthov_warn_old": "Over half the files are over 90 days old.", "sthov_warn_no_backup": "No backup yet — make the first from the backup page.", "sthov_warn_plain": "All backups are plain, none encrypted.", "sthov_warn_sched_off": "Scheduled backups are off.", "sthov_warn_failures": "{n} recent backup failures.", "sthov_warn_partial": "File counts cover only the first 100 files.", "sthov_warn_no_report": "No report made yet.", "sthov_warn_report_stale": "Latest report is {n} hours old.", "nav_schhov": "Schema health", "schhov_title": "Schema health (admin only)", "schhov_note": "How healthy the table schema is: how many tables were checked, how many columns are required/unique/indexed/searchable, how linked tables are and how many warnings there are. Only counts and rates are shown — no table or column names and no row data. Missing data says so honestly.", "schhov_need_login": "Log in as admin first to see schema health.", "schhov_need_admin": "You are logged in, but only an admin can see schema health. Ask an admin.", "schhov_unknown": "Not known", "schhov_refresh": "Refresh", "schhov_open_schema": "Open schema overview", "schhov_coverage": "Tables checked (with rate)", "schhov_avg_cols": "Average columns per table", "schhov_widest_share": "Widest table share of columns", "schhov_required_share": "Required column rate", "schhov_unique_share": "Unique column rate", "schhov_indexed_share": "Indexed column rate", "schhov_searchable_share": "Searchable column rate", "schhov_hidden_share": "Hidden column rate", "schhov_default_share": "Columns with a default rate", "schhov_managed_share": "Server-managed column rate", "schhov_text_share": "Text column rate", "schhov_number_share": "Number column rate", "schhov_bool_share": "Yes/no column rate", "schhov_datetime_share": "Date-time column rate", "schhov_json_share": "JSON column rate", "schhov_ref_share": "Reference column rate", "schhov_tables_required": "Tables with a required column rate", "schhov_tables_unique": "Tables with a unique column rate", "schhov_tables_indexed": "Tables with an indexed column rate", "schhov_tables_searchable": "Tables with a searchable column rate", "schhov_tables_hidden": "Tables with a hidden column rate", "schhov_tables_ref": "Linked tables rate", "schhov_self_ref": "Self-linked tables rate", "schhov_set_null": "Set-null reference rate", "schhov_warn_tables": "Tables with warnings rate", "schhov_warn_per": "Average warnings per table", "schhov_wide": "Wide tables (10+ columns) rate", "schhov_narrow": "Narrow tables (2 or fewer columns) rate", "schhov_no_required": "Tables with no required column rate", "schhov_rows_per": "Average rows per table", "schhov_tables_used": "Tables holding data rate", "schhov_table_cap": "Table limit used", "schhov_rep_diff": "Table difference from last report", "schhov_rep_age": "Hours since the last report", "schhov_warn_none": "There are no tables yet — create the first table to see the schema.", "schhov_warn_partial": "{n} tables were not checked (only the first 50 are) — rates cover the checked tables.", "schhov_warn_no_required": "No table has a required column — empty rows can slip in.", "schhov_warn_half_no_required": "More than half the tables have no required column.", "schhov_warn_json": "More than half the columns are JSON — typed columns make search and checks easier.", "schhov_warn_hidden": "More than a quarter of columns are hidden — hidden data is easy to forget, review the list.", "schhov_warn_no_searchable": "There are text columns but none searchable — search will not work.", "schhov_warn_no_indexed": "No column is indexed — lookups on a large table will be slow.", "schhov_warn_warnings": "There are {n} schema warnings — see the tables page.", "schhov_warn_set_null": "{n} references become empty on delete — linked rows can lose their meaning.", "schhov_warn_concentrated": "One table holds more than half the columns — consider splitting it.", "schhov_warn_cap": "Tables are near their limit — clear old tables.", "schhov_warn_no_report": "No report has been made yet — turn on the report schedule to see change.", "schhov_warn_report_stale": "The last report is {n} hours old — check the report schedule.", "schhov_ok_all": "Everything looks fine.", "schhov_warn_count": "{n} thing(s) to look at:", "nav_shhov": "Settings health", "shhov_title": "Settings health (admin only)", "shhov_note": "How healthy the settings are: how many safety settings are on, whether backups/reports run by themselves, API-key and webhook pressure, and how open the tables are. Counts, rates and posture only — no names, emails, addresses or row data. Where information was not found it says 'could not tell', never an invented number.", "shhov_need_login": "Log in as admin first to see settings health.", "shhov_need_admin": "You are logged in, but only an admin can see settings health. Ask the admin.", "shhov_unknown": "could not tell", "shhov_on": "on", "shhov_off": "off", "shhov_checks_on": "Safety settings on (of those checked)", "shhov_checks_share": "Share of settings on", "shhov_bind": "Opens from", "shhov_bind_loopback": "this machine only", "shhov_bind_public": "outside too (public bind)", "shhov_proxy": "Trusted proxy", "shhov_setup": "First setup", "shhov_setup_done": "done", "shhov_setup_pending": "still pending", "shhov_disk": "Disk", "shhov_disk_ok": "fine", "shhov_disk_low": "low space — remove backups or grow the disk", "shhov_admins": "Active admins", "shhov_admin_share": "Admin share of users", "shhov_inactive_share": "Inactive-user share", "shhov_keys_live": "Live API keys", "shhov_keys_never_expire": "Live keys with no expiry", "shhov_keys_admin_scope": "Live keys with admin scope", "shhov_keys_never_used": "Live keys never used", "shhov_backup_sched": "Automatic backup", "shhov_backup_retention": "Backups kept", "shhov_backup_failures": "Recent backup failures", "shhov_encryption": "Encrypted backup possible", "shhov_enc_share": "Encrypted share of backups", "shhov_report_sched": "Automatic report", "shhov_report_retention": "Reports kept", "shhov_report_failures": "Recent report failures", "shhov_report_outbox": "Report goes to local outbox", "shhov_tables_checked": "Tables checked", "shhov_public_write_share": "Public-write share of tables", "shhov_owner_share": "Owner-only share of tables", "shhov_hidden_share": "Tables with hidden columns, share", "shhov_wh_enabled_share": "Enabled share of webhooks", "shhov_wh_all_share": "Enabled webhooks on all tables, share", "shhov_open_settings": "Open the security-settings overview page", "shhov_refresh": "Check the latest state", "shhov_ok_all": "All looks fine — no warnings.", "shhov_warn_count": "{n} things need attention — see below.", "shhov_warn_setup": "First setup is still pending — create the admin, or the machine sits open.", "shhov_warn_public": "The machine also opens from outside (public bind) — keep it to this machine only if you do not need that.", "shhov_warn_disk": "Disk space is low — remove backups or grow the disk, or work may stop.", "shhov_warn_one_admin": "Only one active admin — if that account is closed, no admin remains. Consider a second admin.", "shhov_warn_backup_off": "Automatic backup is off — if the machine fails, data can be lost. Turn it on from the Backup page.", "shhov_warn_report_off": "Automatic report is off — no state record will be made. Turn it on from the Reports page.", "shhov_warn_failures": "{n} automatic jobs failed recently — check the backup/reports pages for the reason.", "shhov_warn_plain_only": "All backups are unencrypted — whoever has the file has the whole data. Make encrypted backups too.", "shhov_warn_keys": "{n} live API keys have no expiry or carry admin scope — close or limit them if not needed.", "shhov_warn_public_write": "{n} tables are open for anyone to write — anyone can insert rows; check the rules.", "shhov_warn_partial": "{n} tables were not checked — this covers only the checked tables.", "nav_phov": "People health", "phov_title": "People health (admin only)", "phov_note": "How healthy people's accounts are: active-account rate, admin backup, new/old account shares, login success rate, one-user concentration and API-key hygiene. Only counts, rates and times are shown — no names or emails. Where data is missing it honestly says unknown.", "phov_need_login": "Admin login is needed first to see people health.", "phov_need_admin": "You are logged in, but only an admin can see people health. Ask an admin.", "phov_unknown": "unknown", "phov_active_share": "Active accounts share", "phov_admin_share": "Admin share", "phov_member_share": "Member share", "phov_inactive_share": "Inactive accounts share", "phov_new30_share": "Accounts created in last 30 days share", "phov_old_share": "Accounts older than 90 days share", "phov_age_span": "Oldest-to-newest account span (days)", "phov_newest_age": "Newest account age (days)", "phov_login_checked": "Login/security events in recent window", "phov_login_success_rate": "Login/security success rate", "phov_login_failures": "Login/security failures", "phov_login_failure_share": "Login/security failure share", "phov_actor_coverage": "Recently active people (vs active accounts)", "phov_most_active_share": "Most active user share (recent events)", "phov_auth_per_active": "Login/security events per active account", "phov_events_checked": "Recent events checked (of total)", "phov_keys_per_active": "Live API keys per active account (yours)", "phov_keys_live_share": "Live API keys share", "phov_keys_never_expire_share": "Never-expiring share of live keys", "phov_keys_admin_share": "Admin-scope share of live keys", "phov_keys_never_used_share": "Never-used share of live keys", "phov_keys_dead_share": "Revoked/expired keys share", "phov_report_age": "Latest report age (hours)", "phov_report_active_share": "Active people share in latest report", "phov_report_new_share": "New people share in latest report", "phov_open_users": "Open people overview page", "phov_refresh": "Refresh", "phov_warn_no_admin": "No active admin — check immediately.", "phov_warn_one_admin": "Only one active admin — add a second admin so work does not stop if one is locked out.", "phov_warn_no_member": "No members yet — only the admin is using this machine.", "phov_warn_inactive": "Half or more accounts are inactive — review the inactive list and remove dead accounts.", "phov_warn_login_fail": "{n} recent login/security failures — check the activity page for repeated attempts.", "phov_warn_login_rate": "Login/security failure rate is high — check for forgotten passwords or wrong attempts.", "phov_warn_concentration": "Most recent events belong to one user — others may not be using it at all.", "phov_warn_never_expire": "{n} live API keys never expire — setting an expiry is safer.", "phov_warn_admin_scope": "{n} live API keys carry admin scope — reduce scope if not needed.", "phov_warn_no_report": "No report yet — people state is not coming from reports.", "phov_warn_report_stale": "Latest report is very old — check the report schedule.", "phov_warn_partial": "Recent events were checked only up to the latest {n} — rates cover that window.", "phov_ok_all": "Everything looks fine.", "phov_warn_count": "{n} thing(s) to look at:", "nav_brov": "Restore readiness", "brov_title": "Restore readiness (admin only)", "brov_note": "If this machine died today, how ready is recovery: total copies, encrypted share, days of cover, age of the newest copy, when the next copy is due, recent failures, and whether a restore attempt is on record. Only counts, rates, sizes and times — never a backup name or error text. Missing data says 'unknown'.", "brov_need_login": "Log in as admin to see restore readiness.", "brov_need_admin": "You are logged in, but restore readiness is admin-only. Ask an admin.", "brov_unknown": "Unknown", "brov_total": "Total copies (plain / encrypted)", "brov_enc_share": "Encrypted share", "brov_plain_share": "Plain-copy share", "brov_scheduled": "Scheduled copies", "brov_manual": "Manual copies (estimate)", "brov_sched_share": "Scheduled share of plain copies", "brov_retention": "Retention (copies kept)", "brov_retention_fill": "Retention fill", "brov_cover_days": "Cover (days, retention x cadence)", "brov_sched": "Schedule", "brov_on": "On", "brov_off": "Off", "brov_cadence": "Cadence", "brov_daily": "Daily", "brov_weekly": "Weekly", "brov_last_age": "Newest scheduled copy age (hours)", "brov_age_cadence": "Age / cadence (multiple)", "brov_last_size": "Newest scheduled copy size", "brov_sched_bytes": "Scheduled copies total size", "brov_avg_size": "Average scheduled size", "brov_next_in": "Next copy in (hours)", "brov_overdue_h": "Overdue by (hours)", "brov_failures": "Recent scheduled failures", "brov_last_run": "Last scheduled run", "brov_last_attempts": "Last run attempts", "brov_encryption": "Encrypted backup available", "brov_enc_yes": "Yes", "brov_enc_no": "No", "brov_disk": "Disk", "brov_disk_ok": "OK", "brov_disk_low": "Low space — remove old copies or grow the disk", "brov_audit_checked": "Recent events checked", "brov_audit_backup": "Backup events (ok / failed)", "brov_audit_rate": "Backup success rate", "brov_restore_events": "Restore events (checked window)", "brov_restore_ok": "Successful restore events", "brov_actors": "Distinct users doing backups", "brov_rep_sched": "Scheduled copies in report", "brov_rep_diff": "Difference from report (now - report)", "brov_rep_age": "Newest copy age in report (hours)", "brov_rep_failures": "Recent failures in report", "brov_rep_when": "Latest report generated", "brov_open_backup": "Open the backup page", "brov_refresh": "Refresh", "brov_ok_all": "Everything looks fine — no warnings.", "brov_warn_count": "{n} thing(s) to look at —", "brov_warn_none": "No backup copy at all — if the machine dies there is no way back. Make the first copy on the backup page now.", "brov_warn_single": "Only one copy — if it is damaged, nothing remains.", "brov_warn_plain_only": "All copies are plain, none encrypted — anyone holding a copy can read the data.", "brov_warn_sched_off": "The schedule is off — new copies will not be made automatically.", "brov_warn_stale": "The newest scheduled copy is over twice the cadence old — the schedule may be stuck.", "brov_warn_overdue": "The next scheduled copy is overdue.", "brov_warn_failures": "{n} recent scheduled failure(s) on record — check the reason on the backup page.", "brov_warn_audit_fail": "{n} backup failure(s) in the checked events.", "brov_warn_no_restore": "No restore on record in the checked window — recovery looks untested.", "brov_warn_retention_full": "Retention is full — the next copy will prune the oldest.", "brov_warn_disk": "Disk space is low — the next copy may fail.", "brov_warn_partial": "Only the latest 50 events were checked — restore/backup rates cover that window.", "brov_warn_no_report": "No report yet — generate the first one on the reports page.", "nav_jqov": "Queue health", "jqov_title": "Queue health (admin only)", "jqov_note": "How fast the job queue is moving: how many jobs are due now, how long the wait is, how long jobs take to finish, how heavy the retry burden is and when scheduled jobs run next. Only counts, rates and times are shown — never a job name or error detail. Where information is missing it says so plainly.", "jqov_need_login": "Admin login is needed first.", "jqov_need_admin": "You are logged in, but queue health is admin-only. Ask an admin.", "jqov_unknown": "Not known", "jqov_checked": "Jobs checked (latest 50)", "jqov_total": "Total jobs (all states)", "jqov_queued_share": "Queued share", "jqov_running_share": "Running share", "jqov_done_share": "Done share", "jqov_dead_share": "Dead share", "jqov_due_now": "Due now (run time reached)", "jqov_future": "Queued for later", "jqov_next_due": "Next job due", "jqov_wait_avg": "Average wait (minutes)", "jqov_wait_max": "Longest wait (minutes)", "jqov_running_age_max": "Longest-running job (minutes)", "jqov_finished_1h": "Finished in last 1 hour", "jqov_finished_24h": "Finished in last 24 hours", "jqov_throughput": "Throughput (finished per day, estimate)", "jqov_duration_avg": "Average time to finish (minutes)", "jqov_duration_max": "Slowest finish (minutes)", "jqov_attempts_total": "Total attempts (checked jobs)", "jqov_attempts_per": "Attempts per finished job", "jqov_near_limit": "Jobs near attempt limit", "jqov_timeout_avg": "Average time limit (seconds)", "jqov_timeout_max": "Largest time limit (seconds)", "jqov_kinds": "Distinct job kinds (count)", "jqov_top_kind_share": "Most common kind share", "jqov_sched_on": "Schedules on / total", "jqov_sched_next_1h": "Schedules due in next 1 hour", "jqov_sched_next_24h": "Schedules due in next 24 hours", "jqov_sched_overdue": "Overdue schedules", "jqov_interval_min": "Shortest interval (hours)", "jqov_interval_max": "Longest interval (hours)", "jqov_daily_share": "Daily schedule share", "jqov_zombie": "Stuck (zombie) jobs", "jqov_recovered": "Jobs recovered at restart", "jqov_uptime_h": "Server uptime (hours)", "jqov_rep_jobs": "Jobs in latest report (done/dead)", "jqov_rep_when": "Latest report made", "jqov_open_jobs": "Open the Jobs page", "jqov_refresh": "Refresh", "jqov_warn_none": "No job has run yet.", "jqov_warn_due": "{n} jobs are due but still queued — check the pace.", "jqov_warn_wait": "The longest wait is over 1 hour.", "jqov_warn_running": "A job has been running for over 1 hour.", "jqov_warn_dead": "Dead jobs are 25% or more of the total.", "jqov_warn_near": "{n} jobs are near their attempt limit — one more failure ends them.", "jqov_warn_overdue": "{n} schedules are overdue.", "jqov_warn_sched_off": "Schedules exist but none is switched on.", "jqov_warn_zombie": "{n} jobs are stuck (zombie).", "jqov_warn_partial": "Counts cover only the latest 50 jobs.", "jqov_warn_no_report": "No report yet — no cross-check possible.", "jqov_warn_count": "{n} thing(s) to look at:", "jqov_ok_all": "All looks well — no warnings.", "nav_rrov": "Report rhythm", "rrov_title": "Report rhythm (admin only)", "rrov_note": "How regularly reports are made: gaps between reports, missed slots, size trend and how many days retention covers. Counts, rates, sizes and times only — never a report name or error text. Missing data says 'not known'.", "rrov_need_login": "Log in as admin first to see report rhythm.", "rrov_need_admin": "You are logged in, but only an admin can see report rhythm. Ask an admin.", "rrov_unknown": "Not known", "rrov_sched": "Schedule", "rrov_on": "On", "rrov_off": "Off", "rrov_cadence": "Cadence", "rrov_daily": "Daily", "rrov_weekly": "Weekly", "rrov_time": "Daily time", "rrov_next": "Next report", "rrov_overdue": "Overdue", "rrov_next_in": "Hours to next report", "rrov_last_fired": "Schedule last fired", "rrov_last_fired_age": "Last run age (hours)", "rrov_history": "Reports kept", "rrov_mix": "Daily / weekly reports", "rrov_daily_share": "Daily report share", "rrov_span_days": "History span (days)", "rrov_per_week": "Reports per week (rate)", "rrov_avg_gap": "Average gap (hours)", "rrov_median_gap": "Median gap (hours)", "rrov_min_gap": "Shortest gap (hours)", "rrov_max_gap": "Longest gap (hours)", "rrov_gap_ratio": "Rhythm swing (longest / median)", "rrov_on_time_share": "On-time gap share", "rrov_late_gaps": "Late gaps", "rrov_expected": "Expected reports in span", "rrov_missed": "Missed slots (estimate)", "rrov_size_total": "Total size", "rrov_avg_size": "Average size", "rrov_median_size": "Median size", "rrov_min_size": "Smallest size", "rrov_max_size": "Largest size", "rrov_largest_share": "Largest report share", "rrov_oldest_size": "Oldest report size", "rrov_newest_size": "Newest report size", "rrov_growth": "Size trend (newest vs oldest)", "rrov_retention_fill": "Retention fill", "rrov_cover_days": "Retention cover (days, at rate)", "rrov_newest_age": "Newest report age (hours)", "rrov_freshness": "Freshness", "rrov_fresh": "Fresh", "rrov_stale": "Stale", "rrov_failures": "Recent failures", "rrov_failure_rate": "Failure rate", "rrov_fail_dead": "Dead failures", "rrov_max_attempts": "Most attempts", "rrov_deliver": "Deliver to outbox", "rrov_disk": "Disk", "rrov_disk_ok": "OK", "rrov_disk_low": "Low space — remove old reports or grow the disk", "rrov_audit_checked": "Recent events checked", "rrov_audit_report": "Report events (ok / failed)", "rrov_audit_actors": "Distinct report-event actors", "rrov_audit_last_age": "Last report-event age (hours)", "rrov_open_reports": "Open reports page", "rrov_refresh": "Refresh", "rrov_warn_none": "No report yet — there is no rhythm to check.", "rrov_warn_single": "Only one report — at least two are needed to judge rhythm.", "rrov_warn_sched_off": "Schedule is off — no new report will be made automatically.", "rrov_warn_overdue": "The next report is overdue — check the schedule.", "rrov_warn_stale": "The newest report is stale — well behind cadence.", "rrov_warn_late": "{n} gap(s) were over 1.5x cadence — the rhythm broke.", "rrov_warn_missed": "About {n} slot(s) look missed in the span.", "rrov_warn_growth": "Report size more than doubled — data is growing fast, check retention.", "rrov_warn_largest": "One report is over half the total size.", "rrov_warn_retention_full": "Retention is full — old reports will be pruned automatically.", "rrov_warn_failures": "{n} recent report failure(s) — see the reports page.", "rrov_warn_disk": "Disk space is low — report making may stop.", "rrov_warn_audit_fail": "{n} report failure(s) in recent events.", "rrov_warn_partial": "Recent events checked only to the latest 50 — rates are for that window.", "rrov_warn_count": "{n} thing(s) to look at:", "rrov_ok_all": "All looks well — no warnings.", "nav_whdov": "Delivery reach", "whdov_title": "Delivery reach (admin only)", "whdov_note": "How far webhook notices reach: how many tables are covered, which events are watched, how many fields go out, and how heavy delivery load is. Counts, rates and times only — never a webhook name, address or secret. Missing data says 'Not known'.", "whdov_need_login": "Log in as admin first to see delivery reach.", "whdov_need_admin": "You are logged in, but only an admin can see delivery reach. Ask the admin.", "whdov_unknown": "Not known", "whdov_on": "On", "whdov_off": "Off", "whdov_service": "Webhook service", "whdov_enabled_total": "Enabled webhooks (on/total)", "whdov_enabled_share": "Enabled share", "whdov_tables_total": "Tables in all", "whdov_tables_covered": "Tables covered", "whdov_coverage_share": "Table coverage", "whdov_tables_uncovered": "Tables not covered", "whdov_all_tables_hooks": "Webhooks watching all tables", "whdov_scoped_hooks": "Webhooks scoped to chosen tables", "whdov_avg_tables_scoped": "Average tables per scoped webhook", "whdov_max_tables": "Most tables on one webhook", "whdov_distinct_fields": "Distinct fields sent out", "whdov_avg_fields": "Average fields per webhook", "whdov_max_fields": "Most fields on one webhook", "whdov_only_id_share": "Share sending id only", "whdov_ev_created_share": "Share watching new rows", "whdov_ev_updated_share": "Share watching changed rows", "whdov_ev_deleted_share": "Share watching deleted rows", "whdov_avg_events": "Average events per webhook", "whdov_single_event": "Watching only one event", "whdov_all_events_share": "Share watching all three events", "whdov_deliveries_total": "Delivery attempts recorded", "whdov_dead_share": "Dead share of finished attempts", "whdov_pending_per_enabled": "Pending per enabled webhook", "whdov_delivered_per_enabled": "Delivered per enabled webhook", "whdov_outbox_per_pending": "Outbox space per pending notice", "whdov_outbox_headroom": "Outbox headroom", "whdov_thread_headroom": "Delivery threads to spare", "whdov_thread_trouble": "Abandoned plus rejected threads", "whdov_streak_enabled": "Enabled webhooks on a dead streak", "whdov_streak_avg_enabled": "Average dead streak, enabled webhooks", "whdov_newest_age": "Newest webhook age (days)", "whdov_avg_age": "Average webhook age (days)", "whdov_recent30_share": "Share created in the last 30 days", "whdov_audit_checked": "Recent events checked", "whdov_audit_webhook": "Webhook events (ok/failed)", "whdov_audit_kinds": "Distinct webhook event kinds", "whdov_audit_last_age": "Last webhook event age (hours)", "whdov_disk": "Disk", "whdov_disk_ok": "Space is fine", "whdov_disk_low": "Space is low", "whdov_open_webhooks": "Open the Webhooks page", "whdov_refresh": "Refresh", "whdov_ok_all": "All looks well — no warnings.", "whdov_warn_count": "{n} things to look at —", "whdov_warn_none": "No webhooks yet — create the first on the Webhooks page before any notice goes out.", "whdov_warn_service_off": "The webhook service is off — no notices will go out.", "whdov_warn_none_enabled": "No webhook is enabled — notices reach nowhere.", "whdov_warn_uncovered": "{n} tables sit outside every enabled webhook — changes there send no notice.", "whdov_warn_no_delete": "No enabled webhook watches deleted rows — deletions send no notice.", "whdov_warn_dead_share": "Dead share of finished attempts is {n}% — check addresses and receivers.", "whdov_warn_pending": "Pending notices per enabled webhook are high — delivery is falling behind.", "whdov_warn_headroom": "Outbox headroom is low — clear old deliveries or reduce load.", "whdov_warn_streak": "{n} enabled webhooks keep failing — check their addresses.", "whdov_warn_partial": "Only the latest 50 events were checked — older webhook events are not in this count.", "nav_srov": "Search reach", "srov_title": "Search reach (admin only)", "srov_note": "How far search reaches: which tables let everyone/members/admins search, whose circle the searchable columns sit in, how many people can search and how heavy the rows are. Counts and rates only — no table/column names, row data or anyone's email. Where information was not found it says 'could not tell'.", "srov_need_login": "Login is needed first.", "srov_need_admin": "Only an admin can see search reach.", "srov_unknown": "Could not tell", "srov_total": "Total tables", "srov_described": "Tables checked", "srov_unread": "Could not check", "srov_with": "Tables where search works", "srov_without": "Tables without search", "srov_reach_share": "Search-reach share", "srov_public_tables": "Tables everyone can search", "srov_member_tables": "Tables members can search", "srov_admin_tables": "Tables only admins can search", "srov_owner_tables": "Tables where only own rows are searchable", "srov_public_share": "Share of search open to everyone", "srov_member_share": "Share of search reaching members", "srov_owner_share": "Own-rows search share", "srov_searchable_cols": "Searchable columns", "srov_public_cols": "Searchable columns in everyone's circle", "srov_member_cols": "Searchable columns in members' circle", "srov_admin_cols": "Searchable columns in admins' circle", "srov_owner_cols": "Searchable columns in own-rows circle", "srov_text_searchable": "Searchable text columns", "srov_text_share": "Text share of searchable columns", "srov_indexed_searchable": "Indexed searchable columns", "srov_indexed_share": "Indexed share of searchable columns", "srov_hidden_searchable": "Hidden searchable columns", "srov_avg_cols": "Average searchable columns per searchable table", "srov_max_cols": "Most searchable columns in one table", "srov_largest_share": "Largest table's share of search", "srov_single_col": "Tables with only one searchable column", "srov_wide_tables": "Tables with three or more searchable columns", "srov_users_total": "Total people", "srov_users_active": "Active people", "srov_users_admins": "Active admins", "srov_users_members": "Active members", "srov_people_per_table": "Active people per searchable table", "srov_all_rows": "Total rows (from space count)", "srov_all_bytes": "Total counted space (bytes)", "srov_rows_per": "Rows per searchable table (estimate)", "srov_bytes_per_col": "Space per searchable column (bytes, estimate)", "srov_report_tables": "Tables in the latest report", "srov_report_rows": "Rows in the latest report", "srov_report_diff": "Row difference from the report", "srov_report_age": "Age of the latest report (hours)", "srov_audit_checked": "Latest events checked", "srov_audit_table": "Table events (succeeded/failed)", "srov_audit_actors": "Distinct people in table events", "srov_disk": "Disk", "srov_disk_ok": "Space is fine", "srov_disk_low": "Space is low", "srov_open_search": "Open the search-everything page", "srov_refresh": "See the latest state", "srov_ok_all": "All looks fine — no warnings.", "srov_warn_count": "{n} things to look at —", "srov_warn_none": "There are no tables yet — nothing to search. Create a table first.", "srov_warn_no_reach": "Search cannot work in any table — add a searchable column.", "srov_warn_without": "Search cannot work in {n} tables — search there will stay incomplete.", "srov_warn_public": "{n} tables let everyone search — check that is intended and no private data is open.", "srov_warn_hidden": "{n} searchable columns are hidden — hidden data may surface through search, check it.", "srov_warn_single": "Over half the searchable tables have only one searchable column — search will stay thin.", "srov_warn_concentration": "Over half of search sits in one table — the other tables will lag in search.", "srov_warn_no_member": "There are members but no table lets members search — member search will stay empty.", "srov_warn_partial": "Only the first 50 tables were checked — the rest are not in this count.", "srov_warn_audit_partial": "Only the latest 50 events were checked — older table events are not in this count.", "srov_warn_audit_fail": "{n} table events failed — look at recent activity.", "srov_warn_disk": "Disk space is low — search copies take space, remove backups or grow the disk.", "srov_warn_no_report": "No report has been made yet — rows cannot be cross-checked.", "srov_warn_stale_report": "The latest report is old — the row difference cannot be trusted.",
    "reports_title": "Reports — daily/weekly counts (admin only)",
    "reports_note": "At the chosen time the server builds a counts-only report: total/new/changed rows per table, users, files and backup status. It holds no row data, emails or file names. The report stays on this machine — it is never emailed out by itself.",
    "report_enabled": "Turn on automatic reports",
    "report_time": "Time (e.g. 08:00 in the morning)",
    "report_retention": "Reports to keep (1-100)",
    "report_retention_note": "Older reports beyond this are deleted automatically.",
    "report_deliver": "Also copy to the local outbox (.eml, never leaves this machine)",
    "report_save": "Save report schedule", "report_saved": "Report schedule saved.",
    "report_run_now": "Make a report now",
    "report_run_queued": "Report job queued. Check again shortly.",
    "report_next": "Next report", "report_latest": "Latest report",
    "report_none": "No report has been made yet.",
    "report_history": "Older reports",
    "report_pruned": "{n} old reports deleted.",
    "report_invalid": "Report schedule settings are not valid. Check the time and number.",
    "nav_webhooks": "Webhooks",
    "webhooks_title": "Webhooks — notify outside when data changes (admin only)",
    "webhooks_note": "When a row is created, changed or deleted, GharBase sends a small message to your address. Only a full public https address works (port 443) — private/local addresses (home network, localhost) are refused by the server. Only the fields you choose plus the row id leave; a hidden column never leaves.",
    "webhook_secret_title": "Signing secret — shown only once",
    "webhook_secret_warning": "Copy it now and keep it safe at the receiver. This secret will never be shown again — if lost, rotate to a new one and the old one stops at once.",
    "webhook_secret_label": "Secret (copy it)",
    "webhook_secret_copy": "Copy",
    "webhook_secret_hide": "Copied, hide it",
    "webhook_secret_copied": "Secret copied.",
    "webhook_secret_copy_manual": "Copy failed — select the secret and copy it yourself.",
    "webhook_create_title": "Create a webhook",
    "webhook_edit_title": "Edit webhook",
    "webhook_name": "Name (e.g. dukaan-suchna)",
    "webhook_address": "Address (public https address)",
    "webhook_address_placeholder": "hooks.example.com/gharbase",
    "webhook_address_note": "Write the full address starting with https. A private/local address (like a 192.168 one or localhost) will not work — delivery will be refused.",
    "webhook_address_keep_note": "The secret part of the address (after ?) is hidden. Leave the address empty to keep the old one; type a new address to replace it.",
    "webhook_events": "When to notify",
    "webhook_event_created": "Row created (row.created)",
    "webhook_event_updated": "Row updated (row.updated)",
    "webhook_event_deleted": "Row deleted (row.deleted)",
    "webhook_tables": "On which tables (comma separated; empty = all tables)",
    "webhook_fields": "Which fields leave (comma separated; empty = id only)",
    "webhook_fields_note": "Fewer fields is safer. A hidden column never leaves, even if chosen.",
    "webhook_enabled": "Keep enabled",
    "webhook_create_btn": "Create webhook",
    "webhook_save_btn": "Save changes",
    "webhook_cancel_edit": "Cancel editing",
    "webhooks_list_title": "Your webhooks",
    "webhooks_empty": "No webhooks yet. Create the first one above — until a webhook exists, no call goes out.",
    "webhooks_counts": "{n} webhooks · {pending} deliveries waiting · {dead} dead",
    "webhook_on": "On",
    "webhook_off": "Off",
    "webhook_all_tables": "All tables",
    "webhook_only_id": "Id only",
    "webhook_dead_streak": "{n} deliveries in a row have died — check the address, or the webhook will switch itself off.",
    "webhook_edit": "Edit",
    "webhook_disable": "Disable",
    "webhook_enable": "Enable",
    "webhook_test": "Send test",
    "webhook_rotate": "New secret (rotate)",
    "webhook_delete": "Delete",
    "webhook_deliveries": "Recent deliveries",
    "webhook_deliveries_none": "No deliveries yet.",
    "webhook_confirm_rotate": "The old secret stops at once and the new one is shown only once. The receiver must be given the new secret. Sure?",
    "webhook_confirm_delete": "This webhook will be deleted for good and waiting deliveries will stop. Sure?",
    "webhook_confirm_disable": "This webhook will be disabled — notifications will stop. You can enable it again. Sure?",
    "webhook_created": "Webhook created. Copy the secret now — it will not be shown again.",
    "webhook_saved": "Webhook saved.",
    "webhook_deleted": "Webhook deleted.",
    "webhook_disabled_done": "Webhook disabled.",
    "webhook_enabled_done": "Webhook enabled.",
    "webhook_need_event": "Choose at least one event — when to notify.",
    "webhook_test_delivered": "Test delivered (HTTP {code}).",
    "webhook_test_retry": "Test not delivered yet — the server will retry by itself. See recent deliveries.",
    "webhook_test_dead": "Test died — check the address or receiver.",
    "webhook_test_other": "Test status: {status}",
    "webhook_delivery_line": "{event} · {status} · attempts {attempts}",
    "webhook_status_delivered": "Delivered",
    "webhook_status_pending": "Waiting",
    "webhook_status_sending": "Sending",
    "webhook_status_dead": "Dead",
    "report_view": "View", "report_viewing": "Showing this report",
    "report_refresh": "Refresh status",
    "report_download": "Download report as .txt",
    "report_ready": "The new report is ready.",
    "report_waiting": "Report is being made…",
    "report_text_label": "Full report (Hindi text)",
    "report_privacy_view": "Below is counts only — no row data, emails, file names or hidden-column names are in it.",
    "report_period_daily": "Last 24 hours", "report_period_weekly": "Last 7 days",
    "report_made_at": "Made", "report_tables": "Tables",
    "report_rows_total": "Total rows", "report_rows_new": "New rows",
    "report_rows_updated": "Changed rows", "report_users": "Users (active/total)",
    "report_users_new": "New users", "report_files": "Files",
    "report_files_new": "New files", "report_jobs": "Jobs (queued/running/done/dead)",
    "report_backup_age": "Last scheduled backup (hours ago)",
    "report_backup_none": "No scheduled backup has been made yet",
    "report_backup_failures": "Recent backup failures",
    "report_table_line": "Total {total} · new {new} · changed {updated}",
    "report_skipped": "{n} table(s) not in the report — name/structure check failed.",
    "report_no_tables": "There are no tables yet.",
    "report_health": "Status: {status} · next report: {next} · last report: {last} · reports kept: {n}",
    "report_health_ok": "All looks well — no warnings.",
    "report_warn_off": "Automatic reports are off — no new report will be made by itself.",
    "report_warn_no_report": "No report has been made yet.",
    "report_warn_backup_none": "No scheduled backup yet — check the backup schedule.",
    "report_warn_backup_stale": "The last scheduled backup was {n} hours ago — check the backup schedule.",
    "report_warn_failures": "{n} recent backup failures.",
    "report_warn_dead_jobs": "{n} jobs have died — see the Jobs page.",
    "report_preview_off": "This means: automatic reports stay off; only reports you make by hand will appear.",
    "report_preview_daily": "This means: a report every day at {time}, keeping the last {n} reports.",
    "report_preview_weekly": "This means: a report every {weekday} at {time}, keeping the last {n} reports.",
    "report_copy": "Copy the report", "report_copied": "Report copied — paste it anywhere.",
    "report_copy_manual": "Copy failed — open the full report below and copy it yourself.",
    "report_filter_label": "Search by date", "report_filter_cadence": "How often",
    "report_filter_all": "All", "report_showing": "Showing {shown} / {total} reports",
    "report_no_match": "No report matches this search.",
    "report_empty_step1": "Above, turn on automatic reports and pick a time.",
    "report_empty_step2": "Press \"Save report schedule\".",
    "report_empty_step3": "Or press \"Make a report now\" to see one right away.",
    "report_tables_sorted": "Tables with the most new/changed rows come first.",
    "report_just_now": "just now", "report_ago_min": "{n} minutes ago",
    "report_ago_hour": "{n} hours ago", "report_ago_day": "{n} days ago",
    "logged_in": "Logged in.", "logged_out": "Logged out.",
    "need_login": "Please log in first.", "generic_error": "Something went wrong. Try again.",
    "network_error": "Could not reach the server. Is it running?",
    "fill_required": "Fill in the required fields.", "pick_file": "Choose a file first.",
    "search_column": "Search in column", "search_rows": "Search rows",
    "search_btn": "Search", "search_clear": "Clear search",
    "search_mode": "Search mode", "search_mode_all": "All words must match",
    "search_mode_phrase": "Exact phrase",
    "search_mode_hi": "Hindi-aware (synonyms/Hinglish)",
    "search_placeholder": "e.g. kitab mohalla",
    "search_hint": "All words: every word must match, in any order. Exact phrase: words must appear together in that order. Short words (under 3 letters, like घर) still work; they can be slower on a big table. Hindi-aware: kitab finds पुस्तक, nukta differences forgiven.",
    "rows_no_results": "No rows match this search. Clear it and try again.",
    "unique_warning": "Warning: a unique column is unique across ALL owners — a conflict can reveal the value exists in another owner's row. Do not make phone/email unique on an owner-only table.",
    "prev_page": "← Previous page", "next_page": "Next page →",
    "page_size": "Rows per page",
    "page_info": "Showing {from}–{to} of {total} rows (page {page}/{pages})",
    "invalid_name": "Names must start with a lowercase letter and use only lowercase letters, digits or _ (e.g. grahak).",
    "duplicate_column": "The same column name cannot be used twice.",
    "err_unauthenticated": "Please log in first.",
    "err_invalid_credentials": "Email or password is wrong.",
    "err_step_up_failed": "Confirmation password is wrong. You are still logged in -- try again with the correct password.",
    "err_forbidden": "You do not have permission for this.",
    "err_rate_limited": "Too many attempts. Wait a bit and try again.",
    "err_internal": "Something went wrong on the server. Try again.",
    "nav_keys": "API Keys",
    "nav_jobs": "Jobs",
    "keys_title": "API Keys — keys for your app",
    "keys_note": "A key is like a password: whoever has it can reach your tables. It is shown only once — copy it somewhere safe as soon as it is created.",
    "key_reveal_title": "Your new key — shown only once",
    "key_reveal_warning": "Copy it now. This key will never be shown again — if you lose it, you must create a new one. Do not share it with anyone.",
    "key_raw_label": "Key (copy it)",
    "key_copy": "Copy",
    "key_hide": "Copied, hide it",
    "key_copied": "Key copied.",
    "key_copy_manual": "Copy failed — select the key and copy it yourself.",
    "key_create_title": "Create a new key",
    "key_name": "Key name (e.g. dukaan-app)",
    "key_scopes": "Choose permissions (scopes)",
    "key_scope_action": "What it may do",
    "scope_read": "Read only (read)",
    "scope_write": "Read + write (write)",
    "scope_admin": "Full control (admin)",
    "key_scope_table": "On which table",
    "scope_all_tables": "All tables",
    "key_scope_add": "+ Add this permission",
    "key_scopes_empty": "No permission chosen yet. Choose at least one — fewer is safer.",
    "key_admin_scope_note": "Only an admin can create a key with admin permission.",
    "key_ttl": "How long the key lasts",
    "key_ttl_30": "30 days",
    "key_ttl_90": "90 days",
    "key_ttl_365": "365 days",
    "key_ttl_never": "Never expires (dangerous)",
    "key_ttl_never_warning": "Warning: a key that never expires will work forever if stolen. A time-limited key is safer.",
    "key_rate": "Maximum requests per minute",
    "key_create_btn": "Create key",
    "keys_list_title": "Your keys",
    "keys_empty": "No keys yet. Create the first one above.",
    "key_created": "Created",
    "key_expires": "Expires",
    "key_never_expires": "Never expires",
    "key_expired": "Expired",
    "key_revoked": "Revoked",
    "key_active": "Active",
    "key_last_used": "Last used",
    "key_never_used": "Never used",
    "key_owner": "Owner",
    "key_rotate": "Rotate (new key)",
    "key_revoke": "Revoke",
    "confirm_rotate_key": "The old key stops working immediately and the new key is shown only once. Sure?",
    "confirm_revoke_key": "This key stops working immediately. Any app using it will break. Sure?",
    "key_revoked_done": "Key revoked.",
    "key_need_scope": "Choose at least one permission.",
    "jobs_title": "Jobs — background work",
    "jobs_note": "These are the server's own jobs (session cleanup, backup, rate-limit pruning). This page is admin-only.",
    "job_queued": "Queued",
    "job_running": "Running",
    "job_done": "Done",
    "job_dead": "Dead",
    "job_zombie": "Stuck (zombie)",
    "jobs_zombie_warning": "Warning: {n} job(s) are stuck past their time limit. Their thread is still running and cannot be stopped — only a server restart clears it.",
    "jobs_registered": "Jobs registered in the server",
    "jobs_refresh": "Refresh",
    "jobs_list_title": "Recent jobs",
    "job_name": "Job",
    "job_status": "Status",
    "job_attempts": "Attempts",
    "job_created": "Created",
    "job_finished": "Finished",
    "job_error": "Last error",
    "jobs_empty": "No jobs have run yet.",
    "schedules_title": "Scheduled jobs",
    "schedules_empty": "No schedules.",
    "schedule_every": "Every {n} seconds",
    "schedule_daily": "Daily at {time}",
    "schedule_next": "Next",
    "schedule_last": "Last fired",
    "schedule_on": "On",
    "schedule_off": "Off",
    "status_queued": "Queued",
    "status_running": "Running",
    "status_done": "Done",
    "status_dead": "Dead",
    "pagination_label": "Change page", "yes": "Yes", "no": "No",
    "empty_option": "Leave empty", "required_word": "required",
    "nav_account": "Security (Account)",
    "account_title": "Security — password, sessions and MFA",
    "account_note": "Changing your password or logging out everywhere makes a stolen session useless immediately.",
    "change_password_title": "Change password",
    "change_password_warning": "Warning: changing your password immediately ends all old sessions and revokes all your API keys. This session continues with a fresh cookie. Apps using your API keys will stop working — you will need to create new keys.",
    "current_password": "Current password",
    "new_password": "New password",
    "new_password_again": "Type the new password again",
    "change_password_btn": "Change password — old sessions and keys will be revoked",
    "confirm_change_password": "Sure? All old sessions and all API keys will be revoked. You will need to create new keys.",
    "password_mismatch": "The new password differs between the two fields. Type it again.",
    "password_same": "Choose a new password different from the current one.",
    "password_changed_done": "Password changed. All old sessions ended and {n} API key(s) were revoked. Create new keys where needed.",
    "password_changed_login": "Password changed. Please log in again.",
    "logout_all_title": "Log out everywhere",
    "logout_all_note": "Every device session ends immediately — including this device. You will have to log in again. API keys are not revoked by this.",
    "logout_all_btn": "Log out everywhere",
    "confirm_logout_all": "Sure? You will be logged out on every device, including this one. You will have to log in again.",
    "logged_out_all": "Logged out everywhere ({n} session(s) ended). Please log in again.",
    "users_title": "Users (admin only)",
    "users_note": "Deactivating a user immediately ends their sessions, revokes their API keys, and blocks login. Reactivating does not bring old sessions/keys back — the user logs in fresh.",
    "users_empty": "No users found.",
    "user_role_admin": "admin (owner)",
    "user_role_member": "member",
    "user_active": "Active",
    "user_inactive": "Deactivated",
    "user_you": "This is you",
    "user_created": "Created",
    "user_deactivate": "Deactivate",
    "user_activate": "Activate",
    "confirm_deactivate_user": "Sure? {email}'s sessions and API keys will be revoked immediately and login will be blocked.",
    "confirm_activate_user": "Sure? {email} will be able to log in again, but old sessions and API keys will not come back.",
    "user_deactivated_done": "{email} deactivated. {n} API key(s) were also revoked.",
    "user_activated_done": "{email} activated. Old sessions/keys did not come back — a fresh login is needed.",
    "csv_import_title": "Import from CSV",
    "csv_import_note": "Save as CSV UTF-8 from Excel/Sheets and choose the file. A dry-run check runs first — nothing is written. Map each header to a column, review the bad rows, then import. Limits: 5 MiB, 10,000 rows. A formula cell (starting with =) is refused at upload for safety.",
    "csv_file": "Choose a CSV file (.csv)",
    "csv_preview_btn": "Check first (dry-run)",
    "csv_mapping_title": "Which column does each header go to?",
    "csv_ignore": "Ignore",
    "csv_repreview_btn": "Re-check with this mapping",
    "csv_warnings_title": "Please note",
    "csv_errors_title": "Bad rows — these will not import",
    "csv_sample_title": "Preview — first valid rows",
    "csv_mode": "If there are errors?",
    "csv_mode_all": "All or nothing — import nothing if any row is bad",
    "csv_mode_skip": "Skip bad rows and import the rest",
    "csv_import_btn": "Import",
    "csv_summary": "{total} rows in all: {valid} valid, {errors} errors. This is only a check — nothing has been written yet.",
    "csv_done": "{n} rows imported.",
    "csv_none_imported": "Nothing was imported. Fix the errors above and try again.",
    "csv_row_word": "Row",
    "csv_need_preview": "Choose a CSV file and run the check first.",
    "csv_confirm": "Sure? Valid rows will be added to this table as yours.",
    "mfa_status_on": "MFA is on.",
    "mfa_status_off": "MFA is off.",
    "mfa_status_pending": "MFA enrolment started but is not confirmed. Enter the authenticator code below to finish, or use your password to make a new secret.",
    "mfa_recovery_left": "Recovery codes left: {n}",
    "mfa_enrol_title": "Turn on MFA",
    "mfa_enrol_note": "First give your password. Then a secret is shown only once — type it into your authenticator app by hand; no QR code is made. Never send the secret to anyone.",
    "mfa_password": "Your password",
    "mfa_enrol_btn": "Create secret",
    "mfa_secret_title": "Your secret — shown only once",
    "mfa_secret_warning": "Put it in your authenticator app now. This secret will not be shown again. If you lose it, you must make a new secret.",
    "mfa_secret_label": "Secret (copy it)",
    "mfa_uri_label": "otpauth link (if your app asks)",
    "mfa_copy": "Copy",
    "mfa_copied": "Copied.",
    "mfa_copy_manual": "Copy failed — select it and copy by hand.",
    "mfa_hide_secret": "Done, hide the secret",
    "mfa_confirm_title": "Confirm with a code",
    "mfa_confirm_note": "Enter the 6-digit code from your authenticator app. Confirming closes all your other sessions and revokes all your API keys — you will need to create new keys afterwards.",
    "mfa_code": "Authenticator code",
    "mfa_confirm_btn": "Confirm — turn on MFA",
    "mfa_enabled_done": "MFA is on. Your recovery codes are below — write them down now.",
    "mfa_recovery_title": "Recovery codes — shown only once",
    "mfa_recovery_warning": "Write these on paper and keep them somewhere safe. If you lose your phone, these are your way back in. Each code works once, and they will not be shown again.",
    "mfa_recovery_label": "Recovery codes (copy them)",
    "mfa_hide_recovery": "Written down, hide the codes",
    "mfa_disable_title": "Turn off MFA",
    "mfa_disable_note": "Turning it off needs your password and a valid code. After that, login needs only the password, and your other sessions and all API keys close.",
    "mfa_disable_btn": "Turn off MFA",
    "mfa_disable_confirm": "MFA will turn off and login will need only the password. Are you sure?",
    "mfa_disabled_done": "MFA is off.",
    "mfa_regen_title": "Make new recovery codes",
    "mfa_regen_note": "Needs your password and a valid code. Making new codes immediately cancels all old recovery codes, closes your other sessions and revokes all your API keys.",
    "mfa_regen_btn": "Make new recovery codes",
    "mfa_regen_confirm": "All old recovery codes and all your API keys will stop working. Are you sure?",
    "mfa_regen_done": "New recovery codes made — they are below, write them down now.",
    "mfa_login_title": "Second check — enter a code",
    "mfa_login_note": "Your password is correct. Now enter the 6-digit authenticator code, or use one recovery code.",
    "mfa_login_expires": "This chance expires in about {n} minutes.",
    "mfa_login_code": "Code (authenticator or recovery)",
    "mfa_login_btn": "Log in with code",
    "mfa_login_cancel": "Cancel, log in again",
    "mfa_admin_title": "Admin: reset someone's MFA",
    "mfa_admin_note": "Only when someone has lost both their phone and recovery codes. Reset removes their MFA and closes all their sessions; the password does not change, so reset alone logs nobody in.",
    "mfa_admin_reset": "Reset MFA",
    "mfa_admin_confirm": "Reset MFA for {email} and close all their sessions? The password will not change. Are you sure?",
    "mfa_admin_done": "MFA reset done. They can log in with their password and set up MFA again.",
    "mfa_admin_self_done": "Your MFA was reset and your session closed. Please log in again.",
    "mfa_admin_password_prompt": "Enter your admin password to confirm:",
    "mfa_admin_code_prompt": "Enter your authenticator or recovery code to reset your own MFA:",
    "mfa_user_you": "This is you",
    "mfa_users_empty": "No users found.",
    "mfa_role_admin": "admin",
    "mfa_role_member": "member",
    "csv_export_title": "Download as CSV",
    "csv_export_note": "The rows of this table that you may see, as a CSV file for Excel/Sheets. Formula-like cells (starting with =) are sent as text — the spreadsheet will not run them. Limit: 10,000 rows; beyond that the file is partial and says so below.",
    "csv_export_btn": "Download CSV",
    "csv_export_done": "Downloaded {n} rows (of {total}).",
    "csv_export_truncated": "Note: the file is partial — {n} rows included, {total} in total. The limit is 10,000 rows.",
    "footer": "GharBase is open source (MIT). Your data stays on your laptop — no lock-in, no telemetry."
  }
};

var COLUMN_TYPES = ["text", "int", "real", "bool", "datetime", "json", "reference"];
var state = {
  lang: "hi", user: null, csrf: "", statusState: "checking",
  tables: [], currentTable: null, editingRowId: null,
  rowsPage: 1, rowsPageSize: 10, rowsTotal: 0,
  rowsOffsets: [0], rowsOffsetUsed: 0,
  rowsSearchColumn: "", rowsSearchQuery: "", rowsSearchMode: "search",
  lastRows: [], lastFiles: [], lastBackups: [], backups: [],
  lastSchedule: null, lastReportSchedule: null, reportViewing: null,
  quota: null, lastActivity: null, lastHealth: null,
  lastSettings: null, settingsSeq: 0,
  lastUsersOverview: null, usersSeq: 0,
  lastTablesOv: null, tablesOvSeq: 0,
  lastFilesOv: null, filesOvSeq: 0,
  lastJobsOv: null, jobsOvSeq: 0,
  lastBackupOv: null, backupOvSeq: 0,
  lastWhOv: null, whOvSeq: 0,
  lastRepOv: null, repOvSeq: 0, lastSearchOv: null, searchOvSeq: 0,
  lastActOv: null, actOvSeq: 0,
  lastHealthOv: null, healthOvSeq: 0,
  lastSetOv: null, setOvSeq: 0,
  lastUsOv: null, usOvSeq: 0,
  lastSchOv: null, schOvSeq: 0,
  lastStOv: null, stOvSeq: 0,
  lastJhOv: null, jhOvSeq: 0,
  lastBhOv: null, bhOvSeq: 0,
  lastWhhOv: null, whhOvSeq: 0,
  lastRhOv: null, rhOvSeq: 0,
  lastShOv: null, shOvSeq: 0,
  lastAhOv: null, ahOvSeq: 0,
  lastMhOv: null, mhOvSeq: 0,
  lastShhOv: null, shhOvSeq: 0,
  lastPhOv: null, phOvSeq: 0,
  lastSchhOv: null, schhOvSeq: 0,
  lastJqOv: null, jqOvSeq: 0,   lastBrOv: null, brOvSeq: 0,
  lastSthOv: null, sthOvSeq: 0,
  lastWhdOv: null, whdOvSeq: 0,
  lastSrOv: null, srOvSeq: 0,
  lastRrOv: null, rrOvSeq: 0,
  lastKeys: [], chosenScopes: [], lastJobs: null, lastUsers: [],
  lastWebhooks: [], lastWebhookDeliveries: {}, editingWebhookId: null,
  restoreVerifiedKey: null, keepFlash: false,
  csvFileId: null, csvPreview: null,
  wizTask: "import", wizFileId: null, wizPreview: null,
  wizTables: [], wizBackups: [],
  mfaStatus: null, mfaUsers: [], mfaChallenge: "", mfaChallengeExpires: 0,
  lastBoard: null, boardFetchedAt: null, boardLoaded: false,
  ledgerDoc: "ledger", ledgerCache: {}, ledgerSeq: 0,
  ledgerPages: { ledger: 1, board: 1, books: 1 }, ledgerPageInfo: null,
  ledgerQuery: "", ledgerSearchTimer: null
};
/* Audit24 auth M1: per-user generation (epoch). Every clear of
   per-user state and every new session bumps it; per-user loaders
   capture it before fetching and discard a response (or error)
   that lands after the bump, so a pre-logout response can never
   repopulate a cleared or different user's SPA on a shared
   browser. Public board/ledger state and the public liveness
   dot (loadHealth) are not per-user and are not guarded; the
   admin health PAGE detail (loadHealthPage, Audit25 auth L1)
   is per-user and is guarded. Audit25 auth M1: the same guard covers
   secret-revealing / downloading mutation completions (raw API
   key, MFA secret + recovery codes, webhook signing secret,
   backup/CSV downloads): those handlers capture the epoch before
   the await (and re-check after askSecret, so a stale act is not
   even sent under a new session) and discard a stale completion
   whole -- no reveal, no download click, no flash, no error.
   api() also marks an error stalePerUser when the epoch moved
   during flight, and handleErr drops it, so a late mutation
   error cannot clear a newer user's SPA or bounce them to
   #/login. Identity-rotating acts themselves (login, setup,
   logout, change-password, MFA confirm/disable/regen session
   rotation) still apply their own handling; only their reveal
   payloads are stale-checked. Audit26 auth M1: the same guard
   covers the CSV preview/import family (rows page + wizard,
   incl. the upload -> preview chain) and the starter-pack
   table-create chain, whose completions render sample row
   values / keep POSTing under whatever session is current;
   stale completions are discarded whole and the chain stops
   between steps.
   Audit26 auth L1: identity-rotating acts (login,
   MFA login, setup, logout/logout-all, change-password, MFA
   admin reset) capture the epoch AND the user id at start via
   captureIdentityAct() and drop a stale completion whole --
   SPA identity/CSRF/hash must not follow a late Set-Cookie
   (JS cannot retract that cookie; that caveat stands).
   Audit26 auth L2: the same epoch capture/discard covers the
   non-secret mutation completions that flash/render admin
   metadata (restore verify, backup create x4, deactivate/
   activate). Audit27 auth M1: the same guard covers the
   backup/report schedule-save handlers, whose completions
   render admin schedule metadata (last backup/failures,
   report history) and chain loadBackups; capture at handler
   start, recheck after askSecret, discard stale whole.
   activate). Audit27 auth L1/L2/L3: the remaining mutation
   completions (webhook enable/disable/test/delete, API-key
   revoke, row create/patch/delete, file delete/upload,
   create-table, MFA disable), their askSecret step-ups
   (re-checked before send), and the poll/timer/probe chains
   (report-run poll, backup schedule-run timer,
   probeStartFirstRow) capture the epoch the same way; a stale
   completion flashes/reloads/resets nothing and a stale chain
   stops before its next request. Audit28 auth L1: clipboard-copy
   completions (report, API key, MFA secret/recovery via
   copyFromInput, webhook secret) and the reference-picker
   debounce capture the epoch at click/input; a stale clipboard
   completion is dropped whole (no flash, no manual() focus/
   error/details) and a stale debounce issues no fetch. */
var perUserGeneration = 0;
function perUserEpoch() { return perUserGeneration; }
function perUserStale(epoch) { return epoch !== perUserGeneration; }
/* Audit26 auth L1: an identity act is current only while the
   epoch is unmoved and the SPA user is still who it was when
   the act started (anon for login/setup, the actor for
   logout/change-password). The id check also catches a user
   swap that landed without a clear bumping the epoch. */
function captureIdentityAct() {
  var epoch = perUserEpoch();
  var uid = state.user ? String(state.user.id) : null;
  return function () {
    var now = state.user ? String(state.user.id) : null;
    return !perUserStale(epoch) && now === uid;
  };
}

function t(key) { return STRINGS[state.lang][key] || STRINGS.hi[key] || key; }
function el(id) { return document.getElementById(id); }
function make(tag, className, text) {
  var node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

function flash(key) { flashText(t(key)); }
function flashText(text) {
  var box = el("flash"); box.hidden = false; box.textContent = text;
  el("error-box").hidden = true; state.keepFlash = true;
}
/* Audit23 auth L2: a backup that skipped files must not read as
   plain success. Names come from the server (bounded there);
   rendered via textContent/flashText only. Returns "" when
   nothing was skipped. */
function backupSkippedWarning(data) {
  if (!data) return "";
  var changed = Array.isArray(data.skipped_changed_during_backup)
    ? data.skipped_changed_during_backup : [];
  var nonRegular = Array.isArray(data.skipped_non_regular)
    ? data.skipped_non_regular : [];
  var n = (Number(data.skipped_changed_count) || changed.length) +
    (Number(data.skipped_non_regular_count) || nonRegular.length);
  if (!n) return "";
  var names = changed.concat(nonRegular).slice(0, 20).join(", ");
  return t("backup_skipped_warn").replace("{n}", n)
    .replace("{names}", names);
}
function flashBackupDone(data, doneKey) {
  var warn = backupSkippedWarning(data);
  if (warn) flashText(warn); else flash(doneKey);
  return warn;
}
function showError(message) {
  var box = el("error-box"); box.hidden = false; box.textContent = message;
  el("flash").hidden = true; state.keepFlash = true;
}
/* Task 70: mark the offending field and move focus to it, so a
   validation error is not only a banner far from the field. */
function markInvalid(input) {
  if (!input) return;
  input.setAttribute("aria-invalid", "true");
  /* Task 319: point the field at the error banner so a screen
     reader reads the reason with the field, not only far away at
     the top of the page. Any existing description is kept and
     restored once the user starts fixing the field. */
  var priorDescribedBy = input.getAttribute("aria-describedby");
  var describedBy = (priorDescribedBy ? priorDescribedBy + " " : "")
    + "error-box";
  if (!/(^| )error-box( |$)/.test(priorDescribedBy || "")) {
    input.setAttribute("aria-describedby", describedBy);
  }
  input.addEventListener("input", function clearInvalid() {
    input.removeAttribute("aria-invalid");
    if (priorDescribedBy) {
      input.setAttribute("aria-describedby", priorDescribedBy);
    } else {
      input.removeAttribute("aria-describedby");
    }
    input.removeEventListener("input", clearInvalid);
  });
  input.focus();
}
function firstEmpty(ids) {
  for (var i = 0; i < ids.length; i++) {
    if (!el(ids[i]).value.trim()) return el(ids[i]);
  }
  return null;
}
/* Disable a button while its request is in flight (double-submit guard).
   Disabling the focused button drops focus to <body>; restore it on
   settle if nothing else took focus meanwhile (Task 70). */
function busy(button, promise) {
  var wasFocused = button && document.activeElement === button;
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  if (button) button.disabled = true;
  function settle() {
    if (!button) return;
    button.disabled = false;
    /* A stale completion must not steal focus in a newer session. */
    if (!perUserStale(epoch) && wasFocused &&
        document.activeElement === document.body &&
        !button.hidden && button.offsetParent !== null) button.focus();
  }
  return promise.then(function (v) { settle(); return v; },
                      function (e) { settle(); throw e; });
}
function errorMessage(body) {
  if (body && body.error) {
    var field = state.lang === "hi" ? "message_hi"
      : state.lang === "hinglish" ? "message_hinglish" : "message_en";
    if (body.error[field]) return body.error[field];
    if (body.error.code && STRINGS[state.lang]["err_" + body.error.code]) {
      return STRINGS[state.lang]["err_" + body.error.code];
    }
    if (body.error.message_hinglish) return body.error.message_hinglish;
    if (body.error.message_en) return body.error.message_en;
    if (body.error.message) return body.error.message;
  }
  return t("generic_error");
}

/* One fetch helper for the envelope. Same-origin only; credentials included
   so the HttpOnly session cookie travels. Mutations carry the CSRF header
   (token from auth responses only; Audit2 Low 11 removed the dead
   gb_csrf cookie fallback the server never set). */
function api(method, path, payload, isFormData, stillCurrent) {
  /* Audit26 auth L1: identity acts pass stillCurrent (from
     captureIdentityAct); a completion that is no longer
     current must not adopt its CSRF token into the newer
     session, and its error is marked stale like an
     epoch-moved one so handleErr drops it. */
  var epoch = perUserEpoch();
  var headers = { "Accept": "application/json" };
  var options = { method: method, headers: headers, credentials: "same-origin" };
  if (method !== "GET" && method !== "HEAD") {
    var token = state.csrf;
    if (token) headers["X-CSRF-Token"] = token;
  }
  if (payload !== undefined && payload !== null) {
    if (isFormData) { options.body = payload; }
    else { headers["Content-Type"] = "application/json"; options.body = JSON.stringify(payload); }
  }
  return fetch(path, options).then(function (response) {
    return response.json().catch(function () { return null; }).then(function (body) {
      if (!body || body.ok !== true) {
        var err = new Error(errorMessage(body));
        err.status = response.status; err.body = body;
        /* Audit25 auth M1: epoch moved in flight -> stale error. */
        if (perUserStale(epoch)
            || (stillCurrent && !stillCurrent())) {
          err.stalePerUser = true;
        }
        throw err;
      }
      /* Audit24 auth M1: a stale response must not re-adopt the
         previous session CSRF token into cleared/new-user state. */
      if (body.data && body.data.csrf_token && !perUserStale(epoch)
          && (!stillCurrent || stillCurrent())) {
        state.csrf = body.data.csrf_token;
      }
      return body.data;
    });
  }, function () {
    var err = new Error(t("network_error"));
    if (perUserStale(epoch)
        || (stillCurrent && !stillCurrent())) {
      err.stalePerUser = true;
    }
    throw err;
  });
}
/* Task 293: not every 401 means the session died. A wrong step-up
   (confirmation) password, a wrong current password, or a wrong MFA
   code inside a live session is also 401 (step_up_failed /
   invalid_credentials / mfa_invalid) -- bouncing those to #/login
   threw a logged-in admin off the page they were on. Only a dead
   session (unauthenticated; or a bare 401 with no error code, e.g.
   a proxy in front) may redirect to login. */
function errorCode(err) {
  return err && err.body && err.body.error ? err.body.error.code : null;
}
function isSessionDead(err) {
  if (!err || err.status !== 401) return false;
  var code = errorCode(err);
  return code === "unauthenticated" || !code;
}
function handleErr(err, redirectLogin) {
  /* Audit25 auth M1: a response that lands after logout / user
     switch must not clear the newer user's SPA or show its error. */
  if (err && err.stalePerUser) return;
  if (redirectLogin && isSessionDead(err)) {
    state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
    showError(t("need_login")); location.hash = "#/login"; return;
  }
  showError(err && err.message ? err.message : t("generic_error"));
}

/* ---------------- language ---------------- */
function applyLang(lang) {
  state.lang = STRINGS[lang] ? lang : "hi";
  document.documentElement.lang =
    state.lang === "hi" ? "hi" : state.lang === "hinglish" ? "hi-Latn" : "en";
  el("rows-pagination").setAttribute("aria-label", t("pagination_label"));
  el("board-progressbar").setAttribute("aria-label", t("board_progress"));
  try { localStorage.setItem("gb_lang", state.lang); } catch (e) { /* private mode */ }
  var nodes = document.querySelectorAll("[data-i18n]");
  for (var i = 0; i < nodes.length; i++) {
    var key = nodes[i].getAttribute("data-i18n");
    if (STRINGS[state.lang][key]) nodes[i].textContent = STRINGS[state.lang][key];
  }
  var phNodes = document.querySelectorAll("[data-i18n-placeholder]");
  for (var p = 0; p < phNodes.length; p++) {
    var phKey = phNodes[p].getAttribute("data-i18n-placeholder");
    if (STRINGS[state.lang][phKey]) phNodes[p].placeholder = STRINGS[state.lang][phKey];
  }
  /* Task 85 F2: set the tab title after the i18n nodes above have
     been rewritten, or it keeps the previous language's heading. */
  var visibleHeading = document.querySelector(".view:not([hidden]) h2[id]");
  document.title = visibleHeading && visibleHeading.textContent
    ? visibleHeading.textContent + " — GharBase"
    : "GharBase — " + t("tagline");
  var buttons = document.querySelectorAll(".lang button");
  for (var j = 0; j < buttons.length; j++) {
    var active = buttons[j].getAttribute("data-lang") === state.lang;
    buttons[j].classList.toggle("active", active);
    buttons[j].setAttribute("aria-pressed", active ? "true" : "false");
  }
  renderStatus(); renderUser(); renderColumnRowLabels();
  /* Audit4 L8: re-render the last board payload in the new language
     (source line, fetched-at, category heading) instead of leaving
     the previous language's text until the next refresh. */
  if (!el("view-board").hidden && state.boardLoaded) {
    renderBoard(state.lastBoard, state.boardFetchedAt);
  }
  if (!el("view-start").hidden) loadStart();
  if (!el("view-data").hidden) renderWizard();
  if (!el("view-settings").hidden && state.lastSettings) renderSettings();
  if (!el("view-users").hidden && state.lastUsersOverview) renderUsersOverview();
  if (!el("view-tables-overview").hidden && state.lastTablesOv) renderTablesOv();
  if (!el("view-files-overview").hidden && state.lastFilesOv) renderFilesOv();
  if (!el("view-jobs-overview").hidden && state.lastJobsOv) renderJobsOv();
  if (!el("view-backups-overview").hidden && state.lastBackupOv) renderBackupOv();
  if (!el("view-webhooks-overview").hidden && state.lastWhOv) renderWhOv();
  if (!el("view-reports-overview").hidden && state.lastRepOv) renderRepOv();
  if (!el("view-search-overview").hidden && state.lastSearchOv) renderSearchOv();
  if (!el("view-activity-overview").hidden && state.lastActOv) renderActOv();
  if (!el("view-health-overview").hidden && state.lastHealthOv) renderHealthOv();
  if (!el("view-settings-overview").hidden && state.lastSetOv) renderSetOv();
  if (!el("view-users-overview").hidden && state.lastUsOv) renderUsOv();
  if (!el("view-schema-overview").hidden && state.lastSchOv) renderSchOv();
  if (!el("view-storage-overview").hidden && state.lastStOv) renderStOv();
  if (!el("view-jobs-health-overview").hidden && state.lastJhOv) renderJhOv();
  if (!el("view-backup-health-overview").hidden && state.lastBhOv) renderBhOv();
  if (!el("view-webhook-health-overview").hidden && state.lastWhhOv) renderWhhOv();
  if (!el("view-report-health-overview").hidden && state.lastRhOv) renderRhOv();
  if (!el("view-search-health-overview").hidden && state.lastShOv) renderShOv();
  if (!el("view-activity-health-overview").hidden && state.lastAhOv) renderAhOv();
  if (!el("view-machine-health-overview").hidden && state.lastMhOv) renderMhOv();
  if (!el("view-settings-health-overview").hidden && state.lastShhOv) renderShhOv();
  if (!el("view-people-health-overview").hidden && state.lastPhOv) renderPhOv();
  if (!el("view-schema-health-overview").hidden && state.lastSchhOv) renderSchhOv();
  if (!el("view-jobs-queue-overview").hidden && state.lastJqOv) renderJqOv();
  if (!el("view-storage-health-overview").hidden && state.lastSthOv) renderSthOv();
  if (!el("view-webhook-delivery-overview").hidden && state.lastWhdOv) renderWhdOv();
  if (!el("view-search-reach-overview").hidden && state.lastSrOv) renderSrOv();
  if (!el("view-report-rhythm-overview").hidden && state.lastRrOv) renderRrOv();
  if (!el("view-tables").hidden) { renderTables(); if (state.quota) renderQuota(state.quota); }
  if (!el("view-files").hidden) renderFiles(state.lastFiles);
  if (!el("view-backup").hidden) {
    renderBackups(state.lastBackups);
    if (state.lastSchedule) renderSchedule(state.lastSchedule, false);
  }
  if (!el("view-keys").hidden) { renderChosenScopes(); renderKeys(state.lastKeys); }
  if (!el("view-jobs").hidden && state.lastJobs) renderJobs(state.lastJobs);
  if (!el("view-webhooks").hidden) {
    renderWebhooks({ webhooks: state.lastWebhooks,
      counts: { endpoints: state.lastWebhooks.length,
                deliveries: state.lastWebhookDeliveries || {} } });
    el("webhook-form-title").textContent = t(state.editingWebhookId
      ? "webhook_edit_title" : "webhook_create_title");
    el("webhook-submit").textContent = t(state.editingWebhookId
      ? "webhook_save_btn" : "webhook_create_btn");
  }
  if (!el("view-reports").hidden && state.lastReportSchedule) {
    renderReportSchedule(state.lastReportSchedule, false);
  }
  if (!el("view-activity").hidden && state.lastActivity) renderActivity();
  if (!el("view-health").hidden && state.lastHealth) renderHealth();
  if (!el("view-ledger").hidden) {
    renderLedgerDocButtons();
    if (state.ledgerCache[state.ledgerDoc] !== undefined) {
      loadLedgerDoc(state.ledgerDoc);
    }
  }
  if (!el("view-account").hidden && isAdmin()) renderUsers(state.lastUsers);
  if (!el("view-account").hidden) { renderMfaStatus(); renderMfaUsers(); }
  if (!el("mfa-login-form").hidden) renderMfaLoginExpiry();
  if (!el("view-rows").hidden && state.currentTable) {
    var saved = {};
    var inputs = el("row-fields").querySelectorAll("[data-column]");
    for (var k = 0; k < inputs.length; k++) saved[inputs[k].dataset.column] = inputs[k].value;
    renderRows(state.lastRows);
    renderRowForm();
    var fresh = el("row-fields").querySelectorAll("[data-column]");
    for (var m = 0; m < fresh.length; m++) {
      if (saved[fresh[m].dataset.column] !== undefined) {
        if (fresh[m].dataset.type === "reference") {
          ensureReferenceOption(fresh[m],
            saved[fresh[m].dataset.column]);
        }
        fresh[m].value = saved[fresh[m].dataset.column];
      }
    }
    if (state.editingRowId !== null) {
      el("row-form-title").textContent =
        t("edit_row_title") + " #" + cellText(state.editingRowId);
    }
  }
}

/* ---------------- board + status ---------------- */
function renderStatus() {
  el("status-dot").className = "dot " +
    (state.statusState === "ok" ? "ok" : state.statusState === "bad" ? "bad" : "unknown");
  el("status-text").textContent = t("status_" + state.statusState);
}
function loadHealth() {
  api("GET", "/health").then(function (data) {
    state.statusState = data && data.status === "ok" ? "ok" : "bad"; renderStatus();
  }).catch(function () { state.statusState = "bad"; renderStatus(); });
}
function setText(id, value) { el(id).textContent = String(value); }
function fmtInr(paise) {
  /* Exact paise from the API -> rupees text; never rounded silently. */
  var n = Number(paise);
  if (!isFinite(n)) return "–";
  var sign = n < 0 ? "-" : "";
  var abs = Math.abs(n), rupees = Math.floor(abs / 100), rem = abs % 100;
  var text = sign + rupees.toLocaleString("en-IN");
  if (rem) text += "." + (rem < 10 ? "0" : "") + rem;
  return text;
}
function dashBoard() {
  /* Unavailable board: every figure dashes, progress empties --
     remembered numbers are never shown as current truth. */
  ["tasks-passed", "tasks-total", "users", "revenue", "cost", "net",
   "tasks-running", "tasks-rework", "tasks-rejected", "tasks-blocked",
   "tasks-ever-rejected", "tasks-ever-blocked",
   "board-percent"].forEach(function (id) { setText(id, "–"); });
  el("board-progress-fill").style.width = "0%";
  el("board-progressbar").setAttribute("aria-valuenow", "0");
}
/* Audit4 L8 (Task 212): the board tab used to fetch once and then
   show stale figures forever, with no sign of their age. Now it
   re-fetches every 60s while the board view is on screen AND the tab
   is visible (1/min, well inside the board bucket), refreshes at once
   when the tab becomes visible again, stamps when the figures were
   fetched, and re-renders the last payload in the new language on a
   language switch instead of leaving the old language's source line
   and category heading behind. A failed refresh still dashes every
   figure -- remembered numbers are never shown as current truth. */
var BOARD_REFRESH_MS = 60000;
var boardRefreshTimer = null;
var boardLoadSeq = 0;
function boardFetchedAtText(fetchedAt) {
  if (!fetchedAt) return "";
  var when = new Date(fetchedAt);
  if (isNaN(when.getTime())) return "";
  var locale = state.lang === "en" ? "en-IN" : "hi-IN";
  return " · " + t("board_fetched_at") + ": " +
    when.toLocaleTimeString(locale);
}
function renderBoard(data, fetchedAt) {
  var src = el("board-source"), cats = el("board-categories");
  clear(cats);
  if (!data || data.status !== "ok" || data.generated !== true) {
    /* Missing/corrupt source: dashes + the honest reason. The API
       sends null numbers; we never fill in remembered figures. */
    dashBoard();
    var detail = data && data.error
      ? " (" + String(data.error.file || "") + ": " +
        String(data.error.detail || data.error.code || "") + ")" : "";
    src.textContent = t("board_unavailable") + detail +
      boardFetchedAtText(fetchedAt);
    return;
  }
  setText("tasks-passed", data.tasks_passed);
  setText("tasks-total", Number(data.tasks_total).toLocaleString("en-IN"));
  setText("users", data.users);
  setText("revenue", fmtInr(data.revenue_paise));
  setText("cost", fmtInr(data.cost_paise));
  setText("net", fmtInr(data.net_paise));
  /* Failures beside PASS, zeros included (charter). */
  setText("tasks-running", data.tasks_running);
  setText("tasks-rework", data.tasks_rework);
  setText("tasks-rejected", data.tasks_rejected);
  setText("tasks-blocked", data.tasks_blocked);
  /* Ever counts: whole-history failures, dash if API lacks them. */
  setText("tasks-ever-rejected",
    data.tasks_ever_rejected == null ? "–" : data.tasks_ever_rejected);
  setText("tasks-ever-blocked",
    data.tasks_ever_blocked == null ? "–" : data.tasks_ever_blocked);
  var pct = data.tasks_total > 0
    ? (100 * data.tasks_passed / data.tasks_total) : 0;
  setText("board-percent", pct.toFixed(2) + "%");
  el("board-progress-fill").style.width =
    Math.min(100, Math.max(0, pct)) + "%";
  el("board-progressbar").setAttribute(
    "aria-valuenow", String(Math.round(pct * 100) / 100));
  el("board-progressbar").setAttribute(
    "aria-valuetext", pct.toFixed(2) + "% (" + data.tasks_passed
      + " / " + data.tasks_total + ")");
  src.textContent = t("board_generated") + " " + t("board_source") +
    ": ledger.jsonl (" + data.ledger_entries + ", head " +
    String(data.ledger_head || "none") + ") + open-books.jsonl (" +
    data.books_entries + ", head " + String(data.books_head || "none") +
    ") · " + t("board_updated") + ": " + String(data.updated || "–") +
    boardFetchedAtText(fetchedAt);
  if (data.categories && data.categories.length) {
    cats.appendChild(make("h3", null, t("board_categories")));
    var list = make("ul", "board-categories");
    data.categories.forEach(function (row) {
      var li = make("li", "board-category");
      li.appendChild(make("span", "board-category-label",
        String(row.category) + ": " + row.passed + " / " +
        Number(row.budget).toLocaleString("en-IN")));
      var bar = make("span", "progress progress-small");
      bar.setAttribute("role", "progressbar");
      bar.setAttribute("aria-label", String(row.category));
      bar.setAttribute("aria-valuemin", "0");
      bar.setAttribute("aria-valuemax", "100");
      var cpct = row.budget > 0 ? 100 * row.passed / row.budget : 0;
      bar.setAttribute("aria-valuenow",
        String(Math.round(cpct * 100) / 100));
      bar.setAttribute("aria-valuetext",
        row.passed + " / " + row.budget + " ("
        + (Math.round(cpct * 100) / 100) + "%)");
      var fill = make("span");
      fill.style.width = Math.min(100, Math.max(0, cpct)) + "%";
      bar.appendChild(fill);
      li.appendChild(bar);
      list.appendChild(li);
    });
    if (data.uncategorised_passed) {
      list.appendChild(make("li", null,
        t("board_uncategorised") + ": " + data.uncategorised_passed));
    }
    cats.appendChild(list);
  }
}
function ensureBoardRefresh() {
  if (boardRefreshTimer !== null) return;
  boardRefreshTimer = setInterval(function () {
    if (document.visibilityState !== "visible") return;
    if (el("view-board").hidden) return;
    loadBoard();
  }, BOARD_REFRESH_MS);
  document.addEventListener("visibilitychange", function () {
    /* Figures may have aged while the tab was hidden: refresh on
       return instead of waiting out the interval. */
    if (document.visibilityState === "visible" &&
        !el("view-board").hidden) loadBoard();
  });
}
function loadBoard() {
  ensureBoardRefresh();
  var seq = ++boardLoadSeq;
  api("GET", "/api/v1/board").then(function (data) {
    if (seq !== boardLoadSeq) return; /* a newer fetch already landed */
    state.lastBoard = data;
    state.boardFetchedAt = Date.now();
    state.boardLoaded = true;
    renderBoard(data, state.boardFetchedAt);
  }).catch(function () {
    if (seq !== boardLoadSeq) return;
    /* Network/API failure: dashes + unavailable note, never numbers.
       lastBoard is cleared so a language switch cannot resurrect
       figures this failed fetch could not confirm. */
    state.lastBoard = null;
    state.boardFetchedAt = Date.now();
    state.boardLoaded = true;
    renderBoard(null, state.boardFetchedAt);
  });
}

/* ---------------- rendered ledger view (Task 192) ----------------
   The board links used to open raw markdown. This renders the same
   generated public documents (LEDGER / BOARD / OPEN-BOOKS) inside the
   dashboard as a readable page. Safety rule, same as the rest of the
   dashboard: DOM is built only with createElement + textContent.
   Document text is never parsed as HTML, images are never loaded,
   and links are only created for an allowlist of href shapes --
   anything else stays plain text. The raw markdown links remain. */
/* Task192 markdown start */
var MD_MAX_CHARS = 2000000;
var MD_MAX_BLOCKS = 20000;
var MD_PAGE_UNITS = 50; /* Task 196: rendered units per page */
/* Task 263: board-search query bounds. Repeated terms used to be
   checked once per repeat against every row (5000 repeats of one
   word took ~1.2s on a 2000-row table); terms are deduplicated
   and capped, and the raw query is length-capped before folding. */
var MD_MAX_SEARCH_QUERY_CHARS = 2048;
var MD_MAX_SEARCH_TERMS = 64;

function mdDecodeEntities(text) {
  /* The generator escapes & < > in some cells (e.g. "Auth &amp;
     security"). Decoding into a text node is safe: the result is
     only ever assigned via textContent. */
  return String(text)
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'");
}
function mdSafeHref(href) {
  /* Allowlist only. Returns the href to use, or null to render the
     label as plain text. No javascript:/data:/vbscript:, no
     protocol-relative //host, no whitespace/control/backslash
     smuggling, no userinfo. */
  if (typeof href !== "string") return null;
  var h = href.trim();
  if (!h || h.length > 2048) return null;
  if (/[\s\\\u0000-\u001f\u007f]/.test(h)) return null;
  var lower = h.toLowerCase();
  if (lower.indexOf("https" + "://") === 0 ||
      lower.indexOf("http" + "://") === 0) {
    var rest = h.slice(h.indexOf("://") + 3);
    if (!rest || rest.indexOf("@") !== -1) return null;
    return h;
  }
  if (lower.indexOf("mailto:") === 0) {
    return /^mailto:[^@\s]+@[^@\s]+$/i.test(h) ? h : null;
  }
  if (h.charAt(0) === "#") return /^#[A-Za-z0-9/_-]*$/.test(h) ? h : null;
  if (h.charAt(0) === "/") {
    return h.charAt(1) === "/" ? null : h;
  }
  /* Plain relative path, no scheme colon anywhere. */
  if (h.indexOf(":") !== -1) return null;
  return /^[A-Za-z0-9._~%/-]+$/.test(h) ? h : null;
}
function mdParseInline(text, depth) {
  /* Inline subset: `code`, **strong**, *em*, _em_, ~~del~~,
     [label](href), ![alt](src) -> alt text only, <url> autolink,
     backslash escapes. Everything else is literal text. */
  depth = depth || 0;
  var out = [], buf = "", i = 0, s = String(text);
  /* Fuzz round 2 (Task 223): cache the next "](" position. Trying
     the link/image regex on s.slice(i) at every "[" / "![" was
     quadratic -- 100k brackets took ~31s and froze the board page.
     A link label/alt over 2000 chars renders as literal text. */
  var nextClose = s.indexOf("](");
  var nextGt = s.indexOf(">");
  function linkAhead(from) {
    while (nextClose !== -1 && nextClose < from) {
      nextClose = s.indexOf("](", nextClose + 2);
    }
    return nextClose !== -1 && nextClose - from <= 2000;
  }
  function flush() {
    if (buf) { out.push({ type: "text", text: mdDecodeEntities(buf) }); buf = ""; }
  }
  while (i < s.length) {
    var ch = s.charAt(i);
    if (ch === "\\" && i + 1 < s.length &&
        "\\`*_{}[]()#+-.!|~<>".indexOf(s.charAt(i + 1)) !== -1) {
      buf += s.charAt(i + 1); i += 2; continue;
    }
    if (ch === "`") {
      var ticks = 1;
      while (s.charAt(i + ticks) === "`") ticks++;
      var fence = s.slice(i, i + ticks);
      var endCode = s.indexOf(fence, i + ticks);
      if (endCode !== -1) {
        flush();
        out.push({ type: "code",
                   text: s.slice(i + ticks, endCode).trim() });
        i = endCode + ticks; continue;
      }
    }
    if (ch === "!" && s.charAt(i + 1) === "[" && linkAhead(i + 2)) {
      var img = /^\!\[([^\]]*)\]\(((?:[^()\s]|\([^()\s]*\))+)(?:\s+"[^"]*")?\)/.exec(s.slice(i));
      if (img) { /* never load images from a document */
        buf += img[1]; i += img[0].length; continue;
      }
    }
    if (ch === "[" && linkAhead(i + 1)) {
      var link = /^\[([^\]]+)\]\(((?:[^()\s]|\([^()\s]*\))+)(?:\s+"[^"]*")?\)/.exec(s.slice(i));
      if (link) {
        flush();
        var href = mdSafeHref(link[2]);
        var kids = depth < 4 ? mdParseInline(link[1], depth + 1)
                             : [{ type: "text", text: link[1] }];
        if (href) out.push({ type: "link", href: href, children: kids });
        else kids.forEach(function (k) { out.push(k); });
        i += link[0].length; continue;
      }
    }
    if (ch === "<" && (s.startsWith("<http", i) ||
                       s.startsWith("<mailto:", i))) {
      while (nextGt !== -1 && nextGt < i) {
        nextGt = s.indexOf(">", nextGt + 1);
      }
      var auto = nextGt !== -1 && nextGt - i <= 2060
        ? /^<((?:https?|mailto):[^>\s]{1,2048})>/
            .exec(s.slice(i, nextGt + 1))
        : null;
      if (auto && mdSafeHref(auto[1])) {
        flush();
        out.push({ type: "link", href: mdSafeHref(auto[1]),
                   children: [{ type: "text", text: auto[1] }] });
        i += auto[0].length; continue;
      }
    }
    if (depth < 4 && (s.slice(i, i + 2) === "**" ||
                      s.slice(i, i + 2) === "~~")) {
      var mark = s.slice(i, i + 2);
      var endMark = s.indexOf(mark, i + 2);
      if (endMark > i + 2) {
        flush();
        out.push({ type: mark === "**" ? "strong" : "del",
                   children: mdParseInline(s.slice(i + 2, endMark),
                                           depth + 1) });
        i = endMark + 2; continue;
      }
    }
    if (depth < 4 && (ch === "*" || ch === "_")) {
      var prevOk = ch === "*" || i === 0 || /[\s(]/.test(s.charAt(i - 1));
      var endEm = prevOk ? s.indexOf(ch, i + 1) : -1;
      if (endEm > i + 1 && s.charAt(i + 1) !== " " &&
          s.charAt(endEm - 1) !== " ") {
        flush();
        out.push({ type: "em",
                   children: mdParseInline(s.slice(i + 1, endEm),
                                           depth + 1) });
        i = endEm + 1; continue;
      }
    }
    buf += ch; i++;
  }
  flush();
  return out;
}
function mdSplitRow(line) {
  /* Split a table row on unescaped pipes outside code spans. */
  var cells = [], buf = "", inCode = false, s = String(line).trim();
  if (s.charAt(0) === "|") s = s.slice(1);
  if (s.charAt(s.length - 1) === "|" &&
      s.charAt(s.length - 2) !== "\\") s = s.slice(0, -1);
  for (var i = 0; i < s.length; i++) {
    var ch = s.charAt(i);
    if (ch === "\\" && s.charAt(i + 1) === "|") { buf += "|"; i++; continue; }
    if (ch === "`") inCode = !inCode;
    if (ch === "|" && !inCode) { cells.push(buf.trim()); buf = ""; continue; }
    buf += ch;
  }
  cells.push(buf.trim());
  return cells;
}
function mdIsTableSep(line) {
  if (line.indexOf("-") === -1) return false;
  var cells = mdSplitRow(line);
  return cells.length > 0 && cells.every(function (c) {
    return /^:?-{1,}:?$/.test(c);
  });
}
function mdAlign(cell) {
  var left = cell.charAt(0) === ":", right = cell.charAt(cell.length - 1) === ":";
  return left && right ? "center" : right ? "right" : "left";
}
function mdParse(text) {
  /* Block subset: ATX headings, paragraphs, ul/ol lists, blockquote,
     hr, fenced code, pipe tables. Raw HTML stays literal text.
     Returns {blocks, truncated}; input and block count are capped
     so a huge ledger cannot freeze the page silently -- the caller
     shows the truncation note and the raw link. */
  var src = String(text === null || text === undefined ? "" : text);
  var truncated = false;
  if (src.length > MD_MAX_CHARS) {
    src = src.slice(0, MD_MAX_CHARS); truncated = true;
  }
  var lines = src.replace(/\r\n?/g, "\n").split("\n");
  var blocks = [], i = 0;
  function push(block) {
    if (blocks.length >= MD_MAX_BLOCKS) { truncated = true; return false; }
    blocks.push(block); return true;
  }
  while (i < lines.length) {
    var line = lines[i];
    if (!line.trim()) { i++; continue; }
    var fence = /^\s*```/.test(line);
    if (fence) {
      var code = []; i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) {
        code.push(lines[i]); i++;
      }
      i++; /* closing fence, if present */
      if (!push({ type: "code", text: code.join("\n") })) break;
      continue;
    }
    var head = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line);
    if (head) {
      if (!push({ type: "heading", level: head[1].length,
                  inline: mdParseInline(head[2]) })) break;
      i++; continue;
    }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      if (!push({ type: "hr" })) break;
      i++; continue;
    }
    if (line.indexOf("|") !== -1 && i + 1 < lines.length &&
        mdIsTableSep(lines[i + 1])) {
      var header = mdSplitRow(line);
      var aligns = mdSplitRow(lines[i + 1]).map(mdAlign);
      var rows = []; i += 2;
      while (i < lines.length && lines[i].trim() &&
             lines[i].indexOf("|") !== -1) {
        var cells = mdSplitRow(lines[i]);
        while (cells.length < header.length) cells.push("");
        rows.push(cells.slice(0, header.length).map(function (c) {
          return mdParseInline(c);
        }));
        i++;
        if (rows.length >= MD_MAX_BLOCKS) { truncated = true; break; }
      }
      if (!push({ type: "table", aligns: aligns,
                  header: header.map(function (c) {
                    return mdParseInline(c);
                  }),
                  rows: rows })) break;
      continue;
    }
    if (/^\s*>/.test(line)) {
      var quote = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) {
        quote.push(lines[i].replace(/^\s*>\s?/, "")); i++;
      }
      if (!push({ type: "quote",
                  inline: mdParseInline(quote.join(" ")) })) break;
      continue;
    }
    var item = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/.exec(line);
    if (item) {
      var ordered = /\d/.test(item[2]);
      var items = [];
      while (i < lines.length) {
        var m = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/.exec(lines[i]);
        if (!m || /\d/.test(m[2]) !== ordered) break;
        items.push({ level: Math.min(3, Math.floor(m[1].length / 2)),
                     inline: mdParseInline(m[3]) });
        i++;
        if (items.length >= MD_MAX_BLOCKS) { truncated = true; break; }
      }
      if (!push({ type: "list", ordered: ordered, items: items })) break;
      continue;
    }
    var para = [line.trim()]; i++;
    while (i < lines.length && lines[i].trim() &&
           !/^(#{1,6})\s+/.test(lines[i]) &&
           !/^\s*(```|>|[-*+]\s|\d+[.)]\s)/.test(lines[i]) &&
           !(lines[i].indexOf("|") !== -1 && i + 1 < lines.length &&
             mdIsTableSep(lines[i + 1]))) {
      para.push(lines[i].trim()); i++;
    }
    if (!push({ type: "paragraph",
                inline: mdParseInline(para.join(" ")) })) break;
  }
  return { blocks: blocks, truncated: truncated };
}

function mdBlockUnits(block) {
  /* One unit = one table row / list item / other block, so a
     10,000-row ledger table paginates instead of building one
     huge DOM (Task 196). */
  if (block.type === "table") return Math.max(1, block.rows.length);
  if (block.type === "list") return Math.max(1, block.items.length);
  return 1;
}
function mdPaginate(blocks, page, perPage) {
  /* Pure slice: returns the blocks (tables/lists sub-sliced, table
     header kept on every page) for one clamped page. */
  perPage = Math.floor(Number(perPage));
  if (!isFinite(perPage) || perPage < 1) perPage = MD_PAGE_UNITS;
  var totalUnits = 0;
  blocks.forEach(function (b) { totalUnits += mdBlockUnits(b); });
  var pages = Math.max(1, Math.ceil(totalUnits / perPage));
  page = Math.floor(Number(page));
  if (!isFinite(page) || page < 1) page = 1;
  if (page > pages) page = pages;
  var start = (page - 1) * perPage, end = start + perPage;
  var out = [], cursor = 0;
  blocks.forEach(function (block) {
    var units = mdBlockUnits(block);
    var bStart = cursor, bEnd = cursor + units;
    cursor = bEnd;
    if (bEnd <= start || bStart >= end) return;
    var from = Math.max(0, start - bStart);
    var to = Math.min(units, end - bStart);
    if (block.type === "table") {
      out.push({ type: "table", aligns: block.aligns,
                 header: block.header,
                 rows: block.rows.slice(from, to), rowStart: from });
    } else if (block.type === "list") {
      out.push({ type: "list", ordered: block.ordered,
                 items: block.items.slice(from, to), itemStart: from });
    } else {
      out.push(block);
    }
  });
  return { blocks: out, page: page, pages: pages,
           totalUnits: totalUnits, perPage: perPage,
           from: totalUnits ? start + 1 : 0,
           to: Math.min(end, totalUnits) };
}

function mdNormalizeSearch(text) {
  /* Search folding: case, extra spaces, zero-width joiners and
     Devanagari digits (१८६ = 186) should not hide a match. Nukta
     is kept -- क़ and क are different letters. */
  var out = String(text === null || text === undefined ? "" : text)
    .normalize("NFC").toLowerCase()
    .replace(/[\u200c\u200d]/g, "");
  out = out.replace(/[\u0966-\u096f]/g, function (d) {
    return String(d.charCodeAt(0) - 0x966);
  });
  return out.replace(/\s+/g, " ").trim();
}
function mdInlineText(tokens) {
  var parts = [];
  (tokens || []).forEach(function (tok) {
    if (tok.text) parts.push(tok.text);
    if (tok.children) parts.push(mdInlineText(tok.children));
  });
  return parts.join(" ");
}
function mdBlockText(block) {
  if (block.type === "code") return block.text || "";
  if (block.inline) return mdInlineText(block.inline);
  return "";
}
function mdFilterBlocks(blocks, query) {
  /* Task 232: keep only units matching every search word (AND).
     Table rows and list items filter individually; the nearest
     heading above a match is kept for context. Empty query keeps
     everything. Pure function -- no DOM, no HTML. */
  var rawQuery = String(query === null || query === undefined
    ? "" : query).slice(0, MD_MAX_SEARCH_QUERY_CHARS);
  var seenTerms = Object.create(null), terms = [];
  mdNormalizeSearch(rawQuery).split(" ").forEach(function (term) {
    if (term && !seenTerms[term] &&
        terms.length < MD_MAX_SEARCH_TERMS) {
      seenTerms[term] = true; terms.push(term);
    }
  });
  var totalUnits = 0;
  blocks.forEach(function (b) { totalUnits += mdBlockUnits(b); });
  if (!terms.length) {
    return { blocks: blocks, matchedUnits: totalUnits,
             totalUnits: totalUnits, searching: false };
  }
  function hit(text) {
    var hay = mdNormalizeSearch(text);
    return terms.every(function (term) {
      return hay.indexOf(term) !== -1;
    });
  }
  var kept = [], matched = 0, lastHeading = null, headingKept = false;
  function keepHeading() {
    if (lastHeading && !headingKept) {
      kept.push(lastHeading); headingKept = true;
    }
  }
  blocks.forEach(function (block) {
    if (block.type === "heading") {
      lastHeading = block; headingKept = false;
      if (hit(mdBlockText(block))) { keepHeading(); matched++; }
      return;
    }
    if (block.type === "table") {
      var headText = block.header.map(mdInlineText).join(" ");
      var rows = block.rows.filter(function (row) {
        return hit(headText + " " +
                   row.map(mdInlineText).join(" "));
      });
      if (rows.length) {
        keepHeading();
        kept.push({ type: "table", aligns: block.aligns,
                    header: block.header, rows: rows, rowStart: 0 });
        matched += rows.length;
      }
      return;
    }
    if (block.type === "list") {
      var items = block.items.filter(function (item) {
        return hit(mdInlineText(item.inline));
      });
      if (items.length) {
        keepHeading();
        kept.push({ type: "list", ordered: block.ordered,
                    items: items, itemStart: 0 });
        matched += items.length;
      }
      return;
    }
    if (block.type !== "hr" && hit(mdBlockText(block))) {
      keepHeading(); kept.push(block); matched++;
    }
  });
  return { blocks: kept, matchedUnits: matched,
           totalUnits: totalUnits, searching: true };
}
function mdRenderInline(parent, tokens, doc) {
  tokens.forEach(function (tok) {
    if (tok.type === "text") {
      parent.appendChild(doc.createTextNode(tok.text));
    } else if (tok.type === "code") {
      var code = doc.createElement("code");
      code.textContent = tok.text;
      parent.appendChild(code);
    } else if (tok.type === "link") {
      var a = doc.createElement("a");
      a.setAttribute("href", tok.href);
      a.setAttribute("rel", "noopener noreferrer");
      mdRenderInline(a, tok.children, doc);
      parent.appendChild(a);
    } else {
      var tag = tok.type === "strong" ? "strong"
        : tok.type === "em" ? "em" : "del";
      var node = doc.createElement(tag);
      mdRenderInline(node, tok.children, doc);
      parent.appendChild(node);
    }
  });
}
function mdRender(container, text, doc, page, query) {
  /* Build one page of the document with createElement/textContent
     only (Task 196 pagination; default page 1). Heading levels
     shift down one (page h2 stays the top heading). */
  doc = doc || document;
  while (container.firstChild) container.removeChild(container.firstChild);
  var parsed = mdParse(text);
  var filtered = mdFilterBlocks(parsed.blocks, query);
  var paged = mdPaginate(filtered.blocks, page);
  paged.blocks.forEach(function (block) {
    var node;
    if (block.type === "heading") {
      node = doc.createElement("h" + Math.min(6, block.level + 2));
      mdRenderInline(node, block.inline, doc);
    } else if (block.type === "paragraph") {
      node = doc.createElement("p");
      mdRenderInline(node, block.inline, doc);
    } else if (block.type === "quote") {
      node = doc.createElement("blockquote");
      var qp = doc.createElement("p");
      mdRenderInline(qp, block.inline, doc);
      node.appendChild(qp);
    } else if (block.type === "hr") {
      node = doc.createElement("hr");
    } else if (block.type === "code") {
      node = doc.createElement("pre");
      var codeEl = doc.createElement("code");
      codeEl.textContent = block.text;
      node.appendChild(codeEl);
    } else if (block.type === "list") {
      node = doc.createElement(block.ordered ? "ol" : "ul");
      if (block.ordered && block.itemStart) {
        node.setAttribute("start", String(block.itemStart + 1));
      }
      block.items.forEach(function (item) {
        var li = doc.createElement("li");
        if (item.level) li.className = "md-nest-" + item.level;
        mdRenderInline(li, item.inline, doc);
        node.appendChild(li);
      });
    } else if (block.type === "table") {
      node = doc.createElement("div");
      node.className = "table-wrap md-table-wrap";
      /* Task 319: a wide rendered table scrolls sideways; make the
         scroll region reachable and named for keyboard/SR users. */
      node.setAttribute("tabindex", "0");
      node.setAttribute("role", "region");
      node.setAttribute("aria-label",
        block.header.map(function (c) {
          return String(c).replace(/[*`]/g, "");
        }).join(", "));
      var table = doc.createElement("table");
      var thead = doc.createElement("thead");
      var hrow = doc.createElement("tr");
      block.header.forEach(function (cell, idx) {
        var th = doc.createElement("th");
        th.setAttribute("scope", "col");
        th.style.textAlign = block.aligns[idx] || "left";
        mdRenderInline(th, cell, doc);
        hrow.appendChild(th);
      });
      thead.appendChild(hrow);
      table.appendChild(thead);
      var tbody = doc.createElement("tbody");
      block.rows.forEach(function (row) {
        var tr = doc.createElement("tr");
        row.forEach(function (cell, idx) {
          var td = doc.createElement("td");
          td.style.textAlign = block.aligns[idx] || "left";
          mdRenderInline(td, cell, doc);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      node.appendChild(table);
    }
    if (node) container.appendChild(node);
  });
  return { blocks: parsed.blocks, truncated: parsed.truncated,
           pageBlocks: paged.blocks, page: paged.page,
           pages: paged.pages, totalUnits: paged.totalUnits,
           from: paged.from, to: paged.to,
           matchedUnits: filtered.matchedUnits,
           searching: filtered.searching };
}
/* Task192 markdown end */

var LEDGER_DOCS = {
  ledger: "/public/LEDGER.md",
  board: "/public/BOARD.md",
  books: "/public/OPEN-BOOKS.md"
};
function renderLedgerDocButtons() {
  ["ledger", "board", "books"].forEach(function (name) {
    var btn = el("ledger-doc-" + name);
    if (!btn) return;
    var active = state.ledgerDoc === name;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });
  var raw = el("ledger-raw-link");
  if (raw) raw.setAttribute("href", LEDGER_DOCS[state.ledgerDoc]);
}
function renderLedgerPager() {
  var info = state.ledgerPageInfo;
  var show = !!(info && info.pages > 1);
  ["ledger-pager-top", "ledger-pager-bottom"].forEach(function (id) {
    var nav = el(id);
    if (!nav) return;
    nav.hidden = !show;
    if (!show) return;
    nav.setAttribute("aria-label", t("ledger_pager_label"));
    var label = nav.querySelector(".ledger-page-info");
    if (label) {
      label.textContent = t("ledger_page_info")
        .replace("{page}", info.page).replace("{pages}", info.pages);
    }
    nav.querySelectorAll("[data-ledger-page]").forEach(function (btn) {
      var kind = btn.getAttribute("data-ledger-page");
      btn.disabled = (kind === "first" || kind === "prev")
        ? info.page <= 1 : info.page >= info.pages;
    });
  });
}

function renderLedgerSearchStatus(parsed) {
  var out = el("ledger-search-results");
  var clearBtn = el("ledger-search-clear");
  if (clearBtn) clearBtn.hidden = !state.ledgerQuery;
  if (!out) return;
  if (!parsed || !parsed.searching) { out.textContent = ""; out.hidden = true; return; }
  out.hidden = false;
  out.textContent = parsed.matchedUnits
    ? t("ledger_search_results").replace("{count}", parsed.matchedUnits)
    : t("ledger_search_none");
}
function loadLedgerDoc(name, page) {
  /* Fixed allowlist of the three generated documents -- the route
     segment never becomes a filename or URL by itself. Page is a
     clamped integer (Task 196), remembered per document. */
  if (!LEDGER_DOCS[name]) name = "ledger";
  state.ledgerDoc = name;
  if (page === undefined || page === null) page = state.ledgerPages[name];
  page = Math.floor(Number(page));
  if (!isFinite(page) || page < 1) page = 1;
  state.ledgerPages[name] = page;
  renderLedgerDocButtons();
  var box = el("ledger-doc"), status = el("ledger-status");
  var seq = ++state.ledgerSeq;
  function show(text) {
    var parsed = mdRender(box, text, document, page, state.ledgerQuery);
    state.ledgerPages[name] = parsed.page; /* clamped truth */
    state.ledgerPageInfo = { page: parsed.page, pages: parsed.pages };
    renderLedgerPager();
    renderLedgerSearchStatus(parsed);
    if (parsed.truncated) {
      status.textContent = t("ledger_truncated");
      status.hidden = false;
    } else if (!parsed.searching) {
      status.textContent = "";
      status.hidden = true;
    }
  }
  if (state.ledgerCache[name] !== undefined) {
    show(state.ledgerCache[name]);
    return;
  }
  clear(box);
  state.ledgerPageInfo = null;
  renderLedgerPager();
  renderLedgerSearchStatus(null);
  status.hidden = false;
  status.textContent = t("ledger_loading");
  fetch(LEDGER_DOCS[name],
        { method: "GET", credentials: "same-origin",
          headers: { "Accept": "text/markdown" } })
    .then(function (response) {
      if (!response.ok) throw new Error("http " + response.status);
      return response.text();
    })
    .then(function (text) {
      if (seq !== state.ledgerSeq) return; /* a newer doc won */
      state.ledgerCache[name] = text;
      show(text);
    })
    .catch(function () {
      if (seq !== state.ledgerSeq) return;
      clear(box);
      state.ledgerPageInfo = null;
      renderLedgerPager();
      renderLedgerSearchStatus(null);
      status.hidden = false;
      status.textContent = t("ledger_failed");
    });
}

/* ---------------- auth ---------------- */
function renderUser() {
  var label = el("user-label");
  label.textContent = state.user && state.user.email ? String(state.user.email) : "";
  el("logout-btn").hidden = !state.user;
  var loginNav = document.querySelector('[data-nav="login"]');
  if (loginNav) loginNav.hidden = !!state.user;
  /* Keys: any logged-in user (server enforces owner isolation).
     Jobs: admin only, so members never see the link. */
  var keysNav = document.querySelector('[data-nav="keys"]');
  if (keysNav) keysNav.hidden = !state.user;
  var jobsNav = document.querySelector('[data-nav="jobs"]');
  if (jobsNav) jobsNav.hidden = !(state.user && state.user.role === "admin");
  var reportsNav = document.querySelector('[data-nav="reports"]');
  if (reportsNav) reportsNav.hidden = !(state.user && state.user.role === "admin");
  var activityNav = document.querySelector('[data-nav="activity"]');
  if (activityNav) activityNav.hidden = !(state.user && state.user.role === "admin");
  var settingsNav = document.querySelector('[data-nav="settings"]');
  if (settingsNav) settingsNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 552: settings names the account/bind/schedules -- never
     keep it past logout or a non-admin session (shared browser). */
  if (!(state.user && state.user.role === "admin")) clearSettings();
  var usersNav = document.querySelector('[data-nav="users"]');
  if (usersNav) usersNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 560: users overview is admin counts -- clear like settings. */
  if (!(state.user && state.user.role === "admin")) clearUsersOverview();
  var tablesOvNav = document.querySelector('[data-nav="tables-overview"]');
  if (tablesOvNav) tablesOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 564: table rules/counts are admin detail -- clear like settings. */
  if (!(state.user && state.user.role === "admin")) clearTablesOv();
  var filesOvNav = document.querySelector('[data-nav="files-overview"]');
  if (filesOvNav) filesOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 572: file counts/sizes are admin detail -- clear like settings. */
  if (!(state.user && state.user.role === "admin")) clearFilesOv();
  var jobsOvNav = document.querySelector('[data-nav="jobs-overview"]');
  if (jobsOvNav) jobsOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 576: job counts/schedules are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearJobsOv();
  var backupOvNav = document.querySelector('[data-nav="backups-overview"]');
  if (backupOvNav) backupOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 584: backup counts/schedule are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearBackupOv();
  var whOvNav = document.querySelector('[data-nav="webhooks-overview"]');
  if (whOvNav) whOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 588: webhook counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearWhOv();
  var repOvNav = document.querySelector('[data-nav="reports-overview"]');
  if (repOvNav) repOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 596: report counts/schedule are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearRepOv();
  var searchOvNav = document.querySelector('[data-nav="search-overview"]');
  if (searchOvNav) searchOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 600: search counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSearchOv();
  var actOvNav = document.querySelector('[data-nav="activity-overview"]');
  if (actOvNav) actOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 608: activity counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearActOv();
  var healthOvNav = document.querySelector('[data-nav="health-overview"]');
  if (healthOvNav) healthOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 612: health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearHealthOv();
  var setOvNav = document.querySelector('[data-nav="settings-overview"]');
  if (setOvNav) setOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 620: security-setting counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSetOv();
  var usOvNav = document.querySelector('[data-nav="users-overview"]');
  if (usOvNav) usOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 624: people counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearUsOv();
  var schOvNav = document.querySelector('[data-nav="schema-overview"]');
  if (schOvNav) schOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 632: schema counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSchOv();
  var stOvNav = document.querySelector('[data-nav="storage-overview"]');
  if (stOvNav) stOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 636: storage counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearStOv();
  var jhOvNav = document.querySelector('[data-nav="jobs-health-overview"]');
  if (jhOvNav) jhOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 644: jobs-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearJhOv();
  var bhOvNav = document.querySelector('[data-nav="backup-health-overview"]');
  if (bhOvNav) bhOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 648: backup-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearBhOv();
  var whhOvNav = document.querySelector('[data-nav="webhook-health-overview"]');
  if (whhOvNav) whhOvNav.hidden = !(state.user && state.user.role === "admin");
  var rhOvNav = document.querySelector('[data-nav="report-health-overview"]');
  if (rhOvNav) rhOvNav.hidden = !(state.user && state.user.role === "admin");
  var shOvNav = document.querySelector('[data-nav="search-health-overview"]');
  if (shOvNav) shOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 656: webhook-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearWhhOv();
  if (!(state.user && state.user.role === "admin")) clearRhOv();
  /* Task 668: search-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearShOv();
  var ahOvNav = document.querySelector('[data-nav="activity-health-overview"]');
  if (ahOvNav) ahOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 672: activity-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearAhOv();
  var mhOvNav = document.querySelector('[data-nav="machine-health-overview"]');
  if (mhOvNav) mhOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 680: machine-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearMhOv();
  var shhOvNav = document.querySelector('[data-nav="settings-health-overview"]');
  if (shhOvNav) shhOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 684: settings-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearShhOv();
  var phOvNav = document.querySelector('[data-nav="people-health-overview"]');
  if (phOvNav) phOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 692: people-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearPhOv();
  var schhOvNav = document.querySelector('[data-nav="schema-health-overview"]');
  if (schhOvNav) schhOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 696: schema-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSchhOv();
  var jqOvNav = document.querySelector('[data-nav="jobs-queue-overview"]');
  if (jqOvNav) jqOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 708: queue counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearJqOv();
  var sthOvNav = document.querySelector('[data-nav="storage-health-overview"]');
  if (sthOvNav) sthOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 704: storage-health counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSthOv();
  var brOvNav = document.querySelector('[data-nav="backup-readiness-overview"]');
  if (brOvNav) brOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 716: restore-readiness counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearBrOv();
  var whdOvNav = document.querySelector('[data-nav="webhook-delivery-overview"]');
  if (whdOvNav) whdOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 720: delivery-reach counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearWhdOv();
  var srOvNav = document.querySelector('[data-nav="search-reach-overview"]');
  if (srOvNav) srOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 732: search-reach counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearSrOv();
  var rrOvNav = document.querySelector('[data-nav="report-rhythm-overview"]');
  if (rrOvNav) rrOvNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 728: report-rhythm counts are admin detail -- clear too. */
  if (!(state.user && state.user.role === "admin")) clearRrOv();
  /* Task 540: activity names actors/targets -- never keep it in the
     DOM or state past logout or a non-admin session (shared browser). */
  if (!(state.user && state.user.role === "admin")) clearActivity();
  var healthNav = document.querySelector('[data-nav="health"]');
  if (healthNav) healthNav.hidden = !(state.user && state.user.role === "admin");
  /* Task 548: health detail is admin-only -- clear it like activity. */
  if (!(state.user && state.user.role === "admin")) clearHealth();
  var webhooksNav = document.querySelector('[data-nav="webhooks"]');
  if (webhooksNav) webhooksNav.hidden = !(state.user && state.user.role === "admin");
  var accountNav = document.querySelector('[data-nav="account"]');
  if (accountNav) accountNav.hidden = !state.user;
}
function loadMe() {
  /* Audit25 auth L1: identity adoption is epoch-guarded like the
     loaders. A slow /auth/me for the previous session landing
     after a clear + different-user login must not overwrite the
     new user's identity (CSRF adoption in api() already checks),
     and a late failure must not clear the new user's state. */
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/auth/me").then(function (data) {
    if (perUserStale(epoch)) return;
    perUserGeneration += 1; /* Audit24 auth M1: new session epoch */
    state.user = data.user || data; renderUser();
  }).catch(function () {
    if (perUserStale(epoch)) return;
    state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
  });
}
function afterAuth(data) {
  var nextUser = (data && data.user) || state.user;
  /* Audit23 auth M4: logging in as a different user on a shared
     browser must not inherit the previous user's SPA state
     (wizard preview sample, backup names, report, rows). */
  if (state.user && nextUser
      && String(state.user.id) !== String(nextUser.id)) {
    clearPerUserState();
  }
  /* Audit24 auth M1: a new session is a new epoch even from anon,
     so fetches started before login cannot land into it. */
  perUserGeneration += 1;
  state.user = nextUser; renderUser();
  flash("logged_in");
  /* Task 512: a brand-new admin (no tables yet, onboarding not
     dismissed) lands on the Hindi first-run flow, not an empty
     tables page. Anyone with tables goes straight to work. */
  var dismissed = false;
  try { dismissed = localStorage.getItem("gb_onboard_done") === "1"; }
  catch (e) { dismissed = false; }
  if (dismissed || !state.user || state.user.role !== "admin") {
    location.hash = "#/tables"; return;
  }
  var epoch = perUserEpoch();
  api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return;
    var names = Array.isArray(data) ? data : (data.tables || []);
    location.hash = names.length ? "#/tables" : "#/start";
  }).catch(function (e) {
    if (perUserStale(epoch)) return;
    /* Audit32 auth L2 sweep (Task 651): a session that died
       between login and this probe must clear + redirect,
       not land as a zombie logged-in SPA on #/tables. */
    if (isSessionDead(e)) { handleErr(e, true); return; }
    location.hash = "#/tables";
  });
}
el("login-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var email = el("login-email").value.trim(), password = el("login-password").value;
  if (!email || !password) { showError(t("fill_required"));
    markInvalid(firstEmpty(["login-email", "login-password"])); return; }
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  busy(el("login-submit"),
    api("POST", "/api/v1/auth/login",
        { email: email, password: password }, false, stillCurrent))
    .then(function (data) {
      if (!stillCurrent()) return; /* stale: identity must not follow */
      el("login-password").value = "";
      if (data && data.mfa_required && data.challenge_token) {
        /* Task 101: password correct, NO session yet. The challenge
           token lives only in memory (never localStorage) and grants
           nothing except the attempt-capped second step. */
        state.mfaChallenge = String(data.challenge_token);
        state.mfaChallengeExpires = Number(data.expires_at) || 0;
        el("login-form").hidden = true;
        el("mfa-login-form").hidden = false;
        renderMfaLoginExpiry();
        el("mfa-login-title").focus();
        el("mfa-login-code").focus();
        return;
      }
      afterAuth(data);
    }).catch(function (e) { handleErr(e, false); });
});
function renderMfaLoginExpiry() {
  var mins = Math.max(1, Math.ceil(
    (state.mfaChallengeExpires * 1000 - Date.now()) / 60000));
  el("mfa-login-expires").textContent =
    state.mfaChallengeExpires ? t("mfa_login_expires").replace("{n}", mins) : "";
}
function cancelMfaLogin() {
  state.mfaChallenge = ""; state.mfaChallengeExpires = 0;
  el("mfa-login-code").value = "";
  el("mfa-login-form").hidden = true;
  el("login-form").hidden = false;
  el("login-password").focus();
}
el("mfa-login-cancel").addEventListener("click", cancelMfaLogin);
el("mfa-login-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var code = el("mfa-login-code").value.trim();
  if (!code) { showError(t("fill_required"));
    markInvalid(el("mfa-login-code")); return; }
  if (!state.mfaChallenge) { cancelMfaLogin(); return; }
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  busy(el("mfa-login-submit"),
    api("POST", "/api/v1/auth/login/mfa",
        { challenge_token: state.mfaChallenge, code: code },
        false, stillCurrent))
    .then(function (data) {
      if (!stillCurrent()) return; /* stale: drop whole */
      state.mfaChallenge = ""; state.mfaChallengeExpires = 0;
      el("mfa-login-code").value = "";
      el("mfa-login-form").hidden = true;
      el("login-form").hidden = false;
      afterAuth(data);
    }).catch(function (e) {
      if (!stillCurrent()) return; /* stale error: drop whole */
      el("mfa-login-code").value = "";
      handleErr(e, false);
      el("mfa-login-code").focus();
    });
});
el("setup-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var email = el("setup-email").value.trim();
  var password = el("setup-password").value;
  var token = el("setup-token").value.trim();
  if (!email || !password || !token) { showError(t("fill_required"));
    markInvalid(firstEmpty(["setup-email", "setup-password", "setup-token"])); return; }
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  busy(el("setup-submit"), api("POST", "/api/v1/setup",
      { email: email, password: password, setup_token: token },
      false, stillCurrent))
    .then(function (data) {
      if (!stillCurrent()) return; /* stale: drop whole */
      el("setup-password").value = ""; el("setup-token").value = "";
      afterAuth(data);
    }).catch(function (e) {
      if (!stillCurrent()) return; /* stale error: drop whole */
      el("setup-password").value = ""; el("setup-token").value = "";
      handleErr(e, false);
    });
});
el("logout-btn").addEventListener("click", function () {
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  api("POST", "/api/v1/auth/logout", {}, false, stillCurrent)
  .then(function () {
    if (!stillCurrent()) return; /* stale: never clear the new user */
    state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
    flash("logged_out"); location.hash = "#/board";
  }).catch(function (e) {
    if (!stillCurrent()) return; /* stale error: drop whole */
    if (e && e.status === 401) { /* session already gone: log out locally */
      state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
      flash("logged_out"); location.hash = "#/board"; return;
    }
    handleErr(e, false);
  });
});


/* ---------------- first-run onboarding (Task 512) ----------------
   Starter packs are deliberately small subsets of the full template
   packs in templates/. They are created through the normal table
   API, so every table starts admin-only (deny-by-default), with no
   seed rows and no permission widening. Money columns are integer
   paise, like the templates. Existing tables are skipped, never
   overwritten, so re-running a pack is safe -- but Audit22
   data-L3: a skipped table is described and compared with the
   pack, and any schema/permission difference (esp. non-admin
   read/write) is warned about instead of a plain "skipped", so
   nobody enters pack data into a widened look-alike table
   believing it is admin-only. Nothing is widened or overwritten
   either way. */
var STARTER_PACKS = [
  { id: "kirana", tables: [
    { name: "kirana_saaman", columns: [
      { name: "naam", type: "text", required: true },
      { name: "daam_paise", type: "int" },
      { name: "stock", type: "int" } ] },
    { name: "kirana_grahak", columns: [
      { name: "naam", type: "text", required: true },
      { name: "phone", type: "text" } ] },
    { name: "kirana_udhaar", columns: [
      { name: "grahak_naam", type: "text", required: true },
      { name: "rakam_paise", type: "int", required: true },
      { name: "tareekh", type: "datetime" } ] } ] },
  { id: "chai", tables: [
    { name: "chai_items", columns: [
      { name: "naam", type: "text", required: true },
      { name: "daam_paise", type: "int" } ] },
    { name: "chai_roz_bikri", columns: [
      { name: "tareekh", type: "datetime", required: true },
      { name: "kul_paise", type: "int" },
      { name: "note", type: "text" } ] } ] },
  { id: "tailor", tables: [
    { name: "tailor_grahak", columns: [
      { name: "naam", type: "text", required: true },
      { name: "phone", type: "text" } ] },
    { name: "tailor_order", columns: [
      { name: "grahak_naam", type: "text", required: true },
      { name: "kaam", type: "text" },
      { name: "kul_paise", type: "int" },
      { name: "delivery_tareekh", type: "datetime" } ] } ] },
  { id: "salon", tables: [
    { name: "salon_seva", columns: [
      { name: "naam", type: "text", required: true },
      { name: "daam_paise", type: "int" } ] },
    { name: "salon_appointment", columns: [
      { name: "grahak_naam", type: "text", required: true },
      { name: "seva", type: "text" },
      { name: "samay", type: "datetime" } ] } ] },
  { id: "coaching", tables: [
    { name: "coaching_vidyarthi", columns: [
      { name: "naam", type: "text", required: true },
      { name: "class_naam", type: "text" } ] },
    { name: "coaching_fees", columns: [
      { name: "vidyarthi_naam", type: "text", required: true },
      { name: "rakam_paise", type: "int", required: true },
      { name: "mahina", type: "text" } ] } ] },
  { id: "repair", tables: [
    { name: "repair_grahak", columns: [
      { name: "naam", type: "text", required: true },
      { name: "phone", type: "text" } ] },
    { name: "repair_kaam", columns: [
      { name: "grahak_naam", type: "text", required: true },
      { name: "samasya", type: "text" },
      { name: "kul_paise", type: "int" },
      { name: "halat", type: "text" } ] } ] }
];
function renderStarterPacks() {
  var list = el("start-pack-list"); if (!list) return;
  var chosen = list.querySelector("input:checked");
  var chosenId = chosen ? chosen.value : "kirana";
  clear(list);
  STARTER_PACKS.forEach(function (pack) {
    var label = make("label", "start-pack");
    label.htmlFor = "start-pack-" + pack.id;
    var radio = make("input");
    radio.type = "radio"; radio.name = "start-pack";
    radio.id = "start-pack-" + pack.id; radio.value = pack.id;
    radio.checked = pack.id === chosenId;
    var text = make("span");
    text.appendChild(make("span", "pack-name",
      t("start_pack_" + pack.id) + " (" + pack.tables.length + " " +
      t("start_tables_word") + ")"));
    text.appendChild(make("span", "pack-desc",
      t("start_pack_" + pack.id + "_desc") + " — " +
      pack.tables.map(function (tb) { return tb.name; }).join(", ")));
    label.appendChild(radio); label.appendChild(text);
    list.appendChild(label);
  });
}
/* Step state comes from the server (tables + a real row + backups),
   never from a remembered flag: a fresh machine honestly shows
   step 1 again. Task 531 (Audit22 auth L1): step 2 ("first row")
   used to tick on table existence alone, so an empty starter pack
   plus any backup showed all three steps done with zero rows. */
function probeStartFirstRow(names) {
  /* Cheap honest probe: rows?limit=1 on the tables this user may
     already see (the table list is permission-filtered), stopping
     at the first row found and bounded to 20 tables so a machine
     with many empty tables does not fan out. A refused/failed
     probe proves nothing, so it counts as "not done" and the next
     table is tried; row contents are never rendered here. */
  var queue = names.slice(0, 20);
  var epoch = perUserEpoch(); /* Audit27 auth L3 */
  function next(i) {
    if (perUserStale(epoch)) return Promise.resolve(false);
    if (i >= queue.length) return Promise.resolve(false);
    return api("GET", "/api/v1/tables/" + encodeURIComponent(queue[i]) +
        "/rows?limit=1&offset=0")
      .then(function (data) {
        if (perUserStale(epoch)) return false;
        var rows = Array.isArray(data) ? data : ((data && data.rows) || []);
        var total = data && typeof data.total === "number"
          ? data.total : rows.length;
        return total > 0 || rows.length > 0 ? true : next(i + 1);
      }).catch(function (e) {
        if (perUserStale(epoch)) return false;
        /* Audit32 auth L2 sweep (Task 651): session death
           stops the probe chain instead of trying every
           remaining table into a dead session. */
        if (isSessionDead(e)) { handleErr(e, true); return false; }
        return next(i + 1);
      });
  }
  return next(0);
}
function renderStartSteps(hasTables, hasRow, backupCount) {
  var states = [hasTables, !!hasRow, backupCount > 0];
  var current = states.indexOf(false);
  [1, 2, 3].forEach(function (n) {
    var li = el("start-step-" + n); if (!li) return;
    li.textContent = t("start_step" + n) +
      (states[n - 1] ? " ✓ (" + t("start_step_done") + ")" : "");
    if (n - 1 === current) li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
  });
  return current === -1;
}
function loadStart() {
  renderStarterPacks();
  var loggedIn = !!state.user;
  var admin = loggedIn && state.user.role === "admin";
  el("start-login-note").hidden = loggedIn;
  el("start-admin-note").hidden = !loggedIn || admin;
  el("start-create-btn").disabled = !admin;
  el("start-backup-btn").disabled = !admin;
  if (!loggedIn) { renderStartSteps(false, false, 0); return; }
  var epoch = perUserEpoch();
  api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return null;
    var names = (Array.isArray(data) ? data : (data.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; });
    var link = el("start-first-table-link");
    if (names.length) {
      link.href = "#/table/" + encodeURIComponent(names[0]);
      link.textContent = t("start_open_first") + ": " + names[0];
    } else {
      link.href = "#/tables";
      link.textContent = t("start_open_tables");
    }
    return probeStartFirstRow(names).then(function (hasRow) {
      if (perUserStale(epoch)) return null;
      if (!admin) { renderStartSteps(names.length > 0, hasRow, 0); return; }
      return api("GET", "/api/v1/backup").then(function (bdata) {
        if (perUserStale(epoch)) return;
        var count = ((bdata && bdata.backups) || []).length +
          ((bdata && bdata.encrypted_backups) || []).length;
        el("start-backup-note").textContent = count
          ? t("start_backup_some").replace("{n}", count)
          : t("start_backup_none");
        if (renderStartSteps(names.length > 0, hasRow, count)) {
          el("start-result").textContent = t("start_all_done");
        }
      }).catch(function (e) {
        if (perUserStale(epoch)) return;
        /* Audit32 auth L2 sweep (Task 651). */
        if (isSessionDead(e)) { handleErr(e, true); return; }
        el("start-backup-note").textContent = t("start_backup_unknown");
        renderStartSteps(names.length > 0, hasRow, 0);
      });
    });
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("start-create-btn").addEventListener("click", function () {
  var chosen = el("start-pack-list").querySelector("input:checked");
  if (!chosen) { showError(t("start_choose_first")); return; }
  var pack = STARTER_PACKS.filter(function (pk) {
    return pk.id === chosen.value; })[0];
  if (!pack) { showError(t("start_choose_first")); return; }
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  var results = [];
  var chain = Promise.resolve();
  pack.tables.forEach(function (table) {
    chain = chain.then(function () {
      /* Audit26 auth M1: api() reads state.csrf at send time, so
         a chain started by one admin must stop between steps
         once the epoch moved -- never POST the next table-create
         (or the conflict describe) under a newer session. */
      if (perUserStale(epoch)) return null;
      return api("POST", "/api/v1/tables",
          { name: table.name, columns: table.columns })
        .then(function () {
          if (!perUserStale(epoch)) {
            results.push([table.name, "start_created"]);
          }
        })
        .catch(function (e) {
          if (perUserStale(epoch)) return null;
          var code = errorCode(e);
          if (code !== "conflict" && !(e && e.status === 409)) {
            results.push([table.name, "start_failed"]);
            return null;
          }
          /* Audit22 data-L3: describe the pre-existing table and
             warn when it is not the pack table (schema or
             permissions differ, esp. non-admin read/write)
             instead of silently adopting it as "skipped". */
          return api("GET", "/api/v1/tables/" +
              encodeURIComponent(table.name))
            .then(function (data) {
              var existing = (data && data.table) || data || {};
              var cols = existing.columns || [];
              var schemaDiff = cols.length !== table.columns.length ||
                table.columns.some(function (want, i) {
                  var got = cols[i] || {};
                  return got.name !== want.name ||
                    got.type !== want.type ||
                    !!got.required !== !!want.required;
                });
              var permsDiff = existing.read_rule !== "admin" ||
                existing.write_rule !== "admin" ||
                existing.owner_only !== true;
              if (!schemaDiff && !permsDiff) {
                results.push([table.name, "start_exists"]);
              } else {
                var why = [];
                if (schemaDiff) why.push(t("start_exists_schema"));
                if (permsDiff) why.push(t("start_exists_perms"));
                results.push([table.name, "start_exists_warn",
                              why.join("; ")]);
              }
            })
            .catch(function () {
              results.push([table.name, "start_exists_unknown"]);
            });
        });
    });
  });
  busy(el("start-create-btn"), chain).then(function () {
    if (perUserStale(epoch)) return; /* Audit26 auth M1 */
    var list = el("start-created"); clear(list);
    var failed = 0;
    var warned = 0;
    results.forEach(function (r) {
      if (r[1] === "start_failed") failed += 1;
      if (r[1] === "start_exists_warn" ||
          r[1] === "start_exists_unknown") warned += 1;
      var li = make("li", "card", r[0] + " — " + t(r[1]) +
        (r[2] ? " (" + r[2] + ")" : "") + " ");
      if (r[1] !== "start_failed") {
        var a = make("a", null, t("open_table"));
        a.href = "#/table/" + encodeURIComponent(r[0]);
        a.setAttribute("aria-label", t("open_table") + ": " + r[0]);
        li.appendChild(a);
      }
      list.appendChild(li);
    });
    el("start-result").textContent = failed
      ? t("start_result_partial")
      : (warned ? t("start_result_warn") : t("start_result_ok"));
    loadStart();
  });
});
el("start-backup-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit26 auth L2 */
  busy(el("start-backup-btn"), api("POST", "/api/v1/backup", {}))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no skipped names stale */
      flashBackupDone(data && (data.backup || data), "backup_done");
      loadStart();
    })
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("start-done-btn").addEventListener("click", function () {
  try { localStorage.setItem("gb_onboard_done", "1"); } catch (e) { /* private mode */ }
  location.hash = "#/tables";
});

/* ---------------- tables ---------------- */
function tableColumns(table) {
  return (table && table.columns) || [];
}
function renderTables() {
  var list = el("tables-list"); clear(list);
  el("tables-empty").hidden = state.tables.length > 0;
  state.tables.forEach(function (table) {
    var card = make("article", "card");
    card.appendChild(make("h3", null, table.name));
    card.appendChild(make("p", "note",
      tableColumns(table).length + " " + t("columns_count") +
      (tableColumns(table).length
        ? ": " + tableColumns(table).map(function (c) { return c.name; }).join(", ") : "")));
    var link = make("a", "btn primary", t("open_table"));
    link.href = "#/table/" + encodeURIComponent(table.name);
    link.setAttribute("aria-label", t("open_table") + ": " + table.name);
    card.appendChild(link);
    list.appendChild(card);
  });
}
/* Task 248: table-data quota card (Hindi-first). Numbers come from
   GET /api/v1/quota only; on any failure the card says so -- it
   never shows a remembered or invented number. */
function quotaLine(label, used, cap, format) {
  var wrap = make("div", "quota-line");
  var text = label + ": " + format(used) + " " + t("quota_of") + " " +
    (cap === null || cap === undefined ? t("quota_no_cap") : format(cap));
  if (cap) {
    var pct = Math.min(100, Math.round(1000 * used / cap) / 10);
    text += " (" + pct + "%)";
  }
  wrap.appendChild(make("p", null, text));
  if (cap) {
    var bar = make("span", "progress");
    bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-label", label);
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-valuemax", String(cap));
    bar.setAttribute("aria-valuenow", String(Math.min(used, cap)));
    bar.setAttribute("aria-valuetext", text);
    var fill = make("span");
    fill.style.width = Math.min(100, 100 * used / cap) + "%";
    bar.appendChild(fill);
    wrap.appendChild(bar);
  }
  return wrap;
}
function quotaTableList(titleKey, rows) {
  var wrap = make("div", "quota-tables");
  wrap.appendChild(make("h4", null, t(titleKey)));
  var list = make("ul", "quota-list");
  rows.forEach(function (row) {
    list.appendChild(make("li", null,
      row.name + " — " + Number(row.rows).toLocaleString("en-IN") +
      " " + t("quota_rows_word") + " · " + humanSize(row.bytes)));
  });
  wrap.appendChild(list);
  return wrap;
}
function renderQuota(quota) {
  var body = el("quota-body"); if (!body) return;
  clear(body);
  if (!quota || !quota.own || !quota.caps) {
    body.appendChild(make("p", "note", t("quota_unavailable")));
    return;
  }
  body.appendChild(quotaLine(t("quota_own_rows"), quota.own.rows,
    quota.caps.max_owner_rows,
    function (n) { return Number(n).toLocaleString("en-IN"); }));
  body.appendChild(quotaLine(t("quota_own_bytes"), quota.own.bytes,
    quota.caps.max_owner_bytes, humanSize));
  if (Array.isArray(quota.own_tables) && quota.own_tables.length) {
    body.appendChild(quotaTableList("quota_per_table", quota.own_tables));
  }
  if (Array.isArray(quota.table_totals)) {
    body.appendChild(quotaTableList("quota_admin_totals",
      quota.table_totals));
    if (quota.all) {
      body.appendChild(make("p", null, t("quota_all") + ": " +
        Number(quota.all.rows).toLocaleString("en-IN") + " " +
        t("quota_rows_word") + " · " + humanSize(quota.all.bytes)));
    }
  }
}
function loadQuota() {
  if (!state.user) return Promise.resolve();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/quota").then(function (data) {
    if (perUserStale(epoch)) return;
    state.quota = data.quota; renderQuota(data.quota);
  }).catch(function (e) {
    if (perUserStale(epoch)) return;
    /* Audit32 auth L2 sweep (Task 651): quota is a per-user
       source with no primary fetch behind it, so a dead
       session must clear + redirect, not render unknown
       under a zombie logged-in SPA. */
    if (isSessionDead(e)) { handleErr(e, true); return; }
    renderQuota(null);
  });
}
function loadTables() {
  loadQuota();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return null;
    var names = Array.isArray(data) ? data : (data.tables || []);
    return Promise.all(names.map(function (entry) {
      if (entry && typeof entry === "object" && entry.columns) return entry;
      var name = typeof entry === "string" ? entry : entry.name;
      return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
        .then(function (d) { return d.table || d; });
    }));
  }).then(function (tables) {
    if (perUserStale(epoch) || !tables) return;
    state.tables = tables; renderTables();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}

var columnCounter = 0;
function addColumnRow(focusNew) {
  columnCounter += 1;
  var n = columnCounter;
  var wrap = make("fieldset", "column-row");
  var legend = make("legend", "col-legend", t("column_name") + " " + n);
  legend.dataset.n = n;
  wrap.appendChild(legend);

  var nameLabel = make("label", "col-name-label", t("column_name") + " " + n);
  nameLabel.htmlFor = "col-name-" + n;
  var nameInput = make("input"); nameInput.id = "col-name-" + n;
  nameInput.className = "col-name"; nameInput.type = "text";
  nameInput.pattern = "[a-z][a-z0-9_]*"; nameInput.autocomplete = "off";
  wrap.appendChild(nameLabel); wrap.appendChild(nameInput);

  var typeLabel = make("label", "col-type-label", t("column_type") + " " + n);
  typeLabel.htmlFor = "col-type-" + n;
  var typeSelect = make("select"); typeSelect.id = "col-type-" + n;
  typeSelect.className = "col-type";
  COLUMN_TYPES.forEach(function (type) {
    var opt = make("option", null, type); opt.value = type; typeSelect.appendChild(opt);
  });
  wrap.appendChild(typeLabel); wrap.appendChild(typeSelect);

  var refWrap = make("div", "col-reference-wrap"); refWrap.hidden = true;
  var refLabel = make("label", "col-reference-label", t("reference_table"));
  refLabel.htmlFor = "col-reference-" + n;
  var refInput = make("input"); refInput.id = "col-reference-" + n;
  refInput.className = "col-reference"; refInput.type = "text";
  refInput.pattern = "[a-z][a-z0-9_]*"; refInput.autocomplete = "off";
  refWrap.appendChild(refLabel); refWrap.appendChild(refInput);
  var delLabel = make("label", "col-on-delete-label", t("on_delete"));
  delLabel.htmlFor = "col-on-delete-" + n;
  var delSelect = make("select"); delSelect.id = "col-on-delete-" + n;
  delSelect.className = "col-on-delete";
  [["restrict", "on_delete_restrict"], ["set_null", "on_delete_set_null"]]
    .forEach(function (pair) {
      var opt = make("option", null, t(pair[1])); opt.value = pair[0];
      delSelect.appendChild(opt);
    });
  refWrap.appendChild(delLabel); refWrap.appendChild(delSelect);
  wrap.appendChild(refWrap);
  typeSelect.addEventListener("change", function () {
    refWrap.hidden = typeSelect.value !== "reference";
  });

  var reqLabel = make("label", "check col-required-label");
  var reqInput = make("input"); reqInput.type = "checkbox"; reqInput.className = "col-required";
  reqLabel.appendChild(reqInput);
  reqLabel.appendChild(make("span", "col-required-text", " " + t("column_required")));
  wrap.appendChild(reqLabel);

  var removeBtn = make("button", "btn ghost col-remove", t("remove_column"));
  removeBtn.type = "button";
  removeBtn.setAttribute("aria-label", t("remove_column") + " " + n);
  removeBtn.addEventListener("click", function () {
    if (el("column-rows").children.length > 1) {
      wrap.remove(); el("add-column-btn").focus();
    }
  });
  wrap.appendChild(removeBtn);
  el("column-rows").appendChild(wrap);
  if (focusNew) nameInput.focus();
}
el("add-column-btn").addEventListener("click", function () { addColumnRow(true); });
el("quota-refresh").addEventListener("click", function () { loadQuota(); });
function renderColumnRowLabels() {
  var rows = el("column-rows").children;
  for (var i = 0; i < rows.length; i++) {
    var legend = rows[i].querySelector(".col-legend");
    if (legend) legend.textContent = t("column_name") + " " + legend.dataset.n;
    var nl = rows[i].querySelector(".col-name-label");
    if (nl) nl.textContent = t("column_name") + " " + (legend ? legend.dataset.n : "");
    var tl = rows[i].querySelector(".col-type-label");
    if (tl) tl.textContent = t("column_type") + " " + (legend ? legend.dataset.n : "");
    var rt = rows[i].querySelector(".col-required-text");
    if (rt) rt.textContent = " " + t("column_required");
    var rb = rows[i].querySelector(".col-remove");
    if (rb) {
      rb.textContent = t("remove_column");
      rb.setAttribute("aria-label",
        t("remove_column") + " " + (legend ? legend.dataset.n : ""));
    }
  }
}
el("create-table-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var name = el("table-name").value.trim();
  var columns = [];
  var rows = el("column-rows").children;
  for (var i = 0; i < rows.length; i++) {
    var colName = rows[i].querySelector(".col-name").value.trim();
    if (!colName) continue;
    var colDef = {
      name: colName,
      type: rows[i].querySelector(".col-type").value,
      required: rows[i].querySelector(".col-required").checked
    };
    if (colDef.type === "reference") {
      colDef.references = rows[i].querySelector(".col-reference").value.trim();
      colDef.on_delete = rows[i].querySelector(".col-on-delete").value;
    }
    columns.push(colDef);
  }
  if (!name || !columns.length) { showError(t("fill_required"));
    markInvalid(!name ? el("table-name")
      : el("column-rows").querySelector(".col-name")); return; }
  var nameRe = /^[a-z][a-z0-9_]*$/;
  if (!nameRe.test(name) || columns.some(function (c) { return !nameRe.test(c.name); })) {
    showError(t("invalid_name")); markInvalid(el("table-name")); return;
  }
  var seen = {};
  for (var j = 0; j < columns.length; j++) {
    if (seen[columns[j].name]) { showError(t("duplicate_column")); return; }
    seen[columns[j].name] = true;
  }
  var epoch = perUserEpoch(); /* Audit27 auth L1 */
  busy(el("create-table-submit"),
    api("POST", "/api/v1/tables", { name: name, columns: columns })).then(function () {
    if (perUserStale(epoch)) return;
    flash("saved"); el("table-name").value = "";
    clear(el("column-rows")); addColumnRow();
    return loadTables();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
});

/* ---------------- rows ---------------- */
function findTable(name) {
  for (var i = 0; i < state.tables.length; i++) {
    if (state.tables[i].name === name) return state.tables[i];
  }
  return null;
}
function cellText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}
function textColumns(table) {
  return tableColumns(table).filter(function (c) {
    return !c.hidden && c.type === "text";
  });
}
function renderSearchColumns() {
  var select = el("rows-search-column"); clear(select);
  var cols = textColumns(state.currentTable);
  cols.forEach(function (col) {
    var opt = make("option", null, col.name); opt.value = col.name;
    select.appendChild(opt);
  });
  if (cols.some(function (c) { return c.name === state.rowsSearchColumn; })) {
    select.value = state.rowsSearchColumn;
  } else {
    state.rowsSearchColumn = cols.length ? cols[0].name : "";
    select.value = state.rowsSearchColumn;
  }
  el("rows-search-form").hidden = cols.length === 0;
}
function resetRowsPaging() {
  /* Audit7 data-M3: a page can stop early at the server byte
     budget, so offsets are tracked by rows actually returned,
     never assumed to be page * pageSize (that would skip rows). */
  state.rowsPage = 1; state.rowsOffsets = [0]; state.rowsOffsetUsed = 0;
}
function renderPagination() {
  var shown = state.lastRows ? state.lastRows.length : 0;
  var hasMore = state.rowsOffsetUsed + shown < state.rowsTotal;
  var pages = Math.max(1, Math.ceil(state.rowsTotal / state.rowsPageSize),
    state.rowsPage + (hasMore ? 1 : 0));
  var from = state.rowsTotal === 0 ? 0 : state.rowsOffsetUsed + 1;
  var to = Math.min(state.rowsTotal, state.rowsOffsetUsed + shown);
  el("rows-page-info").textContent = t("page_info")
    .replace("{total}", state.rowsTotal).replace("{from}", from)
    .replace("{to}", to).replace("{page}", state.rowsPage)
    .replace("{pages}", pages);
  el("rows-prev").disabled = state.rowsPage <= 1;
  el("rows-next").disabled = !hasMore;
  el("rows-search-clear").hidden = !state.rowsSearchQuery;
}
function renderRows(rows) {
  var table = state.currentTable;
  var columns = tableColumns(table).filter(function (c) { return !c.hidden; });
  el("rows-title").textContent = table.name;
  el("rows-caption").textContent = table.name;
  var head = el("rows-head"); clear(head);
  var headRow = make("tr");
  var idTh = make("th", null, "id"); idTh.scope = "col"; headRow.appendChild(idTh);
  columns.forEach(function (col) {
    var th = make("th", null, col.name); th.scope = "col"; headRow.appendChild(th);
  });
  var actTh = make("th", null, t("actions")); actTh.scope = "col";
  headRow.appendChild(actTh);
  head.appendChild(headRow);

  var body = el("rows-body"); clear(body);
  var empty = el("rows-empty");
  empty.hidden = rows.length > 0;
  empty.textContent = state.rowsSearchQuery ? t("rows_no_results") : t("rows_empty");
  renderPagination();
  rows.forEach(function (row) {
    var tr = make("tr");
    var idCell = make("th", null, cellText(row.id)); idCell.scope = "row";
    tr.appendChild(idCell);
    columns.forEach(function (col) {
      var cell = make("td", null, cellText(row[col.name]));
      /* Task 516: phone card mode labels each cell with its column. */
      cell.setAttribute("data-label", col.name);
      tr.appendChild(cell);
    });
    var actions = make("td", "row-actions");
    actions.setAttribute("data-label", t("actions"));
    var editBtn = make("button", "btn ghost", t("edit")); editBtn.type = "button";
    editBtn.setAttribute("aria-label", t("edit") + " row " + cellText(row.id));
    editBtn.addEventListener("click", function () { startEditRow(row); });
    var delBtn = make("button", "btn danger", t("delete")); delBtn.type = "button";
    delBtn.setAttribute("aria-label", t("delete") + " row " + cellText(row.id));
    delBtn.addEventListener("click", function () {
      if (!window.confirm(t("confirm_delete_row"))) return;
      var epoch = perUserEpoch(); /* Audit27 auth L1 */
      busy(delBtn, api("DELETE", "/api/v1/tables/" + encodeURIComponent(table.name) +
          "/rows/" + encodeURIComponent(row.id))
        .then(function () {
          if (perUserStale(epoch)) return;
          flash("deleted");
          if (state.lastRows.length === 1 && state.rowsPage > 1) state.rowsPage -= 1;
          return loadRows().then(function () {
            if (!perUserStale(epoch)) el("rows-title").focus();
          });
        })
        .catch(function (e) {
          if (perUserStale(epoch)) return;
          /* Task 156: referenced row (409) + admin -> offer the
             force path with its own warnings; members just see
             the generic refusal (no oracle detail). */
          if (e && e.status === 409 && isAdmin() &&
              window.confirm(t("force_delete_offer"))) {
            forceDeleteRow(table, row, delBtn);
          } else { handleErr(e, true); }
        }));
    });
    actions.appendChild(editBtn); actions.appendChild(delBtn);
    if (isAdmin()) {
      var forceBtn = make("button", "btn danger", t("force_delete"));
      forceBtn.type = "button";
      forceBtn.setAttribute("aria-label",
        t("force_delete") + " row " + cellText(row.id));
      forceBtn.addEventListener("click", function () {
        forceDeleteRow(table, row, forceBtn);
      });
      actions.appendChild(forceBtn);
    }
    tr.appendChild(actions);
    body.appendChild(tr);
  });
}
/* Task 156: admin force-delete (Audit3 M10). Two confirmations:
   the warning names exactly what happens (references nulled, other
   rows kept, required references refuse, audit-logged), then a
   final confirmation. The result flash reports the audit facts
   the server returns: how many links were cleared and in which
   tables. Server enforces admin-session-only; the button is
   simply not rendered for members. */
function forceDeleteRow(table, row, button) {
  /* Audit4 L8: impact preview first -- the first confirm names the
     exact count/tables and any required references that will
     refuse, instead of a blind warning. */
  var base = "/api/v1/tables/" + encodeURIComponent(table.name) +
    "/rows/" + encodeURIComponent(row.id);
  var epoch = perUserEpoch();
  busy(button, api("GET", base + "/force-preview")
    .then(function (data) {
      if (perUserStale(epoch)) return null;
      var preview = (data && data.preview) || {};
      var required = preview.required_counts
        ? Object.keys(preview.required_counts).map(function (name) {
            return name + ": " + preview.required_counts[name];
          }).join(", ") : "";
      if (!window.confirm(t("force_delete_preview")
          .replace("{count}", preview.references_nullified || 0)
          .replace("{tables}",
            (preview.tables || []).join(", ") || "—")
          .replace("{required}", required || "0"))) return null;
      if (!window.confirm(t("force_delete_warn"))) return null;
      if (!window.confirm(t("force_delete_confirm2"))) return null;
      return api("DELETE", base + "?force=1");
    })
    .then(function (data) {
      if (!data || perUserStale(epoch)) return null;
      var count = typeof data.references_nullified === "number"
        ? data.references_nullified : 0;
      var tables = Array.isArray(data.tables) && data.tables.length
        ? data.tables.join(", ") : "—";
      flashText(count > 0
        ? t("force_deleted").replace("{count}", count)
            .replace("{tables}", tables)
        : t("force_deleted_none"));
      if (state.lastRows.length === 1 && state.rowsPage > 1) {
        state.rowsPage -= 1;
      }
      return loadRows().then(function () { el("rows-title").focus(); });
    })
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    }));
}
function loadRows() {
  var table = state.currentTable;
  if (!table) return Promise.resolve();
  var offset = state.rowsOffsets[state.rowsPage - 1];
  if (typeof offset !== "number") {
    offset = (state.rowsPage - 1) * state.rowsPageSize;
    state.rowsOffsets[state.rowsPage - 1] = offset;
  }
  state.rowsOffsetUsed = offset;
  var path = "/api/v1/tables/" + encodeURIComponent(table.name) +
    "/rows?limit=" + state.rowsPageSize +
    "&offset=" + offset;
  if (state.rowsSearchQuery && state.rowsSearchColumn) {
    // Task 67: default "search" = every word must match, any order;
    // "contains" keeps the old exact-phrase behaviour.
    var op = state.rowsSearchMode === "contains" ? "contains"
      : state.rowsSearchMode === "search_hi" ? "search_hi" : "search";
    path += "&filter=" + encodeURIComponent(state.rowsSearchColumn +
      ":" + op + ":" + JSON.stringify(state.rowsSearchQuery));
  }
  var epoch = perUserEpoch();
  return api("GET", path).then(function (data) {
    if (perUserStale(epoch)) return;
    state.lastRows = Array.isArray(data) ? data : (data.rows || []);
    state.rowsTotal = typeof data.total === "number" ? data.total : state.lastRows.length;
    renderRows(state.lastRows);
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("rows-search-form").addEventListener("submit", function (event) {
  event.preventDefault();
  state.rowsSearchColumn = el("rows-search-column").value;
  state.rowsSearchMode = el("rows-search-mode").value === "contains"
    ? "contains" : el("rows-search-mode").value === "search_hi"
    ? "search_hi" : "search";
  state.rowsSearchQuery = el("rows-search").value.trim();
  resetRowsPaging();
  loadRows().then(function () { el("rows-page-info").focus(); });
});
el("rows-search-mode").addEventListener("change", function () {
  state.rowsSearchMode = el("rows-search-mode").value === "contains"
    ? "contains" : el("rows-search-mode").value === "search_hi"
    ? "search_hi" : "search";
  if (state.rowsSearchQuery) { resetRowsPaging(); loadRows(); }
});
el("rows-search-clear").addEventListener("click", function () {
  state.rowsSearchQuery = ""; el("rows-search").value = "";
  resetRowsPaging(); loadRows(); el("rows-search").focus();
});
el("rows-prev").addEventListener("click", function () {
  if (state.rowsPage > 1) {
    state.rowsPage -= 1;
    loadRows().then(function () { el("rows-page-info").focus(); });
  }
});
el("rows-next").addEventListener("click", function () {
  var shown = state.lastRows ? state.lastRows.length : 0;
  if (shown > 0 && state.rowsOffsetUsed + shown < state.rowsTotal) {
    state.rowsOffsets[state.rowsPage] = state.rowsOffsetUsed + shown;
    state.rowsPage += 1;
    loadRows().then(function () { el("rows-page-info").focus(); });
  }
});
el("rows-page-size").addEventListener("change", function () {
  state.rowsPageSize = parseInt(el("rows-page-size").value, 10) || 10;
  resetRowsPaging(); loadRows();
});
/* ---------------- reference picker (Task 116) ----------------
   Search + label list for reference columns, backed by the
   permission-filtered reference-options API: the server only ever
   returns rows this user may see, labels come from the first
   non-hidden text column, and all label text renders via
   textContent. The select keeps data-column/data-type, so submit
   and edit flows read the chosen id exactly as before. */
function referenceOptionText(option) {
  return option.label + " (#" + option.id + ")";
}
function ensureReferenceOption(select, value) {
  if (!value) return;
  for (var i = 0; i < select.options.length; i++) {
    if (select.options[i].value === String(value)) return;
  }
  var opt = make("option", null, "#" + value);
  opt.value = String(value);
  select.appendChild(opt);
}
function referenceStatus(select, status) {
  var chosen = select.options[select.selectedIndex];
  if (select.value && chosen) {
    status.textContent = t("reference_selected") + " " + chosen.textContent;
  }
}
function loadReferenceOptions(table, col, select, search, status) {
  var epoch = perUserEpoch();
  var seq = (parseInt(select.dataset.requestSeq || "0", 10) || 0) + 1;
  select.dataset.requestSeq = String(seq);
  var keep = select.value;
  status.textContent = t("reference_loading");
  var path = "/api/v1/tables/" + encodeURIComponent(table.name) +
    "/reference-options/" + encodeURIComponent(col.name) + "?limit=100";
  var q = search.value.trim();
  if (q) path += "&q=" + encodeURIComponent(q);
  if (keep) path += "&selected=" + encodeURIComponent(keep);
  return api("GET", path).then(function (data) {
    if (perUserStale(epoch)) return; /* Audit24 auth M1 */
    if (select.dataset.requestSeq !== String(seq)) return; /* stale */
    clear(select);
    var empty = make("option", null,
      col.required ? t("reference_pick") : t("empty_option"));
    empty.value = "";
    select.appendChild(empty);
    var options = data.options || [];
    options.forEach(function (option) {
      var opt = make("option", null, referenceOptionText(option));
      opt.value = String(option.id);
      select.appendChild(opt);
    });
    /* Editing value the search does not show stays chosen (the
       server pins it with its label when visible; this is the
       fallback so a search can never silently drop the value). */
    ensureReferenceOption(select, keep);
    select.value = keep;
    if (!options.length) {
      status.textContent = q ? t("reference_no_match")
        : t("reference_none");
    } else if (data.truncated) {
      status.textContent = t("reference_truncated");
    } else {
      status.textContent = t("reference_hint");
    }
    referenceStatus(select, status);
  }).catch(function (e) {
    if (perUserStale(epoch)) return; /* Audit24 auth M1 */
    /* Audit32 auth L2 sweep (Task 651). */
    if (isSessionDead(e)) { handleErr(e, true); return; }
    if (select.dataset.requestSeq !== String(seq)) return;
    clear(select);
    var empty = make("option", null,
      col.required ? t("reference_pick") : t("empty_option"));
    empty.value = "";
    select.appendChild(empty);
    ensureReferenceOption(select, keep);
    select.value = keep;
    status.textContent = t("reference_load_failed");
  });
}
function buildReferencePicker(table, col) {
  var wrap = make("div", "reference-picker");
  var search = make("input", "reference-search");
  search.type = "search";
  search.id = "row-field-" + col.name + "-search";
  search.placeholder = t("reference_search");
  search.setAttribute("aria-label",
    t("reference_search") + " — " + col.name);
  search.autocomplete = "off";
  var select = make("select", "reference-select");
  select.id = "row-field-" + col.name;
  select.dataset.column = col.name;
  select.dataset.type = col.type;
  if (col.required) select.required = true;
  var empty = make("option", null,
    col.required ? t("reference_pick") : t("empty_option"));
  empty.value = "";
  select.appendChild(empty);
  var clearBtn = make("button", "btn ghost reference-clear",
    t("reference_clear"));
  clearBtn.type = "button";
  clearBtn.setAttribute("aria-label",
    t("reference_clear") + " — " + col.name);
  var status = make("p", "reference-status", t("reference_hint"));
  status.id = "row-field-" + col.name + "-status";
  status.setAttribute("aria-live", "polite");
  select.setAttribute("aria-describedby", status.id);
  var timer = null;
  search.addEventListener("input", function () {
    var epoch = perUserEpoch(); /* Audit28 auth L1 */
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(function () {
      if (perUserStale(epoch)) return; /* Audit28 auth L1: no fetch */
      loadReferenceOptions(table, col, select, search, status);
    }, 250);
  });
  select.addEventListener("change", function () {
    status.textContent = t("reference_hint");
    referenceStatus(select, status);
  });
  clearBtn.addEventListener("click", function () {
    select.value = "";
    search.value = "";
    loadReferenceOptions(table, col, select, search, status)
      .then(function () { search.focus(); });
  });
  wrap.appendChild(search);
  wrap.appendChild(select);
  wrap.appendChild(clearBtn);
  wrap.appendChild(status);
  loadReferenceOptions(table, col, select, search, status);
  return wrap;
}
function renderRowForm() {
  var table = state.currentTable;
  var wrap = el("row-fields"); clear(wrap);
  if (!table) return;
  tableColumns(table).filter(function (c) { return !c.hidden && c.writable !== false; })
    .forEach(function (col) {
      var label = make("label", null,
        col.name + (col.required ? " * (" + t("required_word") + ")" : ""));
      label.htmlFor = "row-field-" + col.name;
      wrap.appendChild(label);
      if (col.type === "reference") {
        wrap.appendChild(buildReferencePicker(table, col));
        return;
      }
      var input;
      if (col.type === "bool") {
        input = make("select");
        [["", t("empty_option")], ["true", t("yes")], ["false", t("no")]]
          .forEach(function (pair) {
          var opt = make("option", null, pair[1]); opt.value = pair[0];
          input.appendChild(opt);
        });
      } else if (col.type === "json") {
        input = make("textarea"); input.rows = 3;
      } else {
        input = make("input");
        input.type = col.type === "int" || col.type === "real"
          ? "number"
          : col.type === "datetime" ? "datetime-local" : "text";
        if (col.type === "real") input.step = "any";
      }
      input.id = "row-field-" + col.name;
      input.dataset.column = col.name;
      input.dataset.type = col.type;
      if (col.required) input.required = true;
      wrap.appendChild(input);
    });
}
function startEditRow(row) {
  state.editingRowId = row.id;
  el("row-form-title").textContent = t("edit_row_title") + " #" + cellText(row.id);
  el("row-cancel-btn").hidden = false;
  var inputs = el("row-fields").querySelectorAll("[data-column]");
  for (var i = 0; i < inputs.length; i++) {
    var value = row[inputs[i].dataset.column];
    var text = value === null || value === undefined ? ""
      : typeof value === "object" ? JSON.stringify(value) : String(value);
    if (inputs[i].dataset.type === "datetime" && text.length > 16) {
      text = text.slice(0, 16); /* datetime-local cannot hold a timezone */
    }
    if (inputs[i].dataset.type === "reference") {
      ensureReferenceOption(inputs[i], text);
    }
    inputs[i].value = text;
    if (inputs[i].dataset.type === "reference" && text &&
        state.currentTable) {
      /* Fetch the label for the current value (server pins it only
         if this user may see that row). */
      var picker = inputs[i].closest(".reference-picker");
      var colDef = null;
      tableColumns(state.currentTable).forEach(function (c) {
        if (c.name === inputs[i].dataset.column) colDef = c;
      });
      if (picker && colDef) {
        loadReferenceOptions(state.currentTable, colDef, inputs[i],
          picker.querySelector(".reference-search"),
          picker.querySelector(".reference-status"));
      }
    }
  }
  var reduceMotion = window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el("row-form").scrollIntoView(
    { behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  var firstField = el("row-fields").querySelector("[data-column]");
  if (firstField) firstField.focus();
}
function resetRowForm() {
  state.editingRowId = null;
  el("row-form-title").textContent = t("add_row_title");
  el("row-cancel-btn").hidden = true;
  el("row-form").reset();
}
el("row-cancel-btn").addEventListener("click", function () {
  resetRowForm(); el("rows-title").focus();
});
el("row-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var table = state.currentTable;
  if (!table) return;
  var values = {};
  var inputs = el("row-fields").querySelectorAll("[data-column]");
  for (var i = 0; i < inputs.length; i++) {
    var raw = inputs[i].value.trim();
    if (raw === "") {
      if (inputs[i].required) { showError(t("fill_required"));
        markInvalid(inputs[i]); return; }
      /* Editing: an emptied optional field means "clear it" (null). */
      if (state.editingRowId !== null) values[inputs[i].dataset.column] = null;
      continue;
    }
    var type = inputs[i].dataset.type;
    if (type === "int" || type === "reference") values[inputs[i].dataset.column] = parseInt(raw, 10);
    else if (type === "real") values[inputs[i].dataset.column] = parseFloat(raw);
    else if (type === "bool") values[inputs[i].dataset.column] = raw === "true";
    else if (type === "json") {
      try { values[inputs[i].dataset.column] = JSON.parse(raw); }
      catch (e) { showError(t("generic_error") + " (JSON: " + inputs[i].dataset.column + ")"); return; }
    } else values[inputs[i].dataset.column] = raw;
    var num = values[inputs[i].dataset.column];
    if (typeof num === "number" && !isFinite(num)) {
      showError(t("generic_error") + " (" + inputs[i].dataset.column + ")"); return;
    }
  }
  var path = "/api/v1/tables/" + encodeURIComponent(table.name) + "/rows";
  var epoch = perUserEpoch(); /* Audit27 auth L1 */
  var creating = state.editingRowId === null;
  var request = creating
    ? api("POST", path, values)
    : api("PATCH", path + "/" + encodeURIComponent(state.editingRowId), values);
  busy(el("row-submit-btn"), request).then(function () {
    if (perUserStale(epoch)) return;
    flash("saved"); resetRowForm();
    if (creating && !state.rowsSearchQuery) {
      /* New rows sort last by id: jump to the page that will hold it. */
      state.rowsPage = Math.max(1,
        Math.ceil((state.rowsTotal + 1) / state.rowsPageSize));
      state.rowsOffsets = [0];
    }
    return loadRows();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
});


/* ---------------- CSV import (Task 95) ----------------
   Upload through the jail first (formula/UTF-8 refusal there), then
   a server dry-run shows mapping + every bad row before any write.
   All server/user text renders via textContent only. */
function csvMappingFromUi() {
  var mapping = {};
  var selects = el("csv-mapping-rows").querySelectorAll("[data-header]");
  for (var i = 0; i < selects.length; i++) {
    mapping[selects[i].dataset.header] =
      selects[i].value === "" ? null : selects[i].value;
  }
  return mapping;
}
function csvDropStalePreview() {
  if (!state.csvPreview) return;
  state.csvPreview = null;
  el("csv-summary").textContent = t("csv_preview_stale");
  el("csv-import-btn").disabled = true;
}
function renderCsvPreview(plan) {
  state.csvPreview = plan;
  el("csv-summary").textContent = t("csv_summary")
    .replace("{total}", plan.total_rows)
    .replace("{valid}", plan.valid_count)
    .replace("{errors}", plan.error_count);
  var wrap = el("csv-mapping-rows"); clear(wrap);
  (plan.headers || []).forEach(function (header, idx) {
    var label = make("label", null, header);
    label.htmlFor = "csv-map-" + idx;
    wrap.appendChild(label);
    var select = make("select");
    select.id = "csv-map-" + idx;
    select.dataset.header = header;
    select.setAttribute("aria-label",
      t("csv_mapping_title") + ": " + header);
    var ignore = make("option", null, t("csv_ignore")); ignore.value = "";
    select.appendChild(ignore);
    (plan.columns || []).forEach(function (col) {
      var opt = make("option", null,
        col.name + " (" + col.type + ")" +
        (col.required ? " * (" + t("required_word") + ")" : ""));
      opt.value = col.name;
      select.appendChild(opt);
    });
    select.value = (plan.mapping && plan.mapping[header]) || "";
    select.addEventListener("change", csvDropStalePreview);
    wrap.appendChild(select);
  });
  el("csv-mapping-wrap").hidden = !(plan.headers || []).length;
  function fillList(wrapId, listId, items, textOf) {
    var list = el(listId); clear(list);
    (items || []).forEach(function (item) {
      list.appendChild(make("li", "card file-item", textOf(item)));
    });
    el(wrapId).hidden = !(items || []).length;
  }
  var msgField = state.lang === "hi" ? "message_hi" : "message_en";
  fillList("csv-warnings-wrap", "csv-warnings", plan.warnings,
    function (w) { return w[msgField] || w.message_en || ""; });
  fillList("csv-errors-wrap", "csv-errors", plan.errors, function (e) {
    return t("csv_row_word") + " " + (e.row === null ? "—" : e.row) +
      ": " + (e[msgField] || e.message_en || "");
  });
  fillList("csv-sample-wrap", "csv-sample", plan.sample, function (row) {
    return Object.keys(row).map(function (k) {
      var v = row[k];
      return k + ": " + (v === null ? "" :
        typeof v === "object" ? JSON.stringify(v) : String(v));
    }).join(" · ");
  });
}
function csvPreview(mapping) {
  var table = state.currentTable;
  if (!table || !state.csvFileId) {
    showError(t("csv_need_preview")); return Promise.resolve();
  }
  var payload = { file_id: state.csvFileId };
  if (mapping) payload.mapping = mapping;
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  return api("POST", "/api/v1/tables/" + encodeURIComponent(table.name) +
    "/import/preview", payload).then(function (data) {
    /* Stale preview: sample rows must not render after logout. */
    if (perUserStale(epoch)) return;
    renderCsvPreview(data.import || data);
    el("csv-import-btn").disabled = false;
  });
}
el("csv-mode").addEventListener("change", csvDropStalePreview);
el("csv-preview-btn").addEventListener("click", function () {
  var input = el("csv-file");
  if (!input.files || !input.files.length) {
    showError(t("pick_file")); markInvalid(input); return;
  }
  var picked = input.files[0];
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("csv-preview-btn"),
    api("POST", "/api/v1/files?filename=" + encodeURIComponent(picked.name),
      picked, true).then(function (data) {
      /* Upload landed after logout/switch: do not adopt the file
         id or chain the preview POST under the newer session. */
      if (perUserStale(epoch)) return null;
      state.csvFileId = (data.file || data).id;
      return csvPreview(null);
    })).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("csv-repreview-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("csv-repreview-btn"), csvPreview(csvMappingFromUi()))
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("csv-import-btn").addEventListener("click", function () {
  var table = state.currentTable;
  if (!table || !state.csvFileId || !state.csvPreview) {
    showError(t("csv_need_preview")); return;
  }
  if (!window.confirm(t("csv_confirm"))) return;
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("csv-import-btn"),
    api("POST", "/api/v1/tables/" + encodeURIComponent(table.name) +
      "/import", { file_id: state.csvFileId,
                   mapping: csvMappingFromUi(),
                   mode: el("csv-mode").value }))
    .then(function (data) {
      /* Stale commit: discard whole -- no sample render, no
         result text, no rows reload for the newer session. */
      if (perUserStale(epoch)) return;
      var plan = data.import || data;
      renderCsvPreview(plan);
      el("csv-result").textContent = plan.imported > 0
        ? t("csv_done").replace("{n}", plan.imported)
        : t("csv_none_imported");
      if (plan.imported > 0) { resetRowsPaging(); return loadRows(); }
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});

/* CSV export (Task 103): fetch (not a bare link) so a refused export
   shows the trilingual error and the exported/total/truncated headers
   can be reported honestly under the button. */
el("csv-export-btn").addEventListener("click", function () {
  var table = state.currentTable;
  if (!table) return;
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var request = fetch("/api/v1/tables/" + encodeURIComponent(table.name) +
        "/export.csv", { method: "GET", credentials: "same-origin" })
    .then(function (response) {
      if (perUserStale(epoch)) return; /* no download after logout */
      if (!response.ok) {
        return response.json().catch(function () { return null; })
          .then(function (body) { throw new Error(errorMessage(body)); });
      }
      var exported = response.headers.get("X-GharBase-Exported-Rows") || "?";
      var total = response.headers.get("X-GharBase-Total-Rows") || "?";
      var truncated =
        response.headers.get("X-GharBase-Truncated") === "true";
      return response.blob().then(function (blob) {
        if (perUserStale(epoch)) return;
        var url = URL.createObjectURL(blob);
        var link = make("a"); link.href = url;
        link.download = table.name + ".csv";
        document.body.appendChild(link); link.click(); link.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        el("csv-export-result").textContent =
          t(truncated ? "csv_export_truncated" : "csv_export_done")
            .replace("{n}", exported).replace("{total}", total);
      });
    });
  busy(el("csv-export-btn"), request)
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});

/* ---------------- files ---------------- */
function humanSize(bytes) {
  var n = Number(bytes);
  if (!isFinite(n)) return "";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / (1024 * 1024)).toFixed(1) + " MB";
}
function renderFiles(files) {
  state.lastFiles = files;
  var list = el("files-list"); clear(list);
  el("files-empty").hidden = files.length > 0;
  files.forEach(function (file) {
    var item = make("li", "card file-item");
    var info = make("div");
    info.appendChild(make("strong", null, file.original_name || file.name || file.id || ""));
    info.appendChild(make("p", "note",
      [humanSize(file.size !== undefined ? file.size : file.size_bytes), file.content_type || "", file.created_at || ""]
        .filter(Boolean).join(" · ")));
    item.appendChild(info);
    var pvBtn = make("button", "btn ghost", t("preview_btn"));
    pvBtn.type = "button";
    pvBtn.setAttribute("aria-label", t("preview_btn") + ": " +
      (file.original_name || file.name || file.id || ""));
    pvBtn.addEventListener("click", function () { showPreview(file, pvBtn); });
    item.appendChild(pvBtn);
    var dl = make("a", "btn ghost", t("download"));
    dl.href = "/api/v1/files/" + encodeURIComponent(file.id);
    dl.setAttribute("download", "");
    dl.setAttribute("aria-label", t("download") + ": " +
      (file.original_name || file.name || file.id || ""));
    item.appendChild(dl);
    var delBtn = make("button", "btn danger", t("delete")); delBtn.type = "button";
    delBtn.setAttribute("aria-label", t("delete") + ": " + (file.original_name || file.name || file.id || ""));
    delBtn.addEventListener("click", function () {
      if (!window.confirm(t("confirm_delete_file"))) return;
      var epoch = perUserEpoch(); /* Audit27 auth L1 */
      api("DELETE", "/api/v1/files/" + encodeURIComponent(file.id))
        .then(function () {
          if (perUserStale(epoch)) return;
          flash("deleted"); return loadFiles()
            .then(function () {
              if (!perUserStale(epoch)) el("files-title").focus();
            });
        })
        .catch(function (e) {
          if (!perUserStale(epoch)) handleErr(e, true);
        });
    });
    item.appendChild(delBtn);
    list.appendChild(item);
  });
}
/* Task 94: header-only preview. Every server value lands via
   textContent; the image itself loads from the jailed inline route. */
var previewOpener = null;
function showPreview(file, opener) {
  /* Task 319: remember the opener so closing the preview returns
     focus there instead of dropping it to <body>. */
  previewOpener = opener || null;
  var panel = el("file-preview"), body = el("file-preview-body");
  panel.hidden = false; clear(body);
  body.appendChild(make("p", "note", t("preview_loading")));
  var epoch = perUserEpoch();
  api("GET", "/api/v1/files/" + encodeURIComponent(file.id) + "/preview")
    .then(function (data) {
      if (perUserStale(epoch)) return;
      var p = (data && data.preview) || {};
      clear(body);
      body.appendChild(make("strong", null, p.original_name || ""));
      if (!p.preview_available) {
        body.appendChild(make("p", "note", t("preview_unavailable")));
        return;
      }
      var facts = [];
      if (p.format) facts.push(t("preview_format") + ": " + p.format);
      if (p.width && p.height) {
        facts.push(t("preview_dimensions") + ": " + p.width + " × " + p.height);
      }
      if (p.page_count) facts.push(t("preview_pages") + ": " + p.page_count);
      if (p.title) facts.push(p.title);
      if (p.entry_count !== undefined && p.entry_count !== null) {
        facts.push(t("preview_entries") + ": " + p.entry_count);
      }
      facts.push(humanSize(p.size));
      body.appendChild(make("p", "note", facts.filter(Boolean).join(" · ")));
      if (p.kind === "image") {
        var img = make("img");
        img.src = "/api/v1/files/" + encodeURIComponent(file.id);
        img.alt = t("preview_title") + ": " + (p.original_name || "");
        img.loading = "lazy";
        body.appendChild(img);
      }
      if (p.kind === "csv" && Array.isArray(p.rows)) {
        body.appendChild(make("pre", null,
          p.rows.map(function (r) { return r.join(" | "); }).join("\n")));
      } else if (typeof p.text === "string" && p.text) {
        body.appendChild(make("pre", null, p.text));
      }
      if (p.truncated) {
        body.appendChild(make("p", "note", t("preview_truncated")));
      }
      /* Move focus to the preview heading: the panel appears below
         the list, so without this a keyboard/SR user is left on the
         button with no sign anything opened. */
      el("file-preview-title").focus();
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      panel.hidden = true; handleErr(e, true);
    });
}
el("file-preview-close").addEventListener("click", function () {
  el("file-preview").hidden = true;
  if (previewOpener && document.contains(previewOpener)) {
    previewOpener.focus();
  } else {
    el("files-title").focus();
  }
  previewOpener = null;
});
function loadFiles() {
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/files").then(function (data) {
    if (perUserStale(epoch)) return;
    renderFiles(Array.isArray(data) ? data : (data.files || []));
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("upload-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var input = el("upload-file");
  if (!input.files || !input.files.length) { showError(t("pick_file"));
    markInvalid(input); return; }
  var picked = input.files[0];
  var epoch = perUserEpoch(); /* Audit27 auth L1 */
  busy(el("upload-submit"),
    api("POST", "/api/v1/files?filename=" + encodeURIComponent(picked.name),
      picked, true)).then(function () {
    if (perUserStale(epoch)) return;
    flash("uploaded"); input.value = ""; return loadFiles();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
});

/* ---------------- backup ---------------- */
function renderBackups(backups) {
  state.lastBackups = backups; state.backups = backups;
  var list = el("backup-list"); clear(list);
  el("backup-empty").hidden = backups.length > 0;
  backups.forEach(function (backup) {
    var item = make("li", "card file-item");
    var info = make("div");
    var backupName = typeof backup === "string" ? backup
      : (backup.filename || backup.name || backup.id || "");
    info.appendChild(make("strong", null, backupName));
    if (backupName.slice(-6) === ".gbenc") {
      info.appendChild(make("p", "note", t("backup_encrypted_badge")));
    }
    if (typeof backup === "object") {
      info.appendChild(make("p", "note",
        [humanSize(backup.total_bytes !== undefined ? backup.total_bytes : backup.size_bytes),
         backup.created_at || ""].filter(Boolean).join(" · ")));
    }
    item.appendChild(info);
    var dlBtn = make("button", "btn primary", t("download"));
    dlBtn.type = "button";
    dlBtn.setAttribute("aria-label", t("download") + ": " + backupName);
    dlBtn.addEventListener("click", function () { downloadBackup(backupName); });
    item.appendChild(dlBtn);
    list.appendChild(item);
  });
}
function loadBackups() {
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/backup").then(function (data) {
    if (perUserStale(epoch)) return;
    var plain = Array.isArray(data) ? data : (data.backups || []);
    var enc = (data && data.encrypted_backups) || [];
    state.backups = plain.concat(enc);
    /* Honest availability: if this machine cannot encrypt, say so
       instead of offering a button that will only refuse. */
    var unavailable = data && data.encryption_available === false;
    el("enc-backup-unavailable").hidden = !unavailable;
    el("enc-backup-create-btn").disabled = !!unavailable;
    if (data && data.schedule) renderSchedule(data.schedule, true);
    renderBackups(state.backups);
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
/* Task 87: backup schedule. Status (last/next/failures) is rendered
   from the server's generated truth; failures are listed, never
   hidden. Scheduled backups are plain by design (see sched_note). */
/* Audit29 auth L1: mirror of the server rule -- retiming an
   enabled schedule (same cadence) so its next run moves later
   needs the admin password again. Unchanged timing (this form
   always sends daily_at/weekday), sooner/equal retiming, first
   creation/enabling, and weekly -> daily strengthening stay
   session-only; daily -> weekly is already destructive above. */
function schedulePostpones(last, payload) {
  if (!last || !last.enabled || !payload.enabled) return false;
  if (payload.cadence !== last.cadence) return false;
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(payload.daily_at || "")) {
    return false;
  }
  if (!(payload.weekday >= 0 && payload.weekday <= 6)) return false;
  if (payload.daily_at === last.daily_at
      && (payload.cadence === "daily"
          || payload.weekday === last.weekday)) return false;
  var existing = Date.parse(last.next_run || "");
  if (isNaN(existing)) return true; /* enabled, unarmed: fail closed */
  var now = new Date();
  var parts = payload.daily_at.split(":");
  var cand = new Date(now.getFullYear(), now.getMonth(), now.getDate(),
                      Number(parts[0]), Number(parts[1]), 0, 0);
  if (payload.cadence === "weekly") {
    var pyWeekday = (now.getDay() + 6) % 7; /* Mon=0 .. Sun=6 */
    cand.setDate(cand.getDate()
                 + ((payload.weekday - pyWeekday + 7) % 7));
    if (cand <= now) cand.setDate(cand.getDate() + 7);
  } else if (cand <= now) {
    cand.setDate(cand.getDate() + 1);
  }
  return cand.getTime() > existing + 30000;
}
function fmtIso(iso) {
  if (!iso) return "";
  var d = new Date(iso);
  if (isNaN(d.getTime())) return String(iso);
  return d.toLocaleString(state.lang === "hi" ? "hi-IN" : "en-IN");
}
function renderSchedule(sched, fillForm) {
  state.lastSchedule = sched;
  if (fillForm) {
    el("sched-enabled").checked = !!sched.enabled;
    el("sched-cadence").value = sched.cadence === "weekly" ? "weekly" : "daily";
    el("sched-weekday").value = String(sched.weekday || 0);
    el("sched-time").value = sched.daily_at || "02:30";
    el("sched-retention").value = String(sched.retention || 7);
  }
  var last = sched.last_backup
    ? sched.last_backup.filename + " · " + fmtIso(sched.last_backup.created_at)
      + " · " + humanSize(sched.last_backup.size_bytes)
    : t("sched_none");
  var lastRun = sched.last_run
    ? t("status_" + sched.last_run.status) + " · "
      + fmtEpoch(sched.last_run.finished_at || sched.last_run.created_at)
      + (sched.last_run.last_error ? " · " + sched.last_run.last_error : "")
    : t("sched_none");
  el("sched-status").textContent =
    (sched.enabled ? t("sched_status_on") : t("sched_status_off"))
    + " · " + t("sched_last") + ": " + last
    + " · " + t("sched_next") + ": "
    + (sched.next_run ? fmtIso(sched.next_run) : t("sched_none"))
    + " · " + t("sched_count") + ": " + (sched.scheduled_count || 0)
    + " (" + humanSize(sched.scheduled_total_bytes || 0) + ")"
    + " · " + t("sched_last_run") + ": " + lastRun;
  var list = el("sched-failures"); clear(list);
  var failures = sched.recent_failures || [];
  if (!failures.length) {
    list.appendChild(make("li", "note", t("sched_no_failures")));
  } else {
    list.appendChild(make("li", "note", t("sched_failures") + ":"));
    failures.forEach(function (f) {
      list.appendChild(make("li", "card",
        "#" + f.id + " · " + t("status_" + f.status) + " · "
        + fmtEpoch(f.finished_at) + " · " + (f.last_error || "")));
    });
  }
}
el("sched-save-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit27 auth M1 */
  var retention = parseInt(el("sched-retention").value, 10);
  var dailyAt = el("sched-time").value;
  if (!dailyAt || !(retention >= 1 && retention <= 100)) {
    showError(t("sched_invalid"));
    markInvalid(!dailyAt ? el("sched-time") : el("sched-retention"));
    return;
  }
  var payload = {
    enabled: el("sched-enabled").checked,
    cadence: el("sched-cadence").value,
    daily_at: dailyAt,
    weekday: parseInt(el("sched-weekday").value, 10),
    retention: retention
  };
  var send = function () {
  return busy(el("sched-save-btn"),
    api("POST", "/api/v1/backup/schedule", payload)
  ).then(function (data) {
    if (perUserStale(epoch)) return; /* no render/flash/reload stale */
    if (data && data.schedule) renderSchedule(data.schedule, true);
    flash("sched_saved");
    if (data && data.schedule && data.schedule.pruned
        && data.schedule.pruned.length) {
      showError(t("sched_pruned").replace(
        "{n}", String(data.schedule.pruned.length)));
    }
    return loadBackups();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
  };
  /* Audit9 M3 + Audit18 auth L4 + Audit29 auth L1: disabling the
     schedule, lowering retention (immediate prune), weakening
     cadence daily -> weekly on a live schedule, or retiming it
     so the next run moves later needs the admin password again,
     matching the server rule; enabling/raising/strengthening
     and sooner/equal/unchanged retiming stays session-only. */
  var last = state.lastSchedule || {};
  var destructive = (!payload.enabled && last.enabled)
    || (last.enabled && last.cadence === "daily"
        && payload.cadence === "weekly")
    || schedulePostpones(last, payload)
    || retention < (last.retention || 7)
    || retention < (last.scheduled_count || 0);
  if (!destructive) { send(); return; }
  askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
    if (pw && !perUserStale(epoch)) { payload.admin_password = pw; send(); }
  });
});
el("sched-run-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit27 auth L3 */
  busy(el("sched-run-btn"),
       api("POST", "/api/v1/backup/schedule/run", {}))
    .then(function () {
      if (perUserStale(epoch)) return;
      flash("sched_run_queued");
      setTimeout(function () {
        if (!perUserStale(epoch)) loadBackups();
      }, 1500);
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
/* Task 118 + Task 150: scheduled Hindi summary reports (admin only,
   aggregates only). Structured counts render via textContent; the
   Hindi text stays available under <details>. History rows are
   buttons that open that report (GET /api/v1/reports/<filename>,
   admin-only, jailed server-side). Nothing here can show row data:
   the report itself holds counts only. */
function reportRelTime(iso) {
  if (!iso) return t("sched_none");
  var then = new Date(iso).getTime();
  if (isNaN(then)) return fmtIso(iso);
  var mins = Math.floor((Date.now() - then) / 60000);
  if (mins < 1) return t("report_just_now");
  if (mins < 60) return t("report_ago_min").replace("{n}", String(mins));
  if (mins < 1440) return t("report_ago_hour")
    .replace("{n}", String(Math.floor(mins / 60)));
  return t("report_ago_day").replace("{n}", String(Math.floor(mins / 1440)));
}
function reportPreview() {
  var box = el("report-preview");
  if (!box) return;
  if (!el("report-enabled").checked) {
    box.textContent = t("report_preview_off"); return;
  }
  var days = ["weekday_mon", "weekday_tue", "weekday_wed", "weekday_thu",
              "weekday_fri", "weekday_sat", "weekday_sun"];
  var n = el("report-retention").value || "30";
  box.textContent = el("report-cadence").value === "weekly"
    ? t("report_preview_weekly")
        .replace("{weekday}", t(days[Number(el("report-weekday").value) || 0]))
        .replace("{time}", el("report-time").value || "08:00")
        .replace("{n}", n)
    : t("report_preview_daily")
        .replace("{time}", el("report-time").value || "08:00")
        .replace("{n}", n);
}
function renderReportHealth(sched) {
  var history = sched.history || [];
  var latest = sched.latest || null;
  el("report-health").textContent = t("report_health")
    .replace("{status}", sched.enabled ? t("sched_status_on")
                                        : t("sched_status_off"))
    .replace("{next}", sched.next_run ? fmtIso(sched.next_run)
                                       : t("sched_none"))
    .replace("{last}", latest ? reportRelTime(latest.generated_at)
                               : t("sched_none"))
    .replace("{n}", String(history.length));
  var warnings = [];
  if (!sched.enabled) warnings.push(t("report_warn_off"));
  if (!latest) warnings.push(t("report_warn_no_report"));
  if (latest) {
    var backup = latest.backup || {}, jobs = latest.jobs || {};
    var age = backup.last_backup_age_hours;
    if (age === null || age === undefined) {
      warnings.push(t("report_warn_backup_none"));
    } else if (age > 48) {
      warnings.push(t("report_warn_backup_stale")
        .replace("{n}", String(age)));
    }
    if (backup.recent_failures) {
      warnings.push(t("report_warn_failures")
        .replace("{n}", String(backup.recent_failures)));
    }
    if (jobs.dead) {
      warnings.push(t("report_warn_dead_jobs")
        .replace("{n}", String(jobs.dead)));
    }
  }
  var list = el("report-warnings"); clear(list);
  if (!warnings.length) {
    list.appendChild(make("li", "note", t("report_health_ok")));
  }
  warnings.forEach(function (w) {
    list.appendChild(make("li", "card report-warn", w));
  });
}
function reportStat(labelKey, value) {
  var box = make("div", "card");
  box.appendChild(make("p", "stat-label", t(labelKey)));
  box.appendChild(make("p", "stat-value", value));
  return box;
}
function renderReportViewer(report, filename) {
  state.reportViewing = report ? { report: report, filename: filename } : null;
  el("report-download-btn").disabled = !(report && report.text_hi);
  el("report-copy-btn").disabled = !(report && report.text_hi);
  el("report-none").hidden = !!report;
  el("report-empty-steps").hidden = !!report;
  el("report-text-details").hidden = !report;
  var summary = el("report-summary"); clear(summary);
  var tables = el("report-tables"); clear(tables);
  el("report-skipped").hidden = true;
  if (!report) {
    el("report-meta").textContent = "";
    el("report-latest").textContent = "";
    el("report-viewing-title").textContent = t("report_latest");
    return;
  }
  var totals = report.totals || {}, users = report.users || {};
  var files = report.files || {}, jobs = report.jobs || {};
  var backup = report.backup || {};
  el("report-viewing-title").textContent =
    (filename ? t("report_viewing") + " · " : t("report_latest") + " · ")
    + (report.cadence === "weekly" ? t("sched_weekly") : t("sched_daily"));
  el("report-meta").textContent =
    (report.cadence === "weekly" ? t("report_period_weekly")
                                 : t("report_period_daily"))
    + " · " + t("report_made_at") + ": " + fmtIso(report.generated_at)
    + " (" + reportRelTime(report.generated_at) + ")";
  summary.appendChild(reportStat("report_tables", totals.tables || 0));
  summary.appendChild(reportStat("report_rows_total", totals.rows || 0));
  summary.appendChild(reportStat("report_rows_new", totals.new_rows || 0));
  summary.appendChild(reportStat("report_rows_updated",
                                 totals.updated_rows || 0));
  summary.appendChild(reportStat("report_users",
    (users.active || 0) + " / " + (users.total || 0)));
  summary.appendChild(reportStat("report_users_new",
                                 users.new_in_period || 0));
  summary.appendChild(reportStat("report_files",
    (files.total || 0) + " (" + humanSize(files.total_bytes || 0) + ")"));
  summary.appendChild(reportStat("report_files_new",
                                 files.new_in_period || 0));
  summary.appendChild(reportStat("report_jobs",
    [jobs.queued || 0, jobs.running || 0, jobs.done || 0,
     jobs.dead || 0].join(" / ")));
  summary.appendChild(reportStat("report_backup_age",
    backup.last_backup_age_hours === null
      || backup.last_backup_age_hours === undefined
      ? t("report_backup_none") : backup.last_backup_age_hours));
  summary.appendChild(reportStat("report_backup_failures",
                                 backup.recent_failures || 0));
  var rows = report.tables || [];
  if (!rows.length) {
    tables.appendChild(make("li", "note", t("report_no_tables")));
  }
  var sorted = rows.slice().sort(function (a, b) {
    return ((b.new_rows || 0) + (b.updated_rows || 0))
         - ((a.new_rows || 0) + (a.updated_rows || 0));
  });
  var maxActivity = sorted.reduce(function (m, row) {
    return Math.max(m, (row.new_rows || 0) + (row.updated_rows || 0));
  }, 0);
  sorted.forEach(function (row) {
    var item = make("li", "card");
    item.appendChild(make("span", null,
      row.name + " — " + t("report_table_line")
        .replace("{total}", String(row.total_rows))
        .replace("{new}", String(row.new_rows))
        .replace("{updated}", String(row.updated_rows))));
    if (maxActivity > 0) {
      var track = make("div", "report-bar");
      track.setAttribute("aria-hidden", "true");
      var fill = make("div", "report-bar-fill");
      fill.style.width = Math.round(100
        * ((row.new_rows || 0) + (row.updated_rows || 0))
        / maxActivity) + "%";
      track.appendChild(fill);
      item.appendChild(track);
    }
    tables.appendChild(item);
  });
  if (report.tables_skipped) {
    el("report-skipped").hidden = false;
    el("report-skipped").textContent = t("report_skipped")
      .replace("{n}", String(report.tables_skipped));
  }
  el("report-latest").textContent = report.text_hi || "";
}
function syncReportWeekday() {
  el("report-weekday").disabled =
    el("report-cadence").value !== "weekly";
}
function renderReportSchedule(sched, fillForm) {
  state.lastReportSchedule = sched;
  if (fillForm) {
    el("report-enabled").checked = !!sched.enabled;
    el("report-cadence").value = sched.cadence === "weekly" ? "weekly" : "daily";
    el("report-weekday").value = String(sched.weekday || 0);
    el("report-time").value = sched.daily_at || "08:00";
    el("report-retention").value = String(sched.retention || 30);
    el("report-deliver").checked = !!sched.deliver_outbox;
  }
  syncReportWeekday();
  reportPreview();
  renderReportHealth(sched);
  el("report-status").textContent =
    (sched.enabled ? t("sched_status_on") : t("sched_status_off"))
    + " · " + t("report_next") + ": "
    + (sched.next_run ? fmtIso(sched.next_run) : t("sched_none"));
  var list = el("report-failures"); clear(list);
  var failures = sched.recent_failures || [];
  if (!failures.length) {
    list.appendChild(make("li", "note", t("sched_no_failures")));
  } else {
    list.appendChild(make("li", "note", t("sched_failures") + ":"));
    failures.forEach(function (f) {
      list.appendChild(make("li", "card",
        "#" + f.id + " · " + t("status_" + f.status) + " · "
        + fmtEpoch(f.finished_at) + " · " + (f.last_error || "")));
    });
  }
  /* Keep an older report the admin opened; otherwise show latest. */
  var viewing = state.reportViewing;
  var historyNames = (sched.history || []).map(function (r) {
    return r.filename; });
  if (viewing && viewing.filename
      && historyNames.indexOf(viewing.filename) !== -1
      && sched.history.length
      && sched.history[0].filename !== viewing.filename) {
    renderReportViewer(viewing.report, viewing.filename);
  } else {
    renderReportViewer(sched.latest || null, null);
  }
  var history = el("report-history"); clear(history);
  var needle = (el("report-filter-text").value || "").trim().toLowerCase();
  var cadence = el("report-filter-cadence").value || "";
  var shown = (sched.history || []).filter(function (row) {
    if (cadence && row.cadence !== cadence) return false;
    if (!needle) return true;
    return (fmtIso(row.created_at) + " " + row.created_at)
      .toLowerCase().indexOf(needle) !== -1;
  });
  el("report-showing").textContent = t("report_showing")
    .replace("{shown}", String(shown.length))
    .replace("{total}", String((sched.history || []).length));
  if (!shown.length && (sched.history || []).length) {
    history.appendChild(make("li", "note", t("report_no_match")));
  }
  shown.forEach(function (row) {
    var item = make("li", "card");
    var label = (row.cadence === "weekly" ? t("sched_weekly")
                                          : t("sched_daily"))
      + " · " + fmtIso(row.created_at)
      + " · " + humanSize(row.size_bytes);
    item.appendChild(make("span", null, label));
    var btn = make("button", "btn ghost", t("report_view"));
    btn.type = "button";
    btn.setAttribute("aria-label", t("report_view") + ": " + label);
    if (state.reportViewing
        && state.reportViewing.filename === row.filename) {
      btn.setAttribute("aria-current", "true");
    }
    btn.addEventListener("click", function () {
      var epoch = perUserEpoch();
      busy(btn, api("GET", "/api/v1/reports/"
                    + encodeURIComponent(row.filename)))
        .then(function (data) {
          if (perUserStale(epoch)) return;
          if (data && data.report) {
            renderReportViewer(data.report, row.filename);
            renderReportSchedule(state.lastReportSchedule, false);
          }
        }).catch(function (e) {
          if (!perUserStale(epoch)) handleErr(e, true);
        });
    });
    item.appendChild(btn);
    history.appendChild(item);
  });
}
function loadReports() {
  /* Audit23 auth M4: a member/anon reaching #/reports must not
     see a prior admin's retained report text/counts while the
     server 403s; clear first, then let the API answer. */
  if (!isAdmin()) clearReportState();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/reports").then(function (data) {
    if (perUserStale(epoch)) return null;
    if (data && data.schedule) renderReportSchedule(data.schedule, true);
    return data;
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("report-cadence").addEventListener("change", syncReportWeekday);
["report-enabled", "report-cadence", "report-weekday", "report-time",
 "report-retention"].forEach(function (id) {
  el(id).addEventListener("change", reportPreview);
  el(id).addEventListener("input", reportPreview);
});
["report-filter-text", "report-filter-cadence"].forEach(function (id) {
  el(id).addEventListener("input", function () {
    if (state.lastReportSchedule) {
      renderReportSchedule(state.lastReportSchedule, false);
    }
  });
  el(id).addEventListener("change", function () {
    if (state.lastReportSchedule) {
      renderReportSchedule(state.lastReportSchedule, false);
    }
  });
});
el("report-copy-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit28 auth L1 */
  var viewing = state.reportViewing;
  if (!viewing || !viewing.report.text_hi) return;
  function manual() {
    el("report-text-details").open = true;
    showError(t("report_copy_manual"));
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(viewing.report.text_hi)
      .then(function () {
        if (perUserStale(epoch)) return; /* Audit28 auth L1 */
        flash("report_copied");
      }).catch(function () {
        if (perUserStale(epoch)) return; /* no manual() */
        manual();
      });
  } else manual();
});
el("report-refresh-btn").addEventListener("click", function () {
  busy(el("report-refresh-btn"), loadReports());
});
el("report-download-btn").addEventListener("click", function () {
  var viewing = state.reportViewing;
  if (!viewing || !viewing.report.text_hi) return;
  var name = viewing.filename
    ? viewing.filename.replace(/\.json$/, ".txt")
    : "gharbase-report.txt";
  var url = URL.createObjectURL(new Blob([viewing.report.text_hi],
                                         { type: "text/plain" }));
  var a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
});
el("report-save-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit27 auth M1 */
  var retention = parseInt(el("report-retention").value, 10);
  var dailyAt = el("report-time").value;
  if (!dailyAt || !(retention >= 1 && retention <= 100)) {
    showError(t("report_invalid"));
    markInvalid(!dailyAt ? el("report-time") : el("report-retention"));
    return;
  }
  var payload = {
    enabled: el("report-enabled").checked,
    cadence: el("report-cadence").value,
    daily_at: dailyAt,
    weekday: parseInt(el("report-weekday").value, 10),
    retention: retention,
    deliver_outbox: el("report-deliver").checked
  };
  var send = function () {
  return busy(el("report-save-btn"),
    api("POST", "/api/v1/reports/schedule", payload)
  ).then(function (data) {
    if (perUserStale(epoch)) return; /* no render/flash stale */
    if (data && data.schedule) renderReportSchedule(data.schedule, true);
    flash("report_saved");
    if (data && data.schedule && data.schedule.pruned
        && data.schedule.pruned.length) {
      showError(t("report_pruned").replace(
        "{n}", String(data.schedule.pruned.length)));
    }
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
  };
  /* Audit10 auth L1 + Audit18 auth L4 + Audit29 auth L1:
     disabling the report schedule, lowering retention
     (immediate prune), weakening cadence daily -> weekly on a
     live schedule, retiming it so the next run moves later, or
     turning deliver_outbox on needs the admin password again,
     matching the server rule; enabling/raising/strengthening
     and sooner/equal/unchanged retiming stays session-only. */
  var last = state.lastReportSchedule || {};
  var historyCount = (last.history && last.history.length) || 0;
  var destructive = (!payload.enabled && last.enabled)
    || (last.enabled && last.cadence === "daily"
        && payload.cadence === "weekly")
    || schedulePostpones(last, payload)
    || (payload.deliver_outbox && !last.deliver_outbox)
    || retention < (last.retention || 30)
    || retention < historyCount;
  if (!destructive) { send(); return; }
  askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
    if (pw && !perUserStale(epoch)) { payload.admin_password = pw; send(); }
  });
});
el("report-run-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit27 auth L3 */
  var before = state.lastReportSchedule
    && state.lastReportSchedule.history
    && state.lastReportSchedule.history.length
    ? state.lastReportSchedule.history[0].filename : null;
  busy(el("report-run-btn"),
       api("POST", "/api/v1/reports/schedule/run", {}))
    .then(function () {
      if (perUserStale(epoch)) return;
      flash("report_waiting");
      /* Poll (bounded) until the new report lands in history;
         a slow job must not leave a stale "queued" forever. */
      var tries = 0;
      (function poll() {
        if (perUserStale(epoch)) return;
        tries += 1;
        loadReports().then(function (data) {
          if (perUserStale(epoch)) return;
          var hist = data && data.schedule && data.schedule.history;
          var newest = hist && hist.length ? hist[0].filename : null;
          if (newest && newest !== before) {
            state.reportViewing = null;
            renderReportSchedule(data.schedule, false);
            flash("report_ready");
          } else if (tries < 10) {
            setTimeout(poll, 1500);
          } else {
            flash("report_run_queued");
          }
        });
      })();
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
/* Audit11 L3: password headers travel base64url(UTF-8) in the -B64
   form. A plain X-Admin-Password / X-Backup-Password header is
   Latin-1 only -- fetch() cannot even construct it for a Devanagari
   password, and the server would see mojibake. The server still
   accepts the plain form for other clients. */
function passwordHeaderB64(pw) {
  var bin;
  if (window.TextEncoder) {
    var bytes = new TextEncoder().encode(pw);
    bin = "";
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
  } else {
    bin = unescape(encodeURIComponent(pw));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}
/* Download via fetch (not a bare link) so a refused download shows the
   trilingual error envelope instead of a raw JSON page. The confirm
   repeats the honest warning: backups are NOT encrypted. */
function downloadBackup(name) {
  var confirmKey = name.slice(-6) === ".gbenc"
    ? "enc_download_confirm" : "backup_download_confirm";
  if (!window.confirm(t(confirmKey))) return;
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  /* Audit8 M1: download needs the admin's own password again
     (masked dialog; sent as a header, never stored). */
  askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
    if (!pw || perUserStale(epoch)) return; /* stale: never send */
    fetch("/api/v1/backup/" + encodeURIComponent(name) + "/download",
        { method: "GET", credentials: "same-origin",
          headers: { "X-Admin-Password-B64": passwordHeaderB64(pw) } })
    .then(function (response) {
      if (perUserStale(epoch)) return null;
      if (!response.ok) {
        return response.json().catch(function () { return null; })
          .then(function (body) { throw new Error(errorMessage(body)); });
      }
      return response.blob();
    })
    .then(function (blob) {
      if (!blob || perUserStale(epoch)) return; /* no click stale */
      var url = URL.createObjectURL(blob);
      var link = make("a"); link.href = url; link.download = name;
      document.body.appendChild(link); link.click(); link.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    })
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
  });
}
/* Restore-from-upload: verify first (server checks hashes, nothing
   changes), then a typed RESTORE confirmation, then the same file is
   sent again and the server re-verifies before swapping anything. */
function restoreFileKey(file) {
  return file ? file.name + ":" + file.size + ":" + file.lastModified : null;
}
function restoreApi(path, file, confirmRestore, adminPassword) {
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var headers = { "Accept": "application/json",
                  "Content-Type": "application/octet-stream" };
  var token = state.csrf;
  if (token) headers["X-CSRF-Token"] = token;
  if (confirmRestore) headers["X-Confirm-Restore"] = "RESTORE";
  /* Audit8 M1: the actual restore (not verify) also needs the
     admin's own password, as a header like X-Backup-Password.
     Audit11 L3: -B64 encoded form so Devanagari passwords work. */
  if (adminPassword) {
    headers["X-Admin-Password-B64"] = passwordHeaderB64(adminPassword);
  }
  /* Encrypted (.gbenc) restore: password in a header, never in the
     URL, never stored. Plain .zip ignores it server-side. */
  var restorePassword = el("restore-password").value;
  if (restorePassword) {
    headers["X-Backup-Password-B64"] = passwordHeaderB64(restorePassword);
  }
  return fetch(path, { method: "POST", headers: headers,
                       credentials: "same-origin", body: file })
    .then(function (response) {
      return response.json().catch(function () { return null; })
        .then(function (body) {
          if (!body || body.ok !== true) {
            var err = new Error(errorMessage(body));
            err.status = response.status;
            if (perUserStale(epoch)) err.stalePerUser = true;
            throw err;
          }
          return body.data;
        });
    }, function () {
      var err = new Error(t("network_error"));
      if (perUserStale(epoch)) err.stalePerUser = true;
      throw err;
    });
}
el("restore-file").addEventListener("change", function () {
  state.restoreVerifiedKey = null;
  el("restore-summary").textContent = "";
  el("restore-confirm").value = "";
  el("restore-password").value = "";
});
el("restore-verify-btn").addEventListener("click", function () {
  var input = el("restore-file");
  if (!input.files || !input.files.length) { showError(t("pick_file"));
    markInvalid(input); return; }
  var picked = input.files[0];
  var epoch = perUserEpoch(); /* Audit26 auth L2 */
  el("restore-summary").textContent = t("restore_verifying");
  restoreApi("/api/v1/backup/restore/verify", picked, false)
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no summary/verifiedKey stale */
      var b = (data && data.backup) || {};
      state.restoreVerifiedKey = restoreFileKey(picked);
      el("restore-summary").textContent =
        t("restore_verified") + " " + t("restore_created") + ": " +
        (b.created_at || "") + " · " + t("restore_files_count") + ": " +
        (b.file_count !== undefined ? b.file_count : "") + " · " +
        t("restore_size") + ": " + humanSize(b.total_bytes);
    })
    .catch(function (e) {
      if (perUserStale(epoch)) return; /* stale: leave new session */
      state.restoreVerifiedKey = null;
      el("restore-summary").textContent = "";
      handleErr(e, true);
    });
});
el("restore-btn").addEventListener("click", function () {
  var input = el("restore-file");
  if (!input.files || !input.files.length) { showError(t("pick_file"));
    markInvalid(input); return; }
  var picked = input.files[0];
  if (state.restoreVerifiedKey !== restoreFileKey(picked)) {
    showError(t("restore_need_verify")); return;
  }
  if (el("restore-confirm").value.trim() !== "RESTORE") {
    showError(t("restore_need_confirm")); markInvalid(el("restore-confirm")); return;
  }
  var epoch = perUserEpoch(); /* Audit26 auth L1/L2 */
  askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
    if (!pw || perUserStale(epoch)) return; /* stale: never send */
    restoreApi("/api/v1/backup/restore", picked, true, pw)
    .then(function () {
      if (perUserStale(epoch)) return; /* never clear the new user */
      state.restoreVerifiedKey = null; state.user = null; state.csrf = "";
      clearAllSecrets();
      input.value = ""; el("restore-confirm").value = "";
      el("restore-password").value = "";
      el("restore-summary").textContent = "";
      renderUser(); flash("restore_done"); location.hash = "#/login";
    })
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
  });
});
el("backup-create-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit26 auth L2 */
  el("backup-status").textContent = t("backup_making");
  busy(el("backup-create-btn"), api("POST", "/api/v1/backup", {})).then(function (data) {
    if (perUserStale(epoch)) return; /* no skipped names stale */
    var warn = flashBackupDone(data && (data.backup || data),
                               "backup_done");
    el("backup-status").textContent = warn;
    return loadBackups();
  }).catch(function (e) {
    if (perUserStale(epoch)) return;
    el("backup-status").textContent = ""; handleErr(e, true);
  });
});


/* ---------------- API keys (Task 62) ----------------
   The raw key exists only in the create/rotate response and in the
   reveal input's value. It is never kept in state, never rendered into
   the list (metadata + prefix only), and cleared when hidden. */
function fmtEpoch(seconds) {
  if (seconds === null || seconds === undefined) return "";
  var n = Number(seconds);
  if (!isFinite(n)) return "";
  return new Date(n * 1000).toLocaleString(
    state.lang === "hi" ? "hi-IN" : "en-IN");
}
function isAdmin() { return !!(state.user && state.user.role === "admin"); }
function renderChosenScopes() {
  var list = el("key-scopes-chosen"); clear(list);
  el("key-scopes-empty").hidden = state.chosenScopes.length > 0;
  state.chosenScopes.forEach(function (scope) {
    var item = make("li", "card");
    item.appendChild(make("strong", null, scope));
    var removeBtn = make("button", "btn ghost", t("remove_column"));
    removeBtn.type = "button";
    removeBtn.setAttribute("aria-label", t("remove_column") + ": " + scope);
    removeBtn.addEventListener("click", function () {
      state.chosenScopes = state.chosenScopes.filter(function (x) {
        return x !== scope;
      });
      renderChosenScopes();
    });
    item.appendChild(removeBtn);
    list.appendChild(item);
  });
}
el("key-scope-add").addEventListener("click", function () {
  var action = el("key-scope-action").value;
  var table = el("key-scope-table").value;
  var scope = table ? action + ":" + table : action;
  if (state.chosenScopes.indexOf(scope) === -1) state.chosenScopes.push(scope);
  renderChosenScopes();
});
el("key-ttl").addEventListener("change", function () {
  el("key-ttl-never-warning").hidden = el("key-ttl").value !== "never";
});
function revealRawKey(data) {
  var raw = data && data.raw_key ? String(data.raw_key) : "";
  el("key-raw").value = raw;
  el("key-reveal").hidden = !raw;
  if (raw) {
    el("key-reveal").scrollIntoView({ behavior: "smooth", block: "start" });
    el("key-raw").focus(); el("key-raw").select();
  }
}
el("key-copy-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit28 auth L1 */
  var input = el("key-raw");
  function manual() { input.focus(); input.select(); showError(t("key_copy_manual")); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(input.value)
      .then(function () {
        if (perUserStale(epoch)) return; /* Audit28 auth L1 */
        flash("key_copied");
      }).catch(function () {
        if (perUserStale(epoch)) return; /* no manual() */
        manual();
      });
  } else manual();
});
el("key-hide-btn").addEventListener("click", function () {
  el("key-raw").value = "";
  el("key-reveal").hidden = true;
});
function keyStatus(key) {
  if (key.revoked_at) return ["key_revoked", "bad"];
  if (key.expires_at && Number(key.expires_at) * 1000 <= Date.now()) {
    return ["key_expired", "bad"];
  }
  return ["key_active", "ok"];
}
function renderKeys(keys) {
  state.lastKeys = keys;
  var list = el("keys-list"); clear(list);
  el("keys-empty").hidden = keys.length > 0;
  keys.forEach(function (key) {
    var item = make("li", "card file-item");
    var info = make("div");
    var status = keyStatus(key);
    var title = make("strong", null, (key.name || "") + "  ");
    title.appendChild(make("span", "badge " + status[1], t(status[0])));
    info.appendChild(title);
    var expiry = key.expires_at
      ? t("key_expires") + ": " + fmtEpoch(key.expires_at)
      : t("key_never_expires");
    var used = key.last_used_at
      ? t("key_last_used") + ": " + fmtEpoch(key.last_used_at)
      : t("key_never_used");
    info.appendChild(make("p", "key-meta",
      (key.prefix || "") + "… · " + (key.scopes || []).join(", ")));
    info.appendChild(make("p", "key-meta",
      t("key_created") + ": " + fmtEpoch(key.created_at) + " · " + expiry +
      " · " + used + " · " + key.rate_limit_per_minute + "/min" +
      (isAdmin() && key.owner_id !== undefined
        ? " · " + t("key_owner") + ": " + key.owner_id : "")));
    item.appendChild(info);
    if (!key.revoked_at) {
      var rotateBtn = make("button", "btn ghost", t("key_rotate"));
      rotateBtn.type = "button";
      rotateBtn.setAttribute("aria-label", t("key_rotate") + ": " + (key.name || ""));
      rotateBtn.addEventListener("click", async function () {
        if (!window.confirm(t("confirm_rotate_key"))) return;
        var epoch = perUserEpoch(); /* Audit25 auth M1 */
        var payload = {};
        var crossOwner = state.user &&
          String(key.owner_id) !== String(state.user.id);
        var adminScoped = (key.scopes || []).some(function (sc) {
          return String(sc).indexOf("admin:") === 0; });
        var highRate = isAdmin() && Number(key.rate_limit_per_minute) > 600;
        if (crossOwner || adminScoped || !key.expires_at || highRate) {
          /* Audit7 M1 + Audit12 M1 step-up. */
          var pw = await askSecret(t("mfa_admin_password_prompt"));
          if (!pw) return;
          payload.admin_password = pw;
        }
        if (perUserStale(epoch)) return; /* stale: never send */
        busy(rotateBtn, api("POST",
            "/api/v1/api-keys/" + encodeURIComponent(key.id) + "/rotate",
            payload))
          .then(function (data) {
            if (perUserStale(epoch)) return; /* no raw-key reveal */
            revealRawKey(data); return loadKeys();
          })
          .catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
      });
      item.appendChild(rotateBtn);
      var revokeBtn = make("button", "btn danger", t("key_revoke"));
      revokeBtn.type = "button";
      revokeBtn.setAttribute("aria-label", t("key_revoke") + ": " + (key.name || ""));
      revokeBtn.addEventListener("click", async function () {
        if (!window.confirm(t("confirm_revoke_key"))) return;
        var epoch = perUserEpoch(); /* Audit27 auth L1/L2 */
        var payload = null;
        if (state.user &&
            String(key.owner_id) !== String(state.user.id)) {
          var pw = await askSecret(t("mfa_admin_password_prompt"));
          if (!pw) return;
          payload = { admin_password: pw };
        }
        if (perUserStale(epoch)) return; /* stale: never send */
        busy(revokeBtn, api("DELETE",
            "/api/v1/api-keys/" + encodeURIComponent(key.id), payload))
          .then(function () {
            if (perUserStale(epoch)) return;
            flash("key_revoked_done"); return loadKeys();
          })
          .catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
      });
      item.appendChild(revokeBtn);
    }
    list.appendChild(item);
  });
}
function loadKeyTables() {
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return;
    var names = Array.isArray(data) ? data : (data.tables || []);
    var select = el("key-scope-table");
    var current = select.value;
    while (select.children.length > 1) select.removeChild(select.lastChild);
    names.forEach(function (entry) {
      var name = typeof entry === "string" ? entry : entry.name;
      var opt = make("option", null, name); opt.value = name;
      select.appendChild(opt);
    });
    select.value = current;
  }).catch(function (e) {
    /* Audit32 auth L2 sweep (Task 651): non-death failures
       keep the all-tables scope picker; session death
       clears + redirects like the primary keys fetch. */
    if (!perUserStale(epoch) && isSessionDead(e)) {
      handleErr(e, true);
    }
  });
}
function loadKeys() {
  /* Admin scope option only for admins; the server refuses regardless. */
  el("key-scope-admin-option").disabled = !isAdmin();
  el("key-admin-scope-note").hidden = isAdmin();
  loadKeyTables();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/api-keys").then(function (data) {
    if (perUserStale(epoch)) return;
    renderKeys(Array.isArray(data) ? data : (data.api_keys || []));
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("create-key-form").addEventListener("submit", async function (event) {
  event.preventDefault();
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var name = el("key-name").value.trim();
  if (!name) { showError(t("fill_required")); return; }
  if (!state.chosenScopes.length) { showError(t("key_need_scope")); return; }
  var rate = parseInt(el("key-rate").value, 10);
  if (!isFinite(rate) || rate < 1) { showError(t("fill_required")); return; }
  var ttl = el("key-ttl").value;
  var payload = {
    name: name, scopes: state.chosenScopes.slice(),
    ttl_seconds: ttl === "never" ? null : parseInt(ttl, 10) * 86400,
    rate_limit_per_minute: rate
  };
  var adminScoped = payload.scopes.some(function (sc) {
    return String(sc).indexOf("admin:") === 0; });
  if (adminScoped || ttl === "never" || (isAdmin() && rate > 600)) {
    /* Audit7 M1 + Audit12 M1 step-up for persistence / high-rate
       credentials. */
    var pw = await askSecret(t("mfa_admin_password_prompt"));
    if (!pw) return;
    payload.admin_password = pw;
  }
  if (perUserStale(epoch)) return; /* stale: never send */
  busy(el("create-key-submit"), api("POST", "/api/v1/api-keys", payload))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no raw-key reveal */
      el("key-name").value = "";
      state.chosenScopes = []; renderChosenScopes();
      revealRawKey(data);
      return loadKeys();
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});

/* ---------------- jobs (Task 62, admin) ---------------- */
function jobStatusText(status) {
  var key = "status_" + status;
  return STRINGS[state.lang][key] ? t(key) : String(status || "");
}
function renderJobs(data) {
  state.lastJobs = data;
  var counts = data.counts || {};
  setText("jobs-queued", counts.queued || 0);
  setText("jobs-running", counts.running || 0);
  setText("jobs-done", counts.done || 0);
  setText("jobs-dead", counts.dead || 0);
  var zombies = Number(data.zombie_count || 0);
  setText("jobs-zombie", zombies);
  var warning = el("jobs-zombie-warning");
  warning.hidden = zombies <= 0;
  if (zombies > 0) {
    warning.textContent = t("jobs_zombie_warning").replace("{n}", zombies);
  }
  el("jobs-registered").textContent = t("jobs_registered") + ": " +
    (data.registered || []).join(", ");
  el("jobs-caption").textContent = t("jobs_list_title");
  var body = el("jobs-body"); clear(body);
  var jobs = data.jobs || [];
  el("jobs-empty").hidden = jobs.length > 0;
  jobs.forEach(function (job) {
    var tr = make("tr");
    tr.appendChild(make("td", null, cellText(job.id)));
    tr.appendChild(make("td", null, job.name || ""));
    tr.appendChild(make("td", null, jobStatusText(job.status)));
    tr.appendChild(make("td", null,
      cellText(job.attempts) + "/" + cellText(job.max_retries)));
    tr.appendChild(make("td", null, fmtEpoch(job.created_at)));
    tr.appendChild(make("td", null, fmtEpoch(job.finished_at)));
    tr.appendChild(make("td", null, job.last_error || ""));
    body.appendChild(tr);
  });
  var list = el("schedules-list"); clear(list);
  var schedules = data.schedules || [];
  el("schedules-empty").hidden = schedules.length > 0;
  schedules.forEach(function (sched) {
    var item = make("li", "card file-item");
    var info = make("div");
    info.appendChild(make("strong", null,
      (sched.name || "") + " → " + (sched.job_name || "")));
    var when = sched.interval_seconds
      ? t("schedule_every").replace("{n}", sched.interval_seconds)
      : t("schedule_daily").replace("{time}", sched.daily_at || "");
    info.appendChild(make("p", "key-meta",
      when + " · " + (sched.enabled ? t("schedule_on") : t("schedule_off")) +
      " · " + t("schedule_next") + ": " + fmtEpoch(sched.next_run) +
      (sched.last_fired
        ? " · " + t("schedule_last") + ": " + fmtEpoch(sched.last_fired) : "")));
    item.appendChild(info);
    list.appendChild(item);
  });
}
function loadJobs() {
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/jobs").then(function (data) {
    if (perUserStale(epoch)) return;
    renderJobs(data);
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("jobs-refresh-btn").addEventListener("click", loadJobs);

/* Encrypted backup create: lost-password warning is shown in the card
   AND confirmed before the request; password fields are cleared after
   every attempt and never kept in state. */
el("enc-backup-create-btn").addEventListener("click", function () {
  var password = el("enc-backup-password").value;
  var again = el("enc-backup-password2").value;
  if (password.length < 12) { showError(t("enc_password_weak")); return; }
  if (password !== again) { showError(t("enc_password_mismatch")); return; }
  if (!window.confirm(t("enc_backup_confirm"))) return;
  var epoch = perUserEpoch(); /* Audit26 auth L2 */
  el("enc-backup-status").textContent = t("backup_making");
  busy(el("enc-backup-create-btn"),
       api("POST", "/api/v1/backup/encrypted", { password: password }))
    .then(function (data) {
      el("enc-backup-password").value = "";
      el("enc-backup-password2").value = "";
      if (perUserStale(epoch)) return; /* no skipped names stale */
      var warn = flashBackupDone(data && (data.backup || data),
                                 "enc_backup_done");
      el("enc-backup-status").textContent = warn;
      return loadBackups();
    }).catch(function (e) {
      el("enc-backup-password").value = "";
      el("enc-backup-password2").value = "";
      if (perUserStale(epoch)) return;
      el("enc-backup-status").textContent = ""; handleErr(e, true);
    });
});


/* ---------------- account security (Task 91, Task 75 routes) ----------------
   Passwords live only in the form fields, are cleared after every
   attempt, and are never kept in state. The server rotates this
   session and returns a fresh CSRF token, which api() adopts. */
function clearPasswordFields() {
  el("current-password").value = "";
  el("new-password").value = "";
  el("new-password-again").value = "";
}
el("change-password-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var current = el("current-password").value;
  var fresh = el("new-password").value;
  var again = el("new-password-again").value;
  if (!current || !fresh || !again) {
    showError(t("fill_required"));
    markInvalid(firstEmpty(["current-password", "new-password",
                            "new-password-again"]));
    return;
  }
  if (fresh !== again) {
    showError(t("password_mismatch")); markInvalid(el("new-password-again"));
    return;
  }
  if (fresh === current) {
    showError(t("password_same")); markInvalid(el("new-password")); return;
  }
  if (!window.confirm(t("confirm_change_password"))) return;
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  busy(el("change-password-submit"),
       api("POST", "/api/v1/auth/change-password",
           { current_password: current, new_password: fresh },
       false, stillCurrent))
    .then(function (data) {
      if (!stillCurrent()) return; /* stale: never clear new user */
      clearPasswordFields();
      if (data && data.login_required) {
        state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
        flash("password_changed_login"); location.hash = "#/login"; return;
      }
      flashText(t("password_changed_done").replace(
        "{n}", data && data.api_keys_revoked !== undefined
          ? data.api_keys_revoked : 0));
    }).catch(function (e) {
      if (!stillCurrent()) return; /* stale error: drop whole */
      clearPasswordFields(); handleErr(e, true);
    });
});
el("logout-all-btn").addEventListener("click", function () {
  if (!window.confirm(t("confirm_logout_all"))) return;
  var stillCurrent = captureIdentityAct(); /* Audit26 auth L1 */
  busy(el("logout-all-btn"),
       api("POST", "/api/v1/auth/logout-all", {}, false, stillCurrent))
    .then(function (data) {
      if (!stillCurrent()) return; /* stale: never clear new user */
      state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
      flashText(t("logged_out_all").replace(
        "{n}", data && data.sessions_revoked !== undefined
          ? data.sessions_revoked : 0));
      location.hash = "#/login";
    }).catch(function (e) {
      if (!stillCurrent()) return; /* stale error: drop whole */
      if (e && e.status === 401) { /* session already gone */
        state.user = null; state.csrf = ""; clearAllSecrets(); renderUser();
        flash("logged_out"); location.hash = "#/login"; return;
      }
      handleErr(e, false);
    });
});
function renderUsers(users) {
  state.lastUsers = users || [];
  var list = el("users-list"); clear(list);
  el("users-empty").hidden = state.lastUsers.length > 0;
  state.lastUsers.forEach(function (user) {
    var item = make("li", "card file-item");
    var info = make("div");
    var title = make("strong", null, (user.email || "") + "  ");
    title.appendChild(make("span",
      "badge " + (user.is_active ? "ok" : "bad"),
      t(user.is_active ? "user_active" : "user_inactive")));
    info.appendChild(title);
    var meta = t(user.role === "admin" ? "user_role_admin"
                                       : "user_role_member") +
      " · " + t("user_created") + ": " + fmtEpoch(user.created_at);
    if (state.user && user.id === state.user.id) {
      meta += " · " + t("user_you");
    }
    info.appendChild(make("p", "key-meta", meta));
    item.appendChild(info);
    var isSelf = !!(state.user && user.id === state.user.id);
    if (user.is_active && !isSelf) {
      var offBtn = make("button", "btn danger", t("user_deactivate"));
      offBtn.type = "button";
      offBtn.setAttribute("aria-label",
        t("user_deactivate") + ": " + (user.email || ""));
      offBtn.addEventListener("click", async function () {
        if (!window.confirm(t("confirm_deactivate_user").replace(
              "{email}", user.email || ""))) return;
        var epoch = perUserEpoch(); /* Audit26 auth L2 */
        /* Audit9 L6: step-up for EVERY target, not just admins. */
        var pw = await askSecret(t("mfa_admin_password_prompt"));
        if (!pw || perUserStale(epoch)) return; /* never send stale */
        var payload = { admin_password: pw };
        busy(offBtn, api("POST", "/api/v1/auth/users/" +
            encodeURIComponent(user.id) + "/deactivate", payload))
          .then(function (data) {
            if (perUserStale(epoch)) return; /* no email flash stale */
            flashText(t("user_deactivated_done")
              .replace("{email}", user.email || "")
              .replace("{n}", data && data.api_keys_revoked !== undefined
                ? data.api_keys_revoked : 0));
            return loadUsers();
          }).catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
      });
      item.appendChild(offBtn);
    }
    if (!user.is_active) {
      var onBtn = make("button", "btn ghost", t("user_activate"));
      onBtn.type = "button";
      onBtn.setAttribute("aria-label",
        t("user_activate") + ": " + (user.email || ""));
      onBtn.addEventListener("click", async function () {
        if (!window.confirm(t("confirm_activate_user").replace(
              "{email}", user.email || ""))) return;
        var epoch = perUserEpoch(); /* Audit26 auth L2 */
        /* Audit9 L6: step-up for EVERY target, not just admins. */
        var pw = await askSecret(t("mfa_admin_password_prompt"));
        if (!pw || perUserStale(epoch)) return; /* never send stale */
        var payload = { admin_password: pw };
        busy(onBtn, api("POST", "/api/v1/auth/users/" +
            encodeURIComponent(user.id) + "/activate", payload))
          .then(function () {
            if (perUserStale(epoch)) return; /* no email flash stale */
            flashText(t("user_activated_done").replace(
              "{email}", user.email || ""));
            return loadUsers();
          }).catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
      });
      item.appendChild(onBtn);
    }
    list.appendChild(item);
  });
}
function loadUsers() {
  el("admin-users-card").hidden = !isAdmin();
  if (!isAdmin()) return Promise.resolve();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/auth/users").then(function (data) {
    if (perUserStale(epoch)) return;
    renderUsers(Array.isArray(data) ? data : (data.users || []));
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
/* ---------------- MFA account page (Task 101) ----------------
   Secret and recovery codes exist only in the enrol/confirm/regen
   responses and in the reveal inputs' values. They are never kept in
   state, never rendered into lists, and cleared when hidden, on
   logout, and after confirm. Password/code fields are cleared after
   every attempt. */
function clearMfaSecrets() {
  state.mfaChallenge = ""; state.mfaChallengeExpires = 0;
  state.mfaStatus = null; state.mfaUsers = [];
  ["mfa-secret", "mfa-otpauth-uri", "mfa-recovery-codes",
   "mfa-enrol-password", "mfa-confirm-password", "mfa-confirm-code", "mfa-regen-password",
   "mfa-regen-code", "mfa-disable-password", "mfa-disable-code",
   "mfa-login-code"].forEach(function (id) { el(id).value = ""; });
  el("mfa-secret-reveal").hidden = true;
  el("mfa-recovery-reveal").hidden = true;
  el("mfa-login-form").hidden = true;
  el("login-form").hidden = false;
}
/* Audit23 auth M4: per-user SPA state must not survive logout
   on a shared browser. The wizard CSV preview sample (real
   rows), backup filenames and the reports text/counts are
   admin data; the next user (anon or member) navigating to
   #/data or #/reports saw them indefinitely because only
   secret inputs were cleared. One reset for every per-user
   state field and its rendered DOM, called from
   clearAllSecrets (every logout / session-death path) and on
   login as a different user. Public board/ledger/language
   state is not per-user and stays. */
function clearWizardState() {
  state.wizTask = "import"; state.wizFileId = null;
  state.wizPreview = null; state.wizTables = [];
  state.wizBackups = [];
  ["data-sample", "data-errors", "data-warnings",
   "data-mapping-rows"].forEach(function (id) {
    var node = el(id); if (node) clear(node);
  });
  ["data-summary", "data-import-result", "data-export-result",
   "data-backup-status"].forEach(function (id) {
    var node = el(id); if (node) node.textContent = "";
  });
  ["data-mapping-wrap", "data-warnings-wrap", "data-errors-wrap",
   "data-sample-wrap"].forEach(function (id) {
    var node = el(id); if (node) node.hidden = true;
  });
  var file = el("data-csv-file"); if (file) file.value = "";
  renderWizard();
}
function clearReportState() {
  state.reportViewing = null; state.lastReportSchedule = null;
  renderReportViewer(null, null);
  ["report-history", "report-failures",
   "report-warnings"].forEach(function (id) {
    var node = el(id); if (node) clear(node);
  });
  ["report-health", "report-status", "report-showing",
   "report-preview"].forEach(function (id) {
    var node = el(id); if (node) node.textContent = "";
  });
  el("report-enabled").checked = false;
  el("report-cadence").value = "daily";
  el("report-weekday").value = "0";
  el("report-time").value = "08:00";
  el("report-retention").value = "30";
  el("report-deliver").checked = false;
  el("report-filter-text").value = "";
  el("report-filter-cadence").value = "";
  syncReportWeekday();
}
function clearPerUserState() {
  /* Audit24 auth M1: bump first, so any per-user response already
     in flight is stale by the time it lands and is discarded. */
  perUserGeneration += 1;
  state.tables = []; state.currentTable = null;
  state.editingRowId = null; state.rowsPage = 1;
  state.rowsTotal = 0; state.rowsOffsets = [0];
  state.rowsOffsetUsed = 0; state.rowsSearchColumn = "";
  state.rowsSearchQuery = ""; state.rowsSearchMode = "search";
  state.lastRows = []; state.lastFiles = [];
  state.lastBackups = []; state.backups = [];
  state.lastSchedule = null; state.lastKeys = [];
  state.chosenScopes = []; state.lastJobs = null;
  state.lastUsers = []; state.lastWebhooks = [];
  state.lastWebhookDeliveries = {}; state.editingWebhookId = null;
  state.restoreVerifiedKey = null; state.csvFileId = null;
  state.csvPreview = null; state.quota = null;
  state.mfaStatus = null; state.mfaUsers = [];
  clearWizardState();
  clearReportState();
  clearActivity();
  clearHealth();
  clearGlobalSearch();
  clearSettings();
  clearUsersOverview();
  clearTablesOv();
  clearFilesOv();
  clearJobsOv();
  clearBackupOv();
  clearWhOv();
  clearRepOv();
  clearSearchOv();
  clearActOv();
  clearHealthOv();
  clearSetOv();
  /* Audit31 auth L2 (Task 639): clearUsOv was the sole overview
     clear missing here, so an admin->admin switch retained the
     previous admin's people counts (incl. own-key posture) and
     a stale in-flight success rendered under the new admin.
     clearSchOv (Task 632) had the identical omission. */
  clearUsOv();
  clearSchOv();
  clearStOv();
  clearJhOv();
  clearBhOv();
  clearWhhOv();
  clearRhOv();
  clearShOv();
  clearAhOv();
  clearMhOv();
  clearShhOv();
  clearPhOv();
  clearSchhOv();
  clearJqOv();
  clearSthOv();
  clearBrOv();
  clearWhdOv();
  clearSrOv();
  clearRrOv();
  ["tables-list", "rows-head", "rows-body", "files-list",
   "backup-list", "keys-list", "key-scopes-chosen", "jobs-body",
   "schedules-list", "webhooks-list", "users-list",
   "mfa-users-list", "quota-body", "csv-sample", "csv-errors",
   "csv-warnings", "csv-mapping-rows", "sched-failures",
   "start-created", "file-preview-body"].forEach(function (id) {
    var node = el(id); if (node) clear(node);
  });
  ["backup-status", "sched-status", "enc-backup-status",
   "restore-summary", "csv-summary", "csv-result",
   "csv-export-result", "file-preview-title", "rows-title",
   "rows-caption", "rows-page-info", "jobs-queued",
   "jobs-running", "jobs-done", "jobs-dead", "jobs-zombie",
   "jobs-registered", "jobs-zombie-warning", "jobs-caption",
   "webhooks-counts", "start-result"].forEach(function (id) {
    var node = el(id); if (node) node.textContent = "";
  });
  ["csv-mapping-wrap", "csv-warnings-wrap", "csv-errors-wrap",
   "csv-sample-wrap", "file-preview"].forEach(function (id) {
    var node = el(id); if (node) node.hidden = true;
  });
  ["login-email", "setup-email", "rows-search", "csv-file",
   "upload-file", "restore-file", "restore-confirm",
   "restore-password",
   "table-name", "key-name", "webhook-name", "webhook-url",
   "webhook-tables", "webhook-fields"].forEach(function (id) {
    var node = el(id); if (node) node.value = "";
  });
  /* Audit24 auth L1: the row create/edit draft (typed or editing
     row values, incl. reference-picker searches), the MFA status
     DOM text (state was nulled above but never re-rendered) and
     the encrypted-backup restore password (in the list above)
     must not survive logout / session-death / user switch on a
     shared browser. The activity filter clears in clearActivity. */
  var rowFields = el("row-fields"); if (rowFields) clear(rowFields);
  resetRowForm();
  renderMfaStatus();
  /* Audit26 auth L3: the retained-DOM inventory the lists above
     missed -- dynamic select options (table/column names),
     start link/note, jobs warnings, backup-schedule + key form
     fields, the create-table column draft and the flash/error
     banners. Reset to the index.html defaults so the next
     anon/member on a shared browser inherits none of it.
     (data-table / data-backup-select options already rebuild
     empty via clearWizardState; cleared again here so this
     inventory is complete in one place. Callers flash AFTER
     clearing, so logged-out/restore flashes still show.) */
  ["flash", "error-box"].forEach(function (id) {
    var node = el(id);
    if (node) { node.textContent = ""; node.hidden = true; }
  });
  state.keepFlash = false;
  var scopeTable = el("key-scope-table");
  if (scopeTable) {
    clear(scopeTable);
    var allOpt = make("option", null, t("scope_all_tables"));
    allOpt.value = ""; scopeTable.appendChild(allOpt);
    scopeTable.value = "";
  }
  ["rows-search-column", "data-table",
   "data-backup-select"].forEach(function (id) {
    var node = el(id);
    if (node) { clear(node); node.value = ""; }
  });
  el("rows-search-mode").value = "search";
  el("csv-mode").value = "all_or_nothing";
  el("data-mode").value = "all_or_nothing";
  var startLink = el("start-first-table-link");
  if (startLink) {
    startLink.href = "#/tables";
    startLink.textContent = t("start_open_tables");
  }
  el("start-backup-note").textContent = t("start_backup_note");
  el("jobs-zombie-warning").hidden = true;
  el("sched-enabled").checked = false;
  el("sched-cadence").value = "daily";
  el("sched-weekday").value = "0";
  el("sched-time").value = "02:30";
  el("sched-retention").value = "7";
  el("key-scope-action").value = "read";
  el("key-ttl").value = "365";
  el("key-ttl-never-warning").hidden = true;
  el("key-rate").value = "600";
  renderChosenScopes();
  var columnRows = el("column-rows");
  if (columnRows) { clear(columnRows); addColumnRow(); }
}
/* Audit7 auth L3: one clear for EVERY secret surface, called on
   every logout / logout-all / session-gone path. Revealed API key
   and webhook secret must not survive into the next user's DOM.
   Audit23 auth M4: per-user state/DOM clears here too, so every
   existing logout/session-death call site is covered. */
function clearAllSecrets() {
  /* Audit26 auth L4: an open askSecret dialog (typed admin
     password included) must not survive logout/session-death;
     cancel resolves its promise as cancelled (null), and the
     epoch bump in clearPerUserState makes any continuation
     stale, so the act is never sent under a newer session. */
  cancelOpenAskSecrets();
  clearPerUserState();
  clearMfaSecrets();
  ["key-raw", "webhook-secret-raw", "setup-password", "setup-token",
   "login-password", "current-password", "new-password",
   "new-password-again", "enc-backup-password",
   "enc-backup-password2", "restore-password"].forEach(function (id) {
    var node = el(id); if (node) node.value = "";
  });
  el("key-reveal").hidden = true;
  el("webhook-secret-reveal").hidden = true;
}
/* Audit7 auth L3: masked step-up prompt (window.prompt shows the
   admin password in plaintext). Small dialog with type=password;
   resolves null on cancel/Escape. */
var askSecretSeq = 0;
var openAskSecrets = []; /* Audit26 auth L4: cancel handles */
function cancelOpenAskSecrets() {
  openAskSecrets.slice().forEach(function (cancel) { cancel(); });
}
function askSecret(label) {
  return new Promise(function (resolve) {
    /* Task 319: the dialog itself needs an accessible name (the
       visible prompt), the prompt is a real <label> for the input,
       and closing must hand focus back to the control that opened
       it -- removing the dialog otherwise drops focus to <body>
       and a keyboard user loses their place on the page. */
    var opener = document.activeElement;
    askSecretSeq += 1;
    var uid = "ask-secret-" + askSecretSeq;
    var dlg = document.createElement("dialog");
    dlg.className = "secret-dialog";
    dlg.setAttribute("aria-labelledby", uid + "-label");
    var form = document.createElement("form");
    form.method = "dialog";
    var text = document.createElement("label");
    text.id = uid + "-label"; text.htmlFor = uid + "-input";
    text.textContent = label;
    var input = document.createElement("input");
    input.id = uid + "-input";
    input.type = "password"; input.autocomplete = "current-password";
    input.setAttribute("aria-label", label);
    var actions = document.createElement("div");
    actions.className = "row-actions";
    var ok = document.createElement("button");
    ok.type = "submit"; ok.className = "btn primary";
    ok.textContent = t("confirm_ok");
    var cancel = document.createElement("button");
    cancel.type = "button"; cancel.className = "btn";
    cancel.textContent = t("cancel_edit");
    actions.appendChild(ok); actions.appendChild(cancel);
    form.appendChild(text); form.appendChild(input);
    form.appendChild(actions);
    dlg.appendChild(form); document.body.appendChild(dlg);
    var done = false;
    function finish(value) {
      if (done) return; done = true;
      var at = openAskSecrets.indexOf(cancelSelf);
      if (at !== -1) openAskSecrets.splice(at, 1);
      input.value = "";
      if (dlg.open) dlg.close();
      dlg.remove();
      if (opener && document.contains(opener)
          && typeof opener.focus === "function") opener.focus();
      resolve(value);
    }
    function cancelSelf() { finish(null); }
    openAskSecrets.push(cancelSelf);
    form.addEventListener("submit", function (event) {
      event.preventDefault(); finish(input.value || null);
    });
    cancel.addEventListener("click", function () { finish(null); });
    dlg.addEventListener("cancel", function () { finish(null); });
    if (typeof dlg.showModal === "function") dlg.showModal();
    else dlg.setAttribute("open", "");
    input.focus();
  });
}
function copyFromInput(id) {
  var epoch = perUserEpoch(); /* Audit28 auth L1 */
  var input = el(id);
  function manual() { input.focus(); input.select(); showError(t("mfa_copy_manual")); }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(input.value)
      .then(function () {
        if (perUserStale(epoch)) return; /* Audit28 auth L1 */
        flash("mfa_copied");
      }).catch(function () {
        if (perUserStale(epoch)) return; /* no manual() */
        manual();
      });
  } else manual();
}
function renderMfaStatus() {
  var st = state.mfaStatus;
  var status = el("mfa-status"), detail = el("mfa-status-detail");
  if (!st) { status.textContent = ""; detail.textContent = ""; return; }
  status.textContent = st.enabled ? t("mfa_status_on")
    : st.pending ? t("mfa_status_pending") : t("mfa_status_off");
  status.className = "badge " + (st.enabled ? "ok" : "bad");
  detail.textContent = st.enabled
    ? t("mfa_recovery_left").replace("{n}",
        String(st.recovery_codes_remaining || 0)) : "";
  el("mfa-enrol-form").hidden = !!st.enabled;
  el("mfa-confirm-form").hidden = !st.pending;
  el("mfa-regen-form").hidden = !st.enabled;
  el("mfa-disable-form").hidden = !st.enabled;
  el("mfa-admin-card").hidden = !isAdmin();
}
function renderMfaUsers() {
  var list = el("mfa-users-list"); clear(list);
  el("mfa-users-empty").hidden = state.mfaUsers.length > 0;
  state.mfaUsers.forEach(function (user) {
    var item = make("li", "card file-item");
    var info = make("div");
    var label = String(user.email || "") + " (" +
      t(user.role === "admin" ? "mfa_role_admin" : "mfa_role_member") + ")";
    if (state.user && user.id === state.user.id) {
      label += " — " + t("mfa_user_you");
    }
    info.appendChild(make("strong", null, label));
    item.appendChild(info);
    var resetBtn = make("button", "btn danger", t("mfa_admin_reset"));
    resetBtn.type = "button";
    resetBtn.setAttribute("aria-label",
      t("mfa_admin_reset") + ": " + String(user.email || ""));
    resetBtn.addEventListener("click", function () {
      if (!window.confirm(t("mfa_admin_confirm")
          .replace("{email}", String(user.email || "")))) return;
      var isSelf = !!(state.user && user.id === state.user.id);
      var epoch = perUserEpoch(); /* Audit26 auth L1 */
      /* Audit3 M2 step-up: admin password always, own code for
         self. Audit7 L3: masked dialog, never window.prompt. */
      askSecret(t("mfa_admin_password_prompt")).then(function (adminPassword) {
      if (!adminPassword || perUserStale(epoch)) return null;
      var payload = { password: adminPassword };
      var codeStep = isSelf
        ? askSecret(t("mfa_admin_code_prompt")) : Promise.resolve(null);
      return codeStep.then(function (ownCode) {
      if ((isSelf && !ownCode) || perUserStale(epoch)) return null;
      if (isSelf) payload.code = ownCode;
      return busy(resetBtn, api("POST",
        "/api/v1/auth/users/" + encodeURIComponent(user.id) + "/reset-mfa",
        payload))
        .then(function () {
          if (perUserStale(epoch)) return; /* never clear new user */
          if (isSelf) {
            /* Reset revokes every session, including this one. */
            state.user = null; state.csrf = ""; clearAllSecrets();
            renderUser(); flash("mfa_admin_self_done");
            location.hash = "#/login"; return;
          }
          flash("mfa_admin_done"); return loadAccount();
        }).catch(function (e) {
          if (!perUserStale(epoch)) handleErr(e, true);
        });
      });
      });
    });
    item.appendChild(resetBtn);
    list.appendChild(item);
  });
}
function loadAccount() {
  if (!state.user) {
    showError(t("need_login")); location.hash = "#/login"; return;
  }
  loadUsers();
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/auth/mfa/status").then(function (data) {
    if (perUserStale(epoch)) return null;
    state.mfaStatus = data; renderMfaStatus();
    if (isAdmin()) {
      return api("GET", "/api/v1/auth/users").then(function (u) {
        if (perUserStale(epoch)) return;
        state.mfaUsers = u.users || []; renderMfaUsers();
      });
    }
    state.mfaUsers = []; renderMfaUsers();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
function revealRecoveryCodes(data) {
  var codes = (data && data.recovery_codes) || [];
  el("mfa-recovery-codes").value = codes.join("\n");
  el("mfa-recovery-reveal").hidden = codes.length === 0;
  if (codes.length) {
    el("mfa-recovery-reveal").scrollIntoView(
      { behavior: "smooth", block: "start" });
    el("mfa-recovery-codes").focus(); el("mfa-recovery-codes").select();
  }
}
el("mfa-enrol-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var password = el("mfa-enrol-password").value;
  if (!password) { showError(t("fill_required"));
    markInvalid(el("mfa-enrol-password")); return; }
  busy(el("mfa-enrol-submit"),
    api("POST", "/api/v1/auth/mfa/enrol", { password: password }))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no secret reveal */
      el("mfa-enrol-password").value = "";
      el("mfa-secret").value = data.secret ? String(data.secret) : "";
      el("mfa-otpauth-uri").value =
        data.otpauth_uri ? String(data.otpauth_uri) : "";
      el("mfa-secret-reveal").hidden = false;
      el("mfa-confirm-form").hidden = false;
      el("mfa-secret-reveal").scrollIntoView(
        { behavior: "smooth", block: "start" });
      el("mfa-secret").focus(); el("mfa-secret").select();
      return loadAccount().then(function () {
        if (perUserStale(epoch)) return;
        /* loadAccount re-renders from status; keep the reveal open. */
        el("mfa-secret-reveal").hidden = false;
        el("mfa-confirm-form").hidden = false;
      });
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      el("mfa-enrol-password").value = ""; handleErr(e, true);
    });
});
el("mfa-secret-copy-btn").addEventListener("click", function () {
  copyFromInput("mfa-secret");
});
el("mfa-secret-hide-btn").addEventListener("click", function () {
  el("mfa-secret").value = ""; el("mfa-otpauth-uri").value = "";
  el("mfa-secret-reveal").hidden = true;
  el("mfa-confirm-code").focus();
});
el("mfa-confirm-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var code = el("mfa-confirm-code").value.trim();
  var password = el("mfa-confirm-password").value;
  if (!code) { showError(t("fill_required"));
    markInvalid(el("mfa-confirm-code")); return; }
  if (!password) { showError(t("fill_required"));
    markInvalid(el("mfa-confirm-password")); return; }
  busy(el("mfa-confirm-submit"),
    api("POST", "/api/v1/auth/mfa/confirm", { code: code, password: password }))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no recovery-code reveal */
      el("mfa-confirm-code").value = ""; el("mfa-confirm-password").value = "";
      el("mfa-secret").value = ""; el("mfa-otpauth-uri").value = "";
      el("mfa-secret-reveal").hidden = true;
      flash("mfa_enabled_done");
      return loadAccount().then(function () {
        if (!perUserStale(epoch)) revealRecoveryCodes(data);
      });
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      el("mfa-confirm-code").value = ""; el("mfa-confirm-password").value = ""; handleErr(e, true);
      el("mfa-confirm-code").focus();
    });
});
el("mfa-recovery-copy-btn").addEventListener("click", function () {
  copyFromInput("mfa-recovery-codes");
});
el("mfa-recovery-hide-btn").addEventListener("click", function () {
  el("mfa-recovery-codes").value = "";
  el("mfa-recovery-reveal").hidden = true;
});
el("mfa-regen-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var password = el("mfa-regen-password").value;
  var code = el("mfa-regen-code").value.trim();
  if (!password || !code) { showError(t("fill_required"));
    markInvalid(firstEmpty(["mfa-regen-password", "mfa-regen-code"])); return; }
  if (!window.confirm(t("mfa_regen_confirm"))) return;
  busy(el("mfa-regen-submit"),
    api("POST", "/api/v1/auth/mfa/recovery-codes",
        { password: password, code: code }))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no recovery-code reveal */
      el("mfa-regen-password").value = ""; el("mfa-regen-code").value = "";
      flash("mfa_regen_done");
      return loadAccount().then(function () {
        if (!perUserStale(epoch)) revealRecoveryCodes(data);
      });
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      el("mfa-regen-password").value = ""; el("mfa-regen-code").value = "";
      handleErr(e, true);
    });
});
el("mfa-disable-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var password = el("mfa-disable-password").value;
  var code = el("mfa-disable-code").value.trim();
  if (!password || !code) { showError(t("fill_required"));
    markInvalid(firstEmpty(["mfa-disable-password", "mfa-disable-code"]));
    return; }
  if (!window.confirm(t("mfa_disable_confirm"))) return;
  var epoch = perUserEpoch(); /* Audit27 auth L1 */
  busy(el("mfa-disable-submit"),
    api("POST", "/api/v1/auth/mfa/disable",
        { password: password, code: code }))
    .then(function () {
      if (perUserStale(epoch)) return;
      el("mfa-disable-password").value = ""; el("mfa-disable-code").value = "";
      el("mfa-recovery-codes").value = "";
      el("mfa-recovery-reveal").hidden = true;
      flash("mfa_disabled_done"); return loadAccount();
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      el("mfa-disable-password").value = ""; el("mfa-disable-code").value = "";
      handleErr(e, true);
    });
});

/* ---------------- webhooks (Task 149, admin) ----------------
   Task 117 admin API in the dashboard. The signing secret exists only
   in the create/rotate response and in the reveal input's value: it
   is never kept in state, never rendered into the list, and cleared
   when hidden (same rule as raw API keys). List/detail carry the
   masked URL only; when the query part is masked, the edit form
   leaves the address empty and omits it from the PATCH, so saving an
   edit can never overwrite the stored address with the masked one. */
function revealWebhookSecret(data) {
  var raw = data && data.signing_secret ? String(data.signing_secret) : "";
  el("webhook-secret-raw").value = raw;
  el("webhook-secret-reveal").hidden = !raw;
  if (raw) {
    var warning = state.lang === "hi" ? data.warning_hi
      : state.lang === "hinglish" ? data.warning_hinglish
      : data.warning_en;
    if (warning) el("webhook-secret-warning").textContent = String(warning);
    el("webhook-secret-reveal").scrollIntoView(
      { behavior: "smooth", block: "start" });
    el("webhook-secret-raw").focus(); el("webhook-secret-raw").select();
  }
}
el("webhook-secret-copy-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit28 auth L1 */
  var input = el("webhook-secret-raw");
  function manual() {
    input.focus(); input.select();
    showError(t("webhook_secret_copy_manual"));
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(input.value)
      .then(function () {
        if (perUserStale(epoch)) return; /* Audit28 auth L1 */
        flash("webhook_secret_copied");
      }).catch(function () {
        if (perUserStale(epoch)) return; /* no manual() */
        manual();
      });
  } else manual();
});
el("webhook-secret-hide-btn").addEventListener("click", function () {
  el("webhook-secret-raw").value = "";
  el("webhook-secret-reveal").hidden = true;
});
function splitWebhookList(value) {
  return String(value || "").split(",").map(function (x) {
    return x.trim();
  }).filter(function (x) { return x; });
}
function webhookEventBoxes() {
  return [el("webhook-event-created"), el("webhook-event-updated"),
          el("webhook-event-deleted")];
}
function resetWebhookForm() {
  state.editingWebhookId = null;
  el("webhook-form").reset();
  webhookEventBoxes().forEach(function (box) { box.checked = true; });
  el("webhook-enabled").checked = true;
  el("webhook-url").placeholder = t("webhook_address_placeholder");
  el("webhook-url-note").textContent = t("webhook_address_note");
  el("webhook-form-title").textContent = t("webhook_create_title");
  el("webhook-submit").textContent = t("webhook_create_btn");
  el("webhook-cancel-edit").hidden = true;
}
function startEditWebhook(hook) {
  state.editingWebhookId = hook.id;
  el("webhook-name").value = hook.name || "";
  var masked = String(hook.url || "").indexOf("?…") !== -1;
  el("webhook-url").value = masked ? "" : (hook.url || "");
  el("webhook-url").placeholder = masked
    ? String(hook.url || "") : t("webhook_address_placeholder");
  el("webhook-url-note").textContent = masked
    ? t("webhook_address_keep_note") : t("webhook_address_note");
  webhookEventBoxes().forEach(function (box) {
    box.checked = (hook.events || []).indexOf(box.value) !== -1;
  });
  el("webhook-tables").value = (hook.tables || []).join(", ");
  el("webhook-fields").value = (hook.fields || []).join(", ");
  el("webhook-enabled").checked = !!hook.enabled;
  el("webhook-form-title").textContent = t("webhook_edit_title");
  el("webhook-submit").textContent = t("webhook_save_btn");
  el("webhook-cancel-edit").hidden = false;
  el("webhook-form").scrollIntoView({ behavior: "smooth", block: "start" });
  el("webhook-name").focus();
}
el("webhook-cancel-edit").addEventListener("click", resetWebhookForm);
function webhookDeliveryStatus(status) {
  var key = "webhook_status_" + status;
  return STRINGS[state.lang][key] ? t(key) : String(status || "");
}
function renderWebhookDeliveries(panel, deliveries) {
  clear(panel);
  if (!deliveries.length) {
    panel.appendChild(make("p", "note", t("webhook_deliveries_none")));
    return;
  }
  var list = make("ul", "file-list");
  deliveries.forEach(function (d) {
    var line = t("webhook_delivery_line")
      .replace("{event}", String(d.event || ""))
      .replace("{status}", webhookDeliveryStatus(d.status))
      .replace("{attempts}", String(d.attempts));
    if (d.table) line += " · " + String(d.table);
    if (d.last_status_code) line += " · HTTP " + d.last_status_code;
    if (d.last_error) line += " · " + String(d.last_error);
    if (d.delivered_at) line += " · " + String(d.delivered_at);
    else if (d.status === "pending" && d.next_attempt_at) {
      line += " · " + String(d.next_attempt_at);
    }
    list.appendChild(make("li", "key-meta", line));
  });
  panel.appendChild(list);
}
function webhookButton(labelKey, className, hook, onClick) {
  var btn = make("button", className, t(labelKey));
  btn.type = "button";
  btn.setAttribute("aria-label", t(labelKey) + ": " + (hook.name || ""));
  btn.addEventListener("click", function () { onClick(btn); });
  return btn;
}
function renderWebhooks(data) {
  var hooks = (data && data.webhooks) || [];
  var counts = (data && data.counts) || {};
  var byStatus = counts.deliveries || {};
  state.lastWebhooks = hooks;
  state.lastWebhookDeliveries = byStatus;
  el("webhooks-counts").textContent = t("webhooks_counts")
    .replace("{n}", String(counts.endpoints !== undefined
      ? counts.endpoints : hooks.length))
    .replace("{pending}", String((byStatus.pending || 0) +
      (byStatus.sending || 0)))
    .replace("{dead}", String(byStatus.dead || 0));
  var list = el("webhooks-list"); clear(list);
  el("webhooks-empty").hidden = hooks.length > 0;
  hooks.forEach(function (hook) {
    var item = make("li", "card file-item");
    var info = make("div");
    var title = make("strong", null, (hook.name || "") + "  ");
    title.appendChild(make("span",
      "badge " + (hook.enabled ? "ok" : "bad"),
      t(hook.enabled ? "webhook_on" : "webhook_off")));
    info.appendChild(title);
    info.appendChild(make("p", "key-meta", String(hook.url || "")));
    info.appendChild(make("p", "key-meta",
      (hook.events || []).join(", ") + " · " +
      ((hook.tables || []).length
        ? hook.tables.join(", ") : t("webhook_all_tables")) + " · " +
      ((hook.fields || []).length
        ? hook.fields.join(", ") : t("webhook_only_id"))));
    if (Number(hook.consecutive_dead || 0) > 0) {
      info.appendChild(make("p", "key-meta",
        t("webhook_dead_streak")
          .replace("{n}", String(hook.consecutive_dead))));
    }
    var panel = make("div");
    panel.hidden = true;
    panel.id = "webhook-deliveries-" + hook.id;
    panel.setAttribute("aria-live", "polite");
    info.appendChild(panel);
    item.appendChild(info);
    var base = "/api/v1/webhooks/" + encodeURIComponent(hook.id);
    item.appendChild(webhookButton("webhook_edit", "btn ghost", hook,
      function () { startEditWebhook(hook); }));
    item.appendChild(webhookButton(
      hook.enabled ? "webhook_disable" : "webhook_enable",
      "btn ghost", hook, function (btn) {
        if (hook.enabled &&
            !window.confirm(t("webhook_confirm_disable"))) return;
        /* Audit8 M1: switching an endpoint back ON needs the
           admin password again; disabling never does. */
        var epoch = perUserEpoch(); /* Audit27 auth L1/L2 */
        var send = function (payload) {
          if (perUserStale(epoch)) return; /* stale: never send */
          return busy(btn, api("PATCH", base, payload))
          .then(function () {
            if (perUserStale(epoch)) return;
            flash(hook.enabled
              ? "webhook_disabled_done" : "webhook_enabled_done");
            return loadWebhooks();
          }).catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
        };
        if (hook.enabled) { send({ enabled: false }); return; }
        askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
          if (pw && !perUserStale(epoch)) {
            send({ enabled: true, admin_password: pw });
          }
        });
      }));
    item.appendChild(webhookButton("webhook_test", "btn ghost", hook,
      function (btn) {
        /* Audit9 L6: test ping needs the admin password again. */
        var epoch = perUserEpoch(); /* Audit27 auth L1/L2 */
        askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
          if (!pw || perUserStale(epoch)) return;
          busy(btn, api("POST", base + "/test",
              { admin_password: pw }))
          .then(function (result) {
            if (perUserStale(epoch)) return;
            var d = (result && result.delivery) || {};
            if (d.status === "delivered") {
              flashText(t("webhook_test_delivered")
                .replace("{code}", String(d.status_code || "")));
            } else if (d.status === "pending") {
              flash("webhook_test_retry");
            } else if (d.status === "dead") {
              showError(t("webhook_test_dead"));
            } else {
              flashText(t("webhook_test_other")
                .replace("{status}", webhookDeliveryStatus(d.status)));
            }
            return loadWebhooks();
          }).catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
        });
      }));
    var deliveriesBtn = webhookButton("webhook_deliveries", "btn ghost",
      hook, function (btn) {
        if (!panel.hidden) {
          panel.hidden = true;
          btn.setAttribute("aria-expanded", "false");
          return;
        }
        var epoch = perUserEpoch();
        busy(btn, api("GET", base)).then(function (detail) {
          if (perUserStale(epoch)) return;
          renderWebhookDeliveries(panel,
            (detail && detail.deliveries) || []);
          panel.hidden = false;
          btn.setAttribute("aria-expanded", "true");
        }).catch(function (e) {
          if (!perUserStale(epoch)) handleErr(e, true);
        });
      });
    deliveriesBtn.setAttribute("aria-expanded", "false");
    deliveriesBtn.setAttribute("aria-controls", panel.id);
    item.appendChild(deliveriesBtn);
    item.appendChild(webhookButton("webhook_rotate", "btn ghost", hook,
      function (btn) {
        if (!window.confirm(t("webhook_confirm_rotate"))) return;
        var epoch = perUserEpoch(); /* Audit25 auth M1 */
        /* Audit9 L6: rotate-secret needs the admin password. */
        askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
          if (!pw || perUserStale(epoch)) return; /* never send stale */
          busy(btn, api("POST", base + "/rotate-secret",
              { admin_password: pw }))
            .then(function (result) {
              if (perUserStale(epoch)) return; /* no secret reveal */
              revealWebhookSecret(result);
              return loadWebhooks();
            }).catch(function (e) {
              if (!perUserStale(epoch)) handleErr(e, true);
            });
        });
      }));
    item.appendChild(webhookButton("webhook_delete", "btn danger", hook,
      function (btn) {
        if (!window.confirm(t("webhook_confirm_delete"))) return;
        /* Audit9 L6: delete needs the admin password again. */
        var epoch = perUserEpoch(); /* Audit27 auth L1/L2 */
        askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
          if (!pw || perUserStale(epoch)) return;
          busy(btn, api("DELETE", base,
              { admin_password: pw })).then(function () {
            if (perUserStale(epoch)) return;
            if (state.editingWebhookId === hook.id) resetWebhookForm();
            flash("webhook_deleted");
            return loadWebhooks();
          }).catch(function (e) {
            if (!perUserStale(epoch)) handleErr(e, true);
          });
        });
      }));
    list.appendChild(item);
  });
}
function loadWebhooks() {
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/webhooks").then(function (data) {
    if (perUserStale(epoch)) return;
    renderWebhooks(data || {});
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("webhook-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var name = el("webhook-name").value.trim();
  var url = el("webhook-url").value.trim();
  var editing = state.editingWebhookId;
  if (!name || (!editing && !url)) {
    showError(t("fill_required"));
    markInvalid(firstEmpty(editing
      ? ["webhook-name"] : ["webhook-name", "webhook-url"]));
    return;
  }
  var events = webhookEventBoxes().filter(function (box) {
    return box.checked;
  }).map(function (box) { return box.value; });
  if (!events.length) { showError(t("webhook_need_event")); return; }
  var payload = {
    name: name, events: events,
    tables: splitWebhookList(el("webhook-tables").value),
    fields: splitWebhookList(el("webhook-fields").value),
    enabled: el("webhook-enabled").checked
  };
  /* Empty address while editing = keep the stored one (it may carry
     a masked query token the list never shows). */
  if (url) payload.url = url;
  /* Audit8 M1: create, and any edit that changes where/what
     data leaves (this form always sends events/tables/fields),
     needs the admin password again. Audit4 L3: enabled rides in
     the create payload and is honoured at insert. */
  askSecret(t("mfa_admin_password_prompt")).then(function (pw) {
    if (!pw || perUserStale(epoch)) return; /* never send stale */
    payload.admin_password = pw;
    var request = editing
      ? api("PATCH",
          "/api/v1/webhooks/" + encodeURIComponent(editing), payload)
      : api("POST", "/api/v1/webhooks", payload);
    busy(el("webhook-submit"), request).then(function (data) {
      if (perUserStale(epoch)) return; /* no signing-secret reveal */
      resetWebhookForm();
      if (editing) flash("webhook_saved");
      else { flash("webhook_created"); revealWebhookSecret(data); }
      return loadWebhooks();
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
  });
});

/* ---------------- export/import wizard (Task 524) ----------------
   One Hindi path over the existing APIs: CSV import (upload jail ->
   dry-run preview with mapping/errors/sample -> confirm -> import),
   CSV export (honest exported/total/truncated), backup download
   (create + downloadBackup, which repeats the not-encrypted warning
   and asks the admin password again). No new server surface, no
   permission widening; changing task/table/file drops the preview
   so an import can never ride on a stale dry-run. */
/* Audit23 auth L4: mapping/mode are what the dry-run judged;
   changing either drops the preview (import disabled) until
   re-preview, while keeping file+mapping UI so re-check works. */
function wizDropStalePreview() {
  if (!state.wizPreview) return;
  state.wizPreview = null;
  el("data-summary").textContent = t("csv_preview_stale");
  el("data-import-btn").disabled = true;
  wizStepState();
}
function wizResetPreview() {
  state.wizFileId = null; state.wizPreview = null;
  el("data-summary").textContent = "";
  el("data-import-result").textContent = "";
  ["data-mapping-wrap", "data-warnings-wrap", "data-errors-wrap",
   "data-sample-wrap"].forEach(function (id) { el(id).hidden = true; });
}
function wizStepState() {
  var ready = state.wizTask === "backup"
    ? state.wizBackups.length > 0 : state.wizTables.length > 0;
  var checked = state.wizTask !== "import" || !!state.wizPreview;
  var states = [true, ready, ready && checked];
  var current = states.indexOf(false);
  [1, 2, 3].forEach(function (n) {
    var li = el("data-step-" + n); if (!li) return;
    li.textContent = t("data_step" + n) +
      (states[n - 1] && n - 1 !== current
        ? " ✓ (" + t("start_step_done") + ")" : "");
    if (n - 1 === current) li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
  });
}
function renderWizard() {
  var loggedIn = !!state.user;
  el("data-login-note").hidden = loggedIn;
  var radios = document.querySelectorAll('input[name="data-task"]');
  for (var i = 0; i < radios.length; i++) {
    radios[i].checked = radios[i].value === state.wizTask;
  }
  var isBackup = state.wizTask === "backup";
  el("data-table-card").hidden = isBackup;
  el("data-import-panel").hidden = state.wizTask !== "import";
  el("data-export-panel").hidden = state.wizTask !== "export";
  el("data-backup-panel").hidden = !isBackup;
  var tableSel = el("data-table");
  var keepTable = tableSel.value;
  clear(tableSel);
  state.wizTables.forEach(function (name) {
    var opt = make("option", null, name); opt.value = name;
    tableSel.appendChild(opt);
  });
  if (state.wizTables.indexOf(keepTable) !== -1) tableSel.value = keepTable;
  el("data-no-tables").hidden = state.wizTables.length > 0;
  tableSel.disabled = !loggedIn || !state.wizTables.length;
  var backupSel = el("data-backup-select");
  var keepBackup = backupSel.value;
  clear(backupSel);
  state.wizBackups.forEach(function (name) {
    var opt = make("option", null, name); opt.value = name;
    backupSel.appendChild(opt);
  });
  if (state.wizBackups.indexOf(keepBackup) !== -1) {
    backupSel.value = keepBackup;
  }
  el("data-backup-empty").hidden = state.wizBackups.length > 0;
  var admin = isAdmin();
  el("data-backup-admin-note").hidden = !loggedIn || admin;
  backupSel.disabled = !admin || !state.wizBackups.length;
  el("data-backup-create-btn").disabled = !admin;
  el("data-backup-download-btn").disabled =
    !admin || !state.wizBackups.length;
  el("data-preview-btn").disabled = !loggedIn || !state.wizTables.length;
  el("data-import-btn").disabled = !loggedIn || !state.wizPreview;
  el("data-export-btn").disabled = !loggedIn || !state.wizTables.length;
  wizStepState();
}
function loadWizard() {
  /* Audit23 auth M4: logged-out clears the whole wizard
     (preview sample, backup filenames); a member never keeps
     an admin's backup list (it is only refreshed for admins). */
  if (!state.user) { clearWizardState(); return; }
  if (!isAdmin()) state.wizBackups = [];
  renderWizard();
  var epoch = perUserEpoch();
  api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return;
    var names = Array.isArray(data) ? data : (data.tables || []);
    state.wizTables = names.map(function (entry) {
      return typeof entry === "string" ? entry : entry.name;
    }).filter(Boolean);
    renderWizard();
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
  if (isAdmin()) {
    api("GET", "/api/v1/backup").then(function (data) {
      if (perUserStale(epoch)) return;
      var all = (Array.isArray(data) ? data : (data.backups || []))
        .concat((data && data.encrypted_backups) || []);
      state.wizBackups = all.map(function (b) {
        return typeof b === "string" ? b
          : (b.filename || b.name || b.id || "");
      }).filter(Boolean);
      renderWizard();
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
  }
}
document.querySelectorAll('input[name="data-task"]').forEach(function (r) {
  r.addEventListener("change", function () {
    if (!r.checked) return;
    state.wizTask = r.value; wizResetPreview(); renderWizard();
  });
});
el("data-table").addEventListener("change", function () {
  wizResetPreview(); renderWizard();
});
el("data-csv-file").addEventListener("change", function () {
  wizResetPreview(); renderWizard();
});
el("data-mode").addEventListener("change", wizDropStalePreview);
function wizMappingFromUi() {
  var mapping = {};
  var selects = el("data-mapping-rows").querySelectorAll("[data-header]");
  for (var i = 0; i < selects.length; i++) {
    mapping[selects[i].dataset.header] =
      selects[i].value === "" ? null : selects[i].value;
  }
  return mapping;
}
function renderWizPreview(plan) {
  state.wizPreview = plan;
  el("data-summary").textContent = t("csv_summary")
    .replace("{total}", plan.total_rows)
    .replace("{valid}", plan.valid_count)
    .replace("{errors}", plan.error_count);
  var wrap = el("data-mapping-rows"); clear(wrap);
  (plan.headers || []).forEach(function (header, idx) {
    var label = make("label", null, header);
    label.htmlFor = "data-map-" + idx;
    wrap.appendChild(label);
    var select = make("select");
    select.id = "data-map-" + idx;
    select.dataset.header = header;
    select.setAttribute("aria-label",
      t("csv_mapping_title") + ": " + header);
    var ignore = make("option", null, t("csv_ignore")); ignore.value = "";
    select.appendChild(ignore);
    (plan.columns || []).forEach(function (col) {
      var opt = make("option", null,
        col.name + " (" + col.type + ")" +
        (col.required ? " * (" + t("required_word") + ")" : ""));
      opt.value = col.name;
      select.appendChild(opt);
    });
    select.value = (plan.mapping && plan.mapping[header]) || "";
    select.addEventListener("change", wizDropStalePreview);
    wrap.appendChild(select);
  });
  el("data-mapping-wrap").hidden = !(plan.headers || []).length;
  function fillList(wrapId, listId, items, textOf) {
    var list = el(listId); clear(list);
    (items || []).forEach(function (item) {
      list.appendChild(make("li", "card file-item", textOf(item)));
    });
    el(wrapId).hidden = !(items || []).length;
  }
  var msgField = state.lang === "hi" ? "message_hi" : "message_en";
  fillList("data-warnings-wrap", "data-warnings", plan.warnings,
    function (w) { return w[msgField] || w.message_en || ""; });
  fillList("data-errors-wrap", "data-errors", plan.errors, function (e) {
    return t("csv_row_word") + " " + (e.row === null ? "—" : e.row) +
      ": " + (e[msgField] || e.message_en || "");
  });
  fillList("data-sample-wrap", "data-sample", plan.sample, function (row) {
    return Object.keys(row).map(function (k) {
      var v = row[k];
      return k + ": " + (v === null ? "" :
        typeof v === "object" ? JSON.stringify(v) : String(v));
    }).join(" · ");
  });
  renderWizard();
}
function wizPreview(mapping) {
  var table = el("data-table").value;
  if (!table || !state.wizFileId) {
    showError(t("csv_need_preview")); return Promise.resolve();
  }
  var payload = { file_id: state.wizFileId };
  if (mapping) payload.mapping = mapping;
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  return api("POST", "/api/v1/tables/" + encodeURIComponent(table) +
    "/import/preview", payload).then(function (data) {
    if (perUserStale(epoch)) return;
    renderWizPreview(data.import || data);
  });
}
el("data-preview-btn").addEventListener("click", function () {
  if (!el("data-table").value) { showError(t("data_pick_table")); return; }
  var input = el("data-csv-file");
  if (!input.files || !input.files.length) {
    showError(t("pick_file")); markInvalid(input); return;
  }
  var picked = input.files[0];
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("data-preview-btn"),
    api("POST", "/api/v1/files?filename=" + encodeURIComponent(picked.name),
      picked, true).then(function (data) {
      /* Upload landed after logout/switch: do not adopt the file
         id or chain the preview POST under the newer session
         (wizPreview would capture the new epoch and render). */
      if (perUserStale(epoch)) return null;
      state.wizFileId = (data.file || data).id;
      return wizPreview(null);
    })).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("data-repreview-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("data-repreview-btn"), wizPreview(wizMappingFromUi()))
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("data-import-btn").addEventListener("click", function () {
  var table = el("data-table").value;
  if (!table || !state.wizFileId || !state.wizPreview) {
    showError(t("csv_need_preview")); return;
  }
  if (!window.confirm(t("csv_confirm"))) return;
  var epoch = perUserEpoch(); /* Audit26 auth M1 */
  busy(el("data-import-btn"),
    api("POST", "/api/v1/tables/" + encodeURIComponent(table) +
      "/import", { file_id: state.wizFileId,
                   mapping: wizMappingFromUi(),
                   mode: el("data-mode").value }))
    .then(function (data) {
      /* Stale commit: discard whole -- no sample render, no
         result text for the newer session. */
      if (perUserStale(epoch)) return;
      var plan = data.import || data;
      renderWizPreview(plan);
      el("data-import-result").textContent = plan.imported > 0
        ? t("csv_done").replace("{n}", plan.imported)
        : t("csv_none_imported");
    }).catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("data-export-btn").addEventListener("click", function () {
  var table = el("data-table").value;
  if (!table) { showError(t("data_pick_table")); return; }
  var epoch = perUserEpoch(); /* Audit25 auth M1 */
  var request = fetch("/api/v1/tables/" + encodeURIComponent(table) +
        "/export.csv", { method: "GET", credentials: "same-origin" })
    .then(function (response) {
      if (perUserStale(epoch)) return; /* no download after logout */
      if (!response.ok) {
        return response.json().catch(function () { return null; })
          .then(function (body) { throw new Error(errorMessage(body)); });
      }
      var exported = response.headers.get("X-GharBase-Exported-Rows") || "?";
      var total = response.headers.get("X-GharBase-Total-Rows") || "?";
      var truncated =
        response.headers.get("X-GharBase-Truncated") === "true";
      return response.blob().then(function (blob) {
        if (perUserStale(epoch)) return;
        var url = URL.createObjectURL(blob);
        var link = make("a"); link.href = url;
        link.download = table + ".csv";
        document.body.appendChild(link); link.click(); link.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
        el("data-export-result").textContent =
          t(truncated ? "csv_export_truncated" : "csv_export_done")
            .replace("{n}", exported).replace("{total}", total);
      });
    });
  busy(el("data-export-btn"), request)
    .catch(function (e) {
      if (!perUserStale(epoch)) handleErr(e, true);
    });
});
el("data-backup-create-btn").addEventListener("click", function () {
  var epoch = perUserEpoch(); /* Audit26 auth L2 */
  el("data-backup-status").textContent = t("backup_making");
  busy(el("data-backup-create-btn"), api("POST", "/api/v1/backup", {}))
    .then(function (data) {
      if (perUserStale(epoch)) return; /* no skipped names stale */
      var warn = flashBackupDone(data && (data.backup || data),
                                 "backup_done");
      el("data-backup-status").textContent = warn;
      loadWizard();
    }).catch(function (e) {
      if (perUserStale(epoch)) return;
      el("data-backup-status").textContent = ""; handleErr(e, true);
    });
});
el("data-backup-download-btn").addEventListener("click", function () {
  var name = el("data-backup-select").value;
  if (!name) { showError(t("data_pick_backup")); return; }
  downloadBackup(name);
});


/* Task 536: search everywhere. Dashboard-only; reuses the table
   list (server already filters to tables this user may see) and
   the per-table rows search_hi filter. Permission-safe by
   construction: a table the user cannot see is never queried, and
   hidden columns are never searched or shown. Bounded: first 20
   tables, first 4 text columns each, 5 rows per column, deduped
   by row id; honest summary says when caps applied. */
var GSEARCH_MAX_TABLES = 20, GSEARCH_MAX_COLS = 4, GSEARCH_LIMIT = 5;
/* Audit24 auth M1: search results hold real row values from every
   table the previous user could see, plus their query text. They
   are per-user state like wizard/report/activity and must clear
   on logout, session death and user switch (via clearPerUserState)
   and whenever an anon reaches the search view. */
function clearGlobalSearch() {
  var results = el("gsearch-results"); if (results) clear(results);
  var summary = el("gsearch-summary");
  if (summary) summary.textContent = "";
  var query = el("gsearch-q"); if (query) query.value = "";
  var clearBtn = el("gsearch-clear"); if (clearBtn) clearBtn.hidden = true;
}
function loadGlobalSearch() {
  if (!state.user) clearGlobalSearch();
  el("gsearch-login-note").hidden = !!state.user;
  el("gsearch-btn").disabled = !state.user;
}
function renderGlobalResults(groups, cappedTables) {
  var wrap = el("gsearch-results"); clear(wrap);
  var totalRows = 0;
  groups.forEach(function (g) { totalRows += g.rows.length; });
  var summary = groups.length
    ? t("gsearch_summary").replace("{tables}", groups.length)
        .replace("{rows}", totalRows)
    : t("gsearch_none");
  if (cappedTables) summary += " · " + t("gsearch_capped")
    .replace("{n}", GSEARCH_MAX_TABLES);
  el("gsearch-summary").textContent = summary;
  groups.forEach(function (g) {
    var card = make("article", "card gsearch-group");
    var head = make("h3", null, g.table.name + " (" + g.rows.length + ")");
    card.appendChild(head);
    var list = make("ul", "file-list");
    g.rows.forEach(function (row) {
      var parts = [];
      textColumns(g.table).forEach(function (col) {
        var v = cellText(row[col.name]);
        if (v) parts.push(col.name + ": " + v);
      });
      list.appendChild(make("li", null,
        "#" + cellText(row.id) + (parts.length ? " — " + parts.join(" · ") : "")));
    });
    card.appendChild(list);
    if (g.more) card.appendChild(make("p", "note", t("gsearch_more")));
    var link = make("a", "btn ghost", t("gsearch_open"));
    link.href = "#/table/" + encodeURIComponent(g.table.name);
    card.appendChild(link);
    wrap.appendChild(card);
  });
}
el("gsearch-form").addEventListener("submit", function (event) {
  event.preventDefault();
  var q = el("gsearch-q").value.trim();
  el("gsearch-clear").hidden = !q;
  if (!q || !state.user) return;
  el("gsearch-summary").textContent = t("gsearch_searching");
  clear(el("gsearch-results"));
  var epoch = perUserEpoch();
  api("GET", "/api/v1/tables").then(function (data) {
    if (perUserStale(epoch)) return null;
    var names = Array.isArray(data) ? data : (data.tables || []);
    var capped = names.length > GSEARCH_MAX_TABLES;
    return Promise.all(names.slice(0, GSEARCH_MAX_TABLES).map(function (entry) {
      if (entry && typeof entry === "object" && entry.columns) return entry;
      var name = typeof entry === "string" ? entry : entry.name;
      return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
        .then(function (d) { return d.table || d; })
        .catch(function (e) {
          /* Audit32 auth L2 sweep (Task 651). */
          if (!perUserStale(epoch) && isSessionDead(e)) {
            handleErr(e, true);
          }
          return null;
        });
    })).then(function (tables) {
      if (perUserStale(epoch)) return null;
      tables = tables.filter(Boolean);
      if (!tables.length) {
        el("gsearch-summary").textContent = t("gsearch_no_tables");
        return null;
      }
      return Promise.all(tables.map(function (table) {
        var cols = textColumns(table).slice(0, GSEARCH_MAX_COLS);
        if (!cols.length) return { table: table, rows: [], more: false };
        return Promise.all(cols.map(function (col) {
          var path = "/api/v1/tables/" + encodeURIComponent(table.name) +
            "/rows?limit=" + GSEARCH_LIMIT + "&filter=" +
            encodeURIComponent(col.name + ":search_hi:" + JSON.stringify(q));
          return api("GET", path).then(function (d) {
            return { rows: Array.isArray(d) ? d : (d.rows || []),
                     total: typeof d.total === "number" ? d.total : 0 };
          }).catch(function (e) {
            /* Audit32 auth L2 sweep (Task 651). */
            if (!perUserStale(epoch) && isSessionDead(e)) {
              handleErr(e, true);
            }
            return { rows: [], total: 0 };
          });
        })).then(function (perCol) {
          var seen = {}, rows = [], more = false;
          perCol.forEach(function (r) {
            if (r.total > r.rows.length) more = true;
            r.rows.forEach(function (row) {
              if (!seen[row.id]) { seen[row.id] = 1; rows.push(row); }
            });
          });
          return { table: table, rows: rows.slice(0, GSEARCH_LIMIT * 2),
                   more: more || rows.length > GSEARCH_LIMIT * 2 };
        });
      })).then(function (groups) {
        if (perUserStale(epoch)) return;
        renderGlobalResults(groups.filter(function (g) {
          return g.rows.length > 0;
        }), capped);
      });
    });
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
});
el("gsearch-clear").addEventListener("click", function () {
  el("gsearch-q").value = ""; el("gsearch-clear").hidden = true;
  el("gsearch-summary").textContent = "";
  clear(el("gsearch-results")); el("gsearch-q").focus();
});

/* ---------------- routing ---------------- */

/* ---------------- recent activity (Task 540, admin) ----------------
   Hindi feed over the existing admin-only audit query (latest 50)
   plus the report aggregates strip. Event details are never
   rendered -- who/what/when/result only. Non-admins get an honest
   note and no fetch; the server enforces admin regardless. */
var ACTIVITY_LABELS = {
  "auth.login": "Login", "auth.logout": "Logout",
  "auth.logout_all": "Sab jagah se logout",
  "auth.password_change": "Password badla",
  "auth.mfa_enrol": "MFA chalu kiya", "auth.mfa_disable": "MFA band kiya",
  "auth.mfa_recovery_used": "Recovery code se login",
  "backup.create": "Backup banaya", "backup.download": "Backup download",
  "backup.restore": "Backup restore", "backup.scheduled": "Tay backup bana",
  "table.create": "Table banayi", "row.created": "Row jodi",
  "row.updated": "Row badli", "row.deleted": "Row mitayi",
  "row.force_delete": "Row zabardasti mitayi",
  "data.import": "CSV import", "data.export": "CSV export",
  "file.delete": "File mitayi", "file.download": "File download",
  "user.create": "User banaya", "user.activate": "User chalu kiya",
  "user.deactivate": "User band kiya",
  "permission.change": "Permission badli",
  "report.create": "Report bani", "report.scheduled": "Tay report bani",
  "audit.export": "Audit log download",
  "webhook.create": "Webhook banaya", "webhook.delete": "Webhook mitaya"
};
function activityLabel(action) {
  return ACTIVITY_LABELS[action] || String(action || "");
}
function activityOk(e) {
  return !e.result || e.result === "ok" || e.result === "success";
}
function activityWhen(ts) {
  var when = Date.parse(ts || "");
  if (isNaN(when)) return String(ts || "");
  var mins = Math.floor((Date.now() - when) / 60000);
  if (mins < 1) return t("report_just_now");
  if (mins < 60) return t("report_ago_min").replace("{n}", String(mins));
  if (mins < 1440) return t("report_ago_hour")
    .replace("{n}", String(Math.floor(mins / 60)));
  return t("report_ago_day").replace("{n}", String(Math.floor(mins / 1440)));
}
function clearActivity() {
  state.lastActivity = null;
  /* Audit24 auth L1: the filter text (often an actor email) and
     result choice are per-user too; reset them with the feed. */
  ["activity-filter-text", "activity-filter-result"]
    .forEach(function (id) {
      var node = el(id); if (node) node.value = "";
    });
  var list = el("activity-list"); if (list) clear(list);
  ["activity-summary", "activity-report-strip", "activity-showing"]
    .forEach(function (id) { var n = el(id); if (n) n.textContent = ""; });
  var main = el("activity-main"); if (main) main.hidden = true;
}
function renderActivity() {
  var data = state.lastActivity;
  if (!data) return;
  var events = data.events || [];
  var fails = events.filter(function (e) {
    return !activityOk(e);
  }).length;
  el("activity-summary").textContent = t("activity_summary")
    .replace("{shown}", String(events.length))
    .replace("{total}", String(data.total != null ? data.total : events.length))
    .replace("{fail}", String(fails));
  var strip = el("activity-report-strip");
  if (data.reports && data.reports.length) {
    strip.textContent = t("activity_report_strip")
      .replace("{when}", activityWhen(data.reports[0].made_at ||
                                       data.reports[0].created_at || ""))
      .replace("{reports}", String(data.reports.length));
  } else {
    strip.textContent = t("activity_report_none");
  }
  var q = el("activity-filter-text").value.trim().toLowerCase();
  var want = el("activity-filter-result").value;
  var shown = events.filter(function (e) {
    var ok = activityOk(e);
    if (want === "ok" && !ok) return false;
    if (want === "fail" && ok) return false;
    if (!q) return true;
    return (activityLabel(e.action) + " " + (e.action || "") + " " +
            (e.actor || "") + " " + (e.target || ""))
      .toLowerCase().indexOf(q) !== -1;
  });
  el("activity-showing").textContent = t("activity_showing")
    .replace("{shown}", String(shown.length))
    .replace("{total}", String(events.length));
  var list = el("activity-list"); clear(list);
  el("activity-empty").hidden = events.length > 0;
  if (!shown.length && events.length) {
    list.appendChild(make("li", "note", t("activity_no_match")));
  }
  shown.forEach(function (e) {
    var ok = activityOk(e);
    var li = make("li", "activity-item");
    li.appendChild(make("strong", null, activityLabel(e.action)));
    li.appendChild(make("span", ok ? "activity-ok" : "activity-fail",
                        " — " + t(ok ? "activity_ok" : "activity_fail")));
    li.appendChild(make("span", "note", " · " + activityWhen(e.ts)));
    if (e.actor) li.appendChild(make("div", "note",
      t("activity_by").replace("{actor}", String(e.actor))));
    if (e.target) li.appendChild(make("div", "note",
      t("activity_target").replace("{target}", String(e.target))));
    list.appendChild(li);
  });
}
function loadActivity() {
  var gate = el("activity-gate");
  if (!state.user) {
    clearActivity();
    gate.textContent = t("activity_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearActivity();
    gate.textContent = t("activity_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("activity-main").hidden = false;
  var epoch = perUserEpoch();
  return api("GET", "/api/v1/audit?limit=50").then(function (data) {
    if (perUserStale(epoch)) return null;
    state.lastActivity = { events: (data && data.events) || [],
                           total: data && data.total, reports: [] };
    renderActivity();
    return api("GET", "/api/v1/reports").then(function (rep) {
      if (perUserStale(epoch) || !state.lastActivity) return;
      var hist = rep && rep.schedule && rep.schedule.history;
      state.lastActivity.reports = hist || [];
      renderActivity();
    }).catch(function (e) {
      /* Audit32 auth L2 (Task 651): mid-load session death
         clears + redirects; other failures keep the
         no-report strip exactly as before. */
      if (!perUserStale(epoch) && isSessionDead(e)) {
        handleErr(e, true);
      }
    });
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
["activity-filter-text", "activity-filter-result"].forEach(function (id) {
  el(id).addEventListener("input", renderActivity);
  el(id).addEventListener("change", renderActivity);
});
el("activity-refresh-btn").addEventListener("click", function () {
  busy(el("activity-refresh-btn"), loadActivity());
});

/* ---------------- machine health (Task 548, admin) ----------------
   Hindi one-page health over the existing admin health detail
   (GET /health gives detail only to an admin session) plus the
   report aggregates. Counts only; non-admins get an honest note
   and no fetch; cleared on logout / non-admin session. */
function clearHealth() {
  state.lastHealth = null;
  var grid = el("health-stats"); if (grid) clear(grid);
  var warn = el("health-warnings"); if (warn) clear(warn);
  var verdict = el("health-verdict"); if (verdict) verdict.textContent = "";
  var main = el("health-main"); if (main) main.hidden = true;
}
function healthStat(labelKey, value) {
  var box = make("div", "card health-stat");
  box.appendChild(make("p", "stat-label", t(labelKey)));
  box.appendChild(make("p", "health-value", String(value)));
  return box;
}
function healthUptime(seconds) {
  var n = Number(seconds);
  if (!isFinite(n) || n < 0) return t("health_unknown");
  var mins = Math.floor(n / 60);
  if (mins < 60) return t("health_uptime_m").replace("{m}", String(mins));
  return t("health_uptime_h").replace("{h}", String(Math.floor(mins / 60)))
    .replace("{m}", String(mins % 60));
}
function renderHealth() {
  var data = state.lastHealth;
  if (!data) return;
  var h = data.health || {};
  var sched = data.schedule || null;
  var latest = sched && sched.latest ? sched.latest : null;
  var grid = el("health-stats"); clear(grid);
  grid.appendChild(healthStat("health_server",
    h.status === "ok" ? t("status_ok") : t("health_unknown")));
  grid.appendChild(healthStat("health_version", h.version || t("health_unknown")));
  grid.appendChild(healthStat("health_uptime", healthUptime(h.uptime_seconds)));
  grid.appendChild(healthStat("health_bind",
    h.bind === "loopback" ? t("health_bind_loopback")
    : h.bind === "public" ? t("health_bind_public") : t("health_unknown")));
  grid.appendChild(healthStat("health_disk",
    h.disk_low ? t("health_disk_low") : t("health_disk_ok")));
  var jobs = h.jobs || {};
  grid.appendChild(healthStat("health_jobs",
    [jobs.queued || 0, jobs.running || 0, jobs.done || 0,
     jobs.dead || 0].join(" / ")));
  grid.appendChild(healthStat("health_audit",
    h.audit_events != null ? h.audit_events : t("health_unknown")));
  var hooks = h.webhooks || {};
  grid.appendChild(healthStat("health_webhooks",
    hooks.endpoints != null ? hooks.endpoints : t("health_unknown")));
  var backup = latest && latest.backup ? latest.backup : {};
  var age = backup.last_backup_age_hours;
  grid.appendChild(healthStat("health_backup_age",
    age === null || age === undefined
      ? (latest ? t("report_backup_none") : t("health_unknown")) : age));
  grid.appendChild(healthStat("health_report_sched",
    sched ? t(sched.enabled ? "sched_status_on" : "sched_status_off")
          : t("health_unknown")));
  if (latest) {
    var totals = latest.totals || {}, users = latest.users || {};
    var files = latest.files || {};
    grid.appendChild(healthStat("health_totals",
      [totals.tables || 0, totals.rows || 0, users.total || 0,
       files.total || 0].join(" / ")));
  }
  var warnings = [];
  if (h.needs_setup) warnings.push(t("health_warn_setup"));
  if (h.disk_low) warnings.push(t("health_warn_disk"));
  if (jobs.dead) warnings.push(t("health_warn_dead")
    .replace("{n}", String(jobs.dead)));
  if (h.jobs_zombie_threads) warnings.push(t("health_warn_zombie")
    .replace("{n}", String(h.jobs_zombie_threads)));
  if (h.bind === "public") warnings.push(t("health_warn_public"));
  if (sched && !sched.enabled) warnings.push(t("report_warn_off"));
  if (sched && !latest) warnings.push(t("report_warn_no_report"));
  if (latest) {
    if (age === null || age === undefined) {
      warnings.push(t("report_warn_backup_none"));
    } else if (age > 48) {
      warnings.push(t("report_warn_backup_stale")
        .replace("{n}", String(age)));
    }
    if (backup.recent_failures) {
      warnings.push(t("report_warn_failures")
        .replace("{n}", String(backup.recent_failures)));
    }
  }
  el("health-verdict").textContent = warnings.length
    ? t("health_warn_count").replace("{n}", String(warnings.length))
    : t("health_ok_all");
  var list = el("health-warnings"); clear(list);
  warnings.forEach(function (w) {
    list.appendChild(make("li", "card health-warn", w));
  });
}
function loadHealthPage() {
  var gate = el("health-gate");
  if (!state.user) {
    clearHealth();
    gate.textContent = t("health_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearHealth();
    gate.textContent = t("health_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("health-main").hidden = false;
  /* Audit25 auth L1: admin health detail is per-user; a response
     landing after logout / user switch must not repopulate the
     cleared DOM/state (mirrors loadActivity). */
  var epoch = perUserEpoch();
  return api("GET", "/health").then(function (data) {
    if (perUserStale(epoch)) return;
    state.lastHealth = { health: data || {}, schedule: null };
    renderHealth();
    return api("GET", "/api/v1/reports").then(function (rep) {
      if (perUserStale(epoch) || !state.lastHealth) return;
      state.lastHealth.schedule = rep && rep.schedule ? rep.schedule : null;
      renderHealth();
    }).catch(function (e) {
      /* Audit32 auth L2 (Task 651): as loadActivity. */
      if (!perUserStale(epoch) && isSessionDead(e)) {
        handleErr(e, true);
      }
    });
  }).catch(function (e) {
    if (!perUserStale(epoch)) handleErr(e, true);
  });
}
el("health-refresh-btn").addEventListener("click", function () {
  busy(el("health-refresh-btn"), loadHealthPage());
});

/* Task 552: settings overview (admin, read-only) over the
   existing admin health detail + backup/report schedule
   aggregates. Each source that fails renders as unknown --
   never an invented value. A sequence guard drops responses
   that land after logout / a newer load (shared browser). */
function clearSettings() {
  state.lastSettings = null;
  state.settingsSeq += 1;
  var list = el("settings-list"); if (list) clear(list);
  var main = el("settings-main"); if (main) main.hidden = true;
}
function settingsSchedLine(sched) {
  if (!sched) return t("settings_unknown");
  if (!sched.enabled) return t("settings_off");
  return t("settings_on") + " · " + t("settings_sched_line")
    .replace("{cadence}", sched.cadence === "weekly"
             ? t("sched_weekly") : t("sched_daily"))
    .replace("{time}", sched.daily_at || t("settings_unknown"))
    .replace("{retention}",
             sched.retention != null ? String(sched.retention)
                                     : t("settings_unknown"))
    .replace("{next}", sched.next_run ? fmtIso(sched.next_run)
                                       : t("sched_none"));
}
function renderSettings() {
  var data = state.lastSettings;
  if (!data) return;
  var health = data.health || {};
  var rows = [
    ["settings_language",
     state.lang === "en" ? "English"
       : state.lang === "hinglish" ? "Hinglish" : "हिंदी", false],
    ["settings_account",
     state.user ? String(state.user.email || "") + " (" +
       String(state.user.role || "") + ")" : t("settings_unknown"),
     false],
    ["settings_version",
     health.version ? String(health.version)
                    : t("settings_unknown"), false],
    ["settings_bind",
     health.bind === "loopback" ? t("settings_bind_loopback")
       : health.bind === "public" ? t("settings_bind_public")
       : t("settings_unknown"),
     health.bind === "public"],
    ["settings_proxy",
     health.trusted_proxy == null ? t("settings_unknown")
       : health.trusted_proxy ? t("settings_on")
                              : t("settings_off"), false],
    ["settings_disk",
     health.disk_low == null ? t("settings_unknown")
       : health.disk_low ? t("settings_disk_low")
                         : t("settings_disk_ok"),
     !!health.disk_low],
    ["settings_backup_sched", settingsSchedLine(data.backupSched),
     !!(data.backupSched && !data.backupSched.enabled)],
    ["settings_encryption",
     data.encryptionAvailable == null ? t("settings_unknown")
       : data.encryptionAvailable ? t("settings_encryption_yes")
                                  : t("settings_encryption_no"),
     false],
    ["settings_report_sched", settingsSchedLine(data.reportSched),
     false]
  ];
  var list = el("settings-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null,
                        row[1]));
    list.appendChild(li);
  });
}
function loadSettings() {
  var gate = el("settings-gate");
  if (!state.user) {
    clearSettings();
    gate.textContent = t("settings_need_login");
    gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSettings();
    gate.textContent = t("settings_need_admin");
    gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("settings-main").hidden = false;
  var seq = ++state.settingsSeq;
  var data = { health: null, backupSched: null,
               encryptionAvailable: null, reportSched: null };
  state.lastSettings = data;
  renderSettings();
  function done() {
    if (seq !== state.settingsSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSettings();
  }
  /* Audit30 auth L1 (Task 627): no primary fetch here, so a dead
     session must not be swallowed as "source failed -> unknown".
     A current-sequence session-death 401 clears identity and
     redirects like every sibling loader; any other failure
     still renders unknown, stale completions still drop. */
  function fail(e) {
    if (seq === state.settingsSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: a bare liveness answer (no version)
       stays unknown rather than posing as detail. */
    if (health && health.version) data.health = health;
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    if (backup && backup.schedule) data.backupSched = backup.schedule;
    if (backup && backup.encryption_available != null) {
      data.encryptionAvailable = !!backup.encryption_available;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/reports").then(function (rep) {
    if (rep && rep.schedule) data.reportSched = rep.schedule;
    done();
  }).catch(fail);
}
el("settings-refresh-btn").addEventListener("click", function () {
  busy(el("settings-refresh-btn"), loadSettings());
});

/* Task 560: users overview (admin, counts only) over the
   existing admin users list. Emails from that payload are
   never rendered here; managing users stays on Account.
   A sequence guard drops responses landing after logout. */
function clearUsersOverview() {
  state.lastUsersOverview = null;
  state.usersSeq += 1;
  ["uov-list", "uov-warnings"].forEach(function (id) {
    var node = el(id); if (node) clear(node);
  });
  var verdict = el("uov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("uov-main"); if (main) main.hidden = true;
}
function renderUsersOverview() {
  var users = state.lastUsersOverview;
  if (!users) return;
  var now = Date.now() / 1000;
  var active = 0, admins = 0, activeAdmins = 0;
  var members = 0, activeMembers = 0, recent = 0, newest = 0;
  users.forEach(function (user) {
    if (user.is_active) active += 1;
    if (user.role === "admin") {
      admins += 1; if (user.is_active) activeAdmins += 1;
    } else {
      members += 1; if (user.is_active) activeMembers += 1;
    }
    var created = Number(user.created_at);
    if (isFinite(created) && created > 0) {
      if (created > newest) newest = created;
      if (now - created <= 30 * 24 * 3600) recent += 1;
    }
  });
  var rows = [
    ["uov_total", String(users.length), false],
    ["uov_active", String(active), false],
    ["uov_inactive", String(users.length - active),
     users.length - active > 0],
    ["uov_admins", activeAdmins + " / " + admins, activeAdmins <= 1],
    ["uov_members", activeMembers + " / " + members, false],
    ["uov_recent", String(recent), false],
    ["uov_newest", newest ? fmtEpoch(newest) : t("uov_none"), false]
  ];
  var list = el("uov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (activeAdmins <= 1) warnings.push(t("uov_warn_one_admin"));
  if (users.length - active > 0) {
    warnings.push(t("uov_warn_inactive")
      .replace("{n}", users.length - active));
  }
  if (members === 0) warnings.push(t("uov_warn_no_member"));
  el("uov-verdict").textContent = warnings.length
    ? t("uov_warn_count").replace("{n}", warnings.length)
    : t("uov_ok_all");
  var warnList = el("uov-warnings"); clear(warnList);
  warnings.forEach(function (text) {
    warnList.appendChild(make("li", "settings-item settings-warn", text));
  });
}
function loadUsersOverview() {
  var gate = el("uov-gate");
  if (!state.user) {
    clearUsersOverview();
    gate.textContent = t("uov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearUsersOverview();
    gate.textContent = t("uov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("uov-main").hidden = false;
  var seq = ++state.usersSeq;
  return api("GET", "/api/v1/auth/users").then(function (data) {
    if (seq !== state.usersSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    state.lastUsersOverview =
      Array.isArray(data) ? data : (data.users || []);
    renderUsersOverview();
  }).catch(function (e) {
    if (seq === state.usersSeq) handleErr(e, true);
  });
}
el("uov-refresh-btn").addEventListener("click", function () {
  busy(el("uov-refresh-btn"), loadUsersOverview());
});

/* Task 564: tables overview (admin, counts-only) over the
   existing table list + per-table describe (schema counts and
   rules; first 50 tables) + latest report totals. No row data
   is fetched or rendered. A sequence guard drops responses that
   land after logout / a newer load (shared browser). */
function clearTablesOv() {
  state.lastTablesOv = null;
  state.tablesOvSeq += 1;
  var list = el("tablesov-list"); if (list) clear(list);
  var verdict = el("tablesov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("tablesov-main"); if (main) main.hidden = true;
}
function renderTablesOv() {
  var data = state.lastTablesOv;
  if (!data) return;
  var descs = data.descs || [];
  var cols = 0, hidden = 0, pubRead = 0, pubWrite = 0;
  var memberRead = 0, ownerOnly = 0, warns = 0;
  descs.forEach(function (d) {
    var columns = d.columns || [];
    cols += columns.length;
    columns.forEach(function (c) { if (c.hidden) hidden += 1; });
    if (d.read_rule === "public") pubRead += 1;
    if (d.write_rule === "public") pubWrite += 1;
    if (d.read_rule === "member") memberRead += 1;
    if (d.owner_only) ownerOnly += 1;
    warns += (d.warnings || []).length;
  });
  var latest = data.latest || null;
  var rows = [
    ["tablesov_total", data.total == null ? t("tablesov_unknown")
       : String(data.total), false],
    ["tablesov_described", String(descs.length), false],
    ["tablesov_columns", String(cols), false],
    ["tablesov_hidden", String(hidden), false],
    ["tablesov_public_read", String(pubRead), pubRead > 0],
    ["tablesov_public_write", String(pubWrite), pubWrite > 0],
    ["tablesov_member_read", String(memberRead), false],
    ["tablesov_owner_only", String(ownerOnly), false],
    ["tablesov_warnings", String(warns), warns > 0],
    ["tablesov_report_rows",
     latest && latest.totals && latest.totals.rows != null
       ? String(latest.totals.rows) : t("tablesov_unknown"), false],
    ["tablesov_report_when",
     latest && latest.generated_at ? fmtIso(latest.generated_at)
       : t("tablesov_unknown"), false]
  ];
  var list = el("tablesov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (data.total === 0) warnings.push(t("tablesov_warn_none"));
  if (pubWrite > 0) warnings.push(t("tablesov_warn_public_write")
    .replace("{n}", String(pubWrite)));
  if (warns > 0) warnings.push(t("tablesov_warn_warnings")
    .replace("{n}", String(warns)));
  var unread = data.total == null ? 0 : data.total - descs.length;
  if (unread > 0) warnings.push(t("tablesov_warn_partial")
    .replace("{n}", String(unread)));
  el("tablesov-verdict").textContent = warnings.length
    ? t("tablesov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("tablesov_ok_all");
}
function loadTablesOv() {
  var gate = el("tablesov-gate");
  if (!state.user) {
    clearTablesOv();
    gate.textContent = t("tablesov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearTablesOv();
    gate.textContent = t("tablesov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("tablesov-main").hidden = false;
  var seq = ++state.tablesOvSeq;
  var data = { total: null, descs: [], latest: null };
  state.lastTablesOv = data;
  renderTablesOv();
  function done() {
    if (seq !== state.tablesOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderTablesOv();
  }
  /* Audit32 auth L2 (Task 651): secondary/describe session
     death was swallowed as unknown/unread, leaving a zombie
     logged-in SPA on partial counts. Route a current-
     sequence death to handleErr(e, true) like the newest
     loaders; other failures render unknown as before, and
     the describe chain stops instead of firing up to 50
     doomed describes. */
  function fail(e) {
    if (seq === state.tablesOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (sched && sched.latest) data.latest = sched.latest;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.tablesOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    data.total = names.length;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.tablesOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (d) {
            if (seq !== state.tablesOvSeq) return;
            var desc = d && d.table ? d.table : d;
            if (desc && desc.columns) data.descs.push(desc);
            done();
          }).catch(function (e) {
            if (seq !== state.tablesOvSeq) return; /* stale */
            if (isSessionDead(e)) {
              chainDead = true; handleErr(e, true); return;
            }
            /* unread count says so */
          });
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.tablesOvSeq) handleErr(e, true);
  });
}
el("tablesov-refresh-btn").addEventListener("click", function () {
  busy(el("tablesov-refresh-btn"), loadTablesOv());
});

/* Task 572: files overview (admin, counts-only) over the admin's
   own file list (first 100; names/hashes never rendered) + latest
   report file aggregates (all users). A sequence guard drops
   responses that land after logout / a newer load. */
function clearFilesOv() {
  state.lastFilesOv = null;
  state.filesOvSeq += 1;
  var list = el("filesov-list"); if (list) clear(list);
  var verdict = el("filesov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("filesov-main"); if (main) main.hidden = true;
}
function renderFilesOv() {
  var data = state.lastFilesOv;
  if (!data) return;
  var files = data.files || [];
  var size = 0, images = 0, docs = 0, other = 0, largest = 0;
  var newest = "";
  files.forEach(function (f) {
    var n = typeof f.size === "number" && f.size > 0 ? f.size : 0;
    size += n; if (n > largest) largest = n;
    var ext = String(f.extension || "").toLowerCase().replace(/^\./, "");
    if (["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg"].indexOf(ext) !== -1) images += 1;
    else if (["pdf", "txt", "md", "csv", "doc", "docx", "xls", "xlsx", "odt"].indexOf(ext) !== -1) docs += 1;
    else other += 1;
    if (f.created_at && f.created_at > newest) newest = f.created_at;
  });
  var latest = data.latest || null;
  var agg = latest && latest.files ? latest.files : null;
  var rows = [
    ["filesov_own_count", data.loaded ? String(files.length)
       : t("filesov_unknown"), false],
    ["filesov_own_size", data.loaded ? humanSize(size)
       : t("filesov_unknown"), false],
    ["filesov_images", String(images), false],
    ["filesov_docs", String(docs), false],
    ["filesov_other", String(other), false],
    ["filesov_largest", files.length ? humanSize(largest)
       : t("filesov_unknown"), false],
    ["filesov_newest", newest ? fmtIso(newest)
       : t("filesov_unknown"), false],
    ["filesov_report_total", agg && agg.total != null
       ? String(agg.total) : t("filesov_unknown"), false],
    ["filesov_report_bytes", agg && agg.total_bytes != null
       ? humanSize(agg.total_bytes) : t("filesov_unknown"), false],
    ["filesov_report_new", agg && agg.new_in_period != null
       ? String(agg.new_in_period) : t("filesov_unknown"), false],
    ["filesov_report_when", latest && latest.generated_at
       ? fmtIso(latest.generated_at) : t("filesov_unknown"), false]
  ];
  var list = el("filesov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (data.loaded && files.length === 0) warnings.push(t("filesov_warn_none"));
  if (files.length >= 100) warnings.push(t("filesov_warn_partial"));
  if (data.reportChecked && !agg) warnings.push(t("filesov_warn_no_report"));
  el("filesov-verdict").textContent = warnings.length
    ? t("filesov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("filesov_ok_all");
}
function loadFilesOv() {
  var gate = el("filesov-gate");
  if (!state.user) {
    clearFilesOv();
    gate.textContent = t("filesov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearFilesOv();
    gate.textContent = t("filesov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("filesov-main").hidden = false;
  var seq = ++state.filesOvSeq;
  var data = { files: [], loaded: false, latest: null,
               reportChecked: false };
  state.lastFilesOv = data;
  renderFilesOv();
  function done() {
    if (seq !== state.filesOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderFilesOv();
  }
  /* Audit32 auth L2 (Task 651): as loadTablesOv. */
  function fail(e) {
    if (seq === state.filesOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (sched && sched.latest) data.latest = sched.latest;
    data.reportChecked = true;
    done();
  }).catch(function (e) {
    data.reportChecked = true; fail(e);
  });
  return api("GET", "/api/v1/files?limit=100").then(function (resp) {
    if (seq !== state.filesOvSeq) return;
    data.files = Array.isArray(resp) ? resp : (resp.files || []);
    data.loaded = true;
    done();
  }).catch(function (e) {
    if (seq === state.filesOvSeq) handleErr(e, true);
  });
}
el("filesov-refresh-btn").addEventListener("click", function () {
  busy(el("filesov-refresh-btn"), loadFilesOv());
});

/* Task 576: jobs overview (admin, counts-only) over the existing
   admin jobs list: status counts, registered-type count,
   schedules (enabled/next/last), zombie and startup-recovery
   counts, plus error/retry counts over the recent jobs shown.
   Payloads, results and error text are never rendered. A
   sequence guard drops responses landing after logout. */
function clearJobsOv() {
  state.lastJobsOv = null;
  state.jobsOvSeq += 1;
  var list = el("jobsov-list"); if (list) clear(list);
  var verdict = el("jobsov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("jobsov-main"); if (main) main.hidden = true;
}
function renderJobsOv() {
  var data = state.lastJobsOv;
  if (!data) return;
  var counts = data.counts || {};
  function num(v) { var n = Number(v); return isFinite(n) ? n : null; }
  var queued = num(counts.queued), running = num(counts.running);
  var done = num(counts.done), dead = num(counts.dead);
  var total = (queued == null || running == null ||
               done == null || dead == null)
    ? null : queued + running + done + dead;
  var zombie = num(data.zombie_count);
  var jobs = Array.isArray(data.jobs) ? data.jobs : [];
  var withError = 0, retried = 0, newest = 0;
  jobs.forEach(function (job) {
    if (job.last_error) withError += 1;
    if (Number(job.attempts) >= 2) retried += 1;
    var created = Number(job.created_at);
    if (isFinite(created) && created > newest) newest = created;
  });
  var schedules = Array.isArray(data.schedules) ? data.schedules : [];
  var schedOn = 0, nextRun = 0, lastFired = 0;
  schedules.forEach(function (sched) {
    if (sched.enabled) {
      schedOn += 1;
      var next = Number(sched.next_run);
      if (isFinite(next) && next > 0 &&
          (!nextRun || next < nextRun)) nextRun = next;
    }
    var fired = Number(sched.last_fired);
    if (isFinite(fired) && fired > lastFired) lastFired = fired;
  });
  var recovered = data.recovered || {};
  var recoveredTotal = (num(recovered.requeued) || 0) +
    (num(recovered.dead_lettered) || 0);
  function show(v) {
    return v == null ? t("jobsov_unknown") : String(v);
  }
  var rows = [
    ["jobsov_total", show(total), false],
    ["jobsov_queued", show(queued), queued > 0 && running === 0],
    ["jobsov_running", show(running), false],
    ["jobsov_done", show(done), false],
    ["jobsov_dead", show(dead), dead > 0],
    ["jobsov_zombie", show(zombie), zombie > 0],
    ["jobsov_shown", String(jobs.length), false],
    ["jobsov_with_error", String(withError), withError > 0],
    ["jobsov_retried", String(retried), false],
    ["jobsov_registered",
     Array.isArray(data.registered) ? String(data.registered.length)
       : t("jobsov_unknown"), false],
    ["jobsov_schedules", String(schedules.length), false],
    ["jobsov_sched_on", String(schedOn),
     schedules.length > 0 && schedOn === 0],
    ["jobsov_next", nextRun ? fmtEpoch(nextRun)
       : t("jobsov_unknown"), false],
    ["jobsov_last_fired", lastFired ? fmtEpoch(lastFired)
       : t("jobsov_unknown"), false],
    ["jobsov_recovered", String(recoveredTotal), recoveredTotal > 0],
    ["jobsov_newest", newest ? fmtEpoch(newest)
       : t("jobsov_unknown"), false]
  ];
  var list = el("jobsov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (dead > 0) warnings.push(t("jobsov_warn_dead")
    .replace("{n}", String(dead)));
  if (zombie > 0) warnings.push(t("jobsov_warn_zombie")
    .replace("{n}", String(zombie)));
  if (queued > 0 && running === 0) {
    warnings.push(t("jobsov_warn_queued")
      .replace("{n}", String(queued)));
  }
  if (schedules.length > 0 && schedOn === 0) {
    warnings.push(t("jobsov_warn_sched_off"));
  }
  el("jobsov-verdict").textContent = warnings.length
    ? t("jobsov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("jobsov_ok_all");
}
function loadJobsOv() {
  var gate = el("jobsov-gate");
  if (!state.user) {
    clearJobsOv();
    gate.textContent = t("jobsov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearJobsOv();
    gate.textContent = t("jobsov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("jobsov-main").hidden = false;
  var seq = ++state.jobsOvSeq;
  return api("GET", "/api/v1/jobs").then(function (data) {
    if (seq !== state.jobsOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    state.lastJobsOv = data || {};
    renderJobsOv();
  }).catch(function (e) {
    if (seq === state.jobsOvSeq) handleErr(e, true);
  });
}
el("jobsov-refresh-btn").addEventListener("click", function () {
  busy(el("jobsov-refresh-btn"), loadJobsOv());
});

/* Task 584: backups overview (admin, counts-only) over the
   existing admin backup list + schedule status: plain vs
   encrypted counts, scheduled count/size, schedule on/off,
   cadence/retention/next run, last scheduled backup and last
   attempt, recent failure count, encryption availability.
   Backup names and error text are never rendered. A sequence
   guard drops responses landing after logout. */
function clearBackupOv() {
  state.lastBackupOv = null;
  state.backupOvSeq += 1;
  var list = el("backupov-list"); if (list) clear(list);
  var verdict = el("backupov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("backupov-main"); if (main) main.hidden = true;
}
function renderBackupOv() {
  var data = state.lastBackupOv;
  if (!data) return;
  var plain = Array.isArray(data.backups) ? data.backups.length : null;
  var enc = Array.isArray(data.encrypted_backups)
    ? data.encrypted_backups.length : null;
  var total = (plain == null || enc == null) ? null : plain + enc;
  var sched = data.schedule || {};
  function num(v) { var n = Number(v); return isFinite(n) ? n : null; }
  var scheduled = num(sched.scheduled_count);
  var scheduledBytes = num(sched.scheduled_total_bytes);
  var last = sched.last_backup || null;
  var lastRun = sched.last_run || null;
  var failures = Array.isArray(sched.recent_failures)
    ? sched.recent_failures.length : null;
  function show(v) {
    return v == null ? t("backupov_unknown") : String(v);
  }
  var rows = [
    ["backupov_total", show(total), total === 0],
    ["backupov_plain", show(plain), false],
    ["backupov_encrypted", show(enc), total > 0 && enc === 0],
    ["backupov_scheduled", show(scheduled), false],
    ["backupov_scheduled_size",
     scheduledBytes == null ? t("backupov_unknown")
       : humanSize(scheduledBytes), false],
    ["backupov_last_when",
     last && last.created_at ? fmtIso(last.created_at)
       : t("backupov_unknown"), false],
    ["backupov_last_size",
     last && num(last.size_bytes) != null
       ? humanSize(last.size_bytes) : t("backupov_unknown"), false],
    ["backupov_sched",
     t(sched.enabled ? "backupov_on" : "backupov_off"),
     !sched.enabled],
    ["backupov_cadence",
     sched.cadence === "weekly" ? t("backupov_weekly")
       : sched.cadence === "daily" ? t("backupov_daily")
       : t("backupov_unknown"), false],
    ["backupov_retention", show(num(sched.retention)), false],
    ["backupov_next",
     sched.enabled && sched.next_run ? fmtIso(sched.next_run)
       : t("backupov_unknown"), false],
    ["backupov_last_run",
     lastRun && lastRun.status ? t("status_" + lastRun.status)
       : t("backupov_unknown"), false],
    ["backupov_last_run_when",
     lastRun && (lastRun.finished_at || lastRun.created_at)
       ? fmtEpoch(lastRun.finished_at || lastRun.created_at)
       : t("backupov_unknown"), false],
    ["backupov_failures", show(failures), failures > 0],
    ["backupov_encryption",
     data.encryption_available === true ? t("backupov_enc_yes")
       : data.encryption_available === false ? t("backupov_enc_no")
       : t("backupov_unknown"), false]
  ];
  var list = el("backupov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (total === 0) warnings.push(t("backupov_warn_none"));
  if (!sched.enabled) warnings.push(t("backupov_warn_sched_off"));
  if (sched.enabled && scheduled === 0) {
    warnings.push(t("backupov_warn_no_scheduled"));
  }
  if (failures > 0) warnings.push(t("backupov_warn_failures")
    .replace("{n}", String(failures)));
  if (total > 0 && enc === 0) {
    warnings.push(t("backupov_warn_plain_only"));
  }
  el("backupov-verdict").textContent = warnings.length
    ? t("backupov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("backupov_ok_all");
}
function loadBackupOv() {
  var gate = el("backupov-gate");
  if (!state.user) {
    clearBackupOv();
    gate.textContent = t("backupov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearBackupOv();
    gate.textContent = t("backupov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("backupov-main").hidden = false;
  var seq = ++state.backupOvSeq;
  return api("GET", "/api/v1/backup").then(function (data) {
    if (seq !== state.backupOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    state.lastBackupOv = data || {};
    renderBackupOv();
  }).catch(function (e) {
    if (seq === state.backupOvSeq) handleErr(e, true);
  });
}
el("backupov-refresh-btn").addEventListener("click", function () {
  busy(el("backupov-refresh-btn"), loadBackupOv());
});


/* Task 588: webhooks overview (admin, counts-only) over the
   existing admin webhooks list: enabled/disabled, delivery
   status counts, table/field scope counts, event coverage,
   dead streaks, outbox size/budget and attempt-thread counts.
   Names, addresses, hosts, fields, tables and secrets are
   never rendered. A sequence guard drops responses landing
   after logout. */
function clearWhOv() {
  state.lastWhOv = null;
  state.whOvSeq += 1;
  var list = el("whov-list"); if (list) clear(list);
  var verdict = el("whov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("whov-main"); if (main) main.hidden = true;
}
function renderWhOv() {
  var data = state.lastWhOv;
  if (!data) return;
  var counts = data.counts || {};
  var hooks = Array.isArray(data.webhooks) ? data.webhooks : [];
  function num(v) { var n = Number(v); return isFinite(n) ? n : null; }
  var total = num(counts.endpoints);
  if (total == null) total = hooks.length;
  var enabled = 0, allTables = 0, onlyId = 0;
  var evCreated = 0, evUpdated = 0, evDeleted = 0;
  var streakHooks = 0, streakMax = 0, newest = "";
  hooks.forEach(function (hook) {
    if (hook.enabled) enabled += 1;
    if (!Array.isArray(hook.tables) || !hook.tables.length) {
      allTables += 1;
    }
    if (!Array.isArray(hook.fields) || !hook.fields.length) {
      onlyId += 1;
    }
    var events = Array.isArray(hook.events) ? hook.events : [];
    if (events.indexOf("row.created") !== -1) evCreated += 1;
    if (events.indexOf("row.updated") !== -1) evUpdated += 1;
    if (events.indexOf("row.deleted") !== -1) evDeleted += 1;
    var streak = num(hook.consecutive_dead) || 0;
    if (streak > 0) streakHooks += 1;
    if (streak > streakMax) streakMax = streak;
    var created = String(hook.created_at || "");
    if (created > newest) newest = created;
  });
  var byStatus = counts.deliveries || {};
  var pending = num(byStatus.pending), delivered = num(byStatus.delivered);
  var dead = num(byStatus.dead);
  var outbox = num(counts.outbox_bytes);
  var budget = num(counts.outbox_byte_budget);
  var threads = counts.attempt_threads || {};
  var active = num(threads.active), limit = num(threads.limit);
  var abandoned = num(threads.abandoned_total);
  var rejected = num(threads.rejected_total);
  var serviceOn = counts.enabled === true;
  var serviceKnown = counts.enabled === true || counts.enabled === false;
  function show(v) {
    return v == null ? t("whov_unknown") : String(v);
  }
  var rows = [
    ["whov_service", serviceKnown
       ? t(serviceOn ? "whov_on" : "whov_off") : t("whov_unknown"),
     serviceKnown && !serviceOn && total > 0],
    ["whov_total", String(total), false],
    ["whov_enabled", String(enabled), total > 0 && enabled === 0],
    ["whov_disabled", String(hooks.length - enabled), false],
    ["whov_pending", show(pending), false],
    ["whov_delivered", show(delivered), false],
    ["whov_dead", show(dead), dead > 0],
    ["whov_all_tables", String(allTables), false],
    ["whov_scoped", String(hooks.length - allTables), false],
    ["whov_only_id", String(onlyId), false],
    ["whov_with_fields", String(hooks.length - onlyId), false],
    ["whov_ev_created", String(evCreated), false],
    ["whov_ev_updated", String(evUpdated), false],
    ["whov_ev_deleted", String(evDeleted), false],
    ["whov_streak_hooks", String(streakHooks), streakHooks > 0],
    ["whov_streak_max", String(streakMax), streakMax > 0],
    ["whov_outbox", outbox == null ? t("whov_unknown")
       : humanSize(outbox),
     outbox != null && budget > 0 && outbox >= budget * 0.8],
    ["whov_outbox_budget", budget == null ? t("whov_unknown")
       : humanSize(budget), false],
    ["whov_threads", active == null ? t("whov_unknown")
       : String(active) + " / " + show(limit), false],
    ["whov_abandoned", show(abandoned), abandoned > 0],
    ["whov_rejected", show(rejected), rejected > 0],
    ["whov_newest", newest ? fmtIso(newest) : t("whov_unknown"), false]
  ];
  var list = el("whov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (total === 0) warnings.push(t("whov_warn_none"));
  if (total > 0 && enabled === 0) warnings.push(t("whov_warn_all_off"));
  if (serviceKnown && !serviceOn && total > 0) {
    warnings.push(t("whov_warn_service_off"));
  }
  if (dead > 0) warnings.push(t("whov_warn_dead")
    .replace("{n}", String(dead)));
  if (streakHooks > 0) warnings.push(t("whov_warn_streak")
    .replace("{n}", String(streakHooks)));
  if (outbox != null && budget > 0 && outbox >= budget * 0.8) {
    warnings.push(t("whov_warn_outbox"));
  }
  el("whov-verdict").textContent = warnings.length
    ? t("whov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("whov_ok_all");
}
function loadWhOv() {
  var gate = el("whov-gate");
  if (!state.user) {
    clearWhOv();
    gate.textContent = t("whov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearWhOv();
    gate.textContent = t("whov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("whov-main").hidden = false;
  var seq = ++state.whOvSeq;
  return api("GET", "/api/v1/webhooks").then(function (data) {
    if (seq !== state.whOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    state.lastWhOv = data || {};
    renderWhOv();
  }).catch(function (e) {
    if (seq === state.whOvSeq) handleErr(e, true);
  });
}
el("whov-refresh-btn").addEventListener("click", function () {
  busy(el("whov-refresh-btn"), loadWhOv());
});


/* Task 596: reports overview (admin, counts-only) over the
   existing admin reports status: schedule state, kept-report
   counts by cadence, last report totals (tables/rows/users/
   files/jobs/backup aggregates) and recent failure counts.
   Report names and error text are never rendered. A sequence
   guard drops responses landing after logout. */
function clearRepOv() {
  state.lastRepOv = null;
  state.repOvSeq += 1;
  var list = el("repov-list"); if (list) clear(list);
  var verdict = el("repov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("repov-main"); if (main) main.hidden = true;
}
function renderRepOv() {
  var data = state.lastRepOv;
  if (!data) return;
  var sched = data.schedule || {};
  var history = Array.isArray(sched.history) ? sched.history : [];
  var latest = (sched.latest && typeof sched.latest === "object")
    ? sched.latest : null;
  var failures = Array.isArray(sched.recent_failures)
    ? sched.recent_failures : [];
  function num(v) { var n = Number(v); return isFinite(n) ? n : null; }
  function show(v) {
    return v == null ? t("repov_unknown") : String(v);
  }
  var daily = 0, weekly = 0, histSize = 0, sizeKnown = true;
  var oldest = "", newest = "";
  history.forEach(function (row) {
    if (row.cadence === "daily") daily += 1;
    if (row.cadence === "weekly") weekly += 1;
    var size = num(row.size_bytes);
    if (size == null) sizeKnown = false; else histSize += size;
    var made = String(row.created_at || "");
    if (made && (!oldest || made < oldest)) oldest = made;
    if (made > newest) newest = made;
  });
  var totals = (latest && latest.totals) || {};
  var users = (latest && latest.users) || {};
  var files = (latest && latest.files) || {};
  var jobs = (latest && latest.jobs) || {};
  var backup = (latest && latest.backup) || {};
  var deadFail = 0, maxAttempts = 0;
  failures.forEach(function (row) {
    if (row.status === "dead") deadFail += 1;
    var tries = num(row.attempts) || 0;
    if (tries > maxAttempts) maxAttempts = tries;
  });
  var enabled = sched.enabled === true;
  var schedKnown = sched.enabled === true || sched.enabled === false;
  var cadence = sched.cadence === "weekly" ? "repov_weekly"
    : sched.cadence === "daily" ? "repov_daily" : null;
  var weekdayKeys = ["weekday_mon", "weekday_tue", "weekday_wed",
    "weekday_thu", "weekday_fri", "weekday_sat", "weekday_sun"];
  var timeText = String(sched.daily_at || "");
  if (sched.cadence === "weekly"
      && weekdayKeys[sched.weekday]) {
    timeText = t(weekdayKeys[sched.weekday]) + " " + timeText;
  }
  var retention = num(sched.retention);
  var rows = [
    ["repov_sched", schedKnown
       ? t(enabled ? "repov_on" : "repov_off") : t("repov_unknown"),
     schedKnown && !enabled],
    ["repov_cadence", cadence ? t(cadence) : t("repov_unknown"), false],
    ["repov_time", timeText || t("repov_unknown"), false],
    ["repov_retention", show(retention), false],
    ["repov_deliver", t(sched.deliver_outbox ? "repov_on" : "repov_off"),
     false],
    ["repov_next", sched.next_run ? fmtIso(sched.next_run)
       : t("repov_unknown"), false],
    ["repov_last_fired", sched.last_fired ? fmtIso(sched.last_fired)
       : t("repov_unknown"), false],
    ["repov_history", String(history.length), history.length === 0],
    ["repov_hist_daily", String(daily), false],
    ["repov_hist_weekly", String(weekly), false],
    ["repov_hist_size", sizeKnown ? humanSize(histSize)
       : t("repov_unknown"), false],
    ["repov_oldest", oldest ? fmtIso(oldest) : t("repov_unknown"), false],
    ["repov_newest", newest ? fmtIso(newest) : t("repov_unknown"), false],
    ["repov_latest_when", latest && latest.generated_at
       ? fmtIso(latest.generated_at) : t("repov_unknown"),
     !latest],
    ["repov_period", show(num(latest && latest.period_hours)), false],
    ["repov_tables", show(num(totals.tables)), false],
    ["repov_rows", show(num(totals.rows)), false],
    ["repov_new_rows", show(num(totals.new_rows)), false],
    ["repov_updated_rows", show(num(totals.updated_rows)), false],
    ["repov_skipped", show(num(latest && latest.tables_skipped)),
     num(latest && latest.tables_skipped) > 0],
    ["repov_users", show(num(users.active)) + " / "
       + show(num(users.total)), false],
    ["repov_users_new", show(num(users.new_in_period)), false],
    ["repov_files", show(num(files.total)) + " / "
       + (num(files.total_bytes) == null ? t("repov_unknown")
          : humanSize(num(files.total_bytes))), false],
    ["repov_files_new", show(num(files.new_in_period)), false],
    ["repov_jobs", [jobs.queued, jobs.running, jobs.done, jobs.dead]
       .map(function (v) { return show(num(v)); }).join(" / "),
     num(jobs.dead) > 0],
    ["repov_backup", latest
       ? t(backup.schedule_enabled ? "repov_on" : "repov_off")
       : t("repov_unknown"), false],
    ["repov_backup_count", show(num(backup.scheduled_count)), false],
    ["repov_backup_age", show(num(backup.last_backup_age_hours)), false],
    ["repov_failures", String(failures.length), failures.length > 0],
    ["repov_fail_dead", String(deadFail), deadFail > 0],
    ["repov_fail_attempts", String(maxAttempts), false]
  ];
  var list = el("repov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (history.length === 0 && !enabled) {
    warnings.push(t("repov_warn_none"));
  }
  if (schedKnown && !enabled && history.length > 0) {
    warnings.push(t("repov_warn_sched_off"));
  }
  if (enabled && history.length === 0) {
    warnings.push(t("repov_warn_no_report_yet"));
  }
  if (failures.length > 0) warnings.push(t("repov_warn_failures")
    .replace("{n}", String(failures.length)));
  if (history.length >= 20) warnings.push(t("repov_warn_partial"));
  if (retention != null && retention > 0
      && history.length >= retention) {
    warnings.push(t("repov_warn_retention_full"));
  }
  el("repov-verdict").textContent = warnings.length
    ? t("repov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("repov_ok_all");
}
function loadRepOv() {
  var gate = el("repov-gate");
  if (!state.user) {
    clearRepOv();
    gate.textContent = t("repov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearRepOv();
    gate.textContent = t("repov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("repov-main").hidden = false;
  var seq = ++state.repOvSeq;
  return api("GET", "/api/v1/reports").then(function (data) {
    if (seq !== state.repOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    state.lastRepOv = data || {};
    renderRepOv();
  }).catch(function (e) {
    if (seq === state.repOvSeq) handleErr(e, true);
  });
}
el("repov-refresh-btn").addEventListener("click", function () {
  busy(el("repov-refresh-btn"), loadRepOv());
});


/* Task 600: search overview (admin, counts-only) over the table
   list + per-table describe (first 50) + latest report row
   totals: searchable/text/hidden/indexed column counts, tables
   with/without searchable columns, read-rule counts. Table and
   column names and row data are never rendered. A sequence
   guard drops responses landing after logout. */
function clearSearchOv() {
  state.lastSearchOv = null;
  state.searchOvSeq += 1;
  var list = el("searchov-list"); if (list) clear(list);
  var verdict = el("searchov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("searchov-main"); if (main) main.hidden = true;
}
function renderSearchOv() {
  var data = state.lastSearchOv;
  if (!data) return;
  var descs = data.descs || [];
  var cols = 0, searchable = 0, textCols = 0, hidden = 0, indexed = 0;
  var withSearch = 0, pubRead = 0, memberRead = 0, adminRead = 0;
  var ownerOnly = 0;
  descs.forEach(function (d) {
    var columns = d.columns || [];
    var tableSearchable = 0;
    cols += columns.length;
    columns.forEach(function (c) {
      if (c.searchable) { searchable += 1; tableSearchable += 1; }
      if (c.type === "text") textCols += 1;
      if (c.hidden) hidden += 1;
      if (c.indexed) indexed += 1;
    });
    if (tableSearchable > 0) withSearch += 1;
    if (d.read_rule === "public") pubRead += 1;
    if (d.read_rule === "member") memberRead += 1;
    if (d.read_rule === "admin") adminRead += 1;
    if (d.owner_only) ownerOnly += 1;
  });
  var without = descs.length - withSearch;
  var unread = data.total == null ? null
    : Math.max(0, data.total - descs.length);
  var latest = data.latest || null;
  function show(v) {
    return v == null ? t("searchov_unknown") : String(v);
  }
  var rows = [
    ["searchov_total", show(data.total), false],
    ["searchov_described", String(descs.length), false],
    ["searchov_unread", show(unread), unread > 0],
    ["searchov_with", String(withSearch), false],
    ["searchov_without", String(without), without > 0],
    ["searchov_searchable_cols", String(searchable), false],
    ["searchov_text_cols", String(textCols), false],
    ["searchov_cols", String(cols), false],
    ["searchov_hidden", String(hidden), false],
    ["searchov_indexed", String(indexed), false],
    ["searchov_public_read", String(pubRead), pubRead > 0],
    ["searchov_member_read", String(memberRead), false],
    ["searchov_admin_read", String(adminRead), false],
    ["searchov_owner_only", String(ownerOnly), false],
    ["searchov_report_rows",
     latest && latest.totals && latest.totals.rows != null
       ? String(latest.totals.rows) : t("searchov_unknown"), false],
    ["searchov_report_when",
     latest && latest.generated_at ? fmtIso(latest.generated_at)
       : t("searchov_unknown"), false]
  ];
  var list = el("searchov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (data.total === 0) warnings.push(t("searchov_warn_none"));
  if (without > 0) warnings.push(t("searchov_warn_without")
    .replace("{n}", String(without)));
  if (pubRead > 0) warnings.push(t("searchov_warn_public")
    .replace("{n}", String(pubRead)));
  if (unread > 0) warnings.push(t("searchov_warn_partial")
    .replace("{n}", String(unread)));
  el("searchov-verdict").textContent = warnings.length
    ? t("searchov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("searchov_ok_all");
}
function loadSearchOv() {
  var gate = el("searchov-gate");
  if (!state.user) {
    clearSearchOv();
    gate.textContent = t("searchov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSearchOv();
    gate.textContent = t("searchov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("searchov-main").hidden = false;
  var seq = ++state.searchOvSeq;
  var data = { total: null, descs: [], latest: null };
  state.lastSearchOv = data;
  renderSearchOv();
  function done() {
    if (seq !== state.searchOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSearchOv();
  }
  /* Audit32 auth L2 (Task 651): as loadTablesOv. */
  function fail(e) {
    if (seq === state.searchOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (sched && sched.latest) data.latest = sched.latest;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.searchOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    data.total = names.length;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.searchOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (d) {
            if (seq !== state.searchOvSeq) return;
            var desc = d && d.table ? d.table : d;
            if (desc && Array.isArray(desc.columns)) {
              data.descs.push(desc);
            }
            done();
          }).catch(function (e) {
            if (seq !== state.searchOvSeq) return; /* stale */
            if (isSessionDead(e)) {
              chainDead = true; handleErr(e, true); return;
            }
            done(); /* unread count says so */
          });
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.searchOvSeq) handleErr(e, true);
  });
}
el("searchov-refresh-btn").addEventListener("click", function () {
  busy(el("searchov-refresh-btn"), loadSearchOv());
});

/* Task 608: activity overview (admin, counts-only) over the
   existing admin audit query (latest 50) + report history.
   Events are reduced to counts at load; actor/target names are
   never stored in state or rendered. A sequence guard drops
   responses landing after logout. */
function clearActOv() {
  state.lastActOv = null;
  state.actOvSeq += 1;
  var list = el("actov-list"); if (list) clear(list);
  var verdict = el("actov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("actov-main"); if (main) main.hidden = true;
}
function renderActOv() {
  var d = state.lastActOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("actov_unknown") : String(v);
  }
  var rows = [
    ["actov_total", show(d.total), false],
    ["actov_shown", String(d.shown), false],
    ["actov_ok", String(d.ok), false],
    ["actov_fail", String(d.fail), d.fail > 0],
    ["actov_actors", String(d.actors), false],
    ["actov_kinds", String(d.kinds), false],
    ["actov_last24", String(d.last24), false],
    ["actov_last7", String(d.last7), false],
    ["actov_newest", d.newest ? fmtIso(d.newest) : t("actov_unknown"), false],
    ["actov_oldest", d.oldest ? fmtIso(d.oldest) : t("actov_unknown"), false],
    ["actov_auth", String(d.auth), false],
    ["actov_backup", String(d.backup), false],
    ["actov_data", String(d.data), false],
    ["actov_file", String(d.file), false],
    ["actov_user", String(d.user), false],
    ["actov_report_ev", String(d.reportEv), false],
    ["actov_webhook", String(d.webhook), false],
    ["actov_other", String(d.other), false],
    ["actov_reports", show(d.reports), false],
    ["actov_report_when",
     d.reportWhen ? fmtIso(d.reportWhen) : t("actov_unknown"), false]
  ];
  var list = el("actov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("actov_warn_none"));
  if (d.fail > 0) warnings.push(t("actov_warn_fail")
    .replace("{n}", String(d.fail)));
  if (d.total != null && d.total > d.shown) {
    warnings.push(t("actov_warn_partial")
      .replace("{n}", String(d.shown)));
  }
  if (d.reports === 0) warnings.push(t("actov_warn_no_report"));
  el("actov-verdict").textContent = warnings.length
    ? t("actov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("actov_ok_all");
}
function loadActOv() {
  var gate = el("actov-gate");
  if (!state.user) {
    clearActOv();
    gate.textContent = t("actov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearActOv();
    gate.textContent = t("actov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("actov-main").hidden = false;
  var seq = ++state.actOvSeq;
  var d = { total: null, shown: 0, ok: 0, fail: 0, actors: 0,
            kinds: 0, last24: 0, last7: 0, newest: null,
            oldest: null, auth: 0, backup: 0, data: 0, file: 0,
            user: 0, reportEv: 0, webhook: 0, other: 0,
            reports: null, reportWhen: null };
  state.lastActOv = d;
  renderActOv();
  function done() {
    if (seq !== state.actOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderActOv();
  }
  /* Audit32 auth L2 (Task 651): as loadTablesOv. */
  function fail(e) {
    if (seq === state.actOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var hist = rep && rep.schedule ? rep.schedule.history : null;
    if (Array.isArray(hist)) {
      d.reports = hist.length;
      if (hist.length) {
        d.reportWhen = hist[0].made_at || hist[0].created_at || null;
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/audit?limit=50").then(function (data) {
    if (seq !== state.actOvSeq) return null;
    var events = (data && data.events) || [];
    d.total = data && data.total != null ? data.total : null;
    d.shown = events.length;
    var actors = {}, kinds = {}, now = Date.now();
    events.forEach(function (e) {
      if (activityOk(e)) d.ok += 1; else d.fail += 1;
      if (e.actor) actors[String(e.actor)] = true;
      var action = String(e.action || "");
      if (action) kinds[action] = true;
      var when = Date.parse(e.ts || "");
      if (!isNaN(when)) {
        if (now - when < 86400000) d.last24 += 1;
        if (now - when < 604800000) d.last7 += 1;
        if (!d.newest || when > Date.parse(d.newest)) d.newest = e.ts;
        if (!d.oldest || when < Date.parse(d.oldest)) d.oldest = e.ts;
      }
      var head = action.split(".")[0];
      if (head === "auth") d.auth += 1;
      else if (head === "backup") d.backup += 1;
      else if (head === "table" || head === "row" || head === "data") {
        d.data += 1;
      } else if (head === "file") d.file += 1;
      else if (head === "user" || head === "permission") d.user += 1;
      else if (head === "report" || head === "audit") d.reportEv += 1;
      else if (head === "webhook") d.webhook += 1;
      else d.other += 1;
    });
    d.actors = Object.keys(actors).length;
    d.kinds = Object.keys(kinds).length;
    done();
  }).catch(function (e) {
    if (seq === state.actOvSeq) handleErr(e, true);
  });
}
el("actov-refresh-btn").addEventListener("click", function () {
  busy(el("actov-refresh-btn"), loadActOv());
});

/* Task 612: health overview (admin, counts-only) over the
   existing admin health detail (GET /health) + backup aggregate
   (GET /api/v1/backup) + report schedule/latest (GET
   /api/v1/reports): server/disk/jobs/schedules/webhooks/totals
   in one place. Names, addresses and data are never rendered;
   a source that fails renders unknown, never invented. A
   sequence guard drops responses landing after logout. */
function clearHealthOv() {
  state.lastHealthOv = null;
  state.healthOvSeq += 1;
  var list = el("healthov-list"); if (list) clear(list);
  var verdict = el("healthov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("healthov-main"); if (main) main.hidden = true;
}
function healthOvUptime(seconds) {
  var n = Number(seconds);
  if (!isFinite(n) || n < 0) return t("healthov_unknown");
  var mins = Math.floor(n / 60);
  if (mins < 60) return t("healthov_uptime_m").replace("{m}", String(mins));
  return t("healthov_uptime_h").replace("{h}", String(Math.floor(mins / 60)))
    .replace("{m}", String(mins % 60));
}
function renderHealthOv() {
  var data = state.lastHealthOv;
  if (!data) return;
  var h = data.health || {};
  var backup = data.backup || {};
  var bsched = backup.schedule || null;
  var rsched = data.reportSched || null;
  var latest = rsched && rsched.latest ? rsched.latest : null;
  var jobs = h.jobs || {};
  var hooks = h.webhooks || {};
  var plain = Array.isArray(backup.backups) ? backup.backups.length : null;
  var enc = Array.isArray(backup.encrypted_backups)
    ? backup.encrypted_backups.length : null;
  var backupTotal = (plain == null || enc == null) ? null : plain + enc;
  var latestBackup = latest && latest.backup ? latest.backup : {};
  var age = latestBackup.last_backup_age_hours;
  function show(v) {
    return v == null ? t("healthov_unknown") : String(v);
  }
  function sched(s) {
    return s ? t(s.enabled ? "healthov_on" : "healthov_off")
             : t("healthov_unknown");
  }
  var totals = latest && latest.totals ? latest.totals : null;
  var rows = [
    ["healthov_server",
     h.status === "ok" ? t("healthov_ok") : t("healthov_unknown"), false],
    ["healthov_version", show(h.version || null), false],
    ["healthov_uptime",
     h.uptime_seconds == null ? t("healthov_unknown")
       : healthOvUptime(h.uptime_seconds), false],
    ["healthov_bind",
     h.bind === "loopback" ? t("healthov_bind_loopback")
       : h.bind === "public" ? t("healthov_bind_public")
       : t("healthov_unknown"), h.bind === "public"],
    ["healthov_disk",
     h.disk_low == null ? t("healthov_unknown")
       : h.disk_low ? t("healthov_disk_low") : t("healthov_disk_ok"),
     !!h.disk_low],
    ["healthov_jobs",
     [jobs.queued, jobs.running, jobs.done, jobs.dead]
       .map(show).join(" / "), (jobs.dead || 0) > 0],
    ["healthov_zombie", show(h.jobs_zombie_threads),
     (h.jobs_zombie_threads || 0) > 0],
    ["healthov_job_kinds",
     Array.isArray(h.jobs_registered) ? String(h.jobs_registered.length)
       : t("healthov_unknown"), false],
    ["healthov_hooks",
     Array.isArray(h.hooks_registered)
       ? String(h.hooks_registered.length) : t("healthov_unknown"), false],
    ["healthov_audit", show(h.audit_events), false],
    ["healthov_webhooks", show(hooks.endpoints), false],
    ["healthov_backup_sched", sched(bsched),
     !!(bsched && !bsched.enabled)],
    ["healthov_backup_total", show(backupTotal), backupTotal === 0],
    ["healthov_backup_age",
     age == null ? t("healthov_unknown") : String(age), age > 48],
    ["healthov_report_sched", sched(rsched),
     !!(rsched && !rsched.enabled)],
    ["healthov_report_when",
     latest && latest.generated_at ? fmtIso(latest.generated_at)
       : t("healthov_unknown"), false],
    ["healthov_totals",
     totals ? [totals.tables, totals.rows,
               latest.users && latest.users.total,
               latest.files && latest.files.total].map(show).join(" / ")
            : t("healthov_unknown"), false]
  ];
  var list = el("healthov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (h.needs_setup) warnings.push(t("healthov_warn_setup"));
  if (h.disk_low) warnings.push(t("healthov_warn_disk"));
  if (jobs.dead) warnings.push(t("healthov_warn_dead")
    .replace("{n}", String(jobs.dead)));
  if (h.jobs_zombie_threads) warnings.push(t("healthov_warn_zombie")
    .replace("{n}", String(h.jobs_zombie_threads)));
  if (h.bind === "public") warnings.push(t("healthov_warn_public"));
  if (bsched && !bsched.enabled) warnings.push(t("healthov_warn_backup_off"));
  if (rsched && !rsched.enabled) warnings.push(t("healthov_warn_report_off"));
  if (rsched && !latest) warnings.push(t("healthov_warn_no_report"));
  if (latest) {
    if (age == null) warnings.push(t("healthov_warn_backup_none"));
    else if (age > 48) warnings.push(t("healthov_warn_backup_stale")
      .replace("{n}", String(age)));
    if (latestBackup.recent_failures) {
      warnings.push(t("healthov_warn_failures")
        .replace("{n}", String(latestBackup.recent_failures)));
    }
  }
  el("healthov-verdict").textContent = warnings.length
    ? t("healthov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("healthov_ok_all");
}
function loadHealthOv() {
  var gate = el("healthov-gate");
  if (!state.user) {
    clearHealthOv();
    gate.textContent = t("healthov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearHealthOv();
    gate.textContent = t("healthov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("healthov-main").hidden = false;
  var seq = ++state.healthOvSeq;
  var data = { health: null, backup: null, reportSched: null };
  state.lastHealthOv = data;
  renderHealthOv();
  function done() {
    if (seq !== state.healthOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderHealthOv();
  }
  /* Audit30 auth L1 (Task 627): no primary fetch here, so a dead
     session must not be swallowed as "source failed -> unknown"
     (/health never signals death). A current-sequence
     session-death 401 clears identity and redirects like every
     sibling loader; any other failure still renders unknown,
     stale completions still drop. */
  function fail(e) {
    if (seq === state.healthOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: a bare liveness answer (no version)
       stays unknown rather than posing as detail. */
    if (health && health.version) data.health = health;
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    if (backup) data.backup = backup;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/reports").then(function (rep) {
    if (rep && rep.schedule) data.reportSched = rep.schedule;
    done();
  }).catch(fail);
}
el("healthov-refresh-btn").addEventListener("click", function () {
  busy(el("healthov-refresh-btn"), loadHealthOv());
});


/* Task 620: security-settings overview (admin, counts-only) over
   the existing aggregates: admin health detail (bind/proxy/setup),
   admin users list, table list + describe (first 50; rules and
   hidden-column counts), webhooks list, backup aggregate and
   report schedule. Payloads are reduced to counts on load --
   names, emails, addresses and row data are never stored in
   state or rendered. Non-admins get an honest note, no fetch.
   A sequence guard drops responses landing after logout. */
function clearSetOv() {
  state.lastSetOv = null;
  state.setOvSeq += 1;
  var list = el("setov-list"); if (list) clear(list);
  var verdict = el("setov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("setov-main"); if (main) main.hidden = true;
}
function renderSetOv() {
  var d = state.lastSetOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("setov_unknown") : String(v);
  }
  function pair(a, b) {
    return (a == null || b == null) ? t("setov_unknown")
                                    : a + " / " + b;
  }
  function sched(v) {
    return v == null ? t("setov_unknown")
                     : t(v ? "setov_on" : "setov_off");
  }
  var rows = [
    ["setov_bind",
     d.bind === "loopback" ? t("setov_bind_loopback")
       : d.bind === "public" ? t("setov_bind_public")
       : t("setov_unknown"), d.bind === "public"],
    ["setov_proxy", sched(d.proxy), false],
    ["setov_setup",
     d.needsSetup == null ? t("setov_unknown")
       : t(d.needsSetup ? "setov_setup_pending" : "setov_setup_done"),
     !!d.needsSetup],
    ["setov_users", pair(d.usersActive, d.usersTotal), false],
    ["setov_admins", pair(d.adminsActive, d.adminsTotal),
     d.adminsActive != null && d.adminsActive <= 1],
    ["setov_members", pair(d.membersActive, d.membersTotal), false],
    ["setov_tables", pair(d.tablesChecked, d.tablesTotal), false],
    ["setov_public_read", show(d.publicRead), d.publicRead > 0],
    ["setov_public_write", show(d.publicWrite), d.publicWrite > 0],
    ["setov_member_read", show(d.memberRead), false],
    ["setov_owner_only", show(d.ownerOnly), false],
    ["setov_hidden", show(d.hiddenCols), false],
    ["setov_webhooks", pair(d.whEnabled, d.whTotal), false],
    ["setov_wh_all", show(d.whAllTables), d.whAllTables > 0],
    ["setov_wh_fields", show(d.whWithFields), false],
    ["setov_backup_sched", sched(d.backupSched),
     d.backupSched === false],
    ["setov_report_sched", sched(d.reportSched),
     d.reportSched === false],
    ["setov_encryption",
     d.encryption == null ? t("setov_unknown")
       : t(d.encryption ? "setov_enc_yes" : "setov_enc_no"), false],
    ["setov_backups", pair(d.backupsPlain, d.backupsEnc), false]
  ];
  var list = el("setov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.needsSetup) warnings.push(t("setov_warn_setup"));
  if (d.bind === "public") warnings.push(t("setov_warn_public"));
  if (d.adminsActive != null && d.adminsActive <= 1) {
    warnings.push(t("setov_warn_one_admin"));
  }
  if (d.publicWrite > 0) warnings.push(t("setov_warn_public_write")
    .replace("{n}", String(d.publicWrite)));
  if (d.backupSched === false) warnings.push(t("setov_warn_backup_off"));
  if (d.reportSched === false) warnings.push(t("setov_warn_report_off"));
  if (d.backupsPlain > 0 && d.backupsEnc === 0) {
    warnings.push(t("setov_warn_plain_only"));
  }
  if (d.whAllTables > 0) warnings.push(t("setov_warn_wh_all")
    .replace("{n}", String(d.whAllTables)));
  var unread = (d.tablesTotal == null || d.tablesChecked == null)
    ? 0 : d.tablesTotal - d.tablesChecked;
  if (unread > 0) warnings.push(t("setov_warn_partial")
    .replace("{n}", String(unread)));
  el("setov-verdict").textContent = warnings.length
    ? t("setov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("setov_ok_all");
}
function loadSetOv() {
  var gate = el("setov-gate");
  if (!state.user) {
    clearSetOv();
    gate.textContent = t("setov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSetOv();
    gate.textContent = t("setov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("setov-main").hidden = false;
  var seq = ++state.setOvSeq;
  var d = { bind: null, proxy: null, needsSetup: null,
    usersActive: null, usersTotal: null, adminsActive: null,
    adminsTotal: null, membersActive: null, membersTotal: null,
    tablesChecked: null, tablesTotal: null, publicRead: null,
    publicWrite: null, memberRead: null, ownerOnly: null,
    hiddenCols: null, whEnabled: null, whTotal: null,
    whAllTables: null, whWithFields: null, backupSched: null,
    reportSched: null, encryption: null, backupsPlain: null,
    backupsEnc: null };
  state.lastSetOv = d;
  renderSetOv();
  function done() {
    if (seq !== state.setOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSetOv();
  }
  /* Audit30 auth L1 twin (Task 627): Task 620 copied the
     no-primary-fetch swallow-everything shape, so a dead session
     was swallowed as "source failed -> unknown" here too. A
     current-sequence session-death 401 clears identity and
     redirects; any other failure still renders unknown,
     stale completions still drop. Audit31 auth L1 remainder
     (Task 639): the per-table describe catch below does the
     same on session death and stops the chain, instead of
     swallowing up to 50 doomed describes. */
  function fail(e) {
    if (seq === state.setOvSeq && isSessionDead(e)) {
      handleErr(e, true); return;
    }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version) {
      d.bind = health.bind || null;
      d.proxy = health.trusted_proxy == null
        ? null : !!health.trusted_proxy;
      d.needsSetup = health.needs_setup == null
        ? null : !!health.needs_setup;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/auth/users").then(function (data) {
    var users = Array.isArray(data) ? data : (data && data.users);
    if (Array.isArray(users)) {
      d.usersTotal = users.length; d.usersActive = 0;
      d.adminsTotal = 0; d.adminsActive = 0;
      d.membersTotal = 0; d.membersActive = 0;
      users.forEach(function (user) {
        if (user.is_active) d.usersActive += 1;
        if (user.role === "admin") {
          d.adminsTotal += 1;
          if (user.is_active) d.adminsActive += 1;
        } else {
          d.membersTotal += 1;
          if (user.is_active) d.membersActive += 1;
        }
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/webhooks").then(function (data) {
    var hooks = data && Array.isArray(data.webhooks)
      ? data.webhooks : null;
    if (hooks) {
      d.whTotal = hooks.length; d.whEnabled = 0;
      d.whAllTables = 0; d.whWithFields = 0;
      hooks.forEach(function (hook) {
        if (!hook.enabled) return;
        d.whEnabled += 1;
        if (!Array.isArray(hook.tables) || !hook.tables.length) {
          d.whAllTables += 1;
        }
        if (Array.isArray(hook.fields) && hook.fields.length) {
          d.whWithFields += 1;
        }
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    if (backup) {
      if (backup.schedule) d.backupSched = !!backup.schedule.enabled;
      if (backup.encryption_available != null) {
        d.encryption = !!backup.encryption_available;
      }
      if (Array.isArray(backup.backups)) {
        d.backupsPlain = backup.backups.length;
      }
      if (Array.isArray(backup.encrypted_backups)) {
        d.backupsEnc = backup.encrypted_backups.length;
      }
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    if (rep && rep.schedule) d.reportSched = !!rep.schedule.enabled;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.setOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.tablesTotal = names.length; d.tablesChecked = 0;
    d.publicRead = 0; d.publicWrite = 0; d.memberRead = 0;
    d.ownerOnly = 0; d.hiddenCols = 0;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.setOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (desc0) {
            if (seq !== state.setOvSeq) return;
            var desc = desc0 && desc0.table ? desc0.table : desc0;
            if (desc && desc.columns) {
              d.tablesChecked += 1;
              if (desc.read_rule === "public") d.publicRead += 1;
              if (desc.write_rule === "public") d.publicWrite += 1;
              if (desc.read_rule === "member") d.memberRead += 1;
              if (desc.owner_only) d.ownerOnly += 1;
              desc.columns.forEach(function (c) {
                if (c.hidden) d.hiddenCols += 1;
              });
            }
            done();
          }).catch(function (e) {
            if (seq !== state.setOvSeq) return; /* stale: drop */
            if (isSessionDead(e)) {
              chainDead = true; handleErr(e, true); return;
            }
            /* unchecked count says so */
          });
      });
    });
    return chain;
  }).catch(fail);
}
el("setov-refresh-btn").addEventListener("click", function () {
  busy(el("setov-refresh-btn"), loadSetOv());
});

function clearUsOv() {
  state.lastUsOv = null;
  state.usOvSeq += 1;
  var list = el("usov-list"); if (list) clear(list);
  var verdict = el("usov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("usov-main"); if (main) main.hidden = true;
}
function renderUsOv() {
  var d = state.lastUsOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("usov_unknown") : String(v);
  }
  function pair(a, b) {
    return (a == null || b == null) ? t("usov_unknown") : a + " / " + b;
  }
  var rows = [
    ["usov_total", show(d.total), false],
    ["usov_admins", pair(d.activeAdmins, d.admins),
     d.activeAdmins != null && d.activeAdmins <= 1],
    ["usov_members", pair(d.activeMembers, d.members), false],
    ["usov_inactive_admins", show(d.inactiveAdmins),
     (d.inactiveAdmins || 0) > 0],
    ["usov_inactive_members", show(d.inactiveMembers), false],
    ["usov_new30", show(d.new30), false],
    ["usov_mid", show(d.mid), false],
    ["usov_old", show(d.old), false],
    ["usov_oldest", d.oldest ? fmtEpoch(d.oldest) : t("usov_unknown"), false],
    ["usov_newest", d.newest ? fmtEpoch(d.newest) : t("usov_unknown"), false],
    ["usov_keys_total", show(d.keysTotal), false],
    ["usov_keys_live", show(d.keysLive), false],
    ["usov_keys_revoked", show(d.keysRevoked), false],
    ["usov_keys_never_expire", show(d.keysNeverExpire),
     (d.keysNeverExpire || 0) > 0],
    ["usov_keys_admin_scope", show(d.keysAdminScope),
     (d.keysAdminScope || 0) > 0],
    ["usov_keys_never_used", show(d.keysNeverUsed), false],
    ["usov_act_checked", show(d.actShown), false],
    ["usov_act_auth", show(d.actAuth), false],
    ["usov_act_user", show(d.actUser), false],
    ["usov_act_fail", show(d.actFail), (d.actFail || 0) > 0],
    ["usov_act_people", show(d.actPeople), false],
    ["usov_report_users", pair(d.repActive, d.repTotal), false],
    ["usov_report_admins", show(d.repAdmins), false],
    ["usov_report_new", show(d.repNew), false],
    ["usov_report_when",
     d.repWhen ? fmtIso(d.repWhen) : t("usov_unknown"), false]
  ];
  var list = el("usov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.activeAdmins === 0) warnings.push(t("usov_warn_no_admin"));
  else if (d.activeAdmins === 1) warnings.push(t("usov_warn_one_admin"));
  var inactive = (d.inactiveAdmins || 0) + (d.inactiveMembers || 0);
  if (d.total != null && inactive > 0) {
    warnings.push(t("usov_warn_inactive").replace("{n}", String(inactive)));
  }
  if (d.members === 0) warnings.push(t("usov_warn_no_member"));
  if (d.keysNeverExpire) {
    warnings.push(t("usov_warn_never_expire")
      .replace("{n}", String(d.keysNeverExpire)));
  }
  if (d.keysAdminScope) {
    warnings.push(t("usov_warn_admin_scope")
      .replace("{n}", String(d.keysAdminScope)));
  }
  if (d.actFail) {
    warnings.push(t("usov_warn_fail").replace("{n}", String(d.actFail)));
  }
  if (d.actTotal != null && d.actShown != null && d.actTotal > d.actShown) {
    warnings.push(t("usov_warn_partial")
      .replace("{n}", String(d.actShown)));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("usov_warn_no_report"));
  el("usov-verdict").textContent = warnings.length
    ? t("usov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("usov_ok_all");
}
function loadUsOv() {
  var gate = el("usov-gate");
  if (!state.user) {
    clearUsOv();
    gate.textContent = t("usov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearUsOv();
    gate.textContent = t("usov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("usov-main").hidden = false;
  var seq = ++state.usOvSeq;
  var d = { total: null, admins: null, activeAdmins: null,
            members: null, activeMembers: null,
            inactiveAdmins: null, inactiveMembers: null,
            new30: null, mid: null, old: null,
            oldest: null, newest: null,
            keysTotal: null, keysLive: null, keysRevoked: null,
            keysNeverExpire: null, keysAdminScope: null,
            keysNeverUsed: null,
            actTotal: null, actShown: null, actAuth: null,
            actUser: null, actFail: null, actPeople: null,
            repKnown: false, repTotal: null, repActive: null,
            repAdmins: null, repNew: null, repWhen: null };
  state.lastUsOv = d;
  renderUsOv();
  function done() {
    if (seq !== state.usOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderUsOv();
  }
  function fail(e) {
    if (seq !== state.usOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/api/v1/api-keys").then(function (data) {
    var keys = Array.isArray(data) ? data : (data && data.api_keys) || [];
    var now = Date.now() / 1000;
    d.keysTotal = keys.length;
    d.keysLive = 0; d.keysRevoked = 0; d.keysNeverExpire = 0;
    d.keysAdminScope = 0; d.keysNeverUsed = 0;
    keys.forEach(function (key) {
      if (key.revoked_at) { d.keysRevoked += 1; return; }
      var exp = Number(key.expires_at);
      if (key.expires_at && isFinite(exp) && exp <= now) return;
      d.keysLive += 1;
      if (!key.expires_at) d.keysNeverExpire += 1;
      if ((key.scopes || []).some(function (sc) {
        return String(sc).indexOf("admin:") === 0;
      })) d.keysAdminScope += 1;
      if (!key.last_used_at) d.keysNeverUsed += 1;
    });
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (data) {
    var events = (data && data.events) || [];
    var people = {};
    d.actTotal = data && data.total != null ? data.total : null;
    d.actShown = events.length;
    d.actAuth = 0; d.actUser = 0; d.actFail = 0;
    events.forEach(function (e) {
      var head = String(e.action || "").split(".")[0];
      if (head === "auth") d.actAuth += 1;
      else if (head === "user" || head === "permission") d.actUser += 1;
      if (!activityOk(e)) d.actFail += 1;
      if (e.actor) people[String(e.actor)] = true;
    });
    d.actPeople = Object.keys(people).length;
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var users = latest.users || {};
      d.repTotal = users.total != null ? users.total : null;
      d.repActive = users.active != null ? users.active : null;
      d.repAdmins = users.admins != null ? users.admins : null;
      d.repNew = users.new_in_period != null ? users.new_in_period : null;
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/auth/users").then(function (data) {
    if (seq !== state.usOvSeq) return;
    var users = Array.isArray(data) ? data : (data && data.users) || [];
    var now = Date.now() / 1000;
    d.total = users.length;
    d.admins = 0; d.activeAdmins = 0;
    d.members = 0; d.activeMembers = 0;
    d.new30 = 0; d.mid = 0; d.old = 0;
    users.forEach(function (user) {
      if (user.role === "admin") {
        d.admins += 1; if (user.is_active) d.activeAdmins += 1;
      } else {
        d.members += 1; if (user.is_active) d.activeMembers += 1;
      }
      var created = Number(user.created_at);
      if (isFinite(created) && created > 0) {
        if (!d.oldest || created < d.oldest) d.oldest = created;
        if (!d.newest || created > d.newest) d.newest = created;
        var ageDays = (now - created) / 86400;
        if (ageDays <= 30) d.new30 += 1;
        else if (ageDays <= 90) d.mid += 1;
        else d.old += 1;
      }
    });
    d.inactiveAdmins = d.admins - d.activeAdmins;
    d.inactiveMembers = d.members - d.activeMembers;
    done();
  }).catch(function (e) {
    if (seq === state.usOvSeq) handleErr(e, true);
  });
}
el("usov-refresh-btn").addEventListener("click", function () {
  busy(el("usov-refresh-btn"), loadUsOv());
});

/* Task 632: schema overview (admin, counts-only) over the existing
   table list + per-table describe (first 50) + latest report table
   total. Distinct from Task 564 (#/tables-overview rules/totals):
   column kinds, required/unique/indexed/searchable posture and
   reference-link shape. Describe payloads are reduced to counts at
   load; table/column names and row data are never stored or
   rendered. A sequence guard drops responses that land after
   logout / a newer load (shared browser), and a 401 session death
   is handed to handleErr, never swallowed as unknown. */
function clearSchOv() {
  state.lastSchOv = null;
  state.schOvSeq += 1;
  var list = el("schov-list"); if (list) clear(list);
  var verdict = el("schov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("schov-main"); if (main) main.hidden = true;
}
function renderSchOv() {
  var d = state.lastSchOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("schov_unknown") : String(v);
  }
  var avg = (d.described && d.columns != null)
    ? (Math.round((d.columns / d.described) * 10) / 10).toFixed(1)
    : t("schov_unknown");
  var rows = [
    ["schov_total", show(d.total), false],
    ["schov_described", show(d.described), false],
    ["schov_columns", show(d.columns), false],
    ["schov_avg_cols", avg, false],
    ["schov_widest", show(d.widest), false],
    ["schov_narrowest", show(d.narrowest), false],
    ["schov_text", show(d.textCols), false],
    ["schov_number", show(d.numberCols), false],
    ["schov_bool", show(d.boolCols), false],
    ["schov_datetime", show(d.datetimeCols), false],
    ["schov_json", show(d.jsonCols),
     d.columns > 0 && d.jsonCols * 2 > d.columns],
    ["schov_reference", show(d.refCols), false],
    ["schov_required", show(d.requiredCols),
     d.described > 0 && d.requiredCols === 0],
    ["schov_unique", show(d.uniqueCols), false],
    ["schov_indexed", show(d.indexedCols), false],
    ["schov_searchable", show(d.searchableCols), false],
    ["schov_hidden", show(d.hiddenCols), false],
    ["schov_managed", show(d.managedCols), false],
    ["schov_defaults", show(d.defaultCols), false],
    ["schov_ref_tables", show(d.refTables), false],
    ["schov_self_ref", show(d.selfRefTables), false],
    ["schov_set_null", show(d.setNullCols), (d.setNullCols || 0) > 0],
    ["schov_restrict", show(d.restrictCols), false],
    ["schov_no_required_tables", show(d.noRequiredTables), false],
    ["schov_warnings", show(d.schemaWarnings),
     (d.schemaWarnings || 0) > 0],
    ["schov_report_tables", show(d.repTables), false],
    ["schov_report_when",
     d.repWhen ? fmtIso(d.repWhen) : t("schov_unknown"), false]
  ];
  var list = el("schov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("schov_warn_none"));
  var unread = d.total == null ? 0 : d.total - (d.described || 0);
  if (unread > 0) warnings.push(t("schov_warn_partial")
    .replace("{n}", String(unread)));
  if (d.described > 0 && d.requiredCols === 0) {
    warnings.push(t("schov_warn_no_required"));
  }
  if ((d.setNullCols || 0) > 0) warnings.push(t("schov_warn_set_null")
    .replace("{n}", String(d.setNullCols)));
  if (d.columns > 0 && d.jsonCols * 2 > d.columns) {
    warnings.push(t("schov_warn_json"));
  }
  if ((d.schemaWarnings || 0) > 0) {
    warnings.push(t("schov_warn_warnings")
      .replace("{n}", String(d.schemaWarnings)));
  }
  el("schov-verdict").textContent = warnings.length
    ? t("schov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("schov_ok_all");
}
function loadSchOv() {
  var gate = el("schov-gate");
  if (!state.user) {
    clearSchOv();
    gate.textContent = t("schov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSchOv();
    gate.textContent = t("schov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("schov-main").hidden = false;
  var seq = ++state.schOvSeq;
  var d = { total: null, described: null, columns: null,
            widest: null, narrowest: null, textCols: null,
            numberCols: null, boolCols: null, datetimeCols: null,
            jsonCols: null, refCols: null, requiredCols: null,
            uniqueCols: null, indexedCols: null,
            searchableCols: null, hiddenCols: null,
            managedCols: null, defaultCols: null, refTables: null,
            selfRefTables: null, setNullCols: null,
            restrictCols: null, noRequiredTables: null,
            schemaWarnings: null, repTables: null, repWhen: null };
  state.lastSchOv = d;
  renderSchOv();
  function done() {
    if (seq !== state.schOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSchOv();
  }
  function fail(e) {
    if (seq !== state.schOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    if (latest) {
      var totals = latest.totals || {};
      d.repTables = totals.tables != null ? totals.tables : null;
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.schOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.total = names.length;
    d.described = 0; d.columns = 0; d.textCols = 0; d.numberCols = 0;
    d.boolCols = 0; d.datetimeCols = 0; d.jsonCols = 0; d.refCols = 0;
    d.requiredCols = 0; d.uniqueCols = 0; d.indexedCols = 0;
    d.searchableCols = 0; d.hiddenCols = 0; d.managedCols = 0;
    d.defaultCols = 0; d.refTables = 0; d.selfRefTables = 0;
    d.setNullCols = 0; d.restrictCols = 0; d.noRequiredTables = 0;
    d.schemaWarnings = 0;
    done();
    var chain = Promise.resolve();
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (seq !== state.schOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (resp2) {
            if (seq !== state.schOvSeq) return;
            var desc = resp2 && resp2.table ? resp2.table : resp2;
            if (!desc || !Array.isArray(desc.columns)) return;
            var cols = desc.columns;
            d.described += 1;
            d.columns += cols.length;
            if (d.widest == null || cols.length > d.widest) {
              d.widest = cols.length;
            }
            if (d.narrowest == null || cols.length < d.narrowest) {
              d.narrowest = cols.length;
            }
            d.schemaWarnings += (desc.warnings || []).length;
            var tableRequired = 0, tableRefs = 0, tableSelf = false;
            cols.forEach(function (c) {
              if (c.type === "text") d.textCols += 1;
              else if (c.type === "int" || c.type === "real") {
                d.numberCols += 1;
              } else if (c.type === "bool") d.boolCols += 1;
              else if (c.type === "datetime") d.datetimeCols += 1;
              else if (c.type === "json") d.jsonCols += 1;
              else if (c.type === "reference") {
                d.refCols += 1; tableRefs += 1;
                if (c.references === name) tableSelf = true;
                if (c.on_delete === "set_null") d.setNullCols += 1;
                else d.restrictCols += 1;
              }
              if (c.required) { d.requiredCols += 1; tableRequired += 1; }
              if (c.unique) d.uniqueCols += 1;
              if (c.indexed) d.indexedCols += 1;
              if (c.searchable) d.searchableCols += 1;
              if (c.hidden) d.hiddenCols += 1;
              if (c.writable === false) d.managedCols += 1;
              if (c.has_default) d.defaultCols += 1;
            });
            if (tableRefs > 0) d.refTables += 1;
            if (tableSelf) d.selfRefTables += 1;
            if (tableRequired === 0) d.noRequiredTables += 1;
            done();
          }).catch(fail);
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.schOvSeq) handleErr(e, true);
  });
}
el("schov-refresh-btn").addEventListener("click", function () {
  busy(el("schov-refresh-btn"), loadSchOv());
});



/* Task 636: storage overview (admin, counts-only) over the
   existing aggregates: table-data quota (GET /api/v1/quota --
   own/all rows and accounted bytes, caps, per-table totals),
   the admin's own file list (first 100; size/age shape), the
   backup aggregate, admin health disk state and the latest
   report file totals. Distinct from Task 572 #/files-overview
   (own file kinds + report totals): this page is about where
   space goes and how close the limits are. Payloads are
   reduced to counts/sizes on load -- table, file and backup
   names are never stored in state or rendered. Non-admins get
   an honest note and no fetch; a sequence guard drops
   responses landing after logout, and any session-death 401
   clears + redirects instead of posing as unknown. */
function clearStOv() {
  state.lastStOv = null;
  state.stOvSeq += 1;
  var list = el("stov-list"); if (list) clear(list);
  var verdict = el("stov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("stov-main"); if (main) main.hidden = true;
}
function renderStOv() {
  var d = state.lastStOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("stov_unknown") : String(v);
  }
  function size(v) {
    return v == null ? t("stov_unknown") : humanSize(v);
  }
  function capped(v, cap, fmt) {
    if (v == null) return t("stov_unknown");
    return fmt(v) + " / " + (cap == null ? t("stov_no_cap") : fmt(cap));
  }
  function pct(v, cap) {
    return (v == null || !cap) ? null : Math.round(v * 100 / cap);
  }
  var rowsPct = pct(d.ownRows, d.capRows);
  var bytesPct = pct(d.ownBytes, d.capBytes);
  var sharePct = pct(d.largestTableBytes, d.allBytes);
  var rows = [
    ["stov_disk", d.diskLow == null ? t("stov_unknown")
       : t(d.diskLow ? "stov_disk_low" : "stov_disk_ok"), !!d.diskLow],
    ["stov_own_rows", capped(d.ownRows, d.capRows, String)
       + (rowsPct == null ? "" : " (" + rowsPct + "%)"),
     rowsPct != null && rowsPct >= 80],
    ["stov_own_bytes", capped(d.ownBytes, d.capBytes, humanSize)
       + (bytesPct == null ? "" : " (" + bytesPct + "%)"),
     bytesPct != null && bytesPct >= 80],
    ["stov_all_rows", show(d.allRows), false],
    ["stov_all_bytes", size(d.allBytes), false],
    ["stov_tables_used", show(d.tablesUsed), false],
    ["stov_largest_table_share",
     sharePct == null ? t("stov_unknown") : sharePct + "%",
     sharePct != null && sharePct > 80],
    ["stov_table_caps",
     (d.capTableRows == null && d.capTableBytes == null)
       ? t("stov_unknown")
       : (d.capTableRows == null ? t("stov_no_cap") : d.capTableRows)
         + " / " + (d.capTableBytes == null ? t("stov_no_cap")
                    : humanSize(d.capTableBytes)), false],
    ["stov_max_tables",
     d.maxTables == null ? t("stov_unknown") : String(d.maxTables),
     false],
    ["stov_files_checked", show(d.filesChecked), false],
    ["stov_files_size", size(d.filesBytes), false],
    ["stov_files_avg", size(d.filesAvg), false],
    ["stov_files_largest", size(d.filesLargest), false],
    ["stov_files_large", show(d.filesLarge), (d.filesLarge || 0) > 0],
    ["stov_files_zero", show(d.filesZero), false],
    ["stov_files_new30", show(d.filesNew30), false],
    ["stov_files_mid", show(d.filesMid), false],
    ["stov_files_old", show(d.filesOld), false],
    ["stov_files_oldest",
     d.filesOldest ? fmtIso(d.filesOldest) : t("stov_unknown"), false],
    ["stov_files_newest",
     d.filesNewest ? fmtIso(d.filesNewest) : t("stov_unknown"), false],
    ["stov_backup_total",
     d.backupTotal == null ? t("stov_unknown")
       : d.backupTotal + " (" + show(d.backupPlain) + " / "
         + show(d.backupEnc) + ")", d.backupTotal === 0],
    ["stov_backup_sched",
     d.backupSchedOn == null ? t("stov_unknown")
       : t(d.backupSchedOn ? "stov_on" : "stov_off"),
     d.backupSchedOn === false],
    ["stov_backup_scheduled",
     d.backupScheduled == null ? t("stov_unknown")
       : d.backupScheduled + " / " + size(d.backupScheduledBytes),
     false],
    ["stov_backup_failures", show(d.backupFailures),
     (d.backupFailures || 0) > 0],
    ["stov_report_files", show(d.repFiles), false],
    ["stov_report_bytes", size(d.repBytes), false],
    ["stov_report_new", show(d.repNew), false],
    ["stov_report_when",
     d.repWhen ? fmtIso(d.repWhen) : t("stov_unknown"), false]
  ];
  var list = el("stov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.diskLow) warnings.push(t("stov_warn_disk"));
  if (rowsPct != null && rowsPct >= 80) {
    warnings.push(t("stov_warn_quota_rows"));
  }
  if (bytesPct != null && bytesPct >= 80) {
    warnings.push(t("stov_warn_quota_bytes"));
  }
  if (sharePct != null && sharePct > 80) {
    warnings.push(t("stov_warn_concentrated"));
  }
  if (d.filesChecked != null && d.filesChecked >= 100) {
    warnings.push(t("stov_warn_partial"));
  }
  if (d.filesLarge) {
    warnings.push(t("stov_warn_large")
      .replace("{n}", String(d.filesLarge)));
  }
  if (d.backupTotal === 0) warnings.push(t("stov_warn_no_backup"));
  if (d.backupSchedOn === false) warnings.push(t("stov_warn_sched_off"));
  if (d.backupFailures) {
    warnings.push(t("stov_warn_failures")
      .replace("{n}", String(d.backupFailures)));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("stov_warn_no_report"));
  el("stov-verdict").textContent = warnings.length
    ? t("stov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("stov_ok_all");
}
function loadStOv() {
  var gate = el("stov-gate");
  if (!state.user) {
    clearStOv();
    gate.textContent = t("stov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearStOv();
    gate.textContent = t("stov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("stov-main").hidden = false;
  var seq = ++state.stOvSeq;
  var d = { diskLow: null,
            ownRows: null, ownBytes: null, capRows: null,
            capBytes: null, capTableRows: null, capTableBytes: null,
            maxTables: null, allRows: null, allBytes: null,
            tablesUsed: null, largestTableBytes: null,
            filesChecked: null, filesBytes: null, filesAvg: null,
            filesLargest: null, filesLarge: null, filesZero: null,
            filesNew30: null, filesMid: null, filesOld: null,
            filesOldest: null, filesNewest: null,
            backupTotal: null, backupPlain: null, backupEnc: null,
            backupSchedOn: null, backupScheduled: null,
            backupScheduledBytes: null, backupFailures: null,
            repKnown: false, repFiles: null, repBytes: null,
            repNew: null, repWhen: null };
  state.lastStOv = d;
  renderStOv();
  function done() {
    if (seq !== state.stOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderStOv();
  }
  function fail(e) {
    if (seq !== state.stOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/files?limit=100").then(function (resp) {
    var files = Array.isArray(resp) ? resp : (resp && resp.files) || [];
    var now = Date.now();
    d.filesChecked = files.length;
    d.filesBytes = 0; d.filesLargest = 0; d.filesLarge = 0;
    d.filesZero = 0; d.filesNew30 = 0; d.filesMid = 0; d.filesOld = 0;
    files.forEach(function (f) {
      var n = num(f.size);
      n = (n == null || n < 0) ? 0 : n;
      d.filesBytes += n;
      if (n > d.filesLargest) d.filesLargest = n;
      if (n >= 1024 * 1024) d.filesLarge += 1;
      if (n === 0) d.filesZero += 1;
      var created = String(f.created_at || "");
      if (created) {
        if (!d.filesOldest || created < d.filesOldest) {
          d.filesOldest = created;
        }
        if (!d.filesNewest || created > d.filesNewest) {
          d.filesNewest = created;
        }
        var when = Date.parse(created);
        if (isFinite(when)) {
          var ageDays = (now - when) / 86400000;
          if (ageDays <= 30) d.filesNew30 += 1;
          else if (ageDays <= 90) d.filesMid += 1;
          else d.filesOld += 1;
        }
      }
    });
    d.filesAvg = files.length
      ? Math.round(d.filesBytes / files.length) : null;
    if (!files.length) d.filesLargest = null;
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    var plain = backup && Array.isArray(backup.backups)
      ? backup.backups.length : null;
    var enc = backup && Array.isArray(backup.encrypted_backups)
      ? backup.encrypted_backups.length : null;
    d.backupPlain = plain; d.backupEnc = enc;
    d.backupTotal = (plain == null || enc == null) ? null : plain + enc;
    var sched = backup && backup.schedule ? backup.schedule : null;
    if (sched) {
      d.backupSchedOn = !!sched.enabled;
      d.backupScheduled = num(sched.scheduled_count);
      d.backupScheduledBytes = num(sched.scheduled_total_bytes);
      d.backupFailures = Array.isArray(sched.recent_failures)
        ? sched.recent_failures.length : null;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var files = latest.files || {};
      d.repFiles = num(files.total);
      d.repBytes = num(files.total_bytes);
      d.repNew = num(files.new_in_period);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/quota").then(function (data) {
    if (seq !== state.stOvSeq) return;
    var q = data && data.quota ? data.quota : data;
    if (q) {
      var own = q.own || {}, caps = q.caps || {}, all = q.all || {};
      d.ownRows = num(own.rows); d.ownBytes = num(own.bytes);
      d.capRows = num(caps.max_owner_rows);
      d.capBytes = num(caps.max_owner_bytes);
      d.capTableRows = num(caps.max_table_rows);
      d.capTableBytes = num(caps.max_table_bytes);
      d.maxTables = num(caps.max_tables);
      d.allRows = num(all.rows); d.allBytes = num(all.bytes);
      if (Array.isArray(q.table_totals)) {
        d.tablesUsed = 0; d.largestTableBytes = 0;
        q.table_totals.forEach(function (row) {
          var bytes = num(row.bytes) || 0;
          if (bytes > 0 || (num(row.rows) || 0) > 0) {
            d.tablesUsed += 1;
          }
          if (bytes > d.largestTableBytes) {
            d.largestTableBytes = bytes;
          }
        });
        if (!q.table_totals.length) d.largestTableBytes = null;
      }
    }
    done();
  }).catch(function (e) {
    if (seq === state.stOvSeq) handleErr(e, true);
  });
}
el("stov-refresh-btn").addEventListener("click", function () {
  busy(el("stov-refresh-btn"), loadStOv());
});


/* Task 644: jobs-health overview (admin, counts-only) over the
   existing jobs aggregate (GET /api/v1/jobs, latest 50), admin
   health detail (GET /health) and latest report job totals
   (GET /api/v1/reports): success/failure rate, retry depth,
   queue wait age, distinct/unregistered kinds, schedule
   overdue/invalid posture. Payloads are reduced to counts at
   load; job/schedule names and error text are never stored in
   state or rendered. Distinct from Task 576 #/jobs-overview
   (state counts + schedules). Non-admins: note, no fetch. */
function clearJhOv() {
  state.lastJhOv = null;
  state.jhOvSeq += 1;
  var list = el("jhov-list"); if (list) clear(list);
  var verdict = el("jhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("jhov-main"); if (main) main.hidden = true;
}
function renderJhOv() {
  var d = state.lastJhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("jhov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole) ? null
      : Math.round(part * 100 / whole);
  }
  var successPct = pct(d.done, d.finished);
  var failurePct = pct(d.dead, d.finished);
  var rows = [
    ["jhov_checked", show(d.checked), false],
    ["jhov_total", show(d.total), false],
    ["jhov_success",
     successPct == null ? t("jhov_unknown") : successPct + "%",
     failurePct != null && failurePct >= 25],
    ["jhov_failure",
     failurePct == null ? t("jhov_unknown") : failurePct + "%",
     failurePct != null && failurePct >= 25],
    ["jhov_finished", show(d.finished), false],
    ["jhov_open", show(d.open), false],
    ["jhov_queued_oldest",
     d.queuedOldest ? fmtEpoch(d.queuedOldest) : t("jhov_unknown"),
     (d.queuedHour || 0) > 0],
    ["jhov_queued_hour", show(d.queuedHour), (d.queuedHour || 0) > 0],
    ["jhov_running_long", show(d.runningLong),
     (d.runningLong || 0) > 0],
    ["jhov_att0", show(d.att0), false],
    ["jhov_att1", show(d.att1), false],
    ["jhov_att2", show(d.att2), false],
    ["jhov_att3", show(d.att3), (d.att3 || 0) > 0],
    ["jhov_att_max", show(d.attMax), false],
    ["jhov_kinds", show(d.kinds), false],
    ["jhov_registered", show(d.registered), false],
    ["jhov_unregistered", show(d.unregistered),
     (d.unregistered || 0) > 0],
    ["jhov_sched",
     d.schedTotal == null ? t("jhov_unknown")
       : show(d.schedOn) + " / " + d.schedTotal,
     d.schedTotal > 0 && d.schedOn === 0],
    ["jhov_sched_overdue", show(d.schedOverdue),
     (d.schedOverdue || 0) > 0],
    ["jhov_sched_invalid", show(d.schedInvalid),
     (d.schedInvalid || 0) > 0],
    ["jhov_sched_daily", show(d.schedDaily), false],
    ["jhov_sched_interval", show(d.schedInterval), false],
    ["jhov_next", d.nextRun ? fmtEpoch(d.nextRun) : t("jhov_unknown"),
     false],
    ["jhov_zombie", show(d.zombie), (d.zombie || 0) > 0],
    ["jhov_recovered", show(d.recovered), (d.recovered || 0) > 0],
    ["jhov_hooks", show(d.hooks), false],
    ["jhov_uptime", show(d.uptime), false],
    ["jhov_rep_jobs",
     (d.repDone == null && d.repDead == null) ? t("jhov_unknown")
       : show(d.repDone) + " / " + show(d.repDead), false],
    ["jhov_rep_when",
     d.repWhen ? fmtIso(d.repWhen) : t("jhov_unknown"), false]
  ];
  var list = el("jhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("jhov_warn_none"));
  if (failurePct != null && failurePct >= 25) {
    warnings.push(t("jhov_warn_failure")
      .replace("{n}", String(failurePct)));
  }
  if (d.queuedHour) {
    warnings.push(t("jhov_warn_queued")
      .replace("{n}", String(d.queuedHour)));
  }
  if (d.runningLong) {
    warnings.push(t("jhov_warn_running")
      .replace("{n}", String(d.runningLong)));
  }
  if (d.att3) {
    warnings.push(t("jhov_warn_retry")
      .replace("{n}", String(d.att3)));
  }
  if (d.unregistered) {
    warnings.push(t("jhov_warn_unreg")
      .replace("{n}", String(d.unregistered)));
  }
  if (d.schedOverdue) {
    warnings.push(t("jhov_warn_overdue")
      .replace("{n}", String(d.schedOverdue)));
  }
  if (d.schedInvalid) {
    warnings.push(t("jhov_warn_invalid")
      .replace("{n}", String(d.schedInvalid)));
  }
  if (d.checked != null && d.checked >= 50) {
    warnings.push(t("jhov_warn_partial"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("jhov_warn_no_report"));
  el("jhov-verdict").textContent = warnings.length
    ? t("jhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("jhov_ok_all");
}
function loadJhOv() {
  var gate = el("jhov-gate");
  if (!state.user) {
    clearJhOv();
    gate.textContent = t("jhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearJhOv();
    gate.textContent = t("jhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("jhov-main").hidden = false;
  var seq = ++state.jhOvSeq;
  var d = { checked: null, total: null, done: null, dead: null,
            finished: null, open: null, queuedOldest: null,
            queuedHour: null, runningLong: null,
            att0: null, att1: null, att2: null, att3: null,
            attMax: null, kinds: null, registered: null,
            unregistered: null, schedTotal: null, schedOn: null,
            schedOverdue: null, schedInvalid: null,
            schedDaily: null, schedInterval: null, nextRun: null,
            zombie: null, recovered: null, hooks: null,
            uptime: null, repKnown: false, repDone: null,
            repDead: null, repWhen: null };
  state.lastJhOv = d;
  renderJhOv();
  function done() {
    if (seq !== state.jhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderJhOv();
  }
  function fail(e) {
    if (seq !== state.jhOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version) {
      d.hooks = Array.isArray(health.hooks_registered)
        ? health.hooks_registered.length : null;
      d.uptime = num(health.uptime_seconds);
      if (d.uptime != null) d.uptime = Math.floor(d.uptime);
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var jobs = latest.jobs || {};
      d.repDone = num(jobs.done);
      d.repDead = num(jobs.dead);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/jobs").then(function (data) {
    if (seq !== state.jhOvSeq) return;
    var counts = (data && data.counts) || {};
    var queued = num(counts.queued), running = num(counts.running);
    d.done = num(counts.done); d.dead = num(counts.dead);
    d.total = (queued == null || running == null
               || d.done == null || d.dead == null)
      ? null : queued + running + d.done + d.dead;
    d.finished = (d.done == null || d.dead == null)
      ? null : d.done + d.dead;
    d.open = (queued == null || running == null)
      ? null : queued + running;
    d.zombie = num(data && data.zombie_count);
    var rec = (data && data.recovered) || {};
    d.recovered = (num(rec.requeued) || 0)
      + (num(rec.dead_lettered) || 0);
    var registered = (data && Array.isArray(data.registered))
      ? data.registered : null;
    d.registered = registered ? registered.length : null;
    /* Kind names are counted transiently, never kept in state. */
    var seen = {}, unreg = {};
    var jobs = (data && Array.isArray(data.jobs)) ? data.jobs : [];
    var nowSec = Date.now() / 1000;
    d.checked = jobs.length;
    d.queuedHour = 0; d.runningLong = 0;
    d.att0 = 0; d.att1 = 0; d.att2 = 0; d.att3 = 0; d.attMax = 0;
    jobs.forEach(function (job) {
      var kind = String(job.name || "");
      if (kind) {
        seen[kind] = true;
        if (registered && registered.indexOf(kind) < 0) {
          unreg[kind] = true;
        }
      }
      var att = num(job.attempts) || 0;
      if (att <= 0) d.att0 += 1;
      else if (att === 1) d.att1 += 1;
      else if (att === 2) d.att2 += 1;
      else d.att3 += 1;
      if (att > d.attMax) d.attMax = att;
      var created = num(job.created_at);
      if (created != null && created > 0) {
        if (job.status === "queued") {
          if (!d.queuedOldest || created < d.queuedOldest) {
            d.queuedOldest = created;
          }
          if (nowSec - created > 3600) d.queuedHour += 1;
        }
        if (job.status === "running" && nowSec - created > 3600) {
          d.runningLong += 1;
        }
      }
    });
    d.kinds = Object.keys(seen).length;
    d.unregistered = registered ? Object.keys(unreg).length : null;
    var schedules = (data && Array.isArray(data.schedules))
      ? data.schedules : [];
    d.schedTotal = schedules.length;
    d.schedOn = 0; d.schedOverdue = 0; d.schedInvalid = 0;
    d.schedDaily = 0; d.schedInterval = 0;
    schedules.forEach(function (sched) {
      if (sched.invalid) d.schedInvalid += 1;
      if (sched.daily_at) d.schedDaily += 1;
      else if (num(sched.interval_seconds)) d.schedInterval += 1;
      if (sched.enabled) {
        d.schedOn += 1;
        var next = num(sched.next_run);
        if (next != null && next > 0) {
          if (next < nowSec) d.schedOverdue += 1;
          if (!d.nextRun || next < d.nextRun) d.nextRun = next;
        }
      }
    });
    done();
  }).catch(function (e) {
    if (seq === state.jhOvSeq) handleErr(e, true);
  });
}
el("jhov-refresh-btn").addEventListener("click", function () {
  busy(el("jhov-refresh-btn"), loadJhOv());
});

/* Task 648: backup-health overview (admin, counts-only) over the
   existing backup aggregate + admin health disk state + latest
   report backup figures + latest-50 audit backup events:
   freshness age vs cadence, schedule timeliness/overdue,
   retention fill, encrypted share, failure counts. Backup
   names and error text are never stored or rendered; audit
   actors are counted transiently and discarded. Distinct from
   Task 584 #/backups-overview. Non-admins: honest note, no
   fetch. A sequence guard drops responses landing after
   logout; session death goes to handleErr, never "unknown". */
function clearBhOv() {
  state.lastBhOv = null;
  state.bhOvSeq += 1;
  var list = el("bhov-list"); if (list) clear(list);
  var verdict = el("bhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("bhov-main"); if (main) main.hidden = true;
}
function renderBhOv() {
  var d = state.lastBhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("bhov_unknown") : String(v);
  }
  function size(v) {
    return v == null ? t("bhov_unknown") : humanSize(v);
  }
  function when(v) {
    return v ? fmtIso(v) : t("bhov_unknown");
  }
  var encPct = (d.total && d.enc != null)
    ? Math.round(d.enc * 100 / d.total) : null;
  var fillPct = (d.scheduled != null && d.retention)
    ? Math.round(d.scheduled * 100 / d.retention) : null;
  var staleAfter = d.cadence === "weekly" ? 336 : 48;
  var stale = d.lastAgeHours != null && d.lastAgeHours > staleAfter;
  var rows = [
    ["bhov_total",
     d.total == null ? t("bhov_unknown")
       : d.total + " (" + show(d.plain) + " / " + show(d.enc) + ")",
     d.total === 0],
    ["bhov_enc_share",
     encPct == null ? t("bhov_unknown") : encPct + "%",
     d.total > 0 && d.enc === 0],
    ["bhov_manual", show(d.manual), false],
    ["bhov_scheduled", show(d.scheduled), false],
    ["bhov_scheduled_size", size(d.scheduledBytes), false],
    ["bhov_avg_size", size(d.avgBytes), false],
    ["bhov_retention_fill",
     (d.scheduled == null || d.retention == null)
       ? t("bhov_unknown")
       : d.scheduled + " / " + d.retention
         + (fillPct == null ? "" : " (" + fillPct + "%)"),
     fillPct != null && fillPct >= 100],
    ["bhov_last_age", show(d.lastAgeHours), stale],
    ["bhov_last_when", when(d.lastWhen), stale],
    ["bhov_last_size", size(d.lastSize), false],
    ["bhov_freshness",
     d.lastAgeHours == null ? t("bhov_unknown")
       : t(stale ? "bhov_stale" : "bhov_fresh"), stale],
    ["bhov_sched",
     d.schedOn == null ? t("bhov_unknown")
       : t(d.schedOn ? "bhov_on" : "bhov_off"), d.schedOn === false],
    ["bhov_cadence",
     d.cadence === "weekly" ? t("bhov_weekly")
       : d.cadence === "daily" ? t("bhov_daily")
       : t("bhov_unknown"), false],
    ["bhov_daily_at", show(d.dailyAt), false],
    ["bhov_next",
     d.nextRun ? when(d.nextRun)
       + (d.overdue ? " (" + t("bhov_overdue") + ")" : "")
       : t("bhov_unknown"), !!d.overdue],
    ["bhov_last_fired", when(d.lastFired), false],
    ["bhov_last_run",
     d.lastRunStatus ? t("status_" + d.lastRunStatus)
       : t("bhov_unknown"), d.lastRunStatus === "dead"],
    ["bhov_last_run_attempts", show(d.lastRunAttempts), false],
    ["bhov_last_run_when",
     d.lastRunWhen ? fmtEpoch(d.lastRunWhen) : t("bhov_unknown"),
     false],
    ["bhov_failures", show(d.failures), (d.failures || 0) > 0],
    ["bhov_encryption",
     d.encryptionAvailable === true ? t("bhov_enc_yes")
       : d.encryptionAvailable === false ? t("bhov_enc_no")
       : t("bhov_unknown"), false],
    ["bhov_disk",
     d.diskLow == null ? t("bhov_unknown")
       : t(d.diskLow ? "bhov_disk_low" : "bhov_disk_ok"), !!d.diskLow],
    ["bhov_audit_checked", show(d.auditChecked), false],
    ["bhov_audit_backup",
     (d.auditOk == null || d.auditFail == null)
       ? t("bhov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["bhov_audit_actors", show(d.auditActors), false],
    ["bhov_rep_sched", show(d.repScheduled), false],
    ["bhov_rep_age", show(d.repAgeHours), false],
    ["bhov_rep_failures", show(d.repFailures),
     (d.repFailures || 0) > 0],
    ["bhov_rep_when", when(d.repWhen), false]
  ];
  var list = el("bhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("bhov_warn_none"));
  if (stale) warnings.push(t("bhov_warn_stale"));
  if (d.schedOn === false) warnings.push(t("bhov_warn_sched_off"));
  if (d.overdue) warnings.push(t("bhov_warn_overdue"));
  if (d.failures) {
    warnings.push(t("bhov_warn_failures")
      .replace("{n}", String(d.failures)));
  }
  if (d.total > 0 && d.enc === 0) {
    warnings.push(t("bhov_warn_plain_only"));
  }
  if (fillPct != null && fillPct >= 100) {
    warnings.push(t("bhov_warn_retention_full"));
  }
  if (d.diskLow) warnings.push(t("bhov_warn_disk"));
  if (d.auditFail) {
    warnings.push(t("bhov_warn_audit_fail")
      .replace("{n}", String(d.auditFail)));
  }
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("bhov_warn_partial"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("bhov_warn_no_report"));
  el("bhov-verdict").textContent = warnings.length
    ? t("bhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("bhov_ok_all");
}
function loadBhOv() {
  var gate = el("bhov-gate");
  if (!state.user) {
    clearBhOv();
    gate.textContent = t("bhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearBhOv();
    gate.textContent = t("bhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("bhov-main").hidden = false;
  var seq = ++state.bhOvSeq;
  var d = { total: null, plain: null, enc: null, manual: null,
            scheduled: null, scheduledBytes: null, avgBytes: null,
            retention: null, lastAgeHours: null, lastWhen: null,
            lastSize: null, schedOn: null, cadence: null,
            dailyAt: null, nextRun: null, overdue: null,
            lastFired: null, lastRunStatus: null,
            lastRunAttempts: null, lastRunWhen: null,
            failures: null, encryptionAvailable: null,
            diskLow: null, auditChecked: null, auditOk: null,
            auditFail: null, auditActors: null,
            repKnown: false, repScheduled: null, repAgeHours: null,
            repFailures: null, repWhen: null };
  state.lastBhOv = d;
  renderBhOv();
  function done() {
    if (seq !== state.bhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderBhOv();
  }
  function fail(e) {
    if (seq !== state.bhOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("backup") < 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var b = latest.backup || {};
      d.repScheduled = num(b.scheduled_count);
      d.repAgeHours = num(b.last_backup_age_hours);
      d.repFailures = num(b.recent_failures);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/backup").then(function (backup) {
    if (seq !== state.bhOvSeq) return;
    /* Counts only: backup names are never stored or rendered. */
    d.plain = backup && Array.isArray(backup.backups)
      ? backup.backups.length : null;
    d.enc = backup && Array.isArray(backup.encrypted_backups)
      ? backup.encrypted_backups.length : null;
    d.total = (d.plain == null || d.enc == null)
      ? null : d.plain + d.enc;
    d.encryptionAvailable = backup
      ? backup.encryption_available : null;
    var sched = backup && backup.schedule ? backup.schedule : null;
    if (sched) {
      d.schedOn = !!sched.enabled;
      d.cadence = sched.cadence || null;
      d.dailyAt = sched.daily_at || null;
      d.retention = num(sched.retention);
      d.scheduled = num(sched.scheduled_count);
      d.scheduledBytes = num(sched.scheduled_total_bytes);
      d.avgBytes = (d.scheduled && d.scheduledBytes != null)
        ? Math.round(d.scheduledBytes / d.scheduled) : null;
      d.manual = (d.plain != null && d.scheduled != null)
        ? Math.max(0, d.plain - d.scheduled) : null;
      var last = sched.last_backup || null;
      if (last) {
        d.lastWhen = last.created_at || null;
        d.lastSize = num(last.size_bytes);
        var made = Date.parse(d.lastWhen || "");
        if (isFinite(made)) {
          var age = (Date.now() - made) / 3600000;
          d.lastAgeHours = age >= 0 ? Math.round(age * 10) / 10
            : null;
        }
      }
      d.nextRun = sched.enabled ? (sched.next_run || null) : null;
      var next = Date.parse(d.nextRun || "");
      d.overdue = d.nextRun && isFinite(next)
        ? next < Date.now() : null;
      d.lastFired = sched.last_fired || null;
      var run = sched.last_run || null;
      if (run) {
        d.lastRunStatus = run.status || null;
        d.lastRunAttempts = num(run.attempts);
        d.lastRunWhen = run.finished_at || run.created_at || null;
      }
      /* Failure count only: error text is never stored/rendered. */
      d.failures = Array.isArray(sched.recent_failures)
        ? sched.recent_failures.length : null;
    }
    done();
  }).catch(function (e) {
    if (seq === state.bhOvSeq) handleErr(e, true);
  });
}
el("bhov-refresh-btn").addEventListener("click", function () {
  busy(el("bhov-refresh-btn"), loadBhOv());
});


/* Task 656: webhook-health overview (admin, counts-only) over
   the existing webhook aggregate (GET /api/v1/webhooks), admin
   health disk state and latest-50 audit webhook events:
   delivery success rate, pending share, outbox fill, thread
   saturation, auto-disable risk (streak 10+ of 20), wide-scope
   share. Distinct from Task 588 #/webhooks-overview totals.
   Payloads are reduced to counts/sizes/times at load; webhook
   names, hosts and error text are never stored or rendered
   (hosts counted transiently, discarded). Non-admins: honest
   note, no fetch. Sequence guard + session-death to handleErr. */
function clearWhhOv() {
  state.lastWhhOv = null;
  state.whhOvSeq += 1;
  var list = el("whhov-list"); if (list) clear(list);
  var verdict = el("whhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("whhov-main"); if (main) main.hidden = true;
}
function renderWhhOv() {
  var d = state.lastWhhOv;
  if (!d) return;
  function show(v) { return v == null ? t("whhov_unknown") : String(v); }
  function pct(v) { return v == null ? t("whhov_unknown") : v + "%"; }
  var rows = [
    ["whhov_service", d.serviceOn == null ? t("whhov_unknown")
       : t(d.serviceOn ? "whhov_on" : "whhov_off"),
     d.serviceOn === false && d.total > 0],
    ["whhov_total", d.total == null ? t("whhov_unknown")
       : d.total + " (" + show(d.enabled) + " / "
         + show(d.total - (d.enabled || 0)) + ")",
     d.total === 0],
    ["whhov_enabled_share", pct(d.enabledPct),
     d.total > 0 && d.enabled === 0],
    ["whhov_hosts", show(d.hosts), false],
    ["whhov_success_rate", pct(d.successPct),
     d.successPct != null && d.successPct < 75],
    ["whhov_deliveries", show(d.delivered) + " / " + show(d.pending)
       + " / " + show(d.dead), (d.dead || 0) > 0],
    ["whhov_pending_share", pct(d.pendingPct),
     d.pendingPct != null && d.pendingPct >= 50],
    ["whhov_outbox_fill", pct(d.outboxPct),
     d.outboxPct != null && d.outboxPct >= 75],
    ["whhov_outbox_size", d.outboxBytes == null
       ? t("whhov_unknown") : humanSize(d.outboxBytes), false],
    ["whhov_threads", show(d.threadActive) + " / "
       + show(d.threadLimit),
     d.threadLimit > 0 && d.threadActive >= d.threadLimit],
    ["whhov_thread_sat", pct(d.threadPct),
     d.threadPct != null && d.threadPct >= 100],
    ["whhov_abandoned", show(d.abandoned), (d.abandoned || 0) > 0],
    ["whhov_rejected", show(d.rejected), (d.rejected || 0) > 0],
    ["whhov_streak_max", show(d.streakMax), (d.streakMax || 0) >= 10],
    ["whhov_at_risk", show(d.atRisk), (d.atRisk || 0) > 0],
    ["whhov_all_tables_fields", show(d.wideScope), (d.wideScope || 0) > 0],
    ["whhov_event_coverage", show(d.allEvents), false],
    ["whhov_oldest_age", show(d.oldestAgeDays), false],
    ["whhov_newest", d.newest ? fmtIso(d.newest) : t("whhov_unknown"),
     false],
    ["whhov_audit_checked", show(d.auditChecked), false],
    ["whhov_audit_webhook",
     (d.auditOk == null || d.auditFail == null) ? t("whhov_unknown")
       : d.auditOk + " / " + d.auditFail, (d.auditFail || 0) > 0],
    ["whhov_audit_actors", show(d.auditActors), false],
    ["whhov_disk", d.diskLow == null ? t("whhov_unknown")
       : t(d.diskLow ? "whhov_disk_low" : "whhov_disk_ok"), !!d.diskLow]
  ];
  var list = el("whhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("whhov_warn_none"));
  if (d.serviceOn === false && d.total > 0) {
    warnings.push(t("whhov_warn_service_off"));
  }
  if (d.total > 0 && d.enabled === 0) {
    warnings.push(t("whhov_warn_none_enabled"));
  }
  if (d.dead) warnings.push(t("whhov_warn_dead")
    .replace("{n}", String(d.dead)));
  if (d.successPct != null && d.successPct < 75) {
    warnings.push(t("whhov_warn_low_success"));
  }
  if (d.pendingPct != null && d.pendingPct >= 50) {
    warnings.push(t("whhov_warn_pending"));
  }
  if (d.outboxPct != null && d.outboxPct >= 75) {
    warnings.push(t("whhov_warn_outbox"));
  }
  if (d.threadPct != null && d.threadPct >= 100) {
    warnings.push(t("whhov_warn_threads"));
  }
  if (d.atRisk) warnings.push(t("whhov_warn_risk")
    .replace("{n}", String(d.atRisk)));
  if (d.wideScope) warnings.push(t("whhov_warn_wide"));
  if (d.auditFail) warnings.push(t("whhov_warn_audit_fail")
    .replace("{n}", String(d.auditFail)));
  if (d.diskLow) warnings.push(t("whhov_warn_disk"));
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("whhov_warn_partial"));
  }
  el("whhov-verdict").textContent = warnings.length
    ? warnings.join(" ") : t("whhov_all_good");
}
function loadWhhOv() {
  var gate = el("whhov-gate");
  if (!state.user) {
    clearWhhOv();
    gate.textContent = t("whhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearWhhOv();
    gate.textContent = t("whhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("whhov-main").hidden = false;
  var seq = ++state.whhOvSeq;
  var d = { serviceOn: null, total: null, enabled: null,
            enabledPct: null, hosts: null, successPct: null,
            delivered: null, pending: null, dead: null,
            pendingPct: null, outboxPct: null, outboxBytes: null,
            threadActive: null, threadLimit: null, threadPct: null,
            abandoned: null, rejected: null, streakMax: null,
            atRisk: null, wideScope: null, allEvents: null,
            oldestAgeDays: null, newest: null, auditChecked: null,
            auditOk: null, auditFail: null, auditActors: null,
            diskLow: null };
  state.lastWhhOv = d;
  renderWhhOv();
  function done() {
    if (seq !== state.whhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderWhhOv();
  }
  function fail(e) {
    if (seq !== state.whhOvSeq) return;
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("webhook") < 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/webhooks").then(function (data) {
    if (seq !== state.whhOvSeq) return;
    /* Counts only: names/hosts are never stored. */
    var counts = (data && data.counts) || {};
    var hooks = (data && Array.isArray(data.webhooks))
      ? data.webhooks : [];
    d.serviceOn = counts.enabled === true ? true
      : counts.enabled === false ? false : null;
    d.total = num(counts.endpoints);
    if (d.total == null) d.total = hooks.length;
    d.enabled = 0; d.atRisk = 0; d.streakMax = 0;
    d.wideScope = 0; d.allEvents = 0;
    var hosts = {}, oldest = "", newest = "";
    hooks.forEach(function (hook) {
      if (hook.enabled) d.enabled += 1;
      if (hook.host) hosts[String(hook.host)] = true;
      var streak = num(hook.consecutive_dead) || 0;
      if (streak > d.streakMax) d.streakMax = streak;
      if (streak >= 10) d.atRisk += 1;
      var allTables = !Array.isArray(hook.tables)
        || !hook.tables.length;
      var withFields = Array.isArray(hook.fields)
        && hook.fields.length > 0;
      if (allTables && withFields) d.wideScope += 1;
      var events = Array.isArray(hook.events) ? hook.events : [];
      if (events.indexOf("row.created") !== -1
          && events.indexOf("row.updated") !== -1
          && events.indexOf("row.deleted") !== -1) {
        d.allEvents += 1;
      }
      var created = String(hook.created_at || "");
      if (created && (!oldest || created < oldest)) oldest = created;
      if (created > newest) newest = created;
    });
    d.hosts = Object.keys(hosts).length;
    d.enabledPct = d.total
      ? Math.round(d.enabled * 100 / d.total) : null;
    d.newest = newest || null;
    var oldestMs = oldest ? Date.parse(oldest) : NaN;
    d.oldestAgeDays = isFinite(oldestMs)
      ? Math.max(0, Math.floor((Date.now() - oldestMs) / 86400000))
      : null;
    var byStatus = counts.deliveries || {};
    d.pending = num(byStatus.pending);
    d.delivered = num(byStatus.delivered);
    d.dead = num(byStatus.dead);
    var finished = (d.delivered || 0) + (d.dead || 0);
    d.successPct = (d.delivered != null && d.dead != null
      && finished > 0)
      ? Math.round(d.delivered * 100 / finished) : null;
    var all = finished + (d.pending || 0);
    d.pendingPct = (d.pending != null && all > 0)
      ? Math.round(d.pending * 100 / all) : null;
    d.outboxBytes = num(counts.outbox_bytes);
    var budget = num(counts.outbox_byte_budget);
    d.outboxPct = (d.outboxBytes != null && budget)
      ? Math.round(d.outboxBytes * 100 / budget) : null;
    var threads = counts.attempt_threads || {};
    d.threadActive = num(threads.active);
    d.threadLimit = num(threads.limit);
    d.threadPct = (d.threadActive != null && d.threadLimit)
      ? Math.round(d.threadActive * 100 / d.threadLimit) : null;
    d.abandoned = num(threads.abandoned_total);
    d.rejected = num(threads.rejected_total);
    done();
  }).catch(fail);
}
el("whhov-refresh-btn").addEventListener("click", function () {
  busy(el("whhov-refresh-btn"), loadWhhOv());
});

/* Task 660: report-health overview (admin, counts-only) over the
   reports aggregate + admin health disk state + latest-50 audit
   report events: freshness age vs cadence, schedule timeliness/
   overdue, retention fill, failure rate, latest-figure
   completeness shares. Distinct from Task 596
   #/reports-overview (totals/schedule). Report names and error
   text are never stored or rendered; audit actors are counted
   transiently and discarded. Non-admins: honest note, no fetch.
   A sequence guard drops responses landing after logout. */
function clearRhOv() {
  state.lastRhOv = null;
  state.rhOvSeq += 1;
  var list = el("rhov-list"); if (list) clear(list);
  var verdict = el("rhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("rhov-main"); if (main) main.hidden = true;
}
function renderRhOv() {
  var d = state.lastRhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("rhov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("rhov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  function when(v) {
    return v ? fmtIso(v) : t("rhov_unknown");
  }
  var fillPct = (d.history != null && d.retention)
    ? Math.round(d.history * 100 / d.retention) : null;
  var staleAfter = d.cadence === "weekly" ? 336 : 48;
  var stale = d.newestAgeHours != null
    && d.newestAgeHours > staleAfter;
  var rows = [
    ["rhov_sched",
     d.schedOn == null ? t("rhov_unknown")
       : t(d.schedOn ? "rhov_on" : "rhov_off"), d.schedOn === false],
    ["rhov_cadence",
     d.cadence === "weekly" ? t("rhov_weekly")
       : d.cadence === "daily" ? t("rhov_daily")
       : t("rhov_unknown"), false],
    ["rhov_time", show(d.dailyAt), false],
    ["rhov_next",
     d.nextRun ? when(d.nextRun)
       + (d.overdue ? " (" + t("rhov_overdue") + ")" : "")
       : t("rhov_unknown"), !!d.overdue],
    ["rhov_last_fired", when(d.lastFired), false],
    ["rhov_history", show(d.history), d.history === 0],
    ["rhov_mix",
     (d.daily == null || d.weekly == null) ? t("rhov_unknown")
       : d.daily + " / " + d.weekly, false],
    ["rhov_daily_share", pct(d.daily, d.history), false],
    ["rhov_avg_size",
     d.avgBytes == null ? t("rhov_unknown") : humanSize(d.avgBytes),
     false],
    ["rhov_retention_fill",
     (d.history == null || d.retention == null)
       ? t("rhov_unknown")
       : d.history + " / " + d.retention
         + (fillPct == null ? "" : " (" + fillPct + "%)"),
     fillPct != null && fillPct >= 100],
    ["rhov_span_days", show(d.spanDays), false],
    ["rhov_newest_age", show(d.newestAgeHours), stale],
    ["rhov_newest_when", when(d.newestWhen), stale],
    ["rhov_freshness",
     d.newestAgeHours == null ? t("rhov_unknown")
       : t(stale ? "rhov_stale" : "rhov_fresh"), stale],
    ["rhov_period", show(d.periodHours), false],
    ["rhov_tables", show(d.tables), false],
    ["rhov_skipped_share",
     pct(d.skipped, (d.tables || 0) + (d.skipped || 0)),
     (d.skipped || 0) > 0],
    ["rhov_rows", show(d.rows), false],
    ["rhov_new_share", pct(d.newRows, d.rows), false],
    ["rhov_users_active", pct(d.usersActive, d.usersTotal), false],
    ["rhov_files_new_share", pct(d.filesNew, d.filesTotal), false],
    ["rhov_jobs_dead_share",
     pct(d.jobsDead, d.jobsTotal), (d.jobsDead || 0) > 0],
    ["rhov_backup_age", show(d.backupAgeHours), false],
    ["rhov_failures", show(d.failures), (d.failures || 0) > 0],
    ["rhov_failure_rate",
     pct(d.failures, (d.history || 0) + (d.failures || 0)),
     (d.failures || 0) > 0],
    ["rhov_fail_dead", show(d.failDead), (d.failDead || 0) > 0],
    ["rhov_max_attempts", show(d.maxAttempts), false],
    ["rhov_deliver",
     d.deliver == null ? t("rhov_unknown")
       : t(d.deliver ? "rhov_on" : "rhov_off"), false],
    ["rhov_disk",
     d.diskLow == null ? t("rhov_unknown")
       : t(d.diskLow ? "rhov_disk_low" : "rhov_disk_ok"), !!d.diskLow],
    ["rhov_audit_checked", show(d.auditChecked), false],
    ["rhov_audit_report",
     (d.auditOk == null || d.auditFail == null)
       ? t("rhov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["rhov_audit_actors", show(d.auditActors), false]
  ];
  var list = el("rhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.history === 0) warnings.push(t("rhov_warn_none"));
  if (stale) warnings.push(t("rhov_warn_stale"));
  if (d.schedOn === false) warnings.push(t("rhov_warn_sched_off"));
  if (d.overdue) warnings.push(t("rhov_warn_overdue"));
  if (d.failures) {
    warnings.push(t("rhov_warn_failures")
      .replace("{n}", String(d.failures)));
  }
  if (fillPct != null && fillPct >= 100) {
    warnings.push(t("rhov_warn_retention_full"));
  }
  if (d.skipped) warnings.push(t("rhov_warn_skipped"));
  if (d.diskLow) warnings.push(t("rhov_warn_disk"));
  if (d.auditFail) {
    warnings.push(t("rhov_warn_audit_fail")
      .replace("{n}", String(d.auditFail)));
  }
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("rhov_warn_partial"));
  }
  el("rhov-verdict").textContent = warnings.length
    ? t("rhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("rhov_ok_all");
}
function loadRhOv() {
  var gate = el("rhov-gate");
  if (!state.user) {
    clearRhOv();
    gate.textContent = t("rhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearRhOv();
    gate.textContent = t("rhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("rhov-main").hidden = false;
  var seq = ++state.rhOvSeq;
  var d = { schedOn: null, cadence: null, dailyAt: null,
            nextRun: null, overdue: null, lastFired: null,
            history: null, daily: null, weekly: null,
            avgBytes: null, retention: null, spanDays: null,
            newestAgeHours: null, newestWhen: null,
            periodHours: null, tables: null, skipped: null,
            rows: null, newRows: null, usersActive: null,
            usersTotal: null, filesNew: null, filesTotal: null,
            jobsDead: null, jobsTotal: null, backupAgeHours: null,
            failures: null, failDead: null, maxAttempts: null,
            deliver: null, diskLow: null, auditChecked: null,
            auditOk: null, auditFail: null, auditActors: null };
  state.lastRhOv = d;
  renderRhOv();
  function done() {
    if (seq !== state.rhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderRhOv();
  }
  function fail(e) {
    if (seq !== state.rhOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("report") < 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/reports").then(function (rep) {
    if (seq !== state.rhOvSeq) return;
    /* Counts/sizes/times only: report names and error text are
       never stored or rendered. */
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (!sched) { done(); return; }
    d.schedOn = sched.enabled === true || sched.enabled === false
      ? sched.enabled : null;
    d.cadence = sched.cadence || null;
    d.dailyAt = sched.daily_at || null;
    d.retention = num(sched.retention);
    d.deliver = sched.deliver_outbox === true
      || sched.deliver_outbox === false ? sched.deliver_outbox : null;
    d.nextRun = sched.enabled ? (sched.next_run || null) : null;
    var next = Date.parse(d.nextRun || "");
    d.overdue = d.nextRun && isFinite(next)
      ? next < Date.now() : null;
    d.lastFired = sched.last_fired || null;
    var history = Array.isArray(sched.history) ? sched.history : [];
    d.history = history.length;
    d.daily = 0; d.weekly = 0;
    var bytes = 0, sizeKnown = true, oldest = "", newest = "";
    history.forEach(function (row) {
      if (row.cadence === "daily") d.daily += 1;
      if (row.cadence === "weekly") d.weekly += 1;
      var size = num(row.size_bytes);
      if (size == null) sizeKnown = false; else bytes += size;
      var made = String(row.created_at || "");
      if (made && (!oldest || made < oldest)) oldest = made;
      if (made > newest) newest = made;
    });
    d.avgBytes = (sizeKnown && d.history)
      ? Math.round(bytes / d.history) : null;
    var oldMs = Date.parse(oldest), newMs = Date.parse(newest);
    d.spanDays = (isFinite(oldMs) && isFinite(newMs) && d.history > 1)
      ? Math.round((newMs - oldMs) / 864000) / 10 : null;
    d.newestWhen = newest || null;
    if (isFinite(newMs)) {
      var age = (Date.now() - newMs) / 3600000;
      d.newestAgeHours = age >= 0 ? Math.round(age * 10) / 10 : null;
    }
    var latest = sched.latest && typeof sched.latest === "object"
      ? sched.latest : null;
    if (latest) {
      var totals = latest.totals || {};
      var users = latest.users || {};
      var files = latest.files || {};
      var jobs = latest.jobs || {};
      var backup = latest.backup || {};
      d.periodHours = num(latest.period_hours);
      d.tables = num(totals.tables);
      d.skipped = num(latest.tables_skipped);
      d.rows = num(totals.rows);
      d.newRows = num(totals.new_rows);
      d.usersActive = num(users.active);
      d.usersTotal = num(users.total);
      d.filesNew = num(files.new_in_period);
      d.filesTotal = num(files.total);
      d.jobsDead = num(jobs.dead);
      var jobParts = [jobs.queued, jobs.running, jobs.done, jobs.dead]
        .map(num);
      d.jobsTotal = jobParts.indexOf(null) >= 0 ? null
        : jobParts.reduce(function (a, b) { return a + b; }, 0);
      d.backupAgeHours = num(backup.last_backup_age_hours);
      if (!d.newestWhen && latest.generated_at) {
        d.newestWhen = latest.generated_at;
        var genMs = Date.parse(d.newestWhen);
        if (isFinite(genMs)) {
          var genAge = (Date.now() - genMs) / 3600000;
          d.newestAgeHours = genAge >= 0
            ? Math.round(genAge * 10) / 10 : null;
        }
      }
    }
    var failures = Array.isArray(sched.recent_failures)
      ? sched.recent_failures : null;
    if (failures) {
      d.failures = failures.length;
      d.failDead = 0; d.maxAttempts = 0;
      failures.forEach(function (row) {
        if (row.status === "dead") d.failDead += 1;
        var tries = num(row.attempts) || 0;
        if (tries > d.maxAttempts) d.maxAttempts = tries;
      });
    }
    done();
  }).catch(function (e) {
    if (seq === state.rhOvSeq) handleErr(e, true);
  });
}
el("rhov-refresh-btn").addEventListener("click", function () {
  busy(el("rhov-refresh-btn"), loadRhOv());
});

/* Task 668: search-health overview (admin, counts-only) over the
   existing table list + describe (first 50), latest report totals,
   admin health disk state and latest-50 audit table events:
   search coverage/readiness rates, hidden/indexed posture and
   public-read exposure. Distinct from Task 600
   #/search-overview totals. Payloads are reduced to counts at
   load; table/column names and row data are never stored in
   state or rendered; audit actors counted transiently and
   discarded. Non-admins: honest note, no fetch. A sequence guard
   drops responses landing after logout. */
function clearShOv() {
  state.lastShOv = null;
  state.shOvSeq += 1;
  var list = el("shov-list"); if (list) clear(list);
  var verdict = el("shov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("shov-main"); if (main) main.hidden = true;
}
function renderShOv() {
  var d = state.lastShOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("shov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("shov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  var unread = d.total == null ? null
    : Math.max(0, d.total - d.described);
  var without = d.described - d.withSearch;
  var avg = d.described
    ? Math.round(d.searchable * 10 / d.described) / 10 : null;
  var rowsPer = (d.reportRows != null && d.withSearch)
    ? Math.round(d.reportRows / d.withSearch) : null;
  var rows = [
    ["shov_total", show(d.total), d.total === 0],
    ["shov_described", String(d.described), false],
    ["shov_unread", show(unread), unread > 0],
    ["shov_coverage", pct(d.withSearch, d.described), without > 0],
    ["shov_with", String(d.withSearch), false],
    ["shov_without", String(without), without > 0],
    ["shov_searchable_cols", String(d.searchable),
     d.described > 0 && d.searchable === 0],
    ["shov_searchable_share", pct(d.searchable, d.cols), false],
    ["shov_text_cols", String(d.textCols), false],
    ["shov_text_searchable", String(d.textSearchable), false],
    ["shov_text_share", pct(d.textSearchable, d.textCols), false],
    ["shov_cols", String(d.cols), false],
    ["shov_avg_cols", show(avg), false],
    ["shov_max_cols", String(d.maxSearchable), false],
    ["shov_hidden", String(d.hidden), false],
    ["shov_hidden_share", pct(d.hidden, d.cols), false],
    ["shov_indexed", String(d.indexed), false],
    ["shov_indexed_share", pct(d.indexed, d.searchable), false],
    ["shov_public_read", String(d.pubRead), d.pubRead > 0],
    ["shov_public_share", pct(d.pubRead, d.described), d.pubRead > 0],
    ["shov_member_read", String(d.memberRead), false],
    ["shov_admin_read", String(d.adminRead), false],
    ["shov_owner_only", String(d.ownerOnly), false],
    ["shov_owner_share", pct(d.ownerOnly, d.described), false],
    ["shov_report_rows", show(d.reportRows), false],
    ["shov_rows_per", show(rowsPer), false],
    ["shov_report_when",
     d.reportWhen ? fmtIso(d.reportWhen) : t("shov_unknown"), false],
    ["shov_disk",
     d.diskLow == null ? t("shov_unknown")
       : t(d.diskLow ? "shov_disk_low" : "shov_disk_ok"), !!d.diskLow],
    ["shov_audit_checked", show(d.auditChecked), false],
    ["shov_audit_table",
     (d.auditOk == null || d.auditFail == null)
       ? t("shov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["shov_audit_actors", show(d.auditActors), false]
  ];
  var list = el("shov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("shov_warn_none"));
  if (without > 0) warnings.push(t("shov_warn_without")
    .replace("{n}", String(without)));
  if (d.described > 0 && d.searchable === 0) {
    warnings.push(t("shov_warn_no_cols"));
  }
  if (d.pubRead > 0) warnings.push(t("shov_warn_public")
    .replace("{n}", String(d.pubRead)));
  if (unread > 0) warnings.push(t("shov_warn_partial")
    .replace("{n}", String(unread)));
  if (d.diskLow) warnings.push(t("shov_warn_disk"));
  if (d.auditFail) {
    warnings.push(t("shov_warn_audit_fail")
      .replace("{n}", String(d.auditFail)));
  }
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("shov_warn_audit_partial"));
  }
  if (d.reportKnown && d.reportRows == null) {
    warnings.push(t("shov_warn_no_report"));
  }
  el("shov-verdict").textContent = warnings.length
    ? t("shov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("shov_ok_all");
}
function loadShOv() {
  var gate = el("shov-gate");
  if (!state.user) {
    clearShOv();
    gate.textContent = t("shov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearShOv();
    gate.textContent = t("shov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("shov-main").hidden = false;
  var seq = ++state.shOvSeq;
  /* Counts only: table/column names are used transiently to
     fetch describe and are never stored in state. */
  var d = { total: null, described: 0, withSearch: 0,
            searchable: 0, textCols: 0, textSearchable: 0,
            cols: 0, maxSearchable: 0, hidden: 0, indexed: 0,
            pubRead: 0, memberRead: 0, adminRead: 0, ownerOnly: 0,
            reportRows: null, reportWhen: null, reportKnown: false,
            diskLow: null, auditChecked: null, auditOk: null,
            auditFail: null, auditActors: null };
  state.lastShOv = d;
  renderShOv();
  function done() {
    if (seq !== state.shOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderShOv();
  }
  function fail(e) {
    if (seq !== state.shOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("table.") !== 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var sched = rep && rep.schedule ? rep.schedule : null;
    var latest = sched && sched.latest ? sched.latest : null;
    d.reportKnown = true;
    if (latest && latest.totals && latest.totals.rows != null) {
      var n = Number(latest.totals.rows);
      d.reportRows = isFinite(n) ? n : null;
    }
    if (latest && latest.generated_at) {
      d.reportWhen = latest.generated_at;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.shOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.total = names.length;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.shOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (resp2) {
            if (seq !== state.shOvSeq) return;
            var desc = resp2 && resp2.table ? resp2.table : resp2;
            if (!desc || !Array.isArray(desc.columns)) return;
            var tableSearchable = 0;
            desc.columns.forEach(function (c) {
              d.cols += 1;
              if (c.searchable) {
                d.searchable += 1; tableSearchable += 1;
              }
              if (c.type === "text") {
                d.textCols += 1;
                if (c.searchable) d.textSearchable += 1;
              }
              if (c.hidden) d.hidden += 1;
              if (c.indexed) d.indexed += 1;
            });
            d.described += 1;
            if (tableSearchable > 0) d.withSearch += 1;
            if (tableSearchable > d.maxSearchable) {
              d.maxSearchable = tableSearchable;
            }
            if (desc.read_rule === "public") d.pubRead += 1;
            if (desc.read_rule === "member") d.memberRead += 1;
            if (desc.read_rule === "admin") d.adminRead += 1;
            if (desc.owner_only) d.ownerOnly += 1;
            done();
          }).catch(function (e) {
            if (seq !== state.shOvSeq) return; /* stale */
            if (isSessionDead(e)) {
              chainDead = true; handleErr(e, true); return;
            }
            done(); /* unread count says so */
          });
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.shOvSeq) handleErr(e, true);
  });
}
el("shov-refresh-btn").addEventListener("click", function () {
  busy(el("shov-refresh-btn"), loadShOv());
});


/* Task 672: activity-health overview (admin, counts-only) over
   the latest-50 audit events + reports aggregate + admin health
   disk state: success/failure rates, newest-event freshness,
   actor/kind concentration, login failures, failure streak.
   Distinct from Task 608 #/activity-overview (totals/kinds).
   Events are reduced to counts/rates at load; actor/target
   names are counted transiently and never stored or rendered.
   Non-admins: honest note, no fetch. A sequence guard drops
   responses landing after logout. */
function clearAhOv() {
  state.lastAhOv = null;
  state.ahOvSeq += 1;
  var list = el("ahov-list"); if (list) clear(list);
  var verdict = el("ahov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("ahov-main"); if (main) main.hidden = true;
}
function renderAhOv() {
  var d = state.lastAhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("ahov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("ahov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  var failRate = (d.fail == null || !d.checked) ? null
    : Math.round(d.fail * 100 / d.checked);
  var freshKey = d.newestAgeHours == null ? null
    : d.newestAgeHours <= 24 ? "ahov_fresh"
    : d.newestAgeHours <= 168 ? "ahov_quiet" : "ahov_stale";
  var rows = [
    ["ahov_checked", show(d.checked), false],
    ["ahov_total", show(d.total), d.total === 0],
    ["ahov_coverage", pct(d.checked, d.total), false],
    ["ahov_success_rate", pct(d.ok, d.checked), false],
    ["ahov_failure_rate",
     failRate == null ? t("ahov_unknown") : failRate + "%",
     failRate != null && failRate >= 25],
    ["ahov_fail_streak", show(d.failStreak), (d.failStreak || 0) >= 3],
    ["ahov_newest_age", show(d.newestAgeHours),
     d.newestAgeHours != null && d.newestAgeHours > 168],
    ["ahov_freshness",
     freshKey ? t(freshKey) : t("ahov_unknown"),
     freshKey === "ahov_stale"],
    ["ahov_span_days", show(d.spanDays), false],
    ["ahov_per_day", show(d.perDay), false],
    ["ahov_last1h", show(d.last1h), false],
    ["ahov_last24_share", pct(d.last24, d.checked), false],
    ["ahov_actors", show(d.actors), false],
    ["ahov_top_actor_share", pct(d.topActor, d.checked), false],
    ["ahov_kinds", show(d.kinds), false],
    ["ahov_top_kind_share", pct(d.topKind, d.checked), false],
    ["ahov_auth_share", pct(d.auth, d.checked), false],
    ["ahov_auth_fail", show(d.authFail), (d.authFail || 0) >= 5],
    ["ahov_data_share", pct(d.data, d.checked), false],
    ["ahov_backup_share", pct(d.backup, d.checked), false],
    ["ahov_webhook_share", pct(d.webhook, d.checked), false],
    ["ahov_reports", show(d.reports), d.reports === 0],
    ["ahov_report_age", show(d.reportAgeHours), false],
    ["ahov_disk",
     d.diskLow == null ? t("ahov_unknown")
       : t(d.diskLow ? "ahov_disk_low" : "ahov_disk_ok"), !!d.diskLow]
  ];
  var list = el("ahov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("ahov_warn_none"));
  if (failRate != null && failRate >= 25 && d.checked >= 4) {
    warnings.push(t("ahov_warn_fail_rate")
      .replace("{n}", String(failRate)));
  }
  if ((d.failStreak || 0) >= 3) {
    warnings.push(t("ahov_warn_streak")
      .replace("{n}", String(d.failStreak)));
  }
  if ((d.authFail || 0) >= 5) {
    warnings.push(t("ahov_warn_auth_fail")
      .replace("{n}", String(d.authFail)));
  }
  if (freshKey === "ahov_stale") warnings.push(t("ahov_warn_stale"));
  if (d.total != null && d.checked != null && d.total > d.checked) {
    warnings.push(t("ahov_warn_partial")
      .replace("{n}", String(d.checked)));
  }
  if (d.diskLow) warnings.push(t("ahov_warn_disk"));
  if (d.reports === 0) warnings.push(t("ahov_warn_no_report"));
  el("ahov-verdict").textContent = warnings.length
    ? t("ahov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("ahov_ok_all");
}
function loadAhOv() {
  var gate = el("ahov-gate");
  if (!state.user) {
    clearAhOv();
    gate.textContent = t("ahov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearAhOv();
    gate.textContent = t("ahov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("ahov-main").hidden = false;
  var seq = ++state.ahOvSeq;
  var d = { checked: null, total: null, ok: null, fail: null,
            failStreak: null, newestAgeHours: null, spanDays: null,
            perDay: null, last1h: null, last24: null, actors: null,
            topActor: null, kinds: null, topKind: null, auth: null,
            authFail: null, data: null, backup: null, webhook: null,
            reports: null, reportAgeHours: null, diskLow: null };
  state.lastAhOv = d;
  renderAhOv();
  function done() {
    if (seq !== state.ahOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderAhOv();
  }
  function fail(e) {
    if (seq !== state.ahOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var hist = rep && rep.schedule ? rep.schedule.history : null;
    if (Array.isArray(hist)) {
      d.reports = hist.length;
      var newest = "";
      hist.forEach(function (row) {
        var made = String(row.created_at || row.made_at || "");
        if (made > newest) newest = made;
      });
      var madeMs = Date.parse(newest);
      if (isFinite(madeMs)) {
        var age = (Date.now() - madeMs) / 3600000;
        d.reportAgeHours = age >= 0 ? Math.round(age * 10) / 10 : null;
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    if (seq !== state.ahOvSeq) return;
    /* Counts/rates/times only: actor and target names are
       counted transiently here and never stored or rendered. */
    var events = (resp && resp.events) || [];
    d.total = resp && resp.total != null ? resp.total : null;
    d.checked = events.length;
    d.ok = 0; d.fail = 0; d.last1h = 0; d.last24 = 0;
    d.auth = 0; d.authFail = 0; d.data = 0; d.backup = 0;
    d.webhook = 0;
    var actors = {}, kinds = {}, now = Date.now();
    var newestMs = null, oldestMs = null;
    events.forEach(function (ev) {
      var ok = activityOk(ev);
      if (ok) d.ok += 1; else d.fail += 1;
      if (ev.actor) {
        var a = String(ev.actor);
        actors[a] = (actors[a] || 0) + 1;
      }
      var action = String(ev.action || "");
      if (action) kinds[action] = (kinds[action] || 0) + 1;
      var when = Date.parse(ev.ts || "");
      if (isFinite(when)) {
        if (now - when < 3600000) d.last1h += 1;
        if (now - when < 86400000) d.last24 += 1;
        if (newestMs == null || when > newestMs) newestMs = when;
        if (oldestMs == null || when < oldestMs) oldestMs = when;
      }
      var head = action.split(".")[0];
      if (head === "auth" || head === "user"
          || head === "permission") {
        d.auth += 1;
        if (!ok) d.authFail += 1;
      } else if (head === "table" || head === "row"
                 || head === "data" || head === "file") {
        d.data += 1;
      } else if (head === "backup") d.backup += 1;
      else if (head === "webhook") d.webhook += 1;
    });
    d.actors = Object.keys(actors).length;
    d.topActor = d.actors
      ? Math.max.apply(null, Object.keys(actors).map(function (k) {
          return actors[k];
        })) : 0;
    d.kinds = Object.keys(kinds).length;
    d.topKind = d.kinds
      ? Math.max.apply(null, Object.keys(kinds).map(function (k) {
          return kinds[k];
        })) : 0;
    var sorted = events.slice().sort(function (x, y) {
      return Date.parse(y.ts || "") - Date.parse(x.ts || "");
    });
    d.failStreak = 0;
    for (var i = 0; i < sorted.length; i += 1) {
      if (activityOk(sorted[i])) break;
      d.failStreak += 1;
    }
    if (newestMs != null) {
      var ageH = (now - newestMs) / 3600000;
      d.newestAgeHours = ageH >= 0 ? Math.round(ageH * 10) / 10 : null;
    }
    if (newestMs != null && oldestMs != null && d.checked > 1) {
      var span = (newestMs - oldestMs) / 86400000;
      d.spanDays = Math.round(span * 10) / 10;
      d.perDay = span > 0
        ? Math.round(d.checked / span * 10) / 10 : null;
    }
    done();
  }).catch(function (e) {
    if (seq === state.ahOvSeq) handleErr(e, true);
  });
}
el("ahov-refresh-btn").addEventListener("click", function () {
  busy(el("ahov-refresh-btn"), loadAhOv());
});


/* Task 680: machine-health overview (admin, counts-only) over
   the admin health detail (GET /health) + backup aggregate
   (GET /api/v1/backup) + reports aggregate (GET /api/v1/reports):
   uptime/restart recency, job and webhook-delivery success
   rates, outbox fill, backup freshness/encrypted share, report
   freshness. Distinct from Task 612 #/health-overview (raw
   counts). Payloads are reduced to counts/rates/times at load;
   names, hosts and addresses are never stored or rendered.
   Non-admins: honest note, no fetch. A sequence guard drops
   responses landing after logout. */
function clearMhOv() {
  state.lastMhOv = null;
  state.mhOvSeq += 1;
  var list = el("mhov-list"); if (list) clear(list);
  var verdict = el("mhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("mhov-main"); if (main) main.hidden = true;
}
function renderMhOv() {
  var d = state.lastMhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("mhov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("mhov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  var whFailRate = (d.whDead == null
      || !(d.whDelivered + d.whDead)) ? null
    : Math.round(d.whDead * 100 / (d.whDelivered + d.whDead));
  var rows = [
    ["mhov_uptime_hours", show(d.uptimeHours),
     d.uptimeHours != null && d.uptimeHours < 1],
    ["mhov_uptime_days", show(d.uptimeDays), false],
    ["mhov_restart",
     d.uptimeHours == null ? t("mhov_unknown")
       : t(d.uptimeHours < 1 ? "mhov_restart_recent"
                             : "mhov_restart_old"),
     d.uptimeHours != null && d.uptimeHours < 1],
    ["mhov_bind",
     d.bind === "loopback" ? t("mhov_bind_loopback")
       : d.bind === "public" ? t("mhov_bind_public")
       : t("mhov_unknown"), d.bind === "public"],
    ["mhov_disk",
     d.diskLow == null ? t("mhov_unknown")
       : t(d.diskLow ? "mhov_disk_low" : "mhov_disk_ok"), !!d.diskLow],
    ["mhov_jobs_total", show(d.jobsTotal), false],
    ["mhov_job_success", pct(d.jobsDone, d.jobsDone + d.jobsDead),
     false],
    ["mhov_job_dead_share", pct(d.jobsDead, d.jobsTotal),
     (d.jobsDead || 0) > 0],
    ["mhov_job_open_share", pct(d.jobsOpen, d.jobsTotal), false],
    ["mhov_zombie", show(d.zombie), (d.zombie || 0) > 0],
    ["mhov_recovered", show(d.recovered), false],
    ["mhov_job_kinds", show(d.jobKinds), false],
    ["mhov_hooks", show(d.hookKinds), false],
    ["mhov_wh_endpoints", show(d.whEndpoints), false],
    ["mhov_wh_success", pct(d.whDelivered, d.whDelivered + d.whDead),
     whFailRate != null && whFailRate >= 25],
    ["mhov_wh_pending_share", pct(d.whPending, d.whDeliveries), false],
    ["mhov_outbox_fill",
     d.outboxPct == null ? t("mhov_unknown") : d.outboxPct + "%",
     d.outboxPct != null && d.outboxPct >= 80],
    ["mhov_backup_total", show(d.backupTotal), d.backupTotal === 0],
    ["mhov_backup_enc_share", pct(d.backupEnc, d.backupTotal), false],
    ["mhov_backup_sched",
     d.backupSchedOn == null ? t("mhov_unknown")
       : t(d.backupSchedOn ? "mhov_on" : "mhov_off"),
     d.backupSchedOn === false],
    ["mhov_backup_age", show(d.backupAgeHours),
     d.backupAgeHours != null && d.backupAgeHours > 48],
    ["mhov_report_sched",
     d.reportSchedOn == null ? t("mhov_unknown")
       : t(d.reportSchedOn ? "mhov_on" : "mhov_off"), false],
    ["mhov_report_age", show(d.reportAgeHours),
     d.reportAgeHours != null && d.reportAgeHours > 336],
    ["mhov_audit_events", show(d.auditEvents), false],
    ["mhov_audit_per_day", show(d.auditPerDay), false]
  ];
  var list = el("mhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.needsSetup) warnings.push(t("mhov_warn_setup"));
  if (d.diskLow) warnings.push(t("mhov_warn_disk"));
  if (d.bind === "public") warnings.push(t("mhov_warn_public"));
  if (d.uptimeHours != null && d.uptimeHours < 1) {
    warnings.push(t("mhov_warn_restart"));
  }
  if (d.jobsDead) warnings.push(t("mhov_warn_dead")
    .replace("{n}", String(d.jobsDead)));
  if (d.zombie) warnings.push(t("mhov_warn_zombie")
    .replace("{n}", String(d.zombie)));
  if (whFailRate != null && whFailRate >= 25
      && (d.whDelivered + d.whDead) >= 4) {
    warnings.push(t("mhov_warn_wh_fail")
      .replace("{n}", String(whFailRate)));
  }
  if (d.outboxPct != null && d.outboxPct >= 80) {
    warnings.push(t("mhov_warn_outbox")
      .replace("{n}", String(d.outboxPct)));
  }
  if (d.backupTotal === 0) warnings.push(t("mhov_warn_no_backup"));
  if (d.backupAgeHours != null && d.backupAgeHours > 48) {
    warnings.push(t("mhov_warn_backup_stale")
      .replace("{n}", String(d.backupAgeHours)));
  }
  if (d.backupSchedOn === false) {
    warnings.push(t("mhov_warn_backup_off"));
  }
  if (d.reportKnown && d.reportAgeHours == null) {
    warnings.push(t("mhov_warn_no_report"));
  }
  if (d.reportAgeHours != null && d.reportAgeHours > 336) {
    warnings.push(t("mhov_warn_report_stale")
      .replace("{n}", String(d.reportAgeHours)));
  }
  el("mhov-verdict").textContent = warnings.length
    ? t("mhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("mhov_ok_all");
}
function loadMhOv() {
  var gate = el("mhov-gate");
  if (!state.user) {
    clearMhOv();
    gate.textContent = t("mhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearMhOv();
    gate.textContent = t("mhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("mhov-main").hidden = false;
  var seq = ++state.mhOvSeq;
  var d = { uptimeHours: null, uptimeDays: null, bind: null,
            diskLow: null, needsSetup: null, jobsTotal: null,
            jobsDone: null, jobsDead: null, jobsOpen: null,
            zombie: null, recovered: null, jobKinds: null,
            hookKinds: null, whEndpoints: null, whDelivered: null,
            whDead: null, whPending: null, whDeliveries: null,
            outboxPct: null, backupTotal: null, backupEnc: null,
            backupSchedOn: null, backupAgeHours: null,
            reportSchedOn: null, reportAgeHours: null,
            reportKnown: false, auditEvents: null,
            auditPerDay: null };
  state.lastMhOv = d;
  renderMhOv();
  function done() {
    if (seq !== state.mhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderMhOv();
  }
  function fail(e) {
    if (seq !== state.mhOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. Counts,
       rates and times only -- registered names are counted,
       never stored. */
    if (!health || !health.version) { done(); return; }
    var up = num(health.uptime_seconds);
    if (up != null && up >= 0) {
      d.uptimeHours = Math.round(up / 360) / 10;
      d.uptimeDays = Math.round(up / 8640) / 10;
    }
    d.bind = health.bind === "loopback" || health.bind === "public"
      ? health.bind : null;
    d.diskLow = typeof health.disk_low === "boolean"
      ? health.disk_low : null;
    d.needsSetup = health.needs_setup === true;
    var jobs = health.jobs || {};
    var queued = num(jobs.queued), running = num(jobs.running);
    d.jobsDone = num(jobs.done); d.jobsDead = num(jobs.dead);
    if (queued != null && running != null
        && d.jobsDone != null && d.jobsDead != null) {
      d.jobsOpen = queued + running;
      d.jobsTotal = d.jobsOpen + d.jobsDone + d.jobsDead;
    }
    d.zombie = num(health.jobs_zombie_threads);
    var rec = health.jobs_recovered || {};
    var rq = num(rec.requeued), dl = num(rec.dead_lettered);
    if (rq != null && dl != null) d.recovered = rq + dl;
    if (Array.isArray(health.jobs_registered)) {
      d.jobKinds = health.jobs_registered.length;
    }
    if (Array.isArray(health.hooks_registered)) {
      d.hookKinds = health.hooks_registered.length;
    }
    var hooks = health.webhooks || {};
    d.whEndpoints = num(hooks.endpoints);
    var del = hooks.deliveries || {};
    d.whDelivered = num(del.delivered) || 0;
    d.whDead = num(del.dead) || 0;
    d.whPending = num(del.pending) || 0;
    d.whDeliveries = d.whDelivered + d.whDead + d.whPending;
    var ob = num(hooks.outbox_bytes), budget = num(hooks.outbox_byte_budget);
    if (ob != null && budget) {
      d.outboxPct = Math.round(ob * 100 / budget);
    }
    d.auditEvents = num(health.audit_events);
    if (d.auditEvents != null && up != null && up >= 3600) {
      d.auditPerDay = Math.round(d.auditEvents * 86400 / up * 10) / 10;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    if (!backup) { done(); return; }
    var plain = Array.isArray(backup.backups)
      ? backup.backups.length : null;
    var enc = Array.isArray(backup.encrypted_backups)
      ? backup.encrypted_backups.length : null;
    if (plain != null && enc != null) {
      d.backupTotal = plain + enc;
      d.backupEnc = enc;
    }
    var sched = backup.schedule || null;
    if (sched) d.backupSchedOn = sched.enabled === true;
    done();
  }).catch(fail);
  return api("GET", "/api/v1/reports").then(function (rep) {
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (sched) {
      d.reportKnown = true;
      d.reportSchedOn = sched.enabled === true;
      var latest = sched.latest || null;
      if (latest) {
        var madeMs = Date.parse(latest.generated_at || "");
        if (isFinite(madeMs)) {
          var age = (Date.now() - madeMs) / 3600000;
          d.reportAgeHours = age >= 0 ? Math.round(age * 10) / 10 : null;
        }
        var lb = latest.backup || {};
        d.backupAgeHours = num(lb.last_backup_age_hours);
      }
    }
    done();
  }).catch(fail);
}
el("mhov-refresh-btn").addEventListener("click", function () {
  busy(el("mhov-refresh-btn"), loadMhOv());
});


/* Task 684: settings-health overview (admin, counts-only) over
   the existing aggregates: admin health detail (bind/proxy/
   setup/disk), admin users list, own API keys, backup aggregate
   + schedule, report schedule, table list + describe (first 50)
   and webhooks list. Distinct from Task 620
   #/settings-overview (posture totals): this page is rates and
   health -- how many safety settings are on, schedule failure
   counts, key/webhook pressure, table-openness shares.
   Payloads are reduced to counts/rates on load; names, emails,
   addresses and row data are never stored in state or rendered.
   Non-admins get an honest note, no fetch. A sequence guard
   drops responses landing after logout; a session-death 401
   clears identity and redirects, never poses as unknown. */
function clearShhOv() {
  state.lastShhOv = null;
  state.shhOvSeq += 1;
  var list = el("shhov-list"); if (list) clear(list);
  var verdict = el("shhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("shhov-main"); if (main) main.hidden = true;
}
function renderShhOv() {
  var d = state.lastShhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("shhov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("shhov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  function onOff(v) {
    return v == null ? t("shhov_unknown")
                     : t(v ? "shhov_on" : "shhov_off");
  }
  /* Safety checks actually known: setup done, loopback bind,
     backup schedule on, report schedule on, encryption
     possible, second active admin, no public-write table. */
  var checks = [
    d.needsSetup == null ? null : !d.needsSetup,
    d.bind == null ? null : d.bind === "loopback",
    d.backupSched, d.reportSched, d.encryption,
    d.adminsActive == null ? null : d.adminsActive >= 2,
    d.publicWrite == null ? null : d.publicWrite === 0
  ];
  var checksKnown = checks.filter(function (c) { return c != null; });
  var checksOn = checksKnown.filter(function (c) { return c; }).length;
  var schedFails = (d.backupFails == null && d.reportFails == null)
    ? null : (d.backupFails || 0) + (d.reportFails || 0);
  var riskyKeys = (d.keysNeverExpire == null
                   && d.keysAdminScope == null)
    ? null : Math.max(d.keysNeverExpire || 0, d.keysAdminScope || 0);
  var rows = [
    ["shhov_checks_on",
     checksKnown.length ? checksOn + " / " + checksKnown.length
                        : t("shhov_unknown"),
     checksKnown.length > 0 && checksOn < checksKnown.length],
    ["shhov_checks_share", pct(checksOn, checksKnown.length), false],
    ["shhov_bind",
     d.bind === "loopback" ? t("shhov_bind_loopback")
       : d.bind === "public" ? t("shhov_bind_public")
       : t("shhov_unknown"), d.bind === "public"],
    ["shhov_proxy", onOff(d.proxy), false],
    ["shhov_setup",
     d.needsSetup == null ? t("shhov_unknown")
       : t(d.needsSetup ? "shhov_setup_pending" : "shhov_setup_done"),
     !!d.needsSetup],
    ["shhov_disk",
     d.diskLow == null ? t("shhov_unknown")
       : t(d.diskLow ? "shhov_disk_low" : "shhov_disk_ok"), !!d.diskLow],
    ["shhov_admins", show(d.adminsActive),
     d.adminsActive != null && d.adminsActive <= 1],
    ["shhov_admin_share", pct(d.adminsTotal, d.usersTotal), false],
    ["shhov_inactive_share",
     pct(d.usersTotal == null || d.usersActive == null
           ? null : d.usersTotal - d.usersActive, d.usersTotal), false],
    ["shhov_keys_live", show(d.keysLive), false],
    ["shhov_keys_never_expire", show(d.keysNeverExpire),
     d.keysNeverExpire > 0],
    ["shhov_keys_admin_scope", show(d.keysAdminScope),
     d.keysAdminScope > 0],
    ["shhov_keys_never_used", show(d.keysNeverUsed), false],
    ["shhov_backup_sched", onOff(d.backupSched),
     d.backupSched === false],
    ["shhov_backup_retention", show(d.backupRetention), false],
    ["shhov_backup_failures", show(d.backupFails),
     d.backupFails > 0],
    ["shhov_encryption", onOff(d.encryption), false],
    ["shhov_enc_share",
     pct(d.backupsEnc,
         d.backupsPlain == null || d.backupsEnc == null
           ? null : d.backupsPlain + d.backupsEnc), false],
    ["shhov_report_sched", onOff(d.reportSched),
     d.reportSched === false],
    ["shhov_report_retention", show(d.reportRetention), false],
    ["shhov_report_failures", show(d.reportFails),
     d.reportFails > 0],
    ["shhov_report_outbox", onOff(d.reportOutbox), false],
    ["shhov_tables_checked",
     d.tablesChecked == null || d.tablesTotal == null
       ? t("shhov_unknown")
       : d.tablesChecked + " / " + d.tablesTotal, false],
    ["shhov_public_write_share",
     pct(d.publicWrite, d.tablesChecked), d.publicWrite > 0],
    ["shhov_owner_share", pct(d.ownerOnly, d.tablesChecked), false],
    ["shhov_hidden_share", pct(d.hiddenTables, d.tablesChecked), false],
    ["shhov_wh_enabled_share", pct(d.whEnabled, d.whTotal), false],
    ["shhov_wh_all_share", pct(d.whAllTables, d.whEnabled),
     d.whAllTables > 0]
  ];
  var list = el("shhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.needsSetup) warnings.push(t("shhov_warn_setup"));
  if (d.bind === "public") warnings.push(t("shhov_warn_public"));
  if (d.diskLow) warnings.push(t("shhov_warn_disk"));
  if (d.adminsActive != null && d.adminsActive <= 1) {
    warnings.push(t("shhov_warn_one_admin"));
  }
  if (d.backupSched === false) warnings.push(t("shhov_warn_backup_off"));
  if (d.reportSched === false) warnings.push(t("shhov_warn_report_off"));
  if (schedFails > 0) {
    warnings.push(t("shhov_warn_failures")
      .replace("{n}", String(schedFails)));
  }
  if (d.backupsPlain > 0 && d.backupsEnc === 0) {
    warnings.push(t("shhov_warn_plain_only"));
  }
  if (riskyKeys > 0) {
    warnings.push(t("shhov_warn_keys")
      .replace("{n}", String(riskyKeys)));
  }
  if (d.publicWrite > 0) {
    warnings.push(t("shhov_warn_public_write")
      .replace("{n}", String(d.publicWrite)));
  }
  var unread = (d.tablesTotal == null || d.tablesChecked == null)
    ? 0 : d.tablesTotal - d.tablesChecked;
  if (unread > 0) {
    warnings.push(t("shhov_warn_partial")
      .replace("{n}", String(unread)));
  }
  el("shhov-verdict").textContent = warnings.length
    ? t("shhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("shhov_ok_all");
}
function loadShhOv() {
  var gate = el("shhov-gate");
  if (!state.user) {
    clearShhOv();
    gate.textContent = t("shhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearShhOv();
    gate.textContent = t("shhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("shhov-main").hidden = false;
  var seq = ++state.shhOvSeq;
  var d = { bind: null, proxy: null, needsSetup: null,
    diskLow: null, usersTotal: null, usersActive: null,
    adminsTotal: null, adminsActive: null,
    keysLive: null, keysNeverExpire: null, keysAdminScope: null,
    keysNeverUsed: null, backupSched: null, backupRetention: null,
    backupFails: null, encryption: null, backupsPlain: null,
    backupsEnc: null, reportSched: null, reportRetention: null,
    reportFails: null, reportOutbox: null,
    tablesChecked: null, tablesTotal: null, publicWrite: null,
    ownerOnly: null, hiddenTables: null,
    whTotal: null, whEnabled: null, whAllTables: null };
  state.lastShhOv = d;
  renderShhOv();
  function done() {
    if (seq !== state.shhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderShhOv();
  }
  function fail(e) {
    if (seq !== state.shhOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version) {
      d.bind = health.bind || null;
      d.proxy = health.trusted_proxy == null
        ? null : !!health.trusted_proxy;
      d.needsSetup = health.needs_setup == null
        ? null : !!health.needs_setup;
      d.diskLow = typeof health.disk_low === "boolean"
        ? health.disk_low : null;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/auth/users").then(function (data) {
    var users = Array.isArray(data) ? data : (data && data.users);
    if (Array.isArray(users)) {
      d.usersTotal = users.length; d.usersActive = 0;
      d.adminsTotal = 0; d.adminsActive = 0;
      users.forEach(function (user) {
        if (user.is_active) d.usersActive += 1;
        if (user.role === "admin") {
          d.adminsTotal += 1;
          if (user.is_active) d.adminsActive += 1;
        }
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/api-keys").then(function (data) {
    var keys = Array.isArray(data) ? data : (data && data.api_keys);
    if (Array.isArray(keys)) {
      var now = Date.now() / 1000;
      d.keysLive = 0; d.keysNeverExpire = 0;
      d.keysAdminScope = 0; d.keysNeverUsed = 0;
      keys.forEach(function (key) {
        if (key.revoked_at) return;
        var exp = Number(key.expires_at);
        if (key.expires_at && isFinite(exp) && exp <= now) return;
        d.keysLive += 1;
        if (!key.expires_at) d.keysNeverExpire += 1;
        if ((key.scopes || []).some(function (sc) {
          return String(sc).indexOf("admin:") === 0;
        })) d.keysAdminScope += 1;
        if (!key.last_used_at) d.keysNeverUsed += 1;
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    if (backup) {
      if (backup.schedule) {
        d.backupSched = !!backup.schedule.enabled;
        d.backupRetention = backup.schedule.retention == null
          ? null : backup.schedule.retention;
        d.backupFails = Array.isArray(backup.schedule.recent_failures)
          ? backup.schedule.recent_failures.length : null;
      }
      if (backup.encryption_available != null) {
        d.encryption = !!backup.encryption_available;
      }
      if (Array.isArray(backup.backups)) {
        d.backupsPlain = backup.backups.length;
      }
      if (Array.isArray(backup.encrypted_backups)) {
        d.backupsEnc = backup.encrypted_backups.length;
      }
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    if (rep && rep.schedule) {
      d.reportSched = !!rep.schedule.enabled;
      d.reportRetention = rep.schedule.retention == null
        ? null : rep.schedule.retention;
      d.reportFails = Array.isArray(rep.schedule.recent_failures)
        ? rep.schedule.recent_failures.length : null;
      d.reportOutbox = rep.schedule.deliver_outbox == null
        ? null : !!rep.schedule.deliver_outbox;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/webhooks").then(function (data) {
    var hooks = data && Array.isArray(data.webhooks)
      ? data.webhooks : null;
    if (hooks) {
      d.whTotal = hooks.length; d.whEnabled = 0; d.whAllTables = 0;
      hooks.forEach(function (hook) {
        if (!hook.enabled) return;
        d.whEnabled += 1;
        if (!Array.isArray(hook.tables) || !hook.tables.length) {
          d.whAllTables += 1;
        }
      });
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.shhOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.tablesTotal = names.length; d.tablesChecked = 0;
    d.publicWrite = 0; d.ownerOnly = 0; d.hiddenTables = 0;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.shhOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (desc0) {
            if (seq !== state.shhOvSeq) return;
            var desc = desc0 && desc0.table ? desc0.table : desc0;
            if (desc && desc.columns) {
              d.tablesChecked += 1;
              if (desc.write_rule === "public") d.publicWrite += 1;
              if (desc.owner_only) d.ownerOnly += 1;
              if (desc.columns.some(function (c) { return c.hidden; })) {
                d.hiddenTables += 1;
              }
            }
            done();
          }).catch(function (e) {
            if (seq !== state.shhOvSeq) return; /* stale: drop */
            if (e && e.status === 401) {
              chainDead = true; handleErr(e, true); return;
            }
            /* unchecked count says so */
          });
      });
    });
    return chain;
  }).catch(fail);
}
el("shhov-refresh-btn").addEventListener("click", function () {
  busy(el("shhov-refresh-btn"), loadShhOv());
});


/* Task 692: people-health overview (admin, counts-only) over
   the users list + own API keys + the latest 50 audit events +
   reports aggregate. Distinct from Task 624 #/users-overview
   (totals): this page is rates and health -- active/admin/
   member shares, account-age shape, login success rate,
   actor concentration, key-hygiene shares, report freshness.
   Payloads are reduced to counts/rates on load; names and
   emails are never stored in state or rendered, and actor
   names are transient-counted then discarded. Non-admins get
   an honest note, no fetch. A sequence guard drops responses
   landing after logout; a session-death 401 clears identity
   and redirects, never poses as unknown. */
function clearPhOv() {
  state.lastPhOv = null;
  state.phOvSeq += 1;
  var list = el("phov-list"); if (list) clear(list);
  var verdict = el("phov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("phov-main"); if (main) main.hidden = true;
}
function renderPhOv() {
  var d = state.lastPhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("phov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("phov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  function per(part, whole) {
    return (part == null || !whole)
      ? t("phov_unknown") : String(Math.round(part * 10 / whole) / 10);
  }
  var inactive = (d.total == null || d.active == null)
    ? null : d.total - d.active;
  var rows = [
    ["phov_active_share", pct(d.active, d.total), false],
    ["phov_admin_share", pct(d.admins, d.total),
     d.activeAdmins != null && d.activeAdmins <= 1],
    ["phov_member_share", pct(d.members, d.total),
     d.members === 0],
    ["phov_inactive_share", pct(inactive, d.total),
     inactive != null && d.total > 1 && inactive * 2 >= d.total],
    ["phov_new30_share", pct(d.new30, d.total), false],
    ["phov_old_share", pct(d.old, d.total), false],
    ["phov_age_span", show(d.ageSpanDays), false],
    ["phov_newest_age", show(d.newestAgeDays), false],
    ["phov_login_checked", show(d.authTotal), false],
    ["phov_login_success_rate",
     pct(d.authTotal == null || d.authFail == null
           ? null : d.authTotal - d.authFail, d.authTotal),
     d.authTotal >= 4 && d.authFail * 4 >= d.authTotal],
    ["phov_login_failures", show(d.authFail), d.authFail > 0],
    ["phov_login_failure_share", pct(d.authFail, d.authTotal),
     d.authFail > 0],
    ["phov_actor_coverage", pct(d.activePeople, d.active), false],
    ["phov_most_active_share", pct(d.mostActive, d.actShown),
     d.actShown >= 10 && d.mostActive * 5 >= d.actShown * 4],
    ["phov_auth_per_active", per(d.authTotal, d.active), false],
    ["phov_events_checked",
     d.actShown == null || d.actTotal == null
       ? t("phov_unknown") : d.actShown + " / " + d.actTotal, false],
    ["phov_keys_per_active", per(d.keysLive, d.active), false],
    ["phov_keys_live_share", pct(d.keysLive, d.keysTotal), false],
    ["phov_keys_never_expire_share",
     pct(d.keysNeverExpire, d.keysLive), d.keysNeverExpire > 0],
    ["phov_keys_admin_share",
     pct(d.keysAdminScope, d.keysLive), d.keysAdminScope > 0],
    ["phov_keys_never_used_share",
     pct(d.keysNeverUsed, d.keysLive), false],
    ["phov_keys_dead_share", pct(d.keysDead, d.keysTotal), false],
    ["phov_report_age", show(d.repAgeHours),
     d.repAgeHours != null && d.repAgeHours > 336],
    ["phov_report_active_share", pct(d.repActive, d.repTotal), false],
    ["phov_report_new_share", pct(d.repNew, d.repTotal), false]
  ];
  var list = el("phov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.activeAdmins === 0) warnings.push(t("phov_warn_no_admin"));
  else if (d.activeAdmins === 1) {
    warnings.push(t("phov_warn_one_admin"));
  }
  if (d.members === 0) warnings.push(t("phov_warn_no_member"));
  if (inactive != null && d.total > 1 && inactive * 2 >= d.total) {
    warnings.push(t("phov_warn_inactive"));
  }
  if (d.authFail > 0) {
    warnings.push(t("phov_warn_login_fail")
      .replace("{n}", String(d.authFail)));
  }
  if (d.authTotal >= 4 && d.authFail * 4 >= d.authTotal) {
    warnings.push(t("phov_warn_login_rate"));
  }
  if (d.actShown >= 10 && d.mostActive * 5 >= d.actShown * 4) {
    warnings.push(t("phov_warn_concentration"));
  }
  if (d.keysNeverExpire > 0) {
    warnings.push(t("phov_warn_never_expire")
      .replace("{n}", String(d.keysNeverExpire)));
  }
  if (d.keysAdminScope > 0) {
    warnings.push(t("phov_warn_admin_scope")
      .replace("{n}", String(d.keysAdminScope)));
  }
  if (d.repKnown && d.repAgeHours == null) {
    warnings.push(t("phov_warn_no_report"));
  } else if (d.repAgeHours != null && d.repAgeHours > 336) {
    warnings.push(t("phov_warn_report_stale"));
  }
  if (d.actTotal != null && d.actShown != null
      && d.actTotal > d.actShown) {
    warnings.push(t("phov_warn_partial")
      .replace("{n}", String(d.actShown)));
  }
  el("phov-verdict").textContent = warnings.length
    ? t("phov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("phov_ok_all");
}
function loadPhOv() {
  var gate = el("phov-gate");
  if (!state.user) {
    clearPhOv();
    gate.textContent = t("phov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearPhOv();
    gate.textContent = t("phov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("phov-main").hidden = false;
  var seq = ++state.phOvSeq;
  var d = { total: null, active: null, admins: null,
    activeAdmins: null, members: null, new30: null, old: null,
    ageSpanDays: null, newestAgeDays: null,
    authTotal: null, authFail: null, activePeople: null,
    mostActive: null, actTotal: null, actShown: null,
    keysTotal: null, keysLive: null, keysDead: null,
    keysNeverExpire: null, keysAdminScope: null,
    keysNeverUsed: null, repKnown: false, repAgeHours: null,
    repTotal: null, repActive: null, repNew: null };
  state.lastPhOv = d;
  renderPhOv();
  function done() {
    if (seq !== state.phOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderPhOv();
  }
  function fail(e) {
    if (seq !== state.phOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/api/v1/api-keys").then(function (data) {
    var keys = Array.isArray(data) ? data : (data && data.api_keys);
    if (Array.isArray(keys)) {
      var now = Date.now() / 1000;
      d.keysTotal = keys.length; d.keysLive = 0; d.keysDead = 0;
      d.keysNeverExpire = 0; d.keysAdminScope = 0;
      d.keysNeverUsed = 0;
      keys.forEach(function (key) {
        var exp = Number(key.expires_at);
        if (key.revoked_at
            || (key.expires_at && isFinite(exp) && exp <= now)) {
          d.keysDead += 1; return;
        }
        d.keysLive += 1;
        if (!key.expires_at) d.keysNeverExpire += 1;
        if ((key.scopes || []).some(function (sc) {
          return String(sc).indexOf("admin:") === 0;
        })) d.keysAdminScope += 1;
        if (!key.last_used_at) d.keysNeverUsed += 1;
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (data) {
    var events = (data && data.events) || [];
    /* Actor names are counted transiently, never stored. */
    var byActor = {};
    d.actTotal = data && data.total != null ? data.total : null;
    d.actShown = events.length;
    d.authTotal = 0; d.authFail = 0; d.mostActive = 0;
    events.forEach(function (e) {
      var head = String(e.action || "").split(".")[0];
      if (head === "auth") {
        d.authTotal += 1;
        if (!activityOk(e)) d.authFail += 1;
      }
      if (e.actor) {
        var k = String(e.actor);
        byActor[k] = (byActor[k] || 0) + 1;
        if (byActor[k] > d.mostActive) d.mostActive = byActor[k];
      }
    });
    d.activePeople = Object.keys(byActor).length;
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var users = latest.users || {};
      d.repTotal = users.total != null ? users.total : null;
      d.repActive = users.active != null ? users.active : null;
      d.repNew = users.new_in_period != null
        ? users.new_in_period : null;
      var when = Date.parse(latest.generated_at || "");
      if (!isNaN(when)) {
        d.repAgeHours = Math.max(0,
          Math.floor((Date.now() - when) / 3600000));
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/auth/users").then(function (data) {
    if (seq !== state.phOvSeq) return;
    var users = Array.isArray(data) ? data : (data && data.users);
    if (Array.isArray(users)) {
      var now = Date.now() / 1000;
      var oldest = null, newest = null;
      d.total = users.length; d.active = 0; d.admins = 0;
      d.activeAdmins = 0; d.members = 0; d.new30 = 0; d.old = 0;
      users.forEach(function (user) {
        if (user.is_active) d.active += 1;
        if (user.role === "admin") {
          d.admins += 1;
          if (user.is_active) d.activeAdmins += 1;
        } else {
          d.members += 1;
        }
        var created = Number(user.created_at);
        if (isFinite(created) && created > 0) {
          if (oldest == null || created < oldest) oldest = created;
          if (newest == null || created > newest) newest = created;
          var ageDays = (now - created) / 86400;
          if (ageDays <= 30) d.new30 += 1;
          else if (ageDays > 90) d.old += 1;
        }
      });
      if (oldest != null && newest != null) {
        d.ageSpanDays = Math.floor((newest - oldest) / 86400);
        d.newestAgeDays = Math.max(0,
          Math.floor((now - newest) / 86400));
      }
    }
    done();
  }).catch(fail);
}
el("phov-refresh-btn").addEventListener("click", function () {
  busy(el("phov-refresh-btn"), loadPhOv());
});

/* Task 696: schema-health overview (admin, counts/rates-only)
   over the existing table list + per-table describe (first 50)
   + quota aggregate + latest report totals. Distinct from
   Task 632 #/schema-overview (kind/posture totals): this page
   is rates and health -- checked coverage, required/unique/
   indexed/searchable/hidden shares, linked-table and set-null
   shares, warning density, table-limit use, report freshness.
   Describe payloads are reduced to counts at load; table and
   column names and row data are never stored or rendered. A
   sequence guard drops responses landing after logout or a
   newer load, and any 401 goes to handleErr, never unknown. */
function clearSchhOv() {
  state.lastSchhOv = null;
  state.schhOvSeq += 1;
  var list = el("schhov-list"); if (list) clear(list);
  var verdict = el("schhov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("schhov-main"); if (main) main.hidden = true;
}
function renderSchhOv() {
  var d = state.lastSchhOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("schhov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole) ? null
      : Math.round(part * 100 / whole);
  }
  function rate(part, whole) {
    var p = pct(part, whole);
    return p == null ? t("schhov_unknown")
      : show(part) + " / " + whole + " (" + p + "%)";
  }
  function avg(part, whole) {
    return (part == null || !whole) ? t("schhov_unknown")
      : (Math.round((part / whole) * 10) / 10).toFixed(1);
  }
  var coverage = pct(d.described, d.total);
  var widestPct = pct(d.widest, d.columns);
  var jsonPct = pct(d.jsonCols, d.columns);
  var hiddenPct = pct(d.hiddenCols, d.columns);
  var capPct = pct(d.total, d.maxTables);
  var repAgeH = null;
  if (d.repWhen) {
    var when = Date.parse(d.repWhen);
    if (!isNaN(when)) {
      repAgeH = Math.max(0, Math.floor((Date.now() - when) / 3600000));
    }
  }
  var rows = [
    ["schhov_coverage", rate(d.described, d.total),
     coverage != null && coverage < 100],
    ["schhov_avg_cols", avg(d.columns, d.described), false],
    ["schhov_widest_share",
     widestPct == null ? t("schhov_unknown") : widestPct + "%",
     widestPct != null && widestPct > 50],
    ["schhov_required_share", rate(d.requiredCols, d.columns),
     d.described > 0 && d.requiredCols === 0],
    ["schhov_unique_share", rate(d.uniqueCols, d.columns), false],
    ["schhov_indexed_share", rate(d.indexedCols, d.columns),
     d.columns > 0 && d.indexedCols === 0],
    ["schhov_searchable_share", rate(d.searchableCols, d.columns),
     d.textCols > 0 && d.searchableCols === 0],
    ["schhov_hidden_share", rate(d.hiddenCols, d.columns),
     hiddenPct != null && hiddenPct > 25],
    ["schhov_default_share", rate(d.defaultCols, d.columns), false],
    ["schhov_managed_share", rate(d.managedCols, d.columns), false],
    ["schhov_text_share", rate(d.textCols, d.columns), false],
    ["schhov_number_share", rate(d.numberCols, d.columns), false],
    ["schhov_bool_share", rate(d.boolCols, d.columns), false],
    ["schhov_datetime_share", rate(d.datetimeCols, d.columns), false],
    ["schhov_json_share", rate(d.jsonCols, d.columns),
     jsonPct != null && jsonPct > 50],
    ["schhov_ref_share", rate(d.refCols, d.columns), false],
    ["schhov_tables_required", rate(d.tablesRequired, d.described),
     d.described > 0 && d.tablesRequired === 0],
    ["schhov_tables_unique", rate(d.tablesUnique, d.described), false],
    ["schhov_tables_indexed", rate(d.tablesIndexed, d.described),
     d.described > 0 && d.tablesIndexed === 0],
    ["schhov_tables_searchable",
     rate(d.tablesSearchable, d.described),
     d.textCols > 0 && d.tablesSearchable === 0],
    ["schhov_tables_hidden", rate(d.tablesHidden, d.described), false],
    ["schhov_tables_ref", rate(d.tablesRef, d.described), false],
    ["schhov_self_ref", rate(d.selfRefTables, d.described), false],
    ["schhov_set_null", rate(d.setNullCols, d.refCols),
     (d.setNullCols || 0) > 0],
    ["schhov_warn_tables", rate(d.warnTables, d.described),
     (d.warnTables || 0) > 0],
    ["schhov_warn_per", avg(d.warnings, d.described),
     (d.warnings || 0) > 0],
    ["schhov_wide", rate(d.wideTables, d.described), false],
    ["schhov_narrow", rate(d.narrowTables, d.described), false],
    ["schhov_no_required", rate(d.noRequiredTables, d.described),
     d.described > 0 && d.noRequiredTables * 2 > d.described],
    ["schhov_rows_per", avg(d.allRows, d.total), false],
    ["schhov_tables_used", rate(d.tablesUsed, d.total), false],
    ["schhov_table_cap",
     capPct == null ? t("schhov_unknown")
       : show(d.total) + " / " + d.maxTables + " (" + capPct + "%)",
     capPct != null && capPct >= 80],
    ["schhov_rep_diff",
     (d.repTables == null || d.total == null)
       ? t("schhov_unknown") : String(d.total - d.repTables), false],
    ["schhov_rep_age", show(repAgeH),
     repAgeH != null && repAgeH > 336]
  ];
  var list = el("schhov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("schhov_warn_none"));
  var unread = d.total == null ? 0 : d.total - (d.described || 0);
  if (unread > 0) warnings.push(t("schhov_warn_partial")
    .replace("{n}", String(unread)));
  if (d.described > 0 && d.requiredCols === 0) {
    warnings.push(t("schhov_warn_no_required"));
  } else if (d.described > 0
      && d.noRequiredTables * 2 > d.described) {
    warnings.push(t("schhov_warn_half_no_required"));
  }
  if (jsonPct != null && jsonPct > 50) {
    warnings.push(t("schhov_warn_json"));
  }
  if (hiddenPct != null && hiddenPct > 25) {
    warnings.push(t("schhov_warn_hidden"));
  }
  if (d.textCols > 0 && d.searchableCols === 0) {
    warnings.push(t("schhov_warn_no_searchable"));
  }
  if (d.columns > 0 && d.indexedCols === 0) {
    warnings.push(t("schhov_warn_no_indexed"));
  }
  if ((d.warnings || 0) > 0) {
    warnings.push(t("schhov_warn_warnings")
      .replace("{n}", String(d.warnings)));
  }
  if ((d.setNullCols || 0) > 0) {
    warnings.push(t("schhov_warn_set_null")
      .replace("{n}", String(d.setNullCols)));
  }
  if (widestPct != null && widestPct > 50 && d.described > 1) {
    warnings.push(t("schhov_warn_concentrated"));
  }
  if (capPct != null && capPct >= 80) {
    warnings.push(t("schhov_warn_cap"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("schhov_warn_no_report"));
  if (repAgeH != null && repAgeH > 336) {
    warnings.push(t("schhov_warn_report_stale")
      .replace("{n}", String(repAgeH)));
  }
  el("schhov-verdict").textContent = warnings.length
    ? t("schhov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("schhov_ok_all");
}
function loadSchhOv() {
  var gate = el("schhov-gate");
  if (!state.user) {
    clearSchhOv();
    gate.textContent = t("schhov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSchhOv();
    gate.textContent = t("schhov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("schhov-main").hidden = false;
  var seq = ++state.schhOvSeq;
  var d = { total: null, described: null, columns: null,
            widest: null, textCols: null, numberCols: null,
            boolCols: null, datetimeCols: null, jsonCols: null,
            refCols: null, requiredCols: null, uniqueCols: null,
            indexedCols: null, searchableCols: null,
            hiddenCols: null, managedCols: null, defaultCols: null,
            tablesRequired: null, tablesUnique: null,
            tablesIndexed: null, tablesSearchable: null,
            tablesHidden: null, tablesRef: null,
            selfRefTables: null, setNullCols: null,
            warnTables: null, warnings: null, wideTables: null,
            narrowTables: null, noRequiredTables: null,
            allRows: null, tablesUsed: null, maxTables: null,
            repTables: null, repWhen: null, repKnown: false };
  state.lastSchhOv = d;
  renderSchhOv();
  function num(v) {
    return typeof v === "number" && isFinite(v) ? v : null;
  }
  function done() {
    if (seq !== state.schhOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSchhOv();
  }
  function fail(e) {
    if (seq !== state.schhOvSeq) return;
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var totals = latest.totals || {};
      d.repTables = num(totals.tables);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/quota").then(function (data) {
    if (seq !== state.schhOvSeq) return;
    var q = data && data.quota ? data.quota : data;
    if (q) {
      var caps = q.caps || {}, all = q.all || {};
      d.allRows = num(all.rows);
      d.maxTables = num(caps.max_tables);
      if (Array.isArray(q.table_totals)) {
        d.tablesUsed = 0;
        q.table_totals.forEach(function (row) {
          if ((num(row.bytes) || 0) > 0
              || (num(row.rows) || 0) > 0) d.tablesUsed += 1;
        });
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.schhOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.total = names.length;
    ["described", "columns", "textCols", "numberCols", "boolCols",
     "datetimeCols", "jsonCols", "refCols", "requiredCols",
     "uniqueCols", "indexedCols", "searchableCols", "hiddenCols",
     "managedCols", "defaultCols", "tablesRequired", "tablesUnique",
     "tablesIndexed", "tablesSearchable", "tablesHidden",
     "tablesRef", "selfRefTables", "setNullCols", "warnTables",
     "warnings", "wideTables", "narrowTables",
     "noRequiredTables"].forEach(function (k) { d[k] = 0; });
    done();
    var chain = Promise.resolve();
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (seq !== state.schhOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (resp2) {
            if (seq !== state.schhOvSeq) return;
            var desc = resp2 && resp2.table ? resp2.table : resp2;
            if (!desc || !Array.isArray(desc.columns)) return;
            var cols = desc.columns;
            d.described += 1;
            d.columns += cols.length;
            if (d.widest == null || cols.length > d.widest) {
              d.widest = cols.length;
            }
            if (cols.length >= 10) d.wideTables += 1;
            if (cols.length <= 2) d.narrowTables += 1;
            var tableWarn = (desc.warnings || []).length;
            d.warnings += tableWarn;
            if (tableWarn > 0) d.warnTables += 1;
            var tReq = 0, tUni = 0, tIdx = 0, tSea = 0, tHid = 0;
            var tRef = 0, tSelf = false;
            cols.forEach(function (c) {
              if (c.type === "text") d.textCols += 1;
              else if (c.type === "int" || c.type === "real") {
                d.numberCols += 1;
              } else if (c.type === "bool") d.boolCols += 1;
              else if (c.type === "datetime") d.datetimeCols += 1;
              else if (c.type === "json") d.jsonCols += 1;
              else if (c.type === "reference") {
                d.refCols += 1; tRef += 1;
                if (c.references === name) tSelf = true;
                if (c.on_delete === "set_null") d.setNullCols += 1;
              }
              if (c.required) { d.requiredCols += 1; tReq += 1; }
              if (c.unique) { d.uniqueCols += 1; tUni += 1; }
              if (c.indexed) { d.indexedCols += 1; tIdx += 1; }
              if (c.searchable) { d.searchableCols += 1; tSea += 1; }
              if (c.hidden) { d.hiddenCols += 1; tHid += 1; }
              if (c.writable === false) d.managedCols += 1;
              if (c.has_default) d.defaultCols += 1;
            });
            if (tReq > 0) d.tablesRequired += 1;
            else d.noRequiredTables += 1;
            if (tUni > 0) d.tablesUnique += 1;
            if (tIdx > 0) d.tablesIndexed += 1;
            if (tSea > 0) d.tablesSearchable += 1;
            if (tHid > 0) d.tablesHidden += 1;
            if (tRef > 0) d.tablesRef += 1;
            if (tSelf) d.selfRefTables += 1;
            done();
          }).catch(fail);
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.schhOvSeq) handleErr(e, true);
  });
}
el("schhov-refresh-btn").addEventListener("click", function () {
  busy(el("schhov-refresh-btn"), loadSchhOv());
});
/* Task 704: Hindi storage-health overview (admin, counts/rates).
   Quota/files/backup/health/reports aggregates reduced to
   counts, sizes and times at load; table, file and backup
   names are never stored or rendered. A sequence guard drops
   responses landing after logout or a newer load, and any 401
   goes to handleErr, never unknown. */
function clearSthOv() {
  state.lastSthOv = null;
  state.sthOvSeq += 1;
  var list = el("sthov-list"); if (list) clear(list);
  var verdict = el("sthov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("sthov-main"); if (main) main.hidden = true;
}
function renderSthOv() {
  var d = state.lastSthOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("sthov_unknown") : String(v);
  }
  function size(v) {
    return v == null ? t("sthov_unknown") : humanSize(v);
  }
  function pct(part, whole) {
    return (part == null || !whole) ? null
      : Math.round(part * 100 / whole);
  }
  function rate(part, whole) {
    var p = pct(part, whole);
    return p == null ? t("sthov_unknown")
      : show(part) + " / " + whole + " (" + p + "%)";
  }
  function capped(part, cap, fmt) {
    var p = pct(part, cap);
    return part == null ? t("sthov_unknown")
      : fmt(part) + " / " + (cap == null ? t("sthov_unknown") : fmt(cap))
        + (p == null ? "" : " (" + p + "%)");
  }
  function avg(part, whole) {
    return (part == null || !whole) ? t("sthov_unknown")
      : (Math.round((part / whole) * 10) / 10).toFixed(1);
  }
  var rowsCapPct = pct(d.ownRows, d.capRows);
  var bytesCapPct = pct(d.ownBytes, d.capBytes);
  var largestPct = pct(d.largestTableBytes, d.allBytes);
  var emptyTables = (d.tablesTotal == null || d.tablesUsed == null)
    ? null : d.tablesTotal - d.tablesUsed;
  var emptyPct = pct(emptyTables, d.tablesTotal);
  var largestFilePct = pct(d.filesLargest, d.filesBytes);
  var oldPct = pct(d.filesOld, d.filesChecked);
  var spanDays = null, newestAgeH = null, oldestAgeD = null;
  if (d.filesOldest && d.filesNewest) {
    var o = Date.parse(d.filesOldest), n = Date.parse(d.filesNewest);
    if (isFinite(o) && isFinite(n)) {
      spanDays = Math.max(0, Math.floor((n - o) / 86400000));
      newestAgeH = Math.max(0, Math.floor((Date.now() - n) / 3600000));
      oldestAgeD = Math.max(0, Math.floor((Date.now() - o) / 86400000));
    }
  }
  var repAgeH = null;
  if (d.repWhen) {
    var when = Date.parse(d.repWhen);
    if (isFinite(when)) {
      repAgeH = Math.max(0, Math.floor((Date.now() - when) / 3600000));
    }
  }
  var rows = [
    ["sthov_disk", d.diskLow == null ? t("sthov_unknown")
       : t(d.diskLow ? "sthov_disk_low" : "sthov_disk_ok"), !!d.diskLow],
    ["sthov_own_rows_cap", capped(d.ownRows, d.capRows, String),
     rowsCapPct != null && rowsCapPct >= 80],
    ["sthov_own_bytes_cap", capped(d.ownBytes, d.capBytes, humanSize),
     bytesCapPct != null && bytesCapPct >= 80],
    ["sthov_all_rows", show(d.allRows), false],
    ["sthov_all_bytes", size(d.allBytes), false],
    ["sthov_bytes_per_row",
     (d.allBytes == null || !d.allRows) ? t("sthov_unknown")
       : humanSize(Math.round(d.allBytes / d.allRows)), false],
    ["sthov_tables_used", rate(d.tablesUsed, d.tablesTotal), false],
    ["sthov_empty_tables", rate(emptyTables, d.tablesTotal),
     emptyPct != null && emptyPct > 50],
    ["sthov_largest_share",
     largestPct == null ? t("sthov_unknown") : largestPct + "%",
     largestPct != null && largestPct > 50 && d.tablesUsed > 1],
    ["sthov_avg_table_bytes",
     (d.allBytes == null || !d.tablesTotal) ? t("sthov_unknown")
       : humanSize(Math.round(d.allBytes / d.tablesTotal)), false],
    ["sthov_avg_table_rows", avg(d.allRows, d.tablesTotal), false],
    ["sthov_table_cap_use", rate(d.tablesTotal, d.maxTables),
     pct(d.tablesTotal, d.maxTables) >= 80],
    ["sthov_files_checked", show(d.filesChecked),
     d.filesChecked != null && d.filesChecked >= 100],
    ["sthov_files_size", size(d.filesBytes), false],
    ["sthov_files_avg", size(d.filesAvg), false],
    ["sthov_files_largest_share",
     largestFilePct == null ? t("sthov_unknown") : largestFilePct + "%",
     largestFilePct != null && largestFilePct > 50
       && d.filesChecked > 1],
    ["sthov_files_large_share", rate(d.filesLarge, d.filesChecked),
     (d.filesLarge || 0) > 0],
    ["sthov_files_zero_share", rate(d.filesZero, d.filesChecked),
     (d.filesZero || 0) > 0],
    ["sthov_files_new_share", rate(d.filesNew30, d.filesChecked), false],
    ["sthov_files_mid_share", rate(d.filesMid, d.filesChecked), false],
    ["sthov_files_old_share", rate(d.filesOld, d.filesChecked),
     oldPct != null && oldPct > 50],
    ["sthov_files_span", show(spanDays), false],
    ["sthov_files_newest_age", show(newestAgeH), false],
    ["sthov_files_oldest_age", show(oldestAgeD), false],
    ["sthov_backup_total", show(d.backupTotal), d.backupTotal === 0],
    ["sthov_backup_enc_share", rate(d.backupEnc, d.backupTotal),
     d.backupTotal > 0 && d.backupEnc === 0],
    ["sthov_backup_sched", d.backupSchedOn == null ? t("sthov_unknown")
       : t(d.backupSchedOn ? "sthov_on" : "sthov_off"),
     d.backupSchedOn === false],
    ["sthov_backup_sched_share",
     rate(d.backupScheduled, d.backupTotal), false],
    ["sthov_backup_sched_avg",
     (d.backupScheduledBytes == null || !d.backupScheduled)
       ? t("sthov_unknown")
       : humanSize(Math.round(
           d.backupScheduledBytes / d.backupScheduled)), false],
    ["sthov_backup_failures", show(d.backupFailures),
     (d.backupFailures || 0) > 0],
    ["sthov_encryption", d.encryption == null ? t("sthov_unknown")
       : t(d.encryption ? "sthov_on" : "sthov_off"), false],
    ["sthov_rep_files_diff",
     (d.repFiles == null || d.filesChecked == null)
       ? t("sthov_unknown") : String(d.filesChecked - d.repFiles), false],
    ["sthov_rep_bytes_diff",
     (d.repBytes == null || d.filesBytes == null)
       ? t("sthov_unknown")
       : humanSize(Math.abs(d.filesBytes - d.repBytes)), false],
    ["sthov_rep_new_share", rate(d.repNew, d.repFiles), false],
    ["sthov_rep_age", show(repAgeH), repAgeH != null && repAgeH > 336]
  ];
  var list = el("sthov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.diskLow) warnings.push(t("sthov_warn_disk"));
  if (rowsCapPct != null && rowsCapPct >= 80) {
    warnings.push(t("sthov_warn_cap_rows"));
  }
  if (bytesCapPct != null && bytesCapPct >= 80) {
    warnings.push(t("sthov_warn_cap_bytes"));
  }
  if (largestPct != null && largestPct > 50 && d.tablesUsed > 1) {
    warnings.push(t("sthov_warn_concentrated"));
  }
  if (emptyPct != null && emptyPct > 50) {
    warnings.push(t("sthov_warn_empty"));
  }
  if ((d.filesLarge || 0) > 0) {
    warnings.push(t("sthov_warn_large")
      .replace("{n}", String(d.filesLarge)));
  }
  if ((d.filesZero || 0) > 0) {
    warnings.push(t("sthov_warn_zero")
      .replace("{n}", String(d.filesZero)));
  }
  if (oldPct != null && oldPct > 50) warnings.push(t("sthov_warn_old"));
  if (d.backupTotal === 0) warnings.push(t("sthov_warn_no_backup"));
  else if (d.backupTotal > 0 && d.backupEnc === 0) {
    warnings.push(t("sthov_warn_plain"));
  }
  if (d.backupSchedOn === false) warnings.push(t("sthov_warn_sched_off"));
  if ((d.backupFailures || 0) > 0) {
    warnings.push(t("sthov_warn_failures")
      .replace("{n}", String(d.backupFailures)));
  }
  if (d.filesChecked != null && d.filesChecked >= 100) {
    warnings.push(t("sthov_warn_partial"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("sthov_warn_no_report"));
  if (repAgeH != null && repAgeH > 336) {
    warnings.push(t("sthov_warn_report_stale")
      .replace("{n}", String(repAgeH)));
  }
  el("sthov-verdict").textContent = warnings.length
    ? t("sthov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("sthov_ok_all");
}
function loadSthOv() {
  var gate = el("sthov-gate");
  if (!state.user) {
    clearSthOv();
    gate.textContent = t("sthov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSthOv();
    gate.textContent = t("sthov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("sthov-main").hidden = false;
  var seq = ++state.sthOvSeq;
  var d = { diskLow: null, ownRows: null, ownBytes: null,
            capRows: null, capBytes: null, maxTables: null,
            allRows: null, allBytes: null, tablesTotal: null,
            tablesUsed: null, largestTableBytes: null,
            filesChecked: null, filesBytes: null, filesAvg: null,
            filesLargest: null, filesLarge: null, filesZero: null,
            filesNew30: null, filesMid: null, filesOld: null,
            filesOldest: null, filesNewest: null,
            backupTotal: null, backupEnc: null,
            backupSchedOn: null, backupScheduled: null,
            backupScheduledBytes: null, backupFailures: null,
            encryption: null, repKnown: false, repFiles: null,
            repBytes: null, repNew: null, repWhen: null };
  state.lastSthOv = d;
  renderSthOv();
  function done() {
    if (seq !== state.sthOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSthOv();
  }
  function fail(e) {
    if (seq !== state.sthOvSeq) return;
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/files?limit=100").then(function (resp) {
    var files = Array.isArray(resp) ? resp : (resp && resp.files) || [];
    var now = Date.now();
    d.filesChecked = files.length;
    d.filesBytes = 0; d.filesLargest = 0; d.filesLarge = 0;
    d.filesZero = 0; d.filesNew30 = 0; d.filesMid = 0; d.filesOld = 0;
    files.forEach(function (f) {
      var n = num(f.size);
      n = (n == null || n < 0) ? 0 : n;
      d.filesBytes += n;
      if (n > d.filesLargest) d.filesLargest = n;
      if (n >= 1024 * 1024) d.filesLarge += 1;
      if (n === 0) d.filesZero += 1;
      var created = String(f.created_at || "");
      if (created) {
        if (!d.filesOldest || created < d.filesOldest) {
          d.filesOldest = created;
        }
        if (!d.filesNewest || created > d.filesNewest) {
          d.filesNewest = created;
        }
        var when = Date.parse(created);
        if (isFinite(when)) {
          var ageDays = (now - when) / 86400000;
          if (ageDays <= 30) d.filesNew30 += 1;
          else if (ageDays <= 90) d.filesMid += 1;
          else d.filesOld += 1;
        }
      }
    });
    d.filesAvg = files.length
      ? Math.round(d.filesBytes / files.length) : null;
    if (!files.length) d.filesLargest = null;
    done();
  }).catch(fail);
  api("GET", "/api/v1/backup").then(function (backup) {
    var plain = backup && Array.isArray(backup.backups)
      ? backup.backups.length : null;
    var enc = backup && Array.isArray(backup.encrypted_backups)
      ? backup.encrypted_backups.length : null;
    d.backupEnc = enc;
    d.backupTotal = (plain == null || enc == null) ? null : plain + enc;
    if (backup && backup.encryption_available != null) {
      d.encryption = !!backup.encryption_available;
    }
    var sched = backup && backup.schedule ? backup.schedule : null;
    if (sched) {
      d.backupSchedOn = !!sched.enabled;
      d.backupScheduled = num(sched.scheduled_count);
      d.backupScheduledBytes = num(sched.scheduled_total_bytes);
      d.backupFailures = Array.isArray(sched.recent_failures)
        ? sched.recent_failures.length : null;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var files = latest.files || {};
      d.repFiles = num(files.total);
      d.repBytes = num(files.total_bytes);
      d.repNew = num(files.new_in_period);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/quota").then(function (data) {
    if (seq !== state.sthOvSeq) return;
    var q = data && data.quota ? data.quota : data;
    if (q) {
      var own = q.own || {}, caps = q.caps || {}, all = q.all || {};
      d.ownRows = num(own.rows); d.ownBytes = num(own.bytes);
      d.capRows = num(caps.max_owner_rows);
      d.capBytes = num(caps.max_owner_bytes);
      d.maxTables = num(caps.max_tables);
      d.allRows = num(all.rows); d.allBytes = num(all.bytes);
      if (Array.isArray(q.table_totals)) {
        d.tablesTotal = q.table_totals.length;
        d.tablesUsed = 0; d.largestTableBytes = 0;
        q.table_totals.forEach(function (row) {
          var bytes = num(row.bytes) || 0;
          if (bytes > 0 || (num(row.rows) || 0) > 0) {
            d.tablesUsed += 1;
          }
          if (bytes > d.largestTableBytes) {
            d.largestTableBytes = bytes;
          }
        });
        if (!q.table_totals.length) d.largestTableBytes = null;
      }
    }
    done();
  }).catch(function (e) {
    if (seq === state.sthOvSeq) handleErr(e, true);
  });
}
el("sthov-refresh-btn").addEventListener("click", function () {
  busy(el("sthov-refresh-btn"), loadSthOv());
});


/* Task 708: jobs-queue overview (admin, counts/rates/times-only)
   over the existing jobs aggregate (GET /api/v1/jobs, latest 50),
   admin health detail (GET /health) and latest report job totals
   (GET /api/v1/reports): due-now backlog, wait age, finish pace,
   duration shape, retry burden, kind concentration and schedule
   cadence ahead. Payloads are reduced to counts at load; job and
   schedule names and error text are never stored in state or
   rendered (kind names counted transiently, then discarded).
   Distinct from Task 576 #/jobs-overview (state counts) and
   Task 644 #/jobs-health-overview (success rate). Non-admins:
   honest note, no fetch. A sequence guard drops responses
   landing after logout; session death goes to handleErr. */
function clearJqOv() {
  state.lastJqOv = null;
  state.jqOvSeq += 1;
  var list = el("jqov-list"); if (list) clear(list);
  var verdict = el("jqov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("jqov-main"); if (main) main.hidden = true;
}
function renderJqOv() {
  var d = state.lastJqOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("jqov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole) ? null
      : Math.round(part * 100 / whole);
  }
  function pctText(part, whole) {
    var p = pct(part, whole);
    return p == null ? t("jqov_unknown") : p + "%";
  }
  var deadPct = pct(d.dead, d.total);
  var rows = [
    ["jqov_checked", show(d.checked), false],
    ["jqov_total", show(d.total), false],
    ["jqov_queued_share", pctText(d.queued, d.total), false],
    ["jqov_running_share", pctText(d.running, d.total), false],
    ["jqov_done_share", pctText(d.done, d.total), false],
    ["jqov_dead_share", pctText(d.dead, d.total),
     deadPct != null && deadPct >= 25],
    ["jqov_due_now", show(d.dueNow), (d.dueNow || 0) > 0],
    ["jqov_future", show(d.future), false],
    ["jqov_next_due",
     d.nextDue ? fmtEpoch(d.nextDue) : t("jqov_unknown"), false],
    ["jqov_wait_avg", show(d.waitAvgMin), false],
    ["jqov_wait_max", show(d.waitMaxMin),
     (d.waitMaxMin || 0) > 60],
    ["jqov_running_age_max", show(d.runningAgeMaxMin),
     (d.runningAgeMaxMin || 0) > 60],
    ["jqov_finished_1h", show(d.finished1h), false],
    ["jqov_finished_24h", show(d.finished24h), false],
    ["jqov_throughput", show(d.throughput), false],
    ["jqov_duration_avg", show(d.durationAvgMin), false],
    ["jqov_duration_max", show(d.durationMaxMin), false],
    ["jqov_attempts_total", show(d.attemptsTotal), false],
    ["jqov_attempts_per", show(d.attemptsPer), false],
    ["jqov_near_limit", show(d.nearLimit), (d.nearLimit || 0) > 0],
    ["jqov_timeout_avg", show(d.timeoutAvg), false],
    ["jqov_timeout_max", show(d.timeoutMax), false],
    ["jqov_kinds", show(d.kinds), false],
    ["jqov_top_kind_share", pctText(d.topKind, d.checked), false],
    ["jqov_sched_on",
     d.schedTotal == null ? t("jqov_unknown")
       : show(d.schedOn) + " / " + d.schedTotal,
     d.schedTotal > 0 && d.schedOn === 0],
    ["jqov_sched_next_1h", show(d.schedNext1h), false],
    ["jqov_sched_next_24h", show(d.schedNext24h), false],
    ["jqov_sched_overdue", show(d.schedOverdue),
     (d.schedOverdue || 0) > 0],
    ["jqov_interval_min", show(d.intervalMinH), false],
    ["jqov_interval_max", show(d.intervalMaxH), false],
    ["jqov_daily_share", pctText(d.schedDaily, d.schedTotal), false],
    ["jqov_zombie", show(d.zombie), (d.zombie || 0) > 0],
    ["jqov_recovered", show(d.recovered), false],
    ["jqov_uptime_h", show(d.uptimeH), false],
    ["jqov_rep_jobs",
     (d.repDone == null && d.repDead == null) ? t("jqov_unknown")
       : show(d.repDone) + " / " + show(d.repDead), false],
    ["jqov_rep_when",
     d.repWhen ? fmtIso(d.repWhen) : t("jqov_unknown"), false]
  ];
  var list = el("jqov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("jqov_warn_none"));
  if (d.dueNow) {
    warnings.push(t("jqov_warn_due").replace("{n}", String(d.dueNow)));
  }
  if ((d.waitMaxMin || 0) > 60) warnings.push(t("jqov_warn_wait"));
  if ((d.runningAgeMaxMin || 0) > 60) {
    warnings.push(t("jqov_warn_running"));
  }
  if (deadPct != null && deadPct >= 25) {
    warnings.push(t("jqov_warn_dead"));
  }
  if (d.nearLimit) {
    warnings.push(t("jqov_warn_near")
      .replace("{n}", String(d.nearLimit)));
  }
  if (d.schedOverdue) {
    warnings.push(t("jqov_warn_overdue")
      .replace("{n}", String(d.schedOverdue)));
  }
  if (d.schedTotal > 0 && d.schedOn === 0) {
    warnings.push(t("jqov_warn_sched_off"));
  }
  if (d.zombie) {
    warnings.push(t("jqov_warn_zombie").replace("{n}", String(d.zombie)));
  }
  if (d.checked != null && d.checked >= 50) {
    warnings.push(t("jqov_warn_partial"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("jqov_warn_no_report"));
  el("jqov-verdict").textContent = warnings.length
    ? t("jqov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("jqov_ok_all");
}
function loadJqOv() {
  var gate = el("jqov-gate");
  if (!state.user) {
    clearJqOv();
    gate.textContent = t("jqov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearJqOv();
    gate.textContent = t("jqov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("jqov-main").hidden = false;
  var seq = ++state.jqOvSeq;
  var d = { checked: null, total: null, queued: null, running: null,
            done: null, dead: null, dueNow: null, future: null,
            nextDue: null, waitAvgMin: null, waitMaxMin: null,
            runningAgeMaxMin: null, finished1h: null,
            finished24h: null, throughput: null,
            durationAvgMin: null, durationMaxMin: null,
            attemptsTotal: null, attemptsPer: null, nearLimit: null,
            timeoutAvg: null, timeoutMax: null, kinds: null,
            topKind: null, schedTotal: null, schedOn: null,
            schedNext1h: null, schedNext24h: null,
            schedOverdue: null, intervalMinH: null,
            intervalMaxH: null, schedDaily: null, zombie: null,
            recovered: null, uptimeH: null, repKnown: false,
            repDone: null, repDead: null, repWhen: null };
  state.lastJqOv = d;
  renderJqOv();
  function done() {
    if (seq !== state.jqOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderJqOv();
  }
  function fail(e) {
    if (seq !== state.jqOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version) {
      var up = num(health.uptime_seconds);
      d.uptimeH = up == null ? null : Math.floor(up / 360) / 10;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var jobs = latest.jobs || {};
      d.repDone = num(jobs.done);
      d.repDead = num(jobs.dead);
      d.repWhen = latest.generated_at || null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/jobs").then(function (data) {
    if (seq !== state.jqOvSeq) return;
    var counts = (data && data.counts) || {};
    d.queued = num(counts.queued); d.running = num(counts.running);
    d.done = num(counts.done); d.dead = num(counts.dead);
    d.total = (d.queued == null || d.running == null
               || d.done == null || d.dead == null)
      ? null : d.queued + d.running + d.done + d.dead;
    d.zombie = num(data && data.zombie_count);
    var rec = (data && data.recovered) || {};
    d.recovered = (num(rec.requeued) || 0)
      + (num(rec.dead_lettered) || 0);
    /* Kind names are counted transiently, never kept in state. */
    var kindCounts = {};
    var jobs = (data && Array.isArray(data.jobs)) ? data.jobs : [];
    var nowSec = Date.now() / 1000;
    d.checked = jobs.length;
    d.dueNow = 0; d.future = 0; d.nearLimit = 0;
    d.finished1h = 0; d.finished24h = 0; d.attemptsTotal = 0;
    var waitSum = 0, waitN = 0, waitMax = 0, runAgeMax = 0;
    var durSum = 0, durN = 0, durMax = 0, finishedN = 0;
    var timeoutSum = 0, timeoutN = 0, timeoutMax = 0;
    var oldestCreated = null, newestFinished = null;
    jobs.forEach(function (job) {
      var kind = String(job.name || "");
      if (kind) kindCounts[kind] = (kindCounts[kind] || 0) + 1;
      var att = num(job.attempts) || 0;
      var maxRet = num(job.max_retries);
      d.attemptsTotal += att;
      if (maxRet != null && maxRet > 0 && att >= maxRet
          && job.status !== "done" && job.status !== "dead") {
        d.nearLimit += 1;
      }
      var timeout = num(job.timeout_seconds);
      if (timeout != null && timeout > 0) {
        timeoutSum += timeout; timeoutN += 1;
        if (timeout > timeoutMax) timeoutMax = timeout;
      }
      var created = num(job.created_at);
      var runAt = num(job.run_at);
      var finished = num(job.finished_at);
      if (created != null && created > 0
          && (oldestCreated == null || created < oldestCreated)) {
        oldestCreated = created;
      }
      if (job.status === "queued") {
        var due = (runAt != null && runAt > 0) ? runAt : created;
        if (due != null && due <= nowSec) d.dueNow += 1;
        else {
          d.future += 1;
          if (due != null && (!d.nextDue || due < d.nextDue)) {
            d.nextDue = due;
          }
        }
        if (created != null && created > 0 && nowSec > created) {
          var wait = nowSec - created;
          waitSum += wait; waitN += 1;
          if (wait > waitMax) waitMax = wait;
        }
      }
      if (job.status === "running" && created != null
          && created > 0 && nowSec > created) {
        if (nowSec - created > runAgeMax) runAgeMax = nowSec - created;
      }
      if ((job.status === "done" || job.status === "dead")
          && finished != null && finished > 0) {
        finishedN += 1;
        if (nowSec - finished <= 3600) d.finished1h += 1;
        if (nowSec - finished <= 86400) d.finished24h += 1;
        if (newestFinished == null || finished > newestFinished) {
          newestFinished = finished;
        }
        if (created != null && finished > created) {
          var dur = finished - created;
          durSum += dur; durN += 1;
          if (dur > durMax) durMax = dur;
        }
      }
    });
    d.kinds = Object.keys(kindCounts).length;
    d.topKind = 0;
    Object.keys(kindCounts).forEach(function (kind) {
      if (kindCounts[kind] > d.topKind) d.topKind = kindCounts[kind];
    });
    if (waitN) {
      d.waitAvgMin = Math.round(waitSum / waitN / 6) / 10;
      d.waitMaxMin = Math.round(waitMax / 6) / 10;
    }
    if (runAgeMax) d.runningAgeMaxMin = Math.round(runAgeMax / 6) / 10;
    if (durN) {
      d.durationAvgMin = Math.round(durSum / durN / 6) / 10;
      d.durationMaxMin = Math.round(durMax / 6) / 10;
    }
    if (finishedN) {
      d.attemptsPer = Math.round(d.attemptsTotal / finishedN * 10) / 10;
    }
    if (timeoutN) {
      d.timeoutAvg = Math.round(timeoutSum / timeoutN);
      d.timeoutMax = Math.round(timeoutMax);
    }
    if (finishedN && oldestCreated != null && newestFinished != null
        && newestFinished > oldestCreated) {
      var spanDays = (newestFinished - oldestCreated) / 86400;
      if (spanDays > 0) {
        d.throughput = Math.round(finishedN / spanDays * 10) / 10;
      }
    }
    var schedules = (data && Array.isArray(data.schedules))
      ? data.schedules : [];
    d.schedTotal = schedules.length;
    d.schedOn = 0; d.schedNext1h = 0; d.schedNext24h = 0;
    d.schedOverdue = 0; d.schedDaily = 0;
    var intervalMin = null, intervalMax = null;
    schedules.forEach(function (sched) {
      if (sched.daily_at) d.schedDaily += 1;
      var interval = num(sched.interval_seconds);
      if (interval != null && interval > 0) {
        if (intervalMin == null || interval < intervalMin) {
          intervalMin = interval;
        }
        if (intervalMax == null || interval > intervalMax) {
          intervalMax = interval;
        }
      }
      if (sched.enabled) {
        d.schedOn += 1;
        var next = num(sched.next_run);
        if (next != null && next > 0) {
          if (next < nowSec) d.schedOverdue += 1;
          else if (next - nowSec <= 3600) d.schedNext1h += 1;
          if (next >= nowSec && next - nowSec <= 86400) {
            d.schedNext24h += 1;
          }
        }
      }
    });
    if (intervalMin != null) {
      d.intervalMinH = Math.round(intervalMin / 360) / 10;
      d.intervalMaxH = Math.round(intervalMax / 360) / 10;
    }
    done();
  }).catch(function (e) {
    if (seq === state.jqOvSeq) handleErr(e, true);
  });
}
el("jqov-refresh-btn").addEventListener("click", function () {
  busy(el("jqov-refresh-btn"), loadJqOv());
});

/* Task 716: backup restore-readiness overview (admin, counts/
   rates/sizes/times) over the backup aggregate + health disk
   state + latest report backup figures + latest-50 audit
   backup/restore events: copy mix, days of cover, newest-copy
   age vs cadence, next-copy timing, failure burden, whether a
   restore is on record. Distinct from Task 584
   #/backups-overview and Task 648 #/backup-health-overview.
   Backup names and error text never stored or rendered; audit
   actors counted transiently and discarded. Non-admins: honest
   note, no fetch. Sequence guard + session-death to handleErr. */
function clearBrOv() {
  state.lastBrOv = null;
  state.brOvSeq += 1;
  var list = el("brov-list"); if (list) clear(list);
  var verdict = el("brov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("brov-main"); if (main) main.hidden = true;
}
function renderBrOv() {
  var d = state.lastBrOv;
  if (!d) return;
  function show(v) { return v == null ? t("brov_unknown") : String(v); }
  function pct(v) { return v == null ? t("brov_unknown") : v + "%"; }
  function size(v) { return v == null ? t("brov_unknown") : humanSize(v); }
  function when(v) { return v ? fmtIso(v) : t("brov_unknown"); }
  var stale = d.ageCadence != null && d.ageCadence > 2;
  var rows = [
    ["brov_total", d.total == null ? t("brov_unknown")
       : d.total + " (" + show(d.plain) + " / " + show(d.enc) + ")",
     d.total === 0 || d.total === 1],
    ["brov_enc_share", pct(d.encPct), d.total > 0 && d.enc === 0],
    ["brov_plain_share", pct(d.plainPct), false],
    ["brov_scheduled", show(d.scheduled), false],
    ["brov_manual", show(d.manual), false],
    ["brov_sched_share", pct(d.schedPct), false],
    ["brov_retention", show(d.retention), false],
    ["brov_retention_fill", pct(d.fillPct),
     d.fillPct != null && d.fillPct >= 100],
    ["brov_cover_days", show(d.coverDays), false],
    ["brov_sched", d.schedOn == null ? t("brov_unknown")
       : t(d.schedOn ? "brov_on" : "brov_off"), d.schedOn === false],
    ["brov_cadence", d.cadence === "weekly" ? t("brov_weekly")
       : d.cadence === "daily" ? t("brov_daily")
       : t("brov_unknown"), false],
    ["brov_last_age", show(d.lastAgeHours), stale],
    ["brov_age_cadence", show(d.ageCadence), stale],
    ["brov_last_size", size(d.lastSize), false],
    ["brov_sched_bytes", size(d.scheduledBytes), false],
    ["brov_avg_size", size(d.avgBytes), false],
    ["brov_next_in", show(d.nextInHours),
     d.nextInHours != null && d.nextInHours < 0],
    ["brov_overdue_h", show(d.overdueHours),
     (d.overdueHours || 0) > 0],
    ["brov_failures", show(d.failures), (d.failures || 0) > 0],
    ["brov_last_run", d.lastRunStatus
       ? t("status_" + d.lastRunStatus) : t("brov_unknown"),
     d.lastRunStatus === "dead"],
    ["brov_last_attempts", show(d.lastRunAttempts), false],
    ["brov_encryption", d.encryptionAvailable === true
       ? t("brov_enc_yes")
       : d.encryptionAvailable === false ? t("brov_enc_no")
       : t("brov_unknown"), false],
    ["brov_disk", d.diskLow == null ? t("brov_unknown")
       : t(d.diskLow ? "brov_disk_low" : "brov_disk_ok"), !!d.diskLow],
    ["brov_audit_checked", show(d.auditChecked), false],
    ["brov_audit_backup",
     (d.auditOk == null || d.auditFail == null) ? t("brov_unknown")
       : d.auditOk + " / " + d.auditFail, (d.auditFail || 0) > 0],
    ["brov_audit_rate", pct(d.auditRate), false],
    ["brov_restore_events", show(d.restoreEvents),
     d.restoreEvents === 0 && d.total > 0],
    ["brov_restore_ok", show(d.restoreOk), false],
    ["brov_actors", show(d.auditActors), false],
    ["brov_rep_sched", show(d.repScheduled), false],
    ["brov_rep_diff", show(d.repDiff), false],
    ["brov_rep_age", show(d.repAgeHours), false],
    ["brov_rep_failures", show(d.repFailures),
     (d.repFailures || 0) > 0],
    ["brov_rep_when", when(d.repWhen), false]
  ];
  var list = el("brov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("brov_warn_none"));
  if (d.total === 1) warnings.push(t("brov_warn_single"));
  if (d.total > 0 && d.enc === 0) warnings.push(t("brov_warn_plain_only"));
  if (d.schedOn === false) warnings.push(t("brov_warn_sched_off"));
  if (stale) warnings.push(t("brov_warn_stale"));
  if ((d.overdueHours || 0) > 0) warnings.push(t("brov_warn_overdue"));
  if (d.failures) warnings.push(t("brov_warn_failures")
    .replace("{n}", String(d.failures)));
  if (d.auditFail) warnings.push(t("brov_warn_audit_fail")
    .replace("{n}", String(d.auditFail)));
  if (d.restoreEvents === 0 && d.total > 0) {
    warnings.push(t("brov_warn_no_restore"));
  }
  if (d.fillPct != null && d.fillPct >= 100) {
    warnings.push(t("brov_warn_retention_full"));
  }
  if (d.diskLow) warnings.push(t("brov_warn_disk"));
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("brov_warn_partial"));
  }
  if (d.repKnown && !d.repWhen) warnings.push(t("brov_warn_no_report"));
  el("brov-verdict").textContent = warnings.length
    ? t("brov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("brov_ok_all");
}
function loadBrOv() {
  var gate = el("brov-gate");
  if (!state.user) {
    clearBrOv();
    gate.textContent = t("brov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearBrOv();
    gate.textContent = t("brov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("brov-main").hidden = false;
  var seq = ++state.brOvSeq;
  var d = { total: null, plain: null, enc: null, encPct: null,
            plainPct: null, scheduled: null, manual: null,
            schedPct: null, retention: null, fillPct: null,
            coverDays: null, schedOn: null, cadence: null,
            lastAgeHours: null, ageCadence: null, lastSize: null,
            scheduledBytes: null, avgBytes: null, nextInHours: null,
            overdueHours: null, failures: null, lastRunStatus: null,
            lastRunAttempts: null, encryptionAvailable: null,
            diskLow: null, auditChecked: null, auditOk: null,
            auditFail: null, auditRate: null, restoreEvents: null,
            restoreOk: null, auditActors: null, repKnown: false,
            repScheduled: null, repDiff: null, repAgeHours: null,
            repFailures: null, repWhen: null };
  state.lastBrOv = d;
  renderBrOv();
  function done() {
    if (seq !== state.brOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderBrOv();
  }
  function fail(e) {
    if (seq !== state.brOvSeq) return;
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  function share(part, whole) {
    return (part != null && whole) ? Math.round(part * 100 / whole)
      : null;
  }
  api("GET", "/health").then(function (health) {
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    d.restoreEvents = 0; d.restoreOk = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("restore") >= 0) {
        d.restoreEvents += 1;
        if (activityOk(ev)) d.restoreOk += 1;
      }
      if (action.indexOf("backup") < 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    d.auditRate = share(d.auditOk, d.auditOk + d.auditFail);
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest) {
      var b = latest.backup || {};
      d.repScheduled = num(b.scheduled_count);
      d.repAgeHours = num(b.last_backup_age_hours);
      d.repFailures = num(b.recent_failures);
      d.repWhen = latest.generated_at || null;
      if (d.scheduled != null && d.repScheduled != null) {
        d.repDiff = d.scheduled - d.repScheduled;
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/backup").then(function (backup) {
    if (seq !== state.brOvSeq) return;
    /* Counts only: backup names are never stored or rendered. */
    d.plain = backup && Array.isArray(backup.backups)
      ? backup.backups.length : null;
    d.enc = backup && Array.isArray(backup.encrypted_backups)
      ? backup.encrypted_backups.length : null;
    d.total = (d.plain == null || d.enc == null)
      ? null : d.plain + d.enc;
    d.encPct = share(d.enc, d.total);
    d.plainPct = share(d.plain, d.total);
    d.encryptionAvailable = backup
      ? backup.encryption_available : null;
    var sched = backup && backup.schedule ? backup.schedule : null;
    if (sched) {
      d.schedOn = !!sched.enabled;
      d.cadence = sched.cadence || null;
      d.retention = num(sched.retention);
      d.scheduled = num(sched.scheduled_count);
      d.scheduledBytes = num(sched.scheduled_total_bytes);
      d.avgBytes = (d.scheduled && d.scheduledBytes != null)
        ? Math.round(d.scheduledBytes / d.scheduled) : null;
      d.manual = (d.plain != null && d.scheduled != null)
        ? Math.max(0, d.plain - d.scheduled) : null;
      d.schedPct = share(d.scheduled, d.plain);
      d.fillPct = share(d.scheduled, d.retention);
      d.coverDays = d.retention == null ? null
        : d.retention * (d.cadence === "weekly" ? 7 : 1);
      var last = sched.last_backup || null;
      if (last) {
        d.lastSize = num(last.size_bytes);
        var made = Date.parse(last.created_at || "");
        if (isFinite(made)) {
          var age = (Date.now() - made) / 3600000;
          d.lastAgeHours = age >= 0 ? Math.round(age * 10) / 10
            : null;
          if (d.lastAgeHours != null) {
            var cadenceHours = d.cadence === "weekly" ? 168 : 24;
            d.ageCadence = Math.round(
              d.lastAgeHours * 10 / cadenceHours) / 10;
          }
        }
      }
      var next = Date.parse(sched.enabled
        ? (sched.next_run || "") : "");
      if (isFinite(next)) {
        d.nextInHours = Math.round(
          (next - Date.now()) / 360000) / 10;
        d.overdueHours = d.nextInHours < 0 ? -d.nextInHours : 0;
      }
      var run = sched.last_run || null;
      if (run) {
        d.lastRunStatus = run.status || null;
        d.lastRunAttempts = num(run.attempts);
      }
      d.failures = Array.isArray(sched.recent_failures)
        ? sched.recent_failures.length : null;
      if (d.repScheduled != null && d.scheduled != null) {
        d.repDiff = d.scheduled - d.repScheduled;
      }
    }
    done();
  }).catch(function (e) {
    if (seq === state.brOvSeq) handleErr(e, true);
  });
}
el("brov-refresh-btn").addEventListener("click", function () {
  busy(el("brov-refresh-btn"), loadBrOv());
});

/* Task 720: webhook delivery-reach overview (admin,
   counts/rates/times only) over the existing webhook
   aggregate (GET /api/v1/webhooks), table list
   (GET /api/v1/tables), latest-50 audit webhook events and
   admin health disk state: table coverage, event mix, field
   scope, per-enabled delivery load, outbox/thread headroom,
   hook age shape. Distinct from Task 588
   #/webhooks-overview (totals) and Task 656
   #/webhook-health-overview (success rate). Payloads are
   reduced to counts/rates/times at load; webhook names,
   addresses, hosts, table/field names and secrets are never
   stored in state or rendered (names counted transiently in
   the load closure, then discarded). Non-admins: honest
   note, no fetch. A sequence guard drops responses landing
   after logout; session death goes to handleErr. */
function clearWhdOv() {
  state.lastWhdOv = null;
  state.whdOvSeq += 1;
  var list = el("whdov-list"); if (list) clear(list);
  var verdict = el("whdov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("whdov-main"); if (main) main.hidden = true;
}
function renderWhdOv() {
  var d = state.lastWhdOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("whdov_unknown") : String(v);
  }
  function pctText(part, whole) {
    return (part == null || !whole) ? t("whdov_unknown")
      : Math.round(part * 100 / whole) + "%";
  }
  var deadPct = (d.dead == null || !d.finished) ? null
    : Math.round(d.dead * 100 / d.finished);
  var rows = [
    ["whdov_service", d.serviceOn == null ? t("whdov_unknown")
       : t(d.serviceOn ? "whdov_on" : "whdov_off"),
     d.serviceOn === false && d.total > 0],
    ["whdov_enabled_total",
     d.total == null ? t("whdov_unknown")
       : show(d.enabled) + " / " + d.total,
     d.total > 0 && d.enabled === 0],
    ["whdov_enabled_share", pctText(d.enabled, d.total),
     d.total > 0 && d.enabled === 0],
    ["whdov_tables_total", show(d.tablesTotal), false],
    ["whdov_tables_covered", show(d.tablesCovered), false],
    ["whdov_coverage_share",
     pctText(d.tablesCovered, d.tablesTotal),
     d.tablesUncovered > 0],
    ["whdov_tables_uncovered", show(d.tablesUncovered),
     d.tablesUncovered > 0],
    ["whdov_all_tables_hooks", show(d.allTablesHooks), false],
    ["whdov_scoped_hooks", show(d.scopedHooks), false],
    ["whdov_avg_tables_scoped", show(d.avgTablesScoped), false],
    ["whdov_max_tables", show(d.maxTables), false],
    ["whdov_distinct_fields", show(d.distinctFields), false],
    ["whdov_avg_fields", show(d.avgFields), false],
    ["whdov_max_fields", show(d.maxFields), false],
    ["whdov_only_id_share", pctText(d.onlyId, d.total), false],
    ["whdov_ev_created_share", pctText(d.evCreated, d.total), false],
    ["whdov_ev_updated_share", pctText(d.evUpdated, d.total), false],
    ["whdov_ev_deleted_share", pctText(d.evDeleted, d.total),
     d.enabled > 0 && d.evDeletedEnabled === 0],
    ["whdov_avg_events", show(d.avgEvents), false],
    ["whdov_single_event", show(d.singleEvent), false],
    ["whdov_all_events_share", pctText(d.allEvents, d.total), false],
    ["whdov_deliveries_total", show(d.deliveriesTotal), false],
    ["whdov_dead_share",
     deadPct == null ? t("whdov_unknown") : deadPct + "%",
     deadPct != null && deadPct >= 25],
    ["whdov_pending_per_enabled", show(d.pendingPerEnabled),
     d.pendingPerEnabled != null && d.pendingPerEnabled >= 20],
    ["whdov_delivered_per_enabled", show(d.deliveredPerEnabled),
     false],
    ["whdov_outbox_per_pending",
     d.outboxPerPending == null ? t("whdov_unknown")
       : humanSize(d.outboxPerPending), false],
    ["whdov_outbox_headroom",
     d.outboxHeadroom == null ? t("whdov_unknown")
       : humanSize(d.outboxHeadroom),
     d.outboxHeadroomPct != null && d.outboxHeadroomPct < 25],
    ["whdov_thread_headroom", show(d.threadHeadroom),
     d.threadHeadroom != null && d.threadHeadroom <= 0],
    ["whdov_thread_trouble", show(d.threadTrouble),
     (d.threadTrouble || 0) > 0],
    ["whdov_streak_enabled", show(d.streakEnabled),
     (d.streakEnabled || 0) > 0],
    ["whdov_streak_avg_enabled", show(d.streakAvgEnabled), false],
    ["whdov_newest_age", show(d.newestAgeDays), false],
    ["whdov_avg_age", show(d.avgAgeDays), false],
    ["whdov_recent30_share", pctText(d.recent30, d.total), false],
    ["whdov_audit_checked", show(d.auditChecked), false],
    ["whdov_audit_webhook",
     (d.auditOk == null || d.auditFail == null)
       ? t("whdov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["whdov_audit_kinds", show(d.auditKinds), false],
    ["whdov_audit_last_age", show(d.auditLastAgeH), false],
    ["whdov_disk", d.diskLow == null ? t("whdov_unknown")
       : t(d.diskLow ? "whdov_disk_low" : "whdov_disk_ok"),
     !!d.diskLow]
  ];
  var list = el("whdov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("whdov_warn_none"));
  if (d.serviceOn === false && d.total > 0) {
    warnings.push(t("whdov_warn_service_off"));
  }
  if (d.total > 0 && d.enabled === 0) {
    warnings.push(t("whdov_warn_none_enabled"));
  }
  if (d.tablesUncovered > 0) {
    warnings.push(t("whdov_warn_uncovered")
      .replace("{n}", String(d.tablesUncovered)));
  }
  if (d.enabled > 0 && d.evDeletedEnabled === 0) {
    warnings.push(t("whdov_warn_no_delete"));
  }
  if (deadPct != null && deadPct >= 25) {
    warnings.push(t("whdov_warn_dead_share")
      .replace("{n}", String(deadPct)));
  }
  if (d.pendingPerEnabled != null && d.pendingPerEnabled >= 20) {
    warnings.push(t("whdov_warn_pending"));
  }
  if (d.outboxHeadroomPct != null && d.outboxHeadroomPct < 25) {
    warnings.push(t("whdov_warn_headroom"));
  }
  if (d.streakEnabled) {
    warnings.push(t("whdov_warn_streak")
      .replace("{n}", String(d.streakEnabled)));
  }
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("whdov_warn_partial"));
  }
  el("whdov-verdict").textContent = warnings.length
    ? t("whdov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("whdov_ok_all");
}
function loadWhdOv() {
  var gate = el("whdov-gate");
  if (!state.user) {
    clearWhdOv();
    gate.textContent = t("whdov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearWhdOv();
    gate.textContent = t("whdov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("whdov-main").hidden = false;
  var seq = ++state.whdOvSeq;
  var d = { serviceOn: null, total: null, enabled: null,
            tablesTotal: null, tablesCovered: null,
            tablesUncovered: null, allTablesHooks: null,
            scopedHooks: null, avgTablesScoped: null,
            maxTables: null, distinctFields: null,
            avgFields: null, maxFields: null, onlyId: null,
            evCreated: null, evUpdated: null, evDeleted: null,
            evDeletedEnabled: null, avgEvents: null,
            singleEvent: null, allEvents: null,
            deliveriesTotal: null, finished: null, dead: null,
            pendingPerEnabled: null, deliveredPerEnabled: null,
            outboxPerPending: null, outboxHeadroom: null,
            outboxHeadroomPct: null, threadHeadroom: null,
            threadTrouble: null, streakEnabled: null,
            streakAvgEnabled: null, newestAgeDays: null,
            avgAgeDays: null, recent30: null,
            auditChecked: null, auditOk: null, auditFail: null,
            auditKinds: null, auditLastAgeH: null,
            diskLow: null };
  state.lastWhdOv = d;
  renderWhdOv();
  function done() {
    if (seq !== state.whdOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderWhdOv();
  }
  function fail(e) {
    if (seq !== state.whdOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  function oneDecimal(v) { return Math.round(v * 10) / 10; }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    /* Event kinds counted transiently, never kept in state. */
    var kinds = {};
    var lastMs = null;
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("webhook") < 0) return;
      kinds[action] = true;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      var when = Date.parse((ev && (ev.at || ev.created_at
        || ev.ts)) || "");
      if (isFinite(when) && (lastMs == null || when > lastMs)) {
        lastMs = when;
      }
    });
    d.auditKinds = Object.keys(kinds).length;
    if (lastMs != null) {
      d.auditLastAgeH = oneDecimal(
        Math.max(0, Date.now() - lastMs) / 3600000);
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/webhooks").then(function (data) {
    if (seq !== state.whdOvSeq) return null;
    var counts = (data && data.counts) || {};
    var hooks = (data && Array.isArray(data.webhooks))
      ? data.webhooks : [];
    d.serviceOn = counts.enabled === true ? true
      : counts.enabled === false ? false : null;
    d.total = num(counts.endpoints);
    if (d.total == null) d.total = hooks.length;
    d.enabled = 0; d.allTablesHooks = 0; d.scopedHooks = 0;
    d.onlyId = 0; d.evCreated = 0; d.evUpdated = 0;
    d.evDeleted = 0; d.evDeletedEnabled = 0;
    d.singleEvent = 0; d.allEvents = 0; d.recent30 = 0;
    d.streakEnabled = 0;
    /* Table/field names live only in this closure while
       counting coverage; state keeps counts only. */
    var scopedNames = {}, fieldNames = {};
    var scopedTableSum = 0, fieldSum = 0, eventSum = 0;
    var streakSumEnabled = 0, ageSumDays = 0, ageN = 0;
    var newestMs = null;
    var nowMs = Date.now();
    d.maxTables = 0; d.maxFields = 0;
    hooks.forEach(function (hook) {
      var tables = Array.isArray(hook.tables) ? hook.tables : [];
      var fields = Array.isArray(hook.fields) ? hook.fields : [];
      var events = Array.isArray(hook.events) ? hook.events : [];
      if (hook.enabled) {
        d.enabled += 1;
        var streak = num(hook.consecutive_dead) || 0;
        streakSumEnabled += streak;
        if (streak > 0) d.streakEnabled += 1;
        if (events.indexOf("row.deleted") !== -1) {
          d.evDeletedEnabled += 1;
        }
        if (!tables.length) d.allTablesHooks += 1;
        else {
          tables.forEach(function (name) {
            scopedNames[String(name)] = true;
          });
        }
      }
      if (tables.length) {
        d.scopedHooks += 1;
        scopedTableSum += tables.length;
        if (tables.length > d.maxTables) d.maxTables = tables.length;
      }
      fields.forEach(function (name) {
        fieldNames[String(name)] = true;
      });
      fieldSum += fields.length;
      if (fields.length > d.maxFields) d.maxFields = fields.length;
      if (!fields.length) d.onlyId += 1;
      eventSum += events.length;
      if (events.length === 1) d.singleEvent += 1;
      if (events.indexOf("row.created") !== -1) d.evCreated += 1;
      if (events.indexOf("row.updated") !== -1) d.evUpdated += 1;
      if (events.indexOf("row.deleted") !== -1) d.evDeleted += 1;
      if (events.indexOf("row.created") !== -1
          && events.indexOf("row.updated") !== -1
          && events.indexOf("row.deleted") !== -1) {
        d.allEvents += 1;
      }
      var createdMs = Date.parse(String(hook.created_at || ""));
      if (isFinite(createdMs)) {
        var ageDays = Math.max(0, (nowMs - createdMs) / 86400000);
        ageSumDays += ageDays; ageN += 1;
        if (ageDays <= 30) d.recent30 += 1;
        if (newestMs == null || createdMs > newestMs) {
          newestMs = createdMs;
        }
      }
    });
    d.distinctFields = Object.keys(fieldNames).length;
    if (hooks.length) {
      d.avgFields = oneDecimal(fieldSum / hooks.length);
      d.avgEvents = oneDecimal(eventSum / hooks.length);
    }
    if (d.scopedHooks) {
      d.avgTablesScoped = oneDecimal(
        scopedTableSum / d.scopedHooks);
    }
    if (d.enabled) {
      d.streakAvgEnabled = oneDecimal(
        streakSumEnabled / d.enabled);
    }
    if (ageN) d.avgAgeDays = oneDecimal(ageSumDays / ageN);
    if (newestMs != null) {
      d.newestAgeDays = oneDecimal(
        Math.max(0, (nowMs - newestMs) / 86400000));
    }
    var byStatus = counts.deliveries || {};
    var pending = num(byStatus.pending);
    var delivered = num(byStatus.delivered);
    var dead = num(byStatus.dead);
    d.dead = dead;
    if (pending != null && delivered != null && dead != null) {
      d.deliveriesTotal = pending + delivered + dead;
      d.finished = delivered + dead;
    }
    if (d.enabled) {
      if (pending != null) {
        d.pendingPerEnabled = oneDecimal(pending / d.enabled);
      }
      if (delivered != null) {
        d.deliveredPerEnabled = oneDecimal(delivered / d.enabled);
      }
    }
    var outbox = num(counts.outbox_bytes);
    var budget = num(counts.outbox_byte_budget);
    if (outbox != null && pending) {
      d.outboxPerPending = Math.round(outbox / pending);
    }
    if (outbox != null && budget != null) {
      d.outboxHeadroom = Math.max(0, budget - outbox);
      if (budget > 0) {
        d.outboxHeadroomPct = Math.round(
          d.outboxHeadroom * 100 / budget);
      }
    }
    var threads = counts.attempt_threads || {};
    var active = num(threads.active), limit = num(threads.limit);
    if (active != null && limit != null) {
      d.threadHeadroom = Math.max(0, limit - active);
    }
    var abandoned = num(threads.abandoned_total);
    var rejected = num(threads.rejected_total);
    if (abandoned != null && rejected != null) {
      d.threadTrouble = abandoned + rejected;
    }
    done();
    return api("GET", "/api/v1/tables").then(function (resp) {
      if (seq !== state.whdOvSeq) return;
      var names = (Array.isArray(resp) ? resp : (resp.tables || []))
        .map(function (e) {
          return typeof e === "string" ? e : e.name;
        })
        .filter(function (n) { return typeof n === "string" && n; });
      d.tablesTotal = names.length;
      if (d.allTablesHooks > 0) {
        d.tablesCovered = names.length;
      } else {
        d.tablesCovered = names.filter(function (name) {
          return scopedNames[name];
        }).length;
      }
      d.tablesUncovered = names.length - d.tablesCovered;
      scopedNames = {};
      done();
    }).catch(fail);
  }).catch(function (e) {
    if (seq === state.whdOvSeq) handleErr(e, true);
  });
}
el("whdov-refresh-btn").addEventListener("click", function () {
  busy(el("whdov-refresh-btn"), loadWhdOv());
});

/* Task 728: report-rhythm overview (admin, counts-only) over the
   reports aggregate + admin health disk state + latest-50 audit
   report events: gap regularity vs cadence, missed-slot estimate,
   size trend and retention cover at the observed rate. Distinct
   from Task 596 #/reports-overview (totals/schedule) and Task 660
   #/report-health-overview (freshness/failure). Report names and
   error text are never stored or rendered; audit actors are
   counted transiently and discarded. Non-admins: honest note, no
   fetch. A sequence guard drops responses landing after logout. */
function clearRrOv() {
  state.lastRrOv = null;
  state.rrOvSeq += 1;
  var list = el("rrov-list"); if (list) clear(list);
  var verdict = el("rrov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("rrov-main"); if (main) main.hidden = true;
}
function renderRrOv() {
  var d = state.lastRrOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("rrov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("rrov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  function size(v) {
    return v == null ? t("rrov_unknown") : humanSize(v);
  }
  function when(v) {
    return v ? fmtIso(v) : t("rrov_unknown");
  }
  var fillPct = (d.history != null && d.retention)
    ? Math.round(d.history * 100 / d.retention) : null;
  var staleAfter = d.cadence === "weekly" ? 336 : 48;
  var stale = d.newestAgeHours != null
    && d.newestAgeHours > staleAfter;
  var rows = [
    ["rrov_sched",
     d.schedOn == null ? t("rrov_unknown")
       : t(d.schedOn ? "rrov_on" : "rrov_off"), d.schedOn === false],
    ["rrov_cadence",
     d.cadence === "weekly" ? t("rrov_weekly")
       : d.cadence === "daily" ? t("rrov_daily")
       : t("rrov_unknown"), false],
    ["rrov_time", show(d.dailyAt), false],
    ["rrov_next",
     d.nextRun ? when(d.nextRun)
       + (d.overdue ? " (" + t("rrov_overdue") + ")" : "")
       : t("rrov_unknown"), !!d.overdue],
    ["rrov_next_in", show(d.nextInHours), !!d.overdue],
    ["rrov_last_fired", when(d.lastFired), false],
    ["rrov_last_fired_age", show(d.lastFiredAgeHours), false],
    ["rrov_history", show(d.history), d.history === 0],
    ["rrov_mix",
     (d.daily == null || d.weekly == null) ? t("rrov_unknown")
       : d.daily + " / " + d.weekly, false],
    ["rrov_daily_share", pct(d.daily, d.history), false],
    ["rrov_span_days", show(d.spanDays), false],
    ["rrov_per_week", show(d.perWeek), false],
    ["rrov_avg_gap", show(d.avgGapHours), false],
    ["rrov_median_gap", show(d.medianGapHours), false],
    ["rrov_min_gap", show(d.minGapHours), false],
    ["rrov_max_gap", show(d.maxGapHours), (d.lateGaps || 0) > 0],
    ["rrov_gap_ratio", show(d.gapRatio), false],
    ["rrov_on_time_share", pct(d.onTimeGaps, d.gaps),
     (d.lateGaps || 0) > 0],
    ["rrov_late_gaps", show(d.lateGaps), (d.lateGaps || 0) > 0],
    ["rrov_expected", show(d.expectedSlots), false],
    ["rrov_missed", show(d.missedSlots), (d.missedSlots || 0) > 0],
    ["rrov_size_total", size(d.totalBytes), false],
    ["rrov_avg_size", size(d.avgBytes), false],
    ["rrov_median_size", size(d.medianBytes), false],
    ["rrov_min_size", size(d.minBytes), false],
    ["rrov_max_size", size(d.maxBytes), false],
    ["rrov_largest_share", pct(d.maxBytes, d.totalBytes),
     d.maxBytes != null && d.totalBytes
       && d.maxBytes * 2 > d.totalBytes && d.history > 1],
    ["rrov_oldest_size", size(d.oldestBytes), false],
    ["rrov_newest_size", size(d.newestBytes), false],
    ["rrov_growth",
     d.growthPct == null ? t("rrov_unknown")
       : (d.growthPct > 0 ? "+" : "") + d.growthPct + "%",
     d.growthPct != null && d.growthPct >= 100],
    ["rrov_retention_fill",
     (d.history == null || d.retention == null)
       ? t("rrov_unknown")
       : d.history + " / " + d.retention
         + (fillPct == null ? "" : " (" + fillPct + "%)"),
     fillPct != null && fillPct >= 100],
    ["rrov_cover_days", show(d.coverDays), false],
    ["rrov_newest_age", show(d.newestAgeHours), stale],
    ["rrov_freshness",
     d.newestAgeHours == null ? t("rrov_unknown")
       : t(stale ? "rrov_stale" : "rrov_fresh"), stale],
    ["rrov_failures", show(d.failures), (d.failures || 0) > 0],
    ["rrov_failure_rate",
     pct(d.failures, (d.history || 0) + (d.failures || 0)),
     (d.failures || 0) > 0],
    ["rrov_fail_dead", show(d.failDead), (d.failDead || 0) > 0],
    ["rrov_max_attempts", show(d.maxAttempts), false],
    ["rrov_deliver",
     d.deliver == null ? t("rrov_unknown")
       : t(d.deliver ? "rrov_on" : "rrov_off"), false],
    ["rrov_disk",
     d.diskLow == null ? t("rrov_unknown")
       : t(d.diskLow ? "rrov_disk_low" : "rrov_disk_ok"), !!d.diskLow],
    ["rrov_audit_checked", show(d.auditChecked), false],
    ["rrov_audit_report",
     (d.auditOk == null || d.auditFail == null)
       ? t("rrov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["rrov_audit_actors", show(d.auditActors), false],
    ["rrov_audit_last_age", show(d.auditLastAgeHours), false]
  ];
  var list = el("rrov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.history === 0) warnings.push(t("rrov_warn_none"));
  if (d.history === 1) warnings.push(t("rrov_warn_single"));
  if (d.schedOn === false) warnings.push(t("rrov_warn_sched_off"));
  if (d.overdue) warnings.push(t("rrov_warn_overdue"));
  if (stale) warnings.push(t("rrov_warn_stale"));
  if (d.lateGaps) {
    warnings.push(t("rrov_warn_late")
      .replace("{n}", String(d.lateGaps)));
  }
  if (d.missedSlots) {
    warnings.push(t("rrov_warn_missed")
      .replace("{n}", String(d.missedSlots)));
  }
  if (d.growthPct != null && d.growthPct >= 100) {
    warnings.push(t("rrov_warn_growth"));
  }
  if (d.maxBytes != null && d.totalBytes && d.history > 1
      && d.maxBytes * 2 > d.totalBytes) {
    warnings.push(t("rrov_warn_largest"));
  }
  if (fillPct != null && fillPct >= 100) {
    warnings.push(t("rrov_warn_retention_full"));
  }
  if (d.failures) {
    warnings.push(t("rrov_warn_failures")
      .replace("{n}", String(d.failures)));
  }
  if (d.diskLow) warnings.push(t("rrov_warn_disk"));
  if (d.auditFail) {
    warnings.push(t("rrov_warn_audit_fail")
      .replace("{n}", String(d.auditFail)));
  }
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("rrov_warn_partial"));
  }
  el("rrov-verdict").textContent = warnings.length
    ? t("rrov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("rrov_ok_all");
}
function loadRrOv() {
  var gate = el("rrov-gate");
  if (!state.user) {
    clearRrOv();
    gate.textContent = t("rrov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearRrOv();
    gate.textContent = t("rrov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("rrov-main").hidden = false;
  var seq = ++state.rrOvSeq;
  var d = { schedOn: null, cadence: null, dailyAt: null,
            nextRun: null, overdue: null, nextInHours: null,
            lastFired: null, lastFiredAgeHours: null,
            history: null, daily: null, weekly: null,
            spanDays: null, perWeek: null, gaps: null,
            avgGapHours: null, medianGapHours: null,
            minGapHours: null, maxGapHours: null, gapRatio: null,
            onTimeGaps: null, lateGaps: null,
            expectedSlots: null, missedSlots: null,
            totalBytes: null, avgBytes: null, medianBytes: null,
            minBytes: null, maxBytes: null, oldestBytes: null,
            newestBytes: null, growthPct: null, retention: null,
            coverDays: null, newestAgeHours: null,
            failures: null, failDead: null, maxAttempts: null,
            deliver: null, diskLow: null, auditChecked: null,
            auditOk: null, auditFail: null, auditActors: null,
            auditLastAgeHours: null };
  state.lastRrOv = d;
  renderRrOv();
  function done() {
    if (seq !== state.rrOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderRrOv();
  }
  function fail(e) {
    if (seq !== state.rrOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  function oneDecimal(v) {
    return Math.round(v * 10) / 10;
  }
  function median(sorted) {
    if (!sorted.length) return null;
    var mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 ? sorted[mid]
      : (sorted[mid - 1] + sorted[mid]) / 2;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    var newestMs = null;
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("report") < 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
      var when = Date.parse((ev && (ev.at || ev.created_at
        || ev.ts)) || "");
      if (isFinite(when) && (newestMs == null || when > newestMs)) {
        newestMs = when;
      }
    });
    d.auditActors = Object.keys(actors).length;
    if (newestMs != null) {
      var age = (Date.now() - newestMs) / 3600000;
      d.auditLastAgeHours = age >= 0 ? oneDecimal(age) : null;
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/reports").then(function (rep) {
    if (seq !== state.rrOvSeq) return;
    /* Counts/sizes/times only: report names and error text are
       never stored or rendered. */
    var sched = rep && rep.schedule ? rep.schedule : null;
    if (!sched) { done(); return; }
    d.schedOn = sched.enabled === true || sched.enabled === false
      ? sched.enabled : null;
    d.cadence = sched.cadence || null;
    d.dailyAt = sched.daily_at || null;
    d.retention = num(sched.retention);
    d.deliver = sched.deliver_outbox === true
      || sched.deliver_outbox === false ? sched.deliver_outbox : null;
    d.nextRun = sched.enabled ? (sched.next_run || null) : null;
    var next = Date.parse(d.nextRun || "");
    if (d.nextRun && isFinite(next)) {
      d.overdue = next < Date.now();
      d.nextInHours = oneDecimal((next - Date.now()) / 3600000);
    }
    d.lastFired = sched.last_fired || null;
    var firedMs = Date.parse(d.lastFired || "");
    if (isFinite(firedMs)) {
      var firedAge = (Date.now() - firedMs) / 3600000;
      d.lastFiredAgeHours = firedAge >= 0
        ? oneDecimal(firedAge) : null;
    }
    var history = Array.isArray(sched.history) ? sched.history : [];
    d.history = history.length;
    d.daily = 0; d.weekly = 0;
    var times = [], sizes = [], timed = [];
    history.forEach(function (row) {
      if (row.cadence === "daily") d.daily += 1;
      if (row.cadence === "weekly") d.weekly += 1;
      var madeMs = Date.parse(String(row.created_at || ""));
      var size = num(row.size_bytes);
      if (size != null) sizes.push(size);
      if (isFinite(madeMs)) {
        times.push(madeMs);
        timed.push({ at: madeMs, size: size });
      }
    });
    times.sort(function (a, b) { return a - b; });
    timed.sort(function (a, b) { return a.at - b.at; });
    sizes.sort(function (a, b) { return a - b; });
    if (sizes.length) {
      d.totalBytes = sizes.reduce(function (a, b) { return a + b; }, 0);
      d.avgBytes = Math.round(d.totalBytes / sizes.length);
      d.medianBytes = Math.round(median(sizes));
      d.minBytes = sizes[0];
      d.maxBytes = sizes[sizes.length - 1];
    }
    if (timed.length) {
      d.oldestBytes = timed[0].size;
      d.newestBytes = timed[timed.length - 1].size;
      if (timed.length > 1 && d.oldestBytes > 0
          && d.newestBytes != null) {
        d.growthPct = Math.round(
          (d.newestBytes - d.oldestBytes) * 100 / d.oldestBytes);
      }
      var newestAge = (Date.now() - timed[timed.length - 1].at)
        / 3600000;
      d.newestAgeHours = newestAge >= 0
        ? oneDecimal(newestAge) : null;
    }
    var cadenceHours = d.cadence === "weekly" ? 168
      : d.cadence === "daily" ? 24 : null;
    if (times.length > 1) {
      var spanMs = times[times.length - 1] - times[0];
      d.spanDays = oneDecimal(spanMs / 86400000);
      if (spanMs > 0) {
        d.perWeek = oneDecimal(
          (times.length - 1) * 604800000 / spanMs);
      }
      var gaps = [];
      for (var i = 1; i < times.length; i++) {
        gaps.push((times[i] - times[i - 1]) / 3600000);
      }
      var sortedGaps = gaps.slice().sort(function (a, b) {
        return a - b;
      });
      d.gaps = gaps.length;
      d.avgGapHours = oneDecimal(
        gaps.reduce(function (a, b) { return a + b; }, 0)
        / gaps.length);
      d.medianGapHours = oneDecimal(median(sortedGaps));
      d.minGapHours = oneDecimal(sortedGaps[0]);
      d.maxGapHours = oneDecimal(sortedGaps[sortedGaps.length - 1]);
      if (d.medianGapHours > 0) {
        d.gapRatio = oneDecimal(
          d.maxGapHours / d.medianGapHours);
      }
      if (cadenceHours) {
        d.onTimeGaps = gaps.filter(function (g) {
          return g <= cadenceHours * 1.5;
        }).length;
        d.lateGaps = gaps.length - d.onTimeGaps;
        d.expectedSlots = Math.floor(spanMs / 3600000
          / cadenceHours) + 1;
        d.missedSlots = Math.max(0,
          d.expectedSlots - times.length);
      }
    }
    if (d.retention != null && d.perWeek > 0) {
      d.coverDays = oneDecimal(d.retention * 7 / d.perWeek);
    } else if (d.retention != null && cadenceHours) {
      d.coverDays = oneDecimal(d.retention * cadenceHours / 24);
    }
    var failures = Array.isArray(sched.recent_failures)
      ? sched.recent_failures : null;
    if (failures) {
      d.failures = failures.length;
      d.failDead = 0; d.maxAttempts = 0;
      failures.forEach(function (row) {
        if (row.status === "dead") d.failDead += 1;
        var tries = num(row.attempts) || 0;
        if (tries > d.maxAttempts) d.maxAttempts = tries;
      });
    }
    done();
  }).catch(function (e) {
    if (seq === state.rrOvSeq) handleErr(e, true);
  });
}
el("rrov-refresh-btn").addEventListener("click", function () {
  busy(el("rrov-refresh-btn"), loadRrOv());
});
/* Task 732: search-reach overview (admin, counts/rates-only) over
   the existing table list + describe (first 50), quota aggregate,
   user list, latest report totals, admin health disk state and
   latest-50 audit table events: which audiences (everyone /
   member / admin / own-rows) search reaches, searchable columns
   per audience circle, people who can search, row burden per
   searchable table. Distinct from Task 600 #/search-overview
   (totals) and Task 668 #/search-health-overview (coverage
   rates): this page is audience reach. Payloads are reduced to
   counts at load; table/column names, row data and emails are
   never stored in state or rendered; audit actors counted
   transiently and discarded. Non-admins: honest note, no fetch.
   A sequence guard drops responses landing after logout. */
function clearSrOv() {
  state.lastSrOv = null;
  state.srOvSeq += 1;
  var list = el("srov-list"); if (list) clear(list);
  var verdict = el("srov-verdict"); if (verdict) verdict.textContent = "";
  var main = el("srov-main"); if (main) main.hidden = true;
}
function renderSrOv() {
  var d = state.lastSrOv;
  if (!d) return;
  function show(v) {
    return v == null ? t("srov_unknown") : String(v);
  }
  function pct(part, whole) {
    return (part == null || !whole)
      ? t("srov_unknown") : Math.round(part * 100 / whole) + "%";
  }
  var unread = d.total == null ? null
    : Math.max(0, d.total - d.described);
  var without = d.described - d.withSearch;
  var avg = d.withSearch
    ? Math.round(d.searchable * 10 / d.withSearch) / 10 : null;
  var peoplePer = (d.usersActive != null && d.withSearch)
    ? Math.round(d.usersActive * 10 / d.withSearch) / 10 : null;
  var rowsPer = (d.allRows != null && d.withSearch)
    ? Math.round(d.allRows / d.withSearch) : null;
  var bytesPerCol = (d.allBytes != null && d.searchable)
    ? Math.round(d.allBytes / d.searchable) : null;
  var repDiff = (d.allRows != null && d.repRows != null)
    ? d.allRows - d.repRows : null;
  var rows = [
    ["srov_total", show(d.total), d.total === 0],
    ["srov_described", String(d.described), false],
    ["srov_unread", show(unread), unread > 0],
    ["srov_with", String(d.withSearch),
     d.described > 0 && d.withSearch === 0],
    ["srov_without", String(without), without > 0],
    ["srov_reach_share", pct(d.withSearch, d.described), without > 0],
    ["srov_public_tables", String(d.pubTables), d.pubTables > 0],
    ["srov_member_tables", String(d.memberTables), false],
    ["srov_admin_tables", String(d.adminTables), false],
    ["srov_owner_tables", String(d.ownerTables), false],
    ["srov_public_share", pct(d.pubTables, d.withSearch),
     d.pubTables > 0],
    ["srov_member_share",
     pct(d.pubTables + d.memberTables, d.withSearch), false],
    ["srov_owner_share", pct(d.ownerTables, d.withSearch), false],
    ["srov_searchable_cols", String(d.searchable),
     d.described > 0 && d.searchable === 0],
    ["srov_public_cols", String(d.pubCols), d.pubCols > 0],
    ["srov_member_cols", String(d.memberCols), false],
    ["srov_admin_cols", String(d.adminCols), false],
    ["srov_owner_cols", String(d.ownerCols), false],
    ["srov_text_searchable", String(d.textSearchable), false],
    ["srov_text_share", pct(d.textSearchable, d.searchable), false],
    ["srov_indexed_searchable", String(d.indexedSearchable), false],
    ["srov_indexed_share", pct(d.indexedSearchable, d.searchable),
     false],
    ["srov_hidden_searchable", String(d.hiddenSearchable),
     d.hiddenSearchable > 0],
    ["srov_avg_cols", show(avg), false],
    ["srov_max_cols", String(d.maxSearchable), false],
    ["srov_largest_share", pct(d.maxSearchable, d.searchable),
     d.searchable > 0 && d.maxSearchable * 2 > d.searchable],
    ["srov_single_col", String(d.singleCol),
     d.withSearch > 0 && d.singleCol * 2 > d.withSearch],
    ["srov_wide_tables", String(d.wideTables), false],
    ["srov_users_total", show(d.usersTotal), false],
    ["srov_users_active", show(d.usersActive), false],
    ["srov_users_admins", show(d.usersAdmins), false],
    ["srov_users_members", show(d.usersMembers),
     (d.usersMembers || 0) > 0 && d.pubTables + d.memberTables === 0
       && d.withSearch > 0],
    ["srov_people_per_table", show(peoplePer), false],
    ["srov_all_rows", show(d.allRows), false],
    ["srov_all_bytes", show(d.allBytes), false],
    ["srov_rows_per", show(rowsPer), false],
    ["srov_bytes_per_col", show(bytesPerCol), false],
    ["srov_report_tables", show(d.repTables), false],
    ["srov_report_rows", show(d.repRows), false],
    ["srov_report_diff", show(repDiff), false],
    ["srov_report_age", show(d.repAgeHours),
     (d.repAgeHours || 0) > 24 * 7],
    ["srov_audit_checked", show(d.auditChecked), false],
    ["srov_audit_table",
     (d.auditOk == null || d.auditFail == null)
       ? t("srov_unknown") : d.auditOk + " / " + d.auditFail,
     (d.auditFail || 0) > 0],
    ["srov_audit_actors", show(d.auditActors), false],
    ["srov_disk",
     d.diskLow == null ? t("srov_unknown")
       : t(d.diskLow ? "srov_disk_low" : "srov_disk_ok"), !!d.diskLow]
  ];
  var list = el("srov-list"); clear(list);
  rows.forEach(function (row) {
    var li = make("li", "settings-item");
    li.appendChild(make("strong", null, t(row[0]) + ": "));
    li.appendChild(make("span", row[2] ? "settings-warn" : null, row[1]));
    list.appendChild(li);
  });
  var warnings = [];
  if (d.total === 0) warnings.push(t("srov_warn_none"));
  if (d.described > 0 && d.withSearch === 0) {
    warnings.push(t("srov_warn_no_reach"));
  } else if (without > 0) {
    warnings.push(t("srov_warn_without")
      .replace("{n}", String(without)));
  }
  if (d.pubTables > 0) warnings.push(t("srov_warn_public")
    .replace("{n}", String(d.pubTables)));
  if (d.hiddenSearchable > 0) warnings.push(t("srov_warn_hidden")
    .replace("{n}", String(d.hiddenSearchable)));
  if (d.withSearch > 0 && d.singleCol * 2 > d.withSearch) {
    warnings.push(t("srov_warn_single"));
  }
  if (d.searchable > 0 && d.maxSearchable * 2 > d.searchable
      && d.withSearch > 1) {
    warnings.push(t("srov_warn_concentration"));
  }
  if ((d.usersMembers || 0) > 0 && d.withSearch > 0
      && d.pubTables + d.memberTables === 0) {
    warnings.push(t("srov_warn_no_member"));
  }
  if (unread > 0) warnings.push(t("srov_warn_partial"));
  if (d.auditChecked != null && d.auditChecked >= 50) {
    warnings.push(t("srov_warn_audit_partial"));
  }
  if (d.auditFail) {
    warnings.push(t("srov_warn_audit_fail")
      .replace("{n}", String(d.auditFail)));
  }
  if (d.diskLow) warnings.push(t("srov_warn_disk"));
  if (d.repKnown && d.repRows == null) {
    warnings.push(t("srov_warn_no_report"));
  }
  if ((d.repAgeHours || 0) > 24 * 7) {
    warnings.push(t("srov_warn_stale_report"));
  }
  el("srov-verdict").textContent = warnings.length
    ? t("srov_warn_count").replace("{n}", String(warnings.length))
      + " " + warnings.join(" ")
    : t("srov_ok_all");
}
function loadSrOv() {
  var gate = el("srov-gate");
  if (!state.user) {
    clearSrOv();
    gate.textContent = t("srov_need_login"); gate.hidden = false;
    return;
  }
  if (state.user.role !== "admin") {
    clearSrOv();
    gate.textContent = t("srov_need_admin"); gate.hidden = false;
    return;
  }
  gate.hidden = true;
  el("srov-main").hidden = false;
  var seq = ++state.srOvSeq;
  /* Counts only: table/column names and emails are used
     transiently (describe fetch) and never stored in state. */
  var d = { total: null, described: 0, withSearch: 0,
            pubTables: 0, memberTables: 0, adminTables: 0,
            ownerTables: 0, searchable: 0, pubCols: 0,
            memberCols: 0, adminCols: 0, ownerCols: 0,
            textSearchable: 0, indexedSearchable: 0,
            hiddenSearchable: 0, maxSearchable: 0,
            singleCol: 0, wideTables: 0,
            usersTotal: null, usersActive: null,
            usersAdmins: null, usersMembers: null,
            allRows: null, allBytes: null,
            repKnown: false, repTables: null, repRows: null,
            repAgeHours: null, diskLow: null,
            auditChecked: null, auditOk: null,
            auditFail: null, auditActors: null };
  state.lastSrOv = d;
  renderSrOv();
  function done() {
    if (seq !== state.srOvSeq) return;
    if (!(state.user && state.user.role === "admin")) return;
    renderSrOv();
  }
  function fail(e) {
    if (seq !== state.srOvSeq) return;
    /* Session death must clear + redirect, not pose as unknown. */
    if (e && e.status === 401) { handleErr(e, true); return; }
    done();
  }
  function num(v) {
    var n = Number(v);
    return (v == null || !isFinite(n)) ? null : n;
  }
  api("GET", "/health").then(function (health) {
    /* Admin detail only: bare liveness stays unknown. */
    if (health && health.version
        && typeof health.disk_low === "boolean") {
      d.diskLow = health.disk_low;
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/auth/users").then(function (data) {
    var users = Array.isArray(data) ? data : (data && data.users);
    if (Array.isArray(users)) {
      d.usersTotal = users.length; d.usersActive = 0;
      d.usersAdmins = 0; d.usersMembers = 0;
      users.forEach(function (user) {
        if (!user.is_active) return;
        d.usersActive += 1;
        if (user.role === "admin") d.usersAdmins += 1;
        else d.usersMembers += 1;
      });
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/quota").then(function (data) {
    var q = data && data.quota ? data.quota : data;
    /* Admin totals only: a member-shaped reply stays unknown. */
    if (q && q.all) {
      d.allRows = num(q.all.rows);
      d.allBytes = num(q.all.bytes);
    }
    done();
  }).catch(fail);
  api("GET", "/api/v1/audit?limit=50").then(function (resp) {
    var events = Array.isArray(resp) ? resp
      : (resp && (resp.events || resp.items)) || [];
    var actors = {};
    d.auditChecked = events.length;
    d.auditOk = 0; d.auditFail = 0;
    events.forEach(function (ev) {
      var action = String((ev && ev.action) || "");
      if (action.indexOf("table.") !== 0) return;
      if (activityOk(ev)) d.auditOk += 1;
      else d.auditFail += 1;
      if (ev.actor) actors[String(ev.actor)] = true;
    });
    d.auditActors = Object.keys(actors).length;
    done();
  }).catch(fail);
  api("GET", "/api/v1/reports").then(function (rep) {
    var latest = rep && rep.schedule ? rep.schedule.latest : null;
    d.repKnown = true;
    if (latest && latest.totals) {
      d.repTables = num(latest.totals.tables);
      d.repRows = num(latest.totals.rows);
    }
    if (latest && latest.generated_at) {
      var when = Date.parse(latest.generated_at);
      if (isFinite(when)) {
        d.repAgeHours = Math.max(0,
          Math.floor((Date.now() - when) / 3600000));
      }
    }
    done();
  }).catch(fail);
  return api("GET", "/api/v1/tables").then(function (resp) {
    if (seq !== state.srOvSeq) return null;
    var names = (Array.isArray(resp) ? resp : (resp.tables || []))
      .map(function (e) { return typeof e === "string" ? e : e.name; })
      .filter(function (n) { return typeof n === "string" && n; });
    d.total = names.length;
    done();
    var chain = Promise.resolve();
    var chainDead = false;
    names.slice(0, 50).forEach(function (name) {
      chain = chain.then(function () {
        if (chainDead || seq !== state.srOvSeq) return null;
        return api("GET", "/api/v1/tables/" + encodeURIComponent(name))
          .then(function (resp2) {
            if (seq !== state.srOvSeq) return;
            var desc = resp2 && resp2.table ? resp2.table : resp2;
            if (!desc || !Array.isArray(desc.columns)) return;
            var tableSearchable = 0;
            desc.columns.forEach(function (c) {
              if (!c.searchable) return;
              tableSearchable += 1;
              if (c.type === "text") d.textSearchable += 1;
              if (c.indexed) d.indexedSearchable += 1;
              if (c.hidden) d.hiddenSearchable += 1;
            });
            d.described += 1;
            d.searchable += tableSearchable;
            if (tableSearchable > d.maxSearchable) {
              d.maxSearchable = tableSearchable;
            }
            if (tableSearchable === 0) { done(); return; }
            d.withSearch += 1;
            if (tableSearchable === 1) d.singleCol += 1;
            if (tableSearchable >= 3) d.wideTables += 1;
            if (desc.owner_only) {
              d.ownerTables += 1;
              d.ownerCols += tableSearchable;
            } else if (desc.read_rule === "public") {
              d.pubTables += 1;
              d.pubCols += tableSearchable;
            } else if (desc.read_rule === "member") {
              d.memberTables += 1;
              d.memberCols += tableSearchable;
            } else {
              d.adminTables += 1;
              d.adminCols += tableSearchable;
            }
            done();
          }).catch(function (e) {
            if (seq !== state.srOvSeq) return; /* stale */
            if (isSessionDead(e)) {
              chainDead = true; handleErr(e, true); return;
            }
            done(); /* unread count says so */
          });
      });
    });
    return chain;
  }).catch(function (e) {
    if (seq === state.srOvSeq) handleErr(e, true);
  });
}
el("srov-refresh-btn").addEventListener("click", function () {
  busy(el("srov-refresh-btn"), loadSrOv());
});

var VIEWS = ["board", "start", "ledger", "login", "setup", "tables", "rows", "files", "backup", "data", "search", "keys", "jobs", "reports", "activity", "health", "settings", "users", "tables-overview", "files-overview", "jobs-overview", "backups-overview", "webhooks-overview", "reports-overview", "search-overview", "activity-overview", "health-overview", "settings-overview", "users-overview", "schema-overview", "storage-overview", "jobs-health-overview", "backup-health-overview", "webhook-health-overview", "report-health-overview", "search-health-overview", "activity-health-overview", "machine-health-overview", "settings-health-overview", "people-health-overview", "schema-health-overview", "jobs-queue-overview", "storage-health-overview", "backup-readiness-overview", "webhook-delivery-overview", "report-rhythm-overview", "search-reach-overview", "webhooks", "account"];
var VIEW_HEADINGS = { board: "board-title", start: "start-title", ledger: "ledger-title",
  login: "login-title",
  setup: "setup-title", tables: "tables-title", rows: "rows-title",
  files: "files-title", backup: "backup-title", data: "data-title", search: "search-title", keys: "keys-title",
  jobs: "jobs-title", reports: "reports-title", activity: "activity-title",
  health: "health-title",
  settings: "settings-title",
  users: "users-ov-title",
  settings: "settings-title", "tables-overview": "tablesov-title", "files-overview": "filesov-title", "jobs-overview": "jobsov-title", "backups-overview": "backupov-title", "webhooks-overview": "whov-title", "reports-overview": "repov-title", "search-overview": "searchov-title", "activity-overview": "actov-title", "health-overview": "healthov-title", "settings-overview": "setov-title",
  settings: "settings-title", "tables-overview": "tablesov-title", "files-overview": "filesov-title", "jobs-overview": "jobsov-title", "backups-overview": "backupov-title", "webhooks-overview": "whov-title", "reports-overview": "repov-title", "search-overview": "searchov-title", "activity-overview": "actov-title", "health-overview": "healthov-title", "users-overview": "usov-title", "schema-overview": "schov-title", "storage-overview": "stov-title", "jobs-health-overview": "jhov-title", "backup-health-overview": "bhov-title", "webhook-health-overview": "whhov-title", "report-health-overview": "rhov-title", "search-health-overview": "shov-title", "activity-health-overview": "ahov-title", "machine-health-overview": "mhov-title", "settings-health-overview": "shhov-title", "people-health-overview": "phov-title", "schema-health-overview": "schhov-title", "storage-health-overview": "sthov-title", "jobs-queue-overview": "jqov-title", "backup-readiness-overview": "brov-title", "webhook-delivery-overview": "whdov-title", "report-rhythm-overview": "rrov-title", "search-reach-overview": "srov-title",
  webhooks: "webhooks-title",
  account: "account-title" };
var routedOnce = false;
function showView(name) {
  VIEWS.forEach(function (view) { el("view-" + view).hidden = view !== name; });
  var navName = name === "rows" ? "tables" : name === "setup" ? "login"
    : name === "ledger" ? "board" : name;
  var links = document.querySelectorAll("[data-nav]");
  for (var i = 0; i < links.length; i++) {
    if (links[i].getAttribute("data-nav") === navName) links[i].setAttribute("aria-current", "page");
    else links[i].removeAttribute("aria-current");
  }
  /* Task 70: SPA route change moves focus to the view heading (not on
     first load) and names the page in the tab title. Without this a
     keyboard/screen-reader user is left on a now-hidden control. */
  var heading = el(VIEW_HEADINGS[name]);
  if (heading && heading.textContent) {
    document.title = heading.textContent + " — GharBase";
  }
  if (routedOnce && heading) heading.focus();
  routedOnce = true;
}
function route() {
  var hash = location.hash || "#/board";
  if (hash === "#main") { el("main").focus(); return; } /* skip link */
  var parts = hash.replace(/^#\//, "").split("/");
  var page = parts[0] || "board";
  if (state.keepFlash) { state.keepFlash = false; }
  else { el("flash").hidden = true; el("error-box").hidden = true; }
  if (page === "table" && parts[1]) {
    var name;
    try { name = decodeURIComponent(parts.slice(1).join("/")); }
    catch (e) { page = "board"; showView("board"); loadHealth(); loadBoard(); return; }
    /* Always fetch fresh describe: a cached list can be stale, and a
       failed list load must not mask the real (e.g. 401) error. */
    var epoch = perUserEpoch();
    api("GET", "/api/v1/tables/" + encodeURIComponent(name))
      .then(function (data) {
        if (perUserStale(epoch)) return;
        state.currentTable = data.table || data;
        var cached = findTable(name);
        if (cached) state.tables[state.tables.indexOf(cached)] = state.currentTable;
        else state.tables.push(state.currentTable);
        resetRowsPaging(); state.rowsSearchQuery = "";
        el("rows-search").value = "";
        el("rows-title").textContent = state.currentTable.name;
        showView("rows"); renderSearchColumns();
        if (state.currentTable.warnings &&
            state.currentTable.warnings.length) flash("unique_warning");
        resetRowForm(); renderRowForm(); loadRows();
      }).catch(function (e) {
        if (perUserStale(epoch)) return;
        if (e && e.status === 401) { handleErr(e, true); return; }
        handleErr(e, false); showView("tables"); loadTables();
      });
    return;
  }
  if (VIEWS.indexOf(page) === -1) page = "board";
  showView(page);
  if (page === "board") { loadHealth(); loadBoard(); }
  if (page === "start") loadStart();
  if (page === "ledger") loadLedgerDoc(parts[1] || "ledger", parts[2]);
  if (page === "tables") loadTables();
  if (page === "files") loadFiles();
  if (page === "backup") loadBackups();
  if (page === "data") loadWizard();
  if (page === "search") loadGlobalSearch();
  if (page === "keys") loadKeys();
  if (page === "jobs") loadJobs();
  if (page === "reports") loadReports();
  if (page === "activity") loadActivity();
  if (page === "health") loadHealthPage();
  if (page === "settings") loadSettings();
  if (page === "users") loadUsersOverview();
  if (page === "tables-overview") loadTablesOv();
  if (page === "files-overview") loadFilesOv();
  if (page === "jobs-overview") loadJobsOv();
  if (page === "backups-overview") loadBackupOv();
  if (page === "webhooks-overview") loadWhOv();
  if (page === "reports-overview") loadRepOv();
  if (page === "search-overview") loadSearchOv();
  if (page === "activity-overview") loadActOv();
  if (page === "health-overview") loadHealthOv();
  if (page === "settings-overview") loadSetOv();
  if (page === "users-overview") loadUsOv();
  if (page === "schema-overview") loadSchOv();
  if (page === "storage-overview") loadStOv();
  if (page === "jobs-health-overview") loadJhOv();
  if (page === "backup-health-overview") loadBhOv();
  if (page === "webhook-health-overview") loadWhhOv();
  if (page === "report-health-overview") loadRhOv();
  if (page === "search-health-overview") loadShOv();
  if (page === "activity-health-overview") loadAhOv();
  if (page === "machine-health-overview") loadMhOv();
  if (page === "settings-health-overview") loadShhOv();
  if (page === "people-health-overview") loadPhOv();
  if (page === "schema-health-overview") loadSchhOv();
  if (page === "jobs-queue-overview") loadJqOv();
  if (page === "storage-health-overview") loadSthOv();
  if (page === "backup-readiness-overview") loadBrOv();
  if (page === "webhook-delivery-overview") loadWhdOv();
  if (page === "search-reach-overview") loadSrOv();
  if (page === "report-rhythm-overview") loadRrOv();
  if (page === "webhooks") loadWebhooks();
  if (page === "account") loadAccount();
}
window.addEventListener("hashchange", route);
["ledger", "board", "books"].forEach(function (name) {
  el("ledger-doc-" + name).addEventListener("click", function () {
    var page = state.ledgerPages[name] || 1;
    location.hash = page > 1 ? "#/ledger/" + name + "/" + page
      : name === "ledger" ? "#/ledger" : "#/ledger/" + name;
  });
});
document.querySelectorAll("[data-ledger-page]").forEach(function (btn) {
  btn.addEventListener("click", function () {
    var info = state.ledgerPageInfo;
    if (!info) return;
    var kind = btn.getAttribute("data-ledger-page");
    var target = kind === "first" ? 1
      : kind === "prev" ? info.page - 1
      : kind === "next" ? info.page + 1 : info.pages;
    if (target < 1) target = 1;
    if (target > info.pages) target = info.pages;
    location.hash = "#/ledger/" + state.ledgerDoc + "/" + target;
  });
});
(function () {
  var input = el("ledger-search");
  if (!input) return;
  input.addEventListener("input", function () {
    if (state.ledgerSearchTimer) clearTimeout(state.ledgerSearchTimer);
    state.ledgerSearchTimer = setTimeout(function () {
      state.ledgerQuery = input.value.trim();
      state.ledgerPages[state.ledgerDoc] = 1;
      loadLedgerDoc(state.ledgerDoc, 1);
    }, 150);
  });
  var clearBtn = el("ledger-search-clear");
  if (clearBtn) clearBtn.addEventListener("click", function () {
    input.value = "";
    state.ledgerQuery = "";
    state.ledgerPages[state.ledgerDoc] = 1;
    loadLedgerDoc(state.ledgerDoc, 1);
    input.focus();
  });
})();
document.querySelectorAll(".lang button").forEach(function (btn) {
  btn.addEventListener("click", function () { applyLang(btn.getAttribute("data-lang")); });
});

/* ---------------- init ---------------- */
var savedLang = "hi";
try { savedLang = localStorage.getItem("gb_lang") || "hi"; } catch (e) { savedLang = "hi"; }
addColumnRow();
applyLang(savedLang);
loadMe().then(route);
loadHealth();
