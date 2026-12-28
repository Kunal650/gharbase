# GharBase — हिंदी दस्तावेज़ (पूरी सूची)

> **स्थिति पहले पढ़िए:** GharBase अभी शुरुआती निर्माण (early build) में है।
> कोई तैयार public release अभी नहीं आया है, कोई बाहरी सुरक्षा audit
> नहीं हुआ है। Users: 0 · Revenue: ₹0 · Cost: ₹0 — यही सच board पर है।
> असली दुकान/स्कूल का असली data अभी इस पर न डालिए; नकली data से
> आज़माइए, सीखिए, backup-restore खुद जाँचकर देखिए।

GharBase एक open-source, हिंदी-प्रथम backend है जो आपके अपने पुराने
laptop या छोटे server पर चलता है — login, table/database API, file
storage, realtime सूचना, background jobs, हिंदी dashboard और backup,
सब एक ही program में, सिर्फ़ Python की standard library से।
नारा: **"एक laptop, पूरा cloud"** — पर यह किसी बड़ी company का cloud
नहीं है; यह आपके computer पर चलने वाला छोटा program है।

साफ़ बात: Supabase, Appwrite, PocketBase जैसे platform सुविधाओं में
इससे बहुत आगे हैं। यहाँ का प्रयत्न सिर्फ़ इतना है — हिंदी में समझ आने
वाला, internet के बिना एक machine पर चलने वाला, भारत की दुकान/स्कूल/
NGO जैसे काम के लिए बना, और खुलेआम बनने वाला छोटा विकल्प।

## कौन-सी guide कब पढ़ें

| Guide | विषय |
|---|---|
| [01-shuruaat.md](01-shuruaat.md) | Install/quickstart — Python जाँच, एक command से चलाना, पहला admin |
| [02-pehli-table.md](02-pehli-table.md) | पहली table — खाने (columns), पंक्तियाँ, अनुमति (permissions), API |
| [03-auth-users.md](03-auth-users.md) | Login, users, session, password नियम, rate limit |
| [04-files.md](04-files.md) | File upload/download, कौन-सी file चलेगी, सीमाएँ |
| [05-realtime.md](05-realtime.md) | Realtime सूचना (SSE) — data बदले तो तुरंत पता |
| [06-backup-restore.md](06-backup-restore.md) | Backup बनाना, download, restore — और ज़रूरी चेतावनी |
| [07-https-suraksha.md](07-https-suraksha.md) | HTTPS, trusted-proxy, network सुरक्षा |
| [08-khoj-page.md](08-khoj-page.md) | खोज (search/filter), sort, page (pagination) |
| [09-api-keys.md](09-api-keys.md) | API keys — program से जोड़ना, scopes, rotate/revoke |
| [10-jobs.md](10-jobs.md) | Background jobs और तय समय के काम |
| [11-purana-laptop-ops.md](11-purana-laptop-ops.md) | पुराना laptop — बिजली, disk, रोज़ की देखभाल |
| [12-samasya-samadhan.md](12-samasya-samadhan.md) | आम गड़बड़ियाँ और उनका हल (troubleshooting) |
| [13-encrypted-backup.md](13-encrypted-backup.md) | Password वाला backup — कब बनता है, password भूले तो क्या |
| [14-upgrade.md](14-upgrade.md) | नया version लगाने से पहले backup, फिर update, गड़बड़ हो तो rollback |
| [15-faq.md](15-faq.md) | आम सवाल — पैसा लगेगा क्या, data कहाँ रहता है |
| [16-suraksha-page.md](16-suraksha-page.md) | चार सुरक्षा आदतों का content (Account पन्ना है; यह content अभी जुड़ा नहीं) |
| [17-lan-phone.md](17-lan-phone.md) | Phone se GharBase — ghar/dukaan ke apne Wi-Fi (LAN) par, port-forward bilkul nahi |
| [18-mfa.md](18-mfa.md) | MFA (TOTP) — phone के code से दूसरा ताला, recovery codes, सीमाएँ |
| [19-email-otp.md](19-email-otp.md) | Email/OTP — local outbox, OTP की सीमाएँ |
| [20-csv-import.md](20-csv-import.md) | CSV import — Excel/Sheets से dry-run जाँच, mapping, गलत rows की सूची |
| [21-hooks.md](21-hooks.md) | Hooks — row बदले तो operator का अपना function, सुरक्षा नियम समेत |
| [22-webhooks.md](22-webhooks.md) | Webhook — data बदले तो बाहर सूचना, signature जाँच, सीमाएँ |
| [23-scheduled-reports.md](23-scheduled-reports.md) | तय समय की रिपोर्ट — रोज़/हफ़्ते की गिनती, सिर्फ़ admin, data कभी नहीं |
| [24-backup-copy.md](24-backup-copy.md) | Backup की दूसरी copy — USB/दूसरी disk, hash जाँच, retention |
| [25-board-ledger.md](25-board-ledger.md) | Honest board और ledger — काम की खुली गिनती, hash chain |
| [26-sdk-redirect-suraksha.md](26-sdk-redirect-suraksha.md) | SDK redirect सुरक्षा — base URL सीधा सही जगह रखिए |
| [27-templates.md](27-templates.md) | Templates — तैयार table ढाँचे, नकली data, सुरक्षा नियम |
| [28-audit-pardarshita.md](28-audit-pardarshita.md) | Audit और पारदर्शिता — कमियाँ भी खुलेआम, सीमाएँ समेत |
| [29-ledger-pagination.md](29-ledger-pagination.md) | Ledger के पन्ने — 50 पंक्तियाँ प्रति पन्ना, raw link समेत |
| [30-weekly-report.md](30-weekly-report.md) | हफ़्ते की रिपोर्ट — generator से, backdate कभी नहीं |
| [31-load-seema.md](31-load-seema.md) | कितना बोझ उठेगा — छोटी दुकान का आकार, असली सीमाएँ |
| [32-pilot-taiyaari.md](32-pilot-taiyaari.md) | Pilot की तैयारी — सहमति, काग़ज़ register, संवेदनशील data नहीं |
| [33-board-search.md](33-board-search.md) | Board काग़ज़ में खोज — शब्द से काम ढूँढो, देवनागरी अंक समेत |
| [34-data-quota.md](34-data-quota.md) | जगह की सीमा (quota) — data कितना, सीमा पूरी हो तो क्या |
| [35-ever-counts.md](35-ever-counts.md) | "कभी" वाली गिनती — पुरानी असफलता छिपती नहीं |
| [36-audit6-pardarshita.md](36-audit6-pardarshita.md) | छठी सुरक्षा जाँच (Audit6) — क्या मिला, क्या ठीक हुआ |
| [37-step-up-password.md](37-step-up-password.md) | ख़ास कामों पर password फिर से — चुराया session काफ़ी नहीं |
| [38-search-budget.md](38-search-budget.md) | हिंदी खोज की आकार-सीमा — बड़ी खोज साफ़ मना, आधी नहीं |
| [39-launch-gate.md](39-launch-gate.md) | Launch gate — अभी क्यों रुका है, क्या बाकी है |
| [40-audit7-pardarshita.md](40-audit7-pardarshita.md) | सातवीं सुरक्षा जाँच (Audit7) — क्या मिला, क्या ठीक हुआ |
| [41-step-up-vistar.md](41-step-up-vistar.md) | Step-up का विस्तार — restore, download, webhook, अनुमति बढ़ाना |
| [42-formula-suraksha.md](42-formula-suraksha.md) | Spreadsheet formula सुरक्षा — CSV आते-जाते एक ही नियम |
| [43-templates-42.md](43-templates-42.md) | Templates अब 50 — कौन-सा चुनें, क्या नहीं मिलेगा |
| [44-audit8-pardarshita.md](44-audit8-pardarshita.md) | आठवीं सुरक्षा जाँच (Audit8) — क्या मिला, क्या बाकी है |
| [45-pilot-sthiti.md](45-pilot-sthiti.md) | Pilot की हालत — तैयारी है, शुरुआत नहीं, users 0 |
| [46-step-up-lockout.md](46-step-up-lockout.md) | Step-up guessing रोक — 10 कोशिश, बढ़ती रोक |
| [47-quota-null.md](47-quota-null.md) | Quota में खाली खाने — NULL भी जगह लेता है |
| [48-audit9-pardarshita.md](48-audit9-pardarshita.md) | नौवीं सुरक्षा जाँच (Audit9) — क्या मिला, क्या बाकी है |
| [49-sdk-compile-ci.md](49-sdk-compile-ci.md) | SDK compile जाँच — Python/JS सिद्ध, Dart/Go/PHP/Ruby बाकी |
| [50-accessibility.md](50-accessibility.md) | सबके लिए इस्तेमाल — क्या बना है, phone/screen-reader जाँच बाकी |
| [51-pilot-sahamati.md](51-pilot-sahamati.md) | Pilot की सहमति — काग़ज़ पहले, संवेदनशील data नहीं |
| [52-audit9-pardarshita.md](52-audit9-pardarshita.md) | नौवीं सुरक्षा जाँच (Audit9) — क्या मिला, क्या बाकी है |
| [53-audit9-band.md](53-audit9-band.md) | नौवीं सुरक्षा जाँच बंद — 30 इलाज canonical v36 में |
| [54-accessibility-sudhaar.md](54-accessibility-sudhaar.md) | Accessibility सुधार — dialog focus, screen-reader घोषणा |
| [55-sdk-ci.md](55-sdk-ci.md) | SDK compile CI — Dart/Go/PHP/Ruby की असली जाँच का रास्ता |
| [56-pilot-agla-kadam.md](56-pilot-agla-kadam.md) | Pilot का अगला कदम — तैयारी पूरी, शुरुआत बाकी, users 0 |
| [57-audit10-pardarshita.md](57-audit10-pardarshita.md) | दसवीं सुरक्षा जाँच (Audit10) — क्या मिला, क्या बाकी है |
| [58-sdk-ci.md](58-sdk-ci.md) | SDK compile CI — चार भाषाओं की असली जाँच, सबूत हरी run |
| [59-timing-flake.md](59-timing-flake.md) | Timing flake — कभी पास, कभी fail वाला test क्यों ठीक हुआ |
| [60-pilot-agla-kadam.md](60-pilot-agla-kadam.md) | Pilot का अगला कदम — क्रम, शर्तें, क्या नहीं होगा |
| [61-audit10-ilaaj.md](61-audit10-ilaaj.md) | दसवीं सुरक्षा जाँच का इलाज — 7 Medium और 14 Low canonical |
| [62-templates-62.md](62-templates-62.md) | Templates अब 62 — चार नए, customer data की मनाही वही |
| [63-sdk-ci-laal.md](63-sdk-ci-laal.md) | SDK compile CI पहली run लाल — Ruby/Dart/Go गलतियाँ दर्ज |
| [64-pilot-sthiti-62.md](64-pilot-sthiti-62.md) | Pilot की स्थिति — तैयारी आगे, शुरुआत नहीं, users 0 |
| [65-audit10-band.md](65-audit10-band.md) | दसवीं सुरक्षा जाँच का इलाज — Medium और Low canonical |
| [66-sdk-ci-laal-se-hara.md](66-sdk-ci-laal-se-hara.md) | SDK compile CI — लाल run, इलाज, हरा सबूत बाकी |
| [67-board-single-flight.md](67-board-single-flight.md) | Board की ठंडी शुरुआत — भीड़ का single-flight इलाज |
| [68-pilot-sthiti.md](68-pilot-sthiti.md) | Pilot की हालत — तैयारी पूरी, शुरुआत बाकी, users 0 |
| [69-audit11-pardarshita.md](69-audit11-pardarshita.md) | ग्यारहवीं सुरक्षा जाँच (Audit11) — 0C/0H/7M/16L, Medium+Low canonical |
| [70-sdk-ci-ilaaj.md](70-sdk-ci-ilaaj.md) | SDK compile इलाज canonical — सबूत हरी CI run ही होगी |
| [71-templates-66.md](71-templates-66.md) | Templates 66 canonical, अब 70 — चार नए, customer data की मनाही वही |
| [72-pilot-sthiti.md](72-pilot-sthiti.md) | Pilot की स्थिति — तैयारी आगे, शुरुआत नहीं, users 0 |
| [73-audit11-ilaaj.md](73-audit11-ilaaj.md) | ग्यारहवीं सुरक्षा जाँच का इलाज — 7 Medium + 16 Low canonical |
| [74-sdk-ci-ruby.md](74-sdk-ci-ruby.md) | SDK compile CI — Ruby IPv6 loopback गलती, हरी run बाकी |
| [75-single-flight-canonical.md](75-single-flight-canonical.md) | Board single-flight canonical — ठंडी भीड़ में एक regeneration |
| [76-pilot-sthiti.md](76-pilot-sthiti.md) | Pilot की हालत — तैयारी आगे, शुरुआत बाकी, users 0 |
| [77-audit11-band.md](77-audit11-band.md) | ग्यारहवीं सुरक्षा जाँच का इलाज — Medium+Low canonical |
| [78-sdk-ci-ruby-ilaaj.md](78-sdk-ci-ruby-ilaaj.md) | SDK compile CI — Ruby इलाज canonical, हरा सबूत बाकी |
| [79-templates-70.md](79-templates-70.md) | Templates 70 canonical, अब 74 — चार नए, customer data की मनाही वही |
| [80-pilot-sthiti.md](80-pilot-sthiti.md) | Pilot की हालत — तैयारी आगे, शुरुआत बाकी, users 0 |
| [81-audit12-pardarshita.md](81-audit12-pardarshita.md) | बारहवीं सुरक्षा जाँच — 0C/0H/6M/18L, Medium canonical, Low बाकी |
| [82-sdk-ci-ruby-ilaaj.md](82-sdk-ci-ruby-ilaaj.md) | SDK compile CI — Ruby इलाज canonical, हरी run ही सबूत |
| [83-templates-74.md](83-templates-74.md) | Templates 74 canonical — customer data की मनाही वही |
| [84-pilot-sthiti.md](84-pilot-sthiti.md) | Pilot की हालत — काग़ज़ तैयार, शुरुआत बाकी, users 0 |
| [85-audit12-ilaaj.md](85-audit12-ilaaj.md) | बारहवीं सुरक्षा जाँच का इलाज — 6 Medium + 18 Low canonical |
| [86-sdk-ci-ruby-ilaaj.md](86-sdk-ci-ruby-ilaaj.md) | SDK compile CI — Ruby इलाज canonical, हरा सबूत बाकी |
| [87-templates-74.md](87-templates-74.md) | Templates 74 canonical, अब 78 — चार नए, customer data की मनाही वही |
| [88-pilot-sthiti.md](88-pilot-sthiti.md) | Pilot की हालत — तैयारी आगे, शुरुआत बाकी, users 0 |
| [89-audit12-band.md](89-audit12-band.md) | बारहवीं सुरक्षा जाँच का इलाज — Medium + Low canonical, पूरी बंद |
| [90-sdk-ci-ruby-ilaaj.md](90-sdk-ci-ruby-ilaaj.md) | SDK compile CI — Ruby इलाज canonical, हरी run ही सबूत |
| [91-templates-78.md](91-templates-78.md) | Templates 78 canonical — customer data की मनाही वही |
| [92-pilot-sthiti.md](92-pilot-sthiti.md) | Pilot की हालत — काग़ज़ तैयार, शुरुआत बाकी, users 0 |

## भाषा और ईमानदारी का नियम

- मुख्य भाषा देवनागरी हिंदी है; तकनीकी शब्दों के English नाम साथ हैं,
  ताकि dashboard/code में वही शब्द पहचान सकें।
- Dashboard में हिंदी / Hinglish / English तीनों विकल्प हैं। Server के
  error भी तीनों भाषा में आते हैं (`message_hi`, `message_hinglish`,
  `message_en`)।
- इन guides में वही लिखा है जो बना है। जो नहीं बना, वह साफ़ लिखा है।
  हर command असली code/CLI से जाँचकर लिखा गया है।
  `check_claims.py` इन files को जाँचती है कि मना किए गए दावे न आएँ:
  `python3 check_claims.py`

Licence: code MIT, दस्तावेज़ CC BY 4.0.
