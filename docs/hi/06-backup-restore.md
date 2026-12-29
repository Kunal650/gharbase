# 06 — Backup और restore: data अपने हाथ में

Backup मतलब data की अलग copy, जो laptop ख़राब/चोरी होने या ग़लती से
मिट जाने पर काम आए। Data आपके computer पर है, इसलिए backup की
ज़िम्मेदारी भी आपकी है — कोई company पीछे copy नहीं रख रही।

## ⚠️ सबसे ज़रूरी चेतावनी

> **Backup encrypted नहीं है। यह file जिसके पास गई, उसके पास पूरा
> data गया।**

- Backup एक साधारण ZIP है — कोई password नहीं, कोई ताला नहीं।
- WhatsApp पर न भेजिए, अनजान जगह upload न कीजिए, साझा computer पर
  न छोड़िए। दुकान के पूरे register वाली pen-drive जैसा संभालिए।
- ऐसा क्यों: Python की standard library में आधुनिक encryption
  (AEAD) नहीं है, और इस project का नियम है कि encryption का code
  खुद कभी नहीं लिखा जाएगा — ग़लत लिखा ताला, न होने से भी ख़तरनाक
  होता है क्योंकि वह झूठा भरोसा देता है। नकली ताला नहीं लगाया
  जाता।
- Password वाला (encrypted) backup अब एक अलग, चुनने पर ही चलने
  वाला हिस्सा है — machine पर जाँची-परखी libsodium library हो तभी
  बनता है, न हो तो साफ़ मना कर देता है, चुपके से साधारण backup
  नहीं बनाता। Dashboard और CLI दोनों से बनता है। ब्योरा:
  [13-encrypted-backup.md](13-encrypted-backup.md)। याद रहे:
  password भूले तो वह backup हमेशा के लिए गया।
- Backup के अंदर हर file का hash (SHA-256 fingerprint) रहता है, जिससे
  बिगड़ी/बदली file पकड़ में आती है। पर यह प्रमाण नहीं है कि backup
  असली है — पूरी file बदलने वाला hash भी बदल सकता है।

## Backup में क्या होता है

`manifest.json` (कब बना, कितनी files, हर file का hash, साफ़ लिखा
`"encrypted": false`), आपके data की files, और database की सही
snapshot copy। गुप्त चीज़ें (config secret, चालू session, setup token, OTP वाली `email.db` और `outbox/` — app, CLI और scheduled, तीनों backup में)
backup में **नहीं** जातीं — restore के बाद सबको दोबारा login करना
होगा, यह जान-बूझकर है। Password के hash ज़रूर रहते हैं (बिना उनके
login संभव नहीं), इसलिए भी file संभालकर रखिए। Restore पर सारी
API keys और **सारे MFA recovery codes भी बंद हो जाते हैं** —
authenticator से login करके नए recovery codes बनाने होंगे, और
इस्तेमाल हो चुका पुराना code फिर नहीं चलेगा।

## Dashboard से (सबसे आसान)

Admin login करके Backup पन्ने से: backup बनाइए, download कीजिए,
और ज़रूरत पर restore भी वहीं से होता है। Restore से पहले file की
जाँच होती है, फिर आपको `RESTORE` लिखकर पक्का करना होता है, और
बदलाव से पहले चल रहे data का safety backup अपने-आप बन जाता है —
ग़लती हो तो वापस जाने का रास्ता रहता है। Restore के बाद दोबारा
login करना होगा। Users/password backup के समय के हो जाते हैं,
पर सारे MFA recovery codes और API keys restore पर बंद हो जाते
हैं — नीचे वाली चेतावनी ज़रूर पढ़िए।

## अपने-आप backup (Schedule)

Backup पन्ने पर admin समय तय कर सकता है: **रोज़** किसी समय (जैसे
रात 02:30) या **हर हफ़्ते** चुने दिन और समय पर। Server खुद backup
बनाएगा; laptop बंद था तो खुलने पर एक बार चलेगा, छूटे हुए सारे
एक साथ नहीं चलेंगे। कितने scheduled backup रखने हैं (1–100) यह भी
तय होता है — उससे ज़्यादा पुराने **scheduled** backup अपने-आप मिट
जाएँगे। खुद बनाए, encrypted और safety backup कभी नहीं मिटते।
चालू schedule को **रोज़ से हर-हफ़्ते** करना, बंद करना, या retention
घटाना हो तो admin password दोबारा देना होगा — सिर्फ़ चोरी हुआ
session backup की रफ़्तार चुपके से नहीं घटा सकता।

> **Schedule वाला backup password से encrypted नहीं होता।** वजह
> साफ़ है: अपने-आप बनने के लिए password machine पर रखना पड़ेगा, और
> रखा हुआ password encryption को बेकार कर देता है। इसलिए scheduled
> backup साधारण (plain) बनता है और ऊपर वाली चेतावनी उस पर भी लागू
> है। Encrypted backup ऊपर से खुद, password डालकर बनाइए।

उसी card में हालत दिखती है: आख़िरी scheduled backup कब बना, अगला
कब बनेगा, कितने रखे हैं, और हाल की नाकामियाँ (जैसे disk भर जाना)
छिपाई नहीं जातीं। "अभी एक scheduled backup चलाओ" से तुरंत एक
backup बनाकर जाँच भी सकते हैं।

## Command से

```bash
# backup बनाना
python3 -m gharbase.backup create --data data/ --db data/gharbase.db --out backup-2026-12-27.zip

# backup सही है या नहीं, जाँच
python3 -m gharbase.backup verify backup-2026-12-27.zip

# नए (खाली) folder में restore
python3 -m gharbase.backup restore backup-2026-12-27.zip --dest restored/

# या मुख्य command से
python3 -m gharbase restore --backup backup-2026-12-27.zip --data restored/
```

Restore के नियम program खुद लागू करता है: पुराने data के ऊपर नहीं
लिखता (सिर्फ़ खाली/नए folder में), पहले हर file का hash मिलाता है,
चालाक ZIP (folder से बाहर निकलने वाली file) रोक देता है, और कुछ
ग़लत हो तो कुछ नहीं लिखता।

## API से (admin ही)

| काम | रास्ता |
|---|---|
| Backup बनाना | `POST /api/v1/backup` |
| सूची | `GET /api/v1/backup` |
| Download | `GET /api/v1/backup/<file>/download` |
| जाँच | `GET /api/v1/backup/<file>/verify` |
| Upload किए backup की जाँच | `POST /api/v1/backup/restore/verify` |
| Upload से restore | `POST /api/v1/backup/restore` + header `X-Confirm-Restore: RESTORE` |
| Schedule की हालत | `GET /api/v1/backup/schedule` |
| Schedule सहेजना | `POST /api/v1/backup/schedule` |
| अभी scheduled backup चलाना | `POST /api/v1/backup/schedule/run` |

Upload से restore की सीमा **256 MB** है। बिना confirmation header के
server मना कर देता है और कुछ नहीं बदलता।

## अच्छी आदतें

- हफ़्ते में कम-से-कम एक backup, और एक copy laptop से अलग जगह
  (अपनी pen-drive/घर) — एक ही जगह की दो copy, एक ही ख़तरा।
- महीने में एक बार restore करके आँख से data देखिए। जो backup कभी
  जाँचा नहीं गया, वह backup नहीं, उम्मीद है।
- पुराना backup restore करने से उस समय के users/password वापस आते
  हैं (session नहीं) — यह समझकर ही restore कीजिए।
- **MFA enrolment backup के समय का हो जाता है, recovery codes
  नहीं बचते।** TOTP secret backup में जाता है, इसलिए backup के
  बाद चालू किया MFA restore पर ग़ायब हो सकता है और बंद किया MFA
  वापस आ सकता है। पर **सारे recovery codes restore पर बंद हो
  जाते हैं** — इस्तेमाल हुआ code फिर ज़िंदा नहीं होगा, और बिना
  इस्तेमाल वाले भी बंद होंगे; authenticator से login करके नए
  codes बनाने होंगे। चालू MFA challenge (आधा login) भी साफ़ हो
  जाता है। Restore से पहले चेतावनी Hindi में दिखती है।
- **Restore पर सारी API keys बंद हो जाती हैं** (पुराने session भी)।
  Backup के बाद बंद की गई key restore से वापस ज़िंदा नहीं होती।
  Restore के बाद login करके नई keys बनानी होंगी; restore का जवाब
  बताता है कितनी keys बंद हुईं।
