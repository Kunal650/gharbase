# 03 — Login, users और session

## कौन क्या कर सकता है

- **Admin (मालिक):** सब कुछ — table बनाना, अनुमति बदलना, users
  बनाना, backup, jobs, audit diary देखना।
- **Member (साधारण user):** सिर्फ़ वही जो table की अनुमति दे, और
  `owner_only` चालू हो तो सिर्फ़ अपनी पंक्तियाँ और अपनी files।
- **बिना login:** सिर्फ़ वही table जो आपने खुद `public` की हो, और
  health/board जैसे बिना-data वाले पन्ने।

## User बनाना

पहला admin setup से बनता है ([01-shuruaat.md](01-shuruaat.md))।
उसके बाद नए users सिर्फ़ admin बनाता है — dashboard से या
`POST /api/v1/auth/users` से। खुद से खाता खोलने (public signup) की
सुविधा जान-बूझकर नहीं है: छोटी दुकान/स्कूल में मालिक ही तय करता है
कि कौन अंदर आएगा। नया user (admin हो या member) बनाते समय admin को
अपना मौजूदा password भी देना पड़ता है (`admin_password`) — सिर्फ़
login session काफ़ी नहीं है, ताकि चोरी हुआ session चुपके से नया
login न बना सके। यही पुष्टि दूसरे admin को बंद/चालू करने,
admin-scope या कभी-ख़त्म-न-होने वाली API key बनाने, backup
restore/download करने, webhook बनाने या उसका पता/दायरा बदलने,
और table की अनुमति **बढ़ाने** (जैसे `admin` से `member`/`public`
करना या `owner_only` बंद करना) पर भी लगती है — ताकि चोरी हुआ
session पूरा data न ले जा सके, बाहर न भेज सके, या सबके लिए न
खोल सके। अनुमति **घटाना**, webhook बंद करना और नाम बदलना बिना
पुष्टि के चलता है: ताला बंद करना कभी नहीं रुकता।

## Password के नियम

- Admin password: कम-से-कम 12 अक्षर + 3 तरह के अक्षर, या 20+ अक्षर
  की लंबी पंक्ति। आम password मना हैं।
- Password कभी साफ़ शब्दों में नहीं रखा जाता — scrypt से hash होकर
  रहता है। फिर भी password किसी को न बताइए; admin password गया तो
  पूरा data गया समझिए।
- Password भूल जाने पर email से reset का पन्ना अभी नहीं है। OTP की
  अंदर की सेवा बन गई है (देखिए 19-email-otp.md), पर डिफ़ॉल्ट रूप से
  संदेश मशीन के outbox में रहता है; असली ईमेल के लिए अपना SMTP
  जोड़ना होगा। Admin password संभालकर रखिए और backup रखिए।

## Session (login याद रखना)

- Login पर browser में एक cookie बनती है; असली token server पर hash
  होकर रहता है, इसलिए database चोरी हो जाए तो भी session सीधे नहीं
  चलता।
- **Admin session:** 12 घंटे बिना इस्तेमाल के, या कुल 7 दिन — जो पहले
  पूरा हो, फिर दोबारा login।
- **Member session:** 7 दिन बिना इस्तेमाल के / कुल 7 दिन।
- Logout करते ही session उसी समय ख़त्म हो जाता है
  (`POST /api/v1/auth/logout`)।
- एक user के एक साथ **10 से ज़्यादा session** नहीं रहते — नया login
  सबसे पुराने session को बंद कर देता है।

## Password बदलना, सब जगह से logout, user बंद करना

Dashboard में ऊपर **सुरक्षा (Account)** पन्ना है — password बदलना,
सब जगह से logout, और admin के लिए users की सूची वहीं से होती है।
नीचे वही काम API से भी लिखे हैं।

- **Password बदलना:** सुरक्षा पन्ने से, या
  `POST /api/v1/auth/change-password` (पुराना + नया password)।
  बदलने से पहले पन्ने पर चेतावनी दिखती है कि session और API keys
  बंद होंगी। बदलते ही **सब पुराने session और सारी API keys बंद**
  हो जाती हैं; आपका अपना session नई cookie के साथ चलता रहता है
  (पुरानी cookie चोरी हुई हो तो वह भी बेकार)। शक हो कि password
  किसी के हाथ लगा है, तो यही पहला कदम है — फिर ज़रूरी API keys
  दोबारा बनाइए।
- **सब जगह से logout:** सुरक्षा पन्ने से, या
  `POST /api/v1/auth/logout-all` — हर device
  का session उसी क्षण ख़त्म, अपना भी। दोबारा login करना होगा।
- **User बंद करना (admin):** सुरक्षा पन्ने की users सूची से, या
  `POST /api/v1/auth/users/<id>/deactivate` — उस user के session और
  API keys उसी क्षण बंद, login भी बंद। दोबारा चालू करना:
  `POST /api/v1/auth/users/<id>/activate` — पर पुराने session/keys
  वापस नहीं आते; user नया login करेगा और ज़रूरी keys दोबारा
  बनेंगी। Admin खुद को, या आख़िरी चालू admin को, बंद नहीं कर सकता।
- Users की सूची (admin): `GET /api/v1/auth/users`।

## ग़लत कोशिशों पर रोक (rate limit)

- Login: एक IP से किसी account पर **10 ग़लत कोशिशें** हों तो उस
  IP के लिए रोक लगती है (`429` जवाब, साथ में सचमुच कितनी देर
  रुकना है)। रोक का समय पूरा होते ही एक कोशिश फिर मिलती है —
  सही password चलेगा, ग़लत हुआ तो रोक दोगुनी देर की लगेगी।
  किसी दूसरे IP से हमला हो रहा हो तो आपका अपना login (अपने IP से)
  फिर भी चलेगा; account पूरी तरह तभी रुकता है जब कई IP से कुल
  30 ग़लत कोशिशें हो जाएँ।
- ध्यान दें: एक ही Wi-Fi/NAT के पीछे कई लोग हों तो एक की ग़लत
  कोशिशें दूसरों को भी रोक सकती हैं। थोड़ी देर रुककर फिर कोशिश
  कीजिए; server restart करने से रोक नहीं हटती (यह database में
  रहती है)।
- एक साथ बहुत सारे login आएँ तो server कुछ को थोड़ी देर बाद
  कोशिश करने को कह सकता है (`503` जवाब) — यह पुराने laptop की
  RAM बचाने के लिए है, और यह रोक आपकी ग़लत कोशिशों में नहीं
  गिनी जाती।
- Upload: प्रति user **घंटे में 20** upload की सीमा है
  ([04-files.md](04-files.md))।

## Audit diary

Login सफल/असफल, user बनना, अनुमति बदलना, API key बनना/बंद होना,
backup/restore, export — ये काम एक diary (audit log) में लिखे जाते
हैं, जिसे सिर्फ़ admin देख सकता है (`GET /api/v1/audit`)। Diary में
password/token कभी नहीं लिखे जाते। यह छेड़छाड़-पहचानने वाली
(tamper-evident) है, छेड़छाड़-रोकने वाली नहीं — server तक पहुँच वाला
व्यक्ति सिद्धांततः उसे बदल सकता है, पर बदलाव पकड़ में आएगा।

## अभी क्या नहीं है

OTP/SMS login, Google/Facebook login, passkey, email से password
reset — ये सब अभी नहीं हैं। यह कमी साफ़ लिखी है ताकि आप उसी हिसाब
से योजना बनाएँ। MFA (TOTP) अब है: password के बाद phone के
authenticator app का code — पूरी guide [18-mfa.md](18-mfa.md) में
है, उसकी सीमाओं समेत (QR नहीं बनता; secret database में रहता है,
इसलिए encrypted backup ज़रूरी है)।
