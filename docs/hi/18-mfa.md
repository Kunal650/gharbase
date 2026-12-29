# 18 — MFA: phone के code से दूसरा ताला (TOTP)

MFA (दो-चरण login) का मतलब है: password सही होने पर भी login पूरा
नहीं होता — phone के authenticator app का 6-अंक वाला code भी डालना
पड़ता है, जो हर 30 second में बदलता है। Password किसी के हाथ लग भी
जाए, तो बिना आपके phone के login नहीं होगा। यह सुविधा हर user के
लिए **चुनाव से** चालू होती है; चालू न करें तो login पहले जैसा ही है।

## चालू कैसे करें

Dashboard में **सुरक्षा** पेज से यही सब होता है: password देकर secret
बनाना, code डालकर confirm करना, recovery codes देखना, MFA बंद करना,
नए recovery codes बनाना, और admin का किसी का MFA reset करना। Login
पर password सही होने के बाद code वाला दूसरा चरण वहीं आता है।
नीचे वही कदम API के नाम के साथ दिए हैं।

1. Login करके `POST /api/v1/auth/mfa/enrol` पर अपना password भेजिए।
   जवाब में एक **secret** और `otpauth://` वाली line मिलेगी — दोनों
   सिर्फ़ एक बार दिखते हैं।
2. Phone के authenticator app (जैसे Google Authenticator, Microsoft
   Authenticator, FreeOTP, Aegis) में "हाथ से डालें / Enter manually"
   चुनकर secret टाइप कीजिए। **QR code नहीं बनता** — यह साफ़ सीमा
   है, क्योंकि program सिर्फ़ Python की standard library से चलता है
   और उसमें QR बनाने की सुविधा नहीं है।
3. App जो 6-अंक वाला code दिखाए, वह
   `POST /api/v1/auth/mfa/confirm` पर भेजिए। **Confirm 15 minute के
   अंदर करना है** — अधूरा (pending) secret उसके बाद अपने-आप खत्म
   हो जाता है, फिर password से नया secret बनाना पड़ेगा। Code सही हुआ तो MFA
   चालू हो जाएगा और **10 recovery codes** मिलेंगे — ये भी सिर्फ़ एक
   बार दिखते हैं।
4. Recovery codes काग़ज़ पर लिखकर सुरक्षित जगह रखिए। Phone खो जाए
   या app हट जाए, तो login के दूसरे चरण में यही code काम आएगा।
   हर recovery code **सिर्फ़ एक बार** चलता है।

Confirm होते ही आपके बाकी सभी session (दूसरे device/browser) बंद हो
जाते हैं — MFA लगाते समय कोई पुराना, शायद चोरी हुआ, session ज़िंदा
नहीं रहना चाहिए। आपका अपना चालू session भी उसी क्षण **बदल
(rotate) जाता है**: जवाब में नई session cookie और नया CSRF token
मिलता है, और पुराना token — उसकी चोरी हुई copy समेत — बंद हो
जाता है। यही नियम MFA बंद करने और नए recovery codes बनाने पर भी
लागू है। **आपकी सभी API keys भी उसी समय बंद हो जाती हैं**
(जवाब में `api_keys_revoked` गिनती आती है): चोरी हुए session से बनी
key MFA के बाद भी चलती रहती, इसलिए confirm के बाद ज़रूरत हो तो नई
key दोबारा बनाइए। यही नियम नए recovery codes बनाते समय भी लागू है —
पुराने codes के साथ बाकी session और सभी API keys बंद हो जाती हैं।

## Login अब कैसे होगा

1. Email + password (`POST /api/v1/auth/login`)। Password सही हुआ तो
   session **नहीं** मिलेगा; जवाब में `mfa_required` और एक छोटी देर
   (5 minute) चलने वाला challenge token मिलेगा।
2. Authenticator का code (या एक recovery code)
   `POST /api/v1/auth/login/mfa` पर challenge token के साथ भेजिए।
   तभी session cookie मिलेगी।

सुरक्षा के नियम, जो code में लागू हैं:

- एक ही code दोबारा नहीं चलेगा, भले ही वह अभी 30-second की खिड़की
  में हो (replay रोक)। घड़ी थोड़ी आगे-पीछे हो तो एक खिड़की पहले/बाद
  का code भी चलता है।
- ग़लत code 5 बार डालने पर वह challenge ख़त्म हो जाता है; फिर
  password से दोबारा शुरू करना होगा। IP पर भी सीमा है
  (10 minute में 10 कोशिशें)।
- Challenge उसी IP से पूरा होगा जिससे password वाला चरण हुआ था
  (दूसरे IP से code सही हो तब भी login नहीं होगा, और code खर्च
  भी नहीं होगा — असली IP से फिर कोशिश कर सकते हैं)। Network
  बदल जाए तो password से दोबारा शुरू कीजिए।
- MFA बंद करने / नए recovery codes बनाने में ग़लत code 5 बार
  डालने पर 15 minute की रोक लग जाती है — उस दौरान सही code भी
  नहीं चलेगा (recovery code खर्च नहीं होता)।
- Password ग़लत हो तो जवाब पहले जैसा ही रहता है — बाहर वाले को यह
  पता नहीं चलता कि MFA चालू है या नहीं।
- Password बदलने से MFA बंद नहीं होता, पर अधूरे challenge ख़त्म हो
  जाते हैं।

## SDK से login (Python / JavaScript, Task 102)

दोनों SDK दूसरा चरण जानते हैं। Password सही होने पर session नहीं
मिलता — SDK `MfaRequiredError` देता है, जिसमें challenge token और
उसकी समाप्ति का समय होता है। Code पूछकर दूसरा चरण पूरा कीजिए:

```python
from gharbase_sdk import GharBaseClient, MfaRequiredError

gb = GharBaseClient("http://127.0.0.1:8765")
try:
    gb.login("ram@example.com", "mera-lamba-password")
except MfaRequiredError as e:
    code = input("Authenticator ka code dalo: ")   # या recovery code
    gb.complete_mfa_login(e.challenge_token, code)
# या एक ही call में: gb.login(email, password, mfa_code=code)
# या code पूछने वाला function: mfa_code_provider=lambda ch: input(...)
```

```js
import { MfaRequiredError } from "./sdk/js/src/index.js";
try {
  await client.login(email, password);
} catch (err) {
  if (err instanceof MfaRequiredError) {
    await client.completeMfaLogin(err.challengeToken, code);
  } else throw err;
}
// या एक ही call में: client.login(email, password, { mfaCode: code })
```

SDK में कोई भी login कोशिश (ग़लत password वाली भी) पहले पुरानी
local login-स्थिति साफ़ कर देती है, ताकि account बदलने की नाकाम
कोशिश के बाद पुराना session नए login जैसा न दिखे। Browser में
पुरानी HttpOnly cookie client से साफ़ नहीं होती — वहाँ account
बदलने से पहले logout कीजिए।

Challenge token को password जैसा संभालिए — log में कभी न लिखिए।
ग़लत code पर `AuthError` (`mfa_invalid`) मिलेगा और session नहीं
बनेगा। SDK में MFA चालू/बंद करने का helper जान-बूझकर नहीं है —
secret संभालना ऊपर वाले API/dashboard रास्ते से ही होता है।

## बंद करना, नए recovery codes, phone खो जाना

- **MFA बंद करना:** `POST /api/v1/auth/mfa/disable` — password **और**
  सही code दोनों चाहिए। सिर्फ़ session चोरी होने से कोई आपका दूसरा
  ताला नहीं हटा सकता।
- **नए recovery codes:** `POST /api/v1/auth/mfa/recovery-codes` —
  password + code चाहिए; पुराने सारे codes उसी क्षण बंद हो जाते हैं।
- **Phone और recovery codes दोनों खो गए:** admin
  `POST /api/v1/auth/users/<id>/reset-mfa` से उस user का MFA हटा
  सकता है (उसके session भी बंद होंगे)। इसके लिए admin को **अपना
  password** देना होगा — सिर्फ़ चोरी हुआ session काफ़ी नहीं है।
  अपना MFA खुद reset करने पर password के साथ सही authenticator या
  recovery code भी चाहिए; इकलौता admin phone और codes दोनों खो दे
  तो HTTP से खुद rescue नहीं होगा, दूसरा admin या machine चलाने
  वाला ही मदद कर सकता है। Reset से password नहीं बदलता और audit
  diary में साफ़ लिखा जाता है। User दोबारा login करके MFA फिर लगा ले।
- **Restore पर MFA:** restore के बाद MFA backup के समय की स्थिति
  में लौटता है, लेकिन **सारे recovery codes बंद कर दिए जाते हैं** —
  इस्तेमाल हो चुका code फिर नहीं चलेगा। Authenticator से login
  करके नए recovery codes बनाने होंगे। Phone खो चुका हो तो restore
  से पहले यह सोच लें, क्योंकि recovery code से login नहीं होगा।
- स्थिति देखना: `GET /api/v1/auth/mfa/status` — चालू है या नहीं और
  कितने recovery codes बचे हैं। Secret कभी वापस नहीं दिखता।

## ईमानदार सीमाएँ — यह ज़रूर पढ़िए

- **Secret database में रखना पड़ता है।** Password की तरह secret को
  hash नहीं किया जा सकता, क्योंकि server को वही code बनाना पड़ता
  है जो phone दिखाता है। मतलब: **database file या बिना-password
  वाला (plain) backup जिसके हाथ लगा, वह सही code बना सकता है और
  MFA का फ़ायदा ख़त्म हो जाता है।** इसलिए backup को password से
  encrypted रखिए ([13-encrypted-backup.md](13-encrypted-backup.md))
  और database file किसी को न भेजिए। Recovery codes इस मामले में
  अलग हैं — उनके सिर्फ़ hash रखे जाते हैं, असली code नहीं।
- Backup में MFA की स्थिति (चालू/बंद, secret, recovery-code hash)
  जाती है, पर अधूरा login challenge कभी नहीं जाता। Restore के
  बाद बची `backups/pre-restore-*` प्रति में secret-वाली पुरानी
  database रह सकती है और वह अपने-आप साफ़ नहीं होती — restore
  सही चल जाए तो उस प्रति को खुद हटाइए/सुरक्षित रखिए, किसी को
  भेजिए मत। पुराना backup
  restore करने से MFA उसी समय की स्थिति में लौटेगा — backup के बाद
  लगाया MFA restore पर हट सकता है, और बाद में बंद किया MFA लौट
  सकता है। Restore के बाद MFA स्थिति ज़रूर जाँचिए।
- Phone और server दोनों की घड़ी लगभग सही होनी चाहिए। घड़ी बहुत
  आगे-पीछे हुई तो code नहीं चलेगा; recovery code तब भी चलेगा।
- QR code नहीं बनता (ऊपर लिखा है), SMS/OTP नहीं है, passkey नहीं
  है। Authenticator app phone पर अलग से लगाना होगा।
- MFA password की जगह नहीं लेता: कमज़ोर password अब भी कमज़ोर है,
  और recovery codes की काग़ज़ वाली प्रति ही आख़िरी रास्ता है — उसे
  संभालकर रखिए।
