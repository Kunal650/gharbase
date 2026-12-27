# Reporter Guidance — Hindi + English (Task 45)

Current routes (2026-12-27): security reports via GitHub private
vulnerability reporting at
https://github.com/Kunal650/gharbase/security/advisories/new
(enabled). No dedicated email has been designated, and none is
invented here.

---

# सुरक्षा या आचरण की रिपोर्ट कैसे भेजें / How to report

## हिन्दी

### पहले यह समझ लें

- **सुरक्षा समस्या** (कोई तरीका जिससे बिना अनुमति डेटा देखा,
  बदला या चुराया जा सके) — इसे कभी भी सार्वजनिक issue में न
  लिखें। पहले निजी (private) रास्ते से भेजें, ताकि ठीक होने से
  पहले किसी का नुकसान न हो।
- **आचरण की शिकायत** (बदतमीज़ी, उत्पीड़न, किसी की निजी जानकारी
  फैलाना) — यह भी निजी रास्ते से ही भेजें। सार्वजनिक जगह पर
  निजी बातें न लिखें।
- हिन्दी, हिंग्लिश या अंग्रेज़ी — जिस भाषा में आसानी हो, उसी में
  लिखें। व्याकरण की चिंता न करें, बात साफ़ होना ज़रूरी है।

### कहाँ भेजें

- **सुरक्षा समस्या, GitHub खाता है तो:** इस repository के
  **Security** tab → **Report a vulnerability**।
- **सुरक्षा समस्या, GitHub खाता नहीं है तो:** अभी कोई dedicated
  ईमेल तय नहीं है — GitHub खाता बनाकर ऊपर वाले private form से
  भेजें, या बिना विवरण के issue खोलकर निजी रास्ता माँगें।
- **आचरण की शिकायत:** `CODE_OF_CONDUCT.md` का तरीका अपनाएँ —
  बिना विवरण के issue खोलकर निजी रास्ता माँगें; निजी बातें
  सार्वजनिक जगह न लिखें।

### क्या भेजें — सुरक्षा रिपोर्ट में

1. समस्या क्या है, और GharBase के किस हिस्से में है।
2. कौन-सा version या commit इस्तेमाल किया, और कहाँ चलाया
   (पुराना laptop / VPS / अन्य)।
3. समस्या दोबारा कैसे पैदा करें — कदम-दर-कदम। **केवल नकली
   (fake) demo डेटा इस्तेमाल करें।**
4. हमलावर इससे क्या कर सकता है (असर / impact)।
5. अगर कोई सुझाव है तो वह भी लिखें — ज़रूरी नहीं है।

### क्या भेजें — आचरण की शिकायत में

1. क्या हुआ, कहाँ हुआ (issue / PR / discussion का link हो तो),
   और कब हुआ।
2. कौन शामिल था — केवल username काफ़ी है।
3. Screenshot या उद्धरण हो तो भेजें, लेकिन उसमें दिख रहे निजी
   विवरण (फ़ोन नंबर, पता, दूसरों के निजी संदेश) छिपा दें।
4. आप क्या परिणाम चाहते हैं, यह भी लिख दें।

### क्या कभी न भेजें — यह सबसे ज़रूरी है

- **किसी का भी password** — अपना भी नहीं। हमें कभी नहीं चाहिए।
- **OTP, PIN, या बैंक/UPI जानकारी।**
- **API key, token, या private key।** अगर कोई secret लीक हो गया
  है, तो बस इतना लिखें कि लीक हुआ है और उसे तुरंत बदल (rotate)
  दें — secret खुद कभी न चिपकाएँ।
- **असली ग्राहक/उपयोगकर्ता का डेटा** — नाम, फ़ोन, पता, बिल,
  खाता जानकारी, कुछ भी नहीं। उदाहरण के लिए नकली डेटा बनाएँ।
- **आधार, PAN, या कोई पहचान दस्तावेज़** — अपना भी नहीं, किसी
  और का भी नहीं।
- Screenshot भेजने से पहले देख लें: ऊपर notification, फ़ोन
  नंबर, या निजी tab तो नहीं दिख रहा? दिख रहा हो तो काट/छिपा दें।

कोई असली हमला अभी चल रहा हो तो यह inbox आपातकालीन सेवा नहीं
है: पहले मशीन को internet से अलग करें, सुरक्षित हो तो logs
बचा लें, फिर रिपोर्ट भेजें।

### जवाब कब मिलेगा

यह project एक ही व्यक्ति चलाता है। रिपोर्ट मिलने के **7 दिन के
भीतर जवाब (acknowledgement)** देने का हमारा सच्चा प्रयास है, और
**14वें दिन तक** स्थिति की जानकारी। 24 घंटे का झूठा वादा हम
नहीं करते। सुरक्षा समस्या ठीक होने से पहले उसका विवरण
सार्वजनिक नहीं होगा; ठीक होने के बाद write-up प्रकाशित होगा,
और आप चाहें तो आपका नाम श्रेय (credit) में आएगा, न चाहें तो
गुमनाम रहेंगे। कोई bug bounty या भुगतान का वादा नहीं है —
फिर भी हर सही रिपोर्ट का स्वागत है।

---

## English

### First, the basics

- **Security problem** (a way to see, change, or steal data
  without permission) — never write it in a public issue. Send it
  privately first, so nobody is harmed before a fix exists.
- **Conduct concern** (harassment, abuse, publishing someone's
  private information) — also private. Do not post private
  details in public.
- Hindi, Hinglish, or English — write in whichever is easiest.
  Grammar does not matter; clarity does.

### Where to send

- **Security, you have a GitHub account:** this repository's
  **Security** tab → **Report a vulnerability**.
- **Security, no GitHub account:** no dedicated email has been
  designated yet — use the private form above with a GitHub
  account, or open an issue asking for a private route with no
  details in it.
- **Conduct concern:** follow `CODE_OF_CONDUCT.md` — open an issue
  asking for a private route, with no private details in public.

### What to send — security report

1. What the issue is, and which part of GharBase it affects.
2. Version or commit, and where you ran it (old laptop / VPS /
   other).
3. Steps to reproduce, step by step. **Use fake demo data only.**
4. What an attacker could do with it (impact).
5. A suggested fix, if you have one — optional.

### What to send — conduct report

1. What happened, where (issue / PR / discussion link if any),
   and when.
2. Who was involved — usernames are enough.
3. Screenshots or quotes if you have them, with personal details
   (phone numbers, addresses, other people's private messages)
   hidden.
4. What outcome you are hoping for.

### What to NEVER send — this matters most

- **Anyone's password** — including your own. We never need it.
- **OTPs, PINs, or bank/UPI details.**
- **API keys, tokens, or private keys.** If a secret leaked, say
  that it leaked and rotate it immediately — never paste the
  secret itself.
- **Real customer/user data** — names, phone numbers, addresses,
  bills, account details, anything. Make up fake example data.
- **Aadhaar, PAN, or any identity document** — yours or anyone
  else's.
- Before sending a screenshot, check it: notifications, phone
  numbers, or private tabs visible? Crop or hide them first.

If a real attack is happening right now, this inbox is not an
emergency service: disconnect the machine from the internet
first, preserve logs if you can do so safely, then report.

### When you will hear back

One person maintains this project. We genuinely aim to
**acknowledge within 7 days** of a report reaching us and to
**update by day 14**. We do not make a 24-hour promise we would
break. Security detail is not published before a fix; after the
fix, a write-up is published, with credit if you want it and
anonymity if you prefer. There is no bug bounty and no payment
is promised — every genuine report is still welcome.
