# 37 — ख़ास कामों पर password फिर से (step-up)

Login हो जाना ही हर काम के लिए काफ़ी नहीं है। कुछ ख़ास कामों
पर GharBase काम करने वाले admin का **अपना password फिर से**
माँगता है। इसे step-up कहते हैं। वजह साफ़ है: अगर किसी का
चालू session चुरा लिया जाए, तो सिर्फ़ session से वह ऐसा काम
न कर सके जो बाद में भी चलता रहे या असली admin को बाहर कर दे।

## किन कामों पर password फिर से लगेगा

- **नया user बनाना** — कोई भी भूमिका (role) हो, member भी।
- **API key बनाना या बदलना (rotate)** — जब key किसी और के
  नाम की हो, admin अधिकार वाली हो, या कभी ख़त्म न होने वाली हो।
- **किसी और की API key बंद करना (revoke)**।
- **किसी भी user को बंद या चालू करना** (deactivate/activate)
  — member भी, सिर्फ़ admin नहीं (Audit9 के बाद)।
- **Backup restore करना या download करना** (Audit8 के बाद)।
- **Webhook बनाना**, उसका पता/दायरा बदलना, फिर चालू करना,
  **मिटाना, secret बदलना (rotate) या test भेजना** (Audit9)।
- **Table की अनुमति बढ़ाना** (permission widening) — अनुमति
  घटाना या webhook का सिर्फ़ नाम बदलना/बंद करना session से होता है।

Dashboard में इन कामों पर password पूछा जाएगा। API से काम
करने वालों को `admin_password` नाम के खाने में अपना password
भेजना होगा; backup download, upload से restore और
**audit सूची export** पर यह `X-Admin-Password` header में
जाता है। ध्यान दें: नया user बनाते समय `password` नए user
का password है — वह step-up नहीं बनता, दोनों अलग खाने हैं।

## किन कामों पर नहीं लगेगा

- अपनी खुद की सीमित समय वाली आम read/write API key बनाना।

इन पर login session ही चलता है, जैसा पहले था।

## ग़लत password दिया तो

काम नहीं होगा, और यह नाकाम कोशिश audit सूची में "denied"
लिखी जाएगी — कौन, कौन-सा काम, कब। Password खुद कभी सूची
में नहीं लिखा जाता। तुम login बने रहोगे और उसी page पर
रहोगे — ग़लती का संदेश वहीं दिखेगा, login page पर नहीं
भेजा जाएगा। सही password से फिर कोशिश करो।

## सीमाएँ — साफ़ बात

- Step-up चुराए session का रास्ता कठिन करता है, असंभव नहीं।
  अगर password भी किसी के पास है, तो यह रोक नहीं पाएगा।
  Password किसी को न दें, कहीं लिखकर न रखें।
- Dashboard में password छिपे हुए (masked) खाने में पूछा जाता
  है, और logout पर भरे हुए गुप्त खाने साफ़ हो जाते हैं।
- यह नियम Audit7 की एक कमी (M1) ठीक करने से आया है और
  Audit8 (M1) के बाद backup/webhook/अनुमति-बढ़ाने तक बढ़ा है —
  guide 40 में Audit7 की कहानी है, guide 41 में विस्तार।
