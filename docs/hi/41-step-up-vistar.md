# 41 — Step-up का विस्तार: restore, download, webhook, अनुमति

Guide 37 में वे काम थे जिन पर admin का अपना password फिर से
लगता है — नया user, ख़ास API key, दूसरे admin को बंद/चालू
करना। आठवीं जाँच (Audit8, guide 44) ने पाया कि कुछ और
भारी काम सिर्फ़ चालू session से हो जाते थे। चुराया session
वहाँ भी रुकना चाहिए, इसलिए step-up उन कामों तक बढ़ाया गया है।

**स्थिति साफ़-साफ़:** यह विस्तार Wave 35 (Task 275) में बना
और canonical v32 से शामिल है। अपने पास कौन-सा रूप है, यह
board और `CHANGELOG.md` से जाँचिए।

## किन कामों पर password फिर से लगेगा

- **अनुमति (permission) बढ़ाना** — किसी table की अनुमति
  चौड़ी करना। अनुमति घटाना या वैसी ही रखना session से होगा;
  जो admin नहीं है, उसे पहले की तरह मना ही मिलेगा।
- **Backup restore** — file upload करके restore हो तो password
  `X-Admin-Password` header में, file पढ़ने से पहले जाँचा
  जाता है; नाम से restore हो तो `admin_password` खाने में।
  Backup का अपना password step-up नहीं बनता — दोनों अलग हैं।
  वजह: बनावटी backup का admin password बनाने वाले को पता
  होता है, इसलिए restore ही सबसे भारी काम है।
- **Backup download** — backup file उतारने पर भी password,
  साथ में दर-सीमा (rate limit) भी।
- **Webhook बनाना**, और webhook का पता (url), events, tables
  या fields बदलना, या बंद webhook फिर चालू करना। सिर्फ़ नाम
  बदलना या webhook बंद करना session से होगा।

Dashboard में ये password छिपे हुए (masked) खाने में पूछा
जाएगा। API/SDK से काम करने वालों को अनुमति और webhook के
कामों में `admin_password` भेजना होगा — यह बदलाव जानबूझकर
किया गया है, पुराने program जो यह खाना नहीं भेजते, उन कामों
पर मना पाएँगे।

## ग़लत password दिया तो

काम नहीं होगा और नाकाम कोशिश audit सूची में "denied" लिखी
जाएगी, सीमा के साथ ताकि सूची न भरे। तुम login बने रहोगे
और उसी page पर रहोगे — ग़लती का संदेश वहीं दिखेगा, login
page पर नहीं भेजा जाएगा (यह खामी Task 293 में ठीक हुई,
canonical v34 से)। सही password से फिर कोशिश करो।

## सीमाएँ — साफ़ बात

- Step-up चुराए session का रास्ता कठिन करता है, असंभव नहीं।
  Password भी किसी के पास हो तो यह रोक नहीं पाएगा।
- रोज़ के आम कामों पर password नहीं माँगा जाता — सिर्फ़ वे
  काम जो data बाहर ले जाएँ, अनुमति चौड़ी करें, या बाद में भी
  चलते रहें।
- पुराने रूप (v32 से पहले) में ऊपर वाले काम session से हो
  सकते थे — इसीलिए अपना रूप जाँचना ज़रूरी है।
