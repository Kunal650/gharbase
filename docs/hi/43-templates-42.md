# 43 — Templates अब 50: कौन-सा चुनें, क्या नहीं मिलेगा

Guide 27 में template का मूल तरीका था। canonical v33 में अब
**50 templates** हैं — किराना, कपड़ा, salon, coaching, gym,
library, restaurant/dhaba, दर्जी, pharmacy-safe, bakery,
जौहरी-safe, hardware, mobile-recharge, courier-safe,
optical-safe, printing-press, laundry, car-wash, pet-shop-safe,
florist, cycle, किताब, बर्तन, paint, bag, घड़ी-safe, bedding,
पूजा-सामग्री, curtain, carpet, helmet-safe, musical-safe,
tile, plywood, glass-safe, crockery जैसी दुकानें और school,
clinic-appointment, NGO जैसे काम। ताज़ा गिनती
`templates/README.md` में देखें, इस guide में नहीं।

## हर template की बनावट

- हर template में कई tables, असली संबंध (relations,
  `restrict` — जुड़ी पंक्ति चुपचाप नहीं मिटती), और नकली
  (fake, labelled) demo data।
- पैसा integer paise में — दशमलव की गड़बड़ी नहीं।
- Table नामों पर prefix, इसलिए सारे templates एक ही database
  में साथ रह सकते हैं; आज़माकर हटाना आसान है।
- हर template के साथ Hindi guide (`GUIDE-hi.md`) — बनाने का
  क्रम और "क्या बिल्कुल न डालें?" पहले लिखा है।

## सुरक्षा के नियम (validator जाँचता है)

- संवेदनशील खाने — Aadhaar, PAN, bank/card, password/PIN,
  prescription, बच्चों की निजी जानकारी — template में हैं ही
  नहीं; validator ऐसा खाना पकड़कर मना करता है।
- नए दुकान templates में **ग्राहक की table ही नहीं** है —
  order सिर्फ़ code से पहचाना जाता है; ग्राहक का नाम, phone,
  पता, घर का नक्शा/नाप, serial number जैसी जानकारी रखने की
  जगह ही नहीं बनाई गई। Phone सिर्फ़ admin-only supplier
  table में है।
- Public सूची (जैसे price list) में निजी जानकारी नहीं जाती।

## चुनने का तरीका

1. अपने काम से मिलता template चुनिए, उसकी Hindi guide पूरी
   पढ़िए — ख़ासकर सीमाएँ।
2. Demo data से आज़माइए: पंक्ति जोड़ना, संबंध, खोज, backup।
3. Backup बनाकर restore खुद जाँचिए (guide 06), फिर असली
   data सोचकर डालिए। Pilot की शर्तें guide 32 में हैं।

## सीमाएँ — साफ़ बात

- Template ढाँचा है, पूरा billing/GST/online-order system
  नहीं। Reminder, barcode, stock अपने-आप घटना — जहाँ नहीं
  है, guide में साफ़ लिखा है; मानकर न चलिए कि होगा।
- Demo data नकली है — उसे असली समझकर काम न चलाइए, और असली
  data डालने से पहले demo पंक्तियाँ साफ़ कीजिए।
- अपने काम का template न मिले तो खाली tables से शुरू करना
  भी ठीक है (guide 02) — ग़लत template ज़बरदस्ती न लगाइए।
