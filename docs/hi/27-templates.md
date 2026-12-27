# 27 — Templates: तैयार table ढाँचे, नकली data के साथ

Template मतलब किसी काम के लिए पहले से बने tables का ढाँचा —
जैसे किराना दुकान, school, clinic, salon, gym, library।
हर template के साथ Hindi guide और **नकली (fake, labelled)
demo data** आता है, ताकि आप पहले आज़माकर देख सकें।

## Template कैसे इस्तेमाल करें

1. `templates/` folder में अपने काम का template चुनिए और उसकी
   Hindi guide (`GUIDE-hi.md`) पूरी पढ़िए — ख़ासकर
   "क्या बिल्कुल न डालें?" वाला हिस्सा।
2. Guide के क्रम से tables बनाइए (पहले वे tables जिनकी ओर
   दूसरे इशारा करते हैं — relations `restrict` हैं, यानी जुड़ी
   पंक्ति चुपचाप नहीं मिटती)।
3. Demo data से आज़माइए, फिर अपना असली data सोचकर डालिए।

सारे templates एक ही database में साथ रह सकते हैं — table के
नामों के आगे prefix लगा है। पैसा integer paise में रखा जाता
है, ताकि दशमलव की गड़बड़ी न हो।

## सुरक्षा के नियम जो हर template में हैं

- संवेदनशील खाने (Aadhaar, PAN, bank, card, password/PIN,
  prescription, बच्चों की निजी जानकारी) template में **हैं ही
  नहीं** — validator ऐसे खाने पकड़कर मना करता है।
- Phone number सिर्फ़ admin-only tables में है; public सूची
  (जैसे price list) में निजी जानकारी नहीं जाती।
- कुछ templates जानबूझकर सीमित हैं — जैसे pharmacy-safe में
  सिर्फ़ दुकान का stock है, ग्राहक या पर्चे का record नहीं;
  jewellery-safe में ग्राहक का सोना रखने का record नहीं।

## सीमाएँ — साफ़ बात

- Template ढाँचा है, पूरा billing/GST/online-order system नहीं।
  Reminder, barcode, auto stock घटाना जैसी चीज़ें जहाँ नहीं
  हैं, guide में साफ़ लिखा है।
- Demo data नकली है — उसे असली समझकर काम न चलाइए।
- असली data डालने से पहले backup-restore खुद जाँचिए
  ([06-backup-restore.md](06-backup-restore.md))।
