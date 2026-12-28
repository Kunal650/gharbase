# 49 — SDK compile जाँच (CI): क्या सिद्ध है, क्या बाकी है

GharBase के छह SDK हैं — JavaScript, Python, Dart, Go, PHP
और Ruby (`sdk/` folder में)। पर सबकी जाँच एक जैसी नहीं हुई
है, और यह फ़र्क़ साफ़ जानना ज़रूरी है।

## क्या सच में चलाकर जाँचा गया है

- **Python और JavaScript SDK** असली server के सामने चलाए
  गए हैं (conformance जाँच), और हर push पर GitHub Actions
  की CI (`.github/workflows/ci.yml`) Python 3.12 और
  Node 20 के साथ test suite चलाती है।
- SDK के नियम सबमें एक हैं: redirect मना (guide 26),
  ग़लत step-up पर `step_up_failed` जैसी साफ़ error पहचान,
  base URL सीधा सही जगह।

## क्या अभी बाकी है — साफ़ बात

- **Dart, Go, PHP और Ruby SDK compile/run करके नहीं
  जाँचे गए हैं**, क्योंकि बनाने वाली machine पर वे
  toolchain (compiler) मौजूद नहीं थे। उनका code लिखा गया
  है और conformance के आकार से मिलाया गया है, पर "चलता
  है" का दावा अभी नहीं किया जा सकता।
- इसीलिए Wave 40 (Task 315) में CI में उन चारों भाषाओं
  की compile जाँच जुड़ी है और canonical में शामिल है।
  पर जब तक पहली CI run हरी न हो, उन चार SDK को
  **अधूरा-जाँचा** ही समझिए — compile अभी CI-pending है,
  सिद्ध नहीं।
- नया SDK या नई भाषा तब तक नहीं गिनी जाएगी जब तक
  मौजूद चारों compile-जाँच पास न कर लें — यह padding
  audit का नियम है।

## आपके लिए मतलब

आज के दिन भरोसे से Python या JavaScript SDK इस्तेमाल
कीजिए। Dart/Go/PHP/Ruby चुनें तो पहले अपने computer पर
compile करके देखिए, और गड़बड़ मिले तो वह हमारी कमी है,
आपकी नहीं — report कीजिए।

## सीमाएँ

- CI हरी होना भी गारंटी नहीं है; वह सिर्फ़ इतना कहती है
  कि लिखी हुई जाँचें उस दिन पास हुईं।
- Users 0, Revenue ₹0, Cost ₹0 — board पर यही सच है।
