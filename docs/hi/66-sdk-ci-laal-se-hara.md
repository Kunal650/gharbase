# 66 — SDK compile CI: लाल run, इलाज, हरा सबूत बाकी

Guide 58 में चार compile CI job (Dart, Go, PHP, Ruby)
की बात थी। यह guide बताती है कि पहली असली run में
क्या हुआ — लाल नतीजा छिपाया नहीं गया है।

## क्या हुआ

- Python और JS SDK सिद्ध हैं और CI में चलते हैं।
- Dart/Go/PHP/Ruby के compile job canonical में आए,
  और **पहली run लाल हुई**: Ruby में syntax error
  (keyword नाम का variable), Dart test में duplicate
  नाम, Go में field और method का एक ही नाम `Error` —
  यानी तीन SDK असल में compile ही नहीं होते थे। PHP
  job पास हुई।
- यह लाल run ही सबूत है कि जाँच असली है — conformance
  harness अकेले यह नहीं पकड़ पाया था।

## इलाज कहाँ है

- **इलाज canonical v40 में है** (Wave 43 Task 345) — तीनों
  failure ठीक, साथ में पूरे static audit से मिले छिपे
  bug भी (Ruby में API key clear न होना समेत)। CI की
  कोई जाँच कमज़ोर नहीं की गई।
- Boss push के बाद की हरी run बाकी है। **Compile अभी
  सिद्ध नहीं है** — सबूत पहली हरी CI run ही होगी,
  जिसमें चारों job पास हों। उससे पहले Dart/Go/PHP/Ruby
  SDK को "चलता है" न समझें।

## सीमाएँ — साफ़ बात

- इस machine पर चारों toolchain नहीं हैं, इसलिए इलाज
  static audit और conformance से जाँचा गया है; असली
  compile का फ़ैसला CI ही करेगी।
- Timing-sensitive test भरे हुए runner पर flake कर
  सकते हैं; ऐसा हो तो वह भी लिखा जाएगा, छिपेगा नहीं।
- Users 0, Revenue ₹0, Cost ₹0।
