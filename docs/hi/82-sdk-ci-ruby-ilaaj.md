# 82 — SDK compile CI: Ruby इलाज canonical में

Ruby SDK की `[::1]` loopback गलती (guide 74) का
इलाज Wave 46 Task 370 में बना और canonical v43 से
repo के मुख्य रूप में है।

## इलाज क्या है

- असली कारण: Ruby `URI#host` IPv6 पता brackets
  समेत देता है (`"[::1]"`), इसलिए loopback तुलना
  कभी मिलती ही नहीं थी — जबकि error संदेश खुद
  `http://[::1]` को सही विकल्प बताता था।
- अब पता bracket हटाकर पढ़ा जाता है; फैला रूप
  `0:0:0:0:0:0:0:1` भी loopback है। बाहर के IPv6
  पते पर plain http अब भी मना है — जाँच कमज़ोर
  नहीं हुई।
- बाकी SDKs जाँचे गए: JS/PHP पहले से bracket
  हटाते हैं, Dart/Go/Python के पते bracket बिना
  आते हैं। सिर्फ़ Ruby टूटा था।

## सबूत का नियम — साफ़ बात

- **Compile अभी सिद्ध नहीं लिखा जाएगा।**
  Dart/Go/PHP/Ruby के लिए पहली पूरी हरी CI run ही
  सबूत होगी; local conformance जाँच compile का
  विकल्प नहीं है।
- लाल runs छिपाई नहीं गईं — पहली run में तीन
  भाषाओं की गलती, फिर Ruby की एक और। यही इस
  project का नियम है।
- Python और JS SDK पहले से सिद्ध हैं।
- Users 0, Revenue ₹0, Cost ₹0।
