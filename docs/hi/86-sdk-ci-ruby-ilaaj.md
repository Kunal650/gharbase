# 86 — SDK compile CI: Ruby इलाज canonical, हरा सबूत बाकी

GharBase के SDK छह भाषाओं में हैं — JavaScript,
Python, Dart, Go, PHP, Ruby। Dart/Go/PHP/Ruby
इस machine पर installed नहीं हैं, इसलिए उनकी
असली compile/run जाँच GitHub Actions के अलग
jobs (`sdk-dart`, `sdk-go`, `sdk-php`,
`sdk-ruby`) में होती है।

## Ruby गलती और इलाज

- CI लाल हुई थी: Ruby SDK `http://[::1]` को
  loopback मानने से इनकार करता था, क्योंकि Ruby
  का `URI#host` brackets समेत `"[::1]"` देता है
  और तुलना `"::1"` से कभी मिलती ही नहीं थी।
- इलाज (Task 370) canonical v43 से है: host
  brackets हटाकर पढ़ा जाता है, फैला हुआ रूप
  `0:0:0:0:0:0:0:1` भी loopback माना जाता है,
  और ग़ैर-loopback IPv6 (जैसे
  `http://[2001:db8::1]`) अब भी refused है।
  जाँच कमज़ोर नहीं की गई; बाकी SDKs जाँचे गए,
  सिर्फ़ Ruby टूटा था।
- Local conformance harness Ruby के लिए 123/123
  चलता है, पर वह compile का विकल्प नहीं है।

## ईमानदार सीमा

- **Compile अभी सिद्ध नहीं लिखा जाएगा।** पहली
  हरी CI run — जिसमें चारों SDK jobs पास हों —
  ही सबूत होगी। अगर run फिर लाल हुई, तो गलती
  दर्ज करके आगे ठीक होगी, जाँच हटाकर नहीं।
- SDKs redirect follow नहीं करते; 3xx जवाब typed
  refusal है और base URL अंतिम bare origin होना
  चाहिए — यह नियम हर भाषा में वही है।
- Users 0, Revenue ₹0, Cost ₹0। Launch gate
  17/24 पर BLOCKED है।
