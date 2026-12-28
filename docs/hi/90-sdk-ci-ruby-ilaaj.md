# 90 — SDK compile CI: Ruby इलाज canonical, सबूत बाकी

छह SDK हैं — JS, Python, Dart, Go, PHP, Ruby।
Dart/Go/PHP/Ruby के compile की जाँच GitHub
Actions के अलग jobs (`sdk-dart`, `sdk-go`,
`sdk-php`, `sdk-ruby`) में होती है।

## Ruby वाली गलती और इलाज

- Ruby SDK IPv6 loopback `http://[::1]` को ग़लती
  से non-loopback मानकर refuse कर रहा था, क्योंकि
  `URI#host` brackets समेत `"[::1]"` देता है।
- इलाज (Task 370) canonical **v43** से है:
  brackets सामान्य किए जाते हैं, फैला हुआ रूप
  `0:0:0:0:0:0:0:1` भी loopback है, और
  non-loopback IPv6 अब भी refuse होता है — जाँच
  कमज़ोर नहीं की गई। बाकी SDKs जाँचे गए, सिर्फ़
  Ruby में यह गलती थी।

## ईमानदार सीमा

- **Compile अभी सिद्ध नहीं लिखा जाएगा।** स्थानीय
  conformance जाँच compile का विकल्प नहीं है;
  चारों SDK jobs वाली पहली हरी CI run ही सबूत
  होगी। हरी run आए बिना "SDK compile पास" नहीं
  कहा जाएगा।
- Base URL अंतिम bare origin होना चाहिए; SDKs
  redirect follow नहीं करते, 3xx typed refusal है।
- Users 0, Revenue ₹0, Cost ₹0।
