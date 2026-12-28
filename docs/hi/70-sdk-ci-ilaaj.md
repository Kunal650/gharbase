# 70 — SDK compile CI: इलाज canonical है, सबूत हरी run ही होगी

Guide 63 में लिखा था: पहली compile CI run लाल हुई —
Ruby में syntax error, Dart में दोहरा नाम, Go में
field/method टकराव। इलाज Wave 43 Task 345 में बना
और **canonical v40 से repo में है**। जाँच कमज़ोर
नहीं की गई — SDK ठीक हुआ, CI वही है।

## इलाज में क्या था

- **Ruby:** `retry` नाम का variable Ruby का keyword
  था, इसलिए code चल ही नहीं सकता था; नाम बदला।
  साथ में logout पर API key साफ़ न होने जैसी छिपी
  गलती भी मिली और ठीक हुई।
- **Dart:** test में एक ही नाम (`server`) दो बार था;
  दूसरा नाम बदला।
- **Go:** error type का आधार `APIError` हुआ ताकि
  हर error type सच में `error` बन सके; बाहर का
  नाम वही रहा।
- **PHP:** पहली run में PHP job पास था; एक छिपी
  type गलती फिर भी ठीक हुई।

## अब भी क्या सिद्ध नहीं है

- **Compile अभी सिद्ध नहीं है।** इलाज canonical है,
  पर सबूत वही होगा जो guide 58 में लिखा था: चारों
  job (sdk-dart, sdk-go, sdk-php, sdk-ruby) एक ही
  CI run में हरे। उससे पहले "compile होता है" नहीं
  लिखा जाएगा।
- Python/JS SDK CI में सिद्ध हैं; बाकी चार भाषाएँ
  हरी run तक इंतज़ार में हैं।
- तब तक कोई नया SDK या parity काम गिना नहीं जाएगा।

## सीमाएँ — साफ़ बात

- हरी CI भी सिर्फ़ "compile होता है, test पास हैं"
  कहेगी — असली app में इस्तेमाल का सबूत नहीं।
  Users 0 हैं।
- लाल run छिपाई नहीं गई — वह GitHub Actions में
  दर्ज है, और guide 63 उसी का हिसाब है।
