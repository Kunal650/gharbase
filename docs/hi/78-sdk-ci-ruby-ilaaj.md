# 78 — SDK compile CI: Ruby इलाज, हरा सबूत बाकी

SDK compile CI की कहानी अब तक लाल ही रही है
(guide 63, 70, 74): पहले Ruby/Dart/Go की compile
गलतियाँ, फिर सिर्फ़ Ruby की एक गलती — `http://[::1]`
को loopback न मानना। यह guide उस इलाज की हालत है।

## इलाज क्या है

- कारण: Ruby का `URI#host` IPv6 पते को brackets समेत
  देता है (`"[::1]"`), इसलिए loopback तुलना कभी match
  नहीं होती थी। Error संदेश खुद `[::1]` को सही विकल्प
  बताता था, पर code उसे मना कर देता था।
- इलाज Wave 46 Task 370 में बना, canonical v43 से repo में है: host bracket-free
  पढ़ा जाता है, expanded रूप `0:0:0:0:0:0:0:1` भी
  loopback माना जाता है, और बाहर का IPv6 पता plain
  http पर अब भी मना है — https का नियम वही है, जाँच
  कमज़ोर नहीं हुई।
- बाकी SDKs (JS, PHP, Dart, Go, Python) में यही शक्ल
  जाँची गई; वहाँ host bracket-free आता है, सिर्फ़ Ruby
  टूटा था।

## सबूत का नियम — बदला नहीं

- **Compile अभी सिद्ध नहीं है।** इलाज canonical में है,
  उसके बाद की पहली पूरी हरी CI run
  ही Dart/Go/PHP/Ruby compile का सबूत होगी। उससे
  पहले "compile हो गया" नहीं लिखा जाएगा।
- इस machine पर चारों toolchain नहीं हैं, इसलिए local
  conformance जाँच (आकार/शब्दों की) ही हो सकती है —
  वह असली compile का विकल्प नहीं है।
- लाल runs छिपाई नहीं गईं; हर लाल run का कारण guide
  में दर्ज है। यही इस project का नियम है।

## सीमाएँ — साफ़ बात

- CI runner साझा हैं; timing वाले test कभी flake कर
  सकते हैं, पर गलती को flake कहकर नहीं टाला जाएगा —
  पहले असली कारण देखा जाएगा।
- Python और JS SDK पहले से सिद्ध हैं; यह guide सिर्फ़
  बाकी चार भाषाओं की है।
- Users 0, Revenue ₹0, Cost ₹0।
