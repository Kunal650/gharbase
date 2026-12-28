# 63 — SDK compile CI की पहली run लाल हुई: यही सबूत है कि जाँच असली है

Guide 58 में लिखा था: चार compile job (sdk-dart, sdk-go,
sdk-php, sdk-ruby) canonical v37 से repo में हैं, और पहली
हरी run ही सबूत होगी — क्योंकि यह code कभी compile हुआ
ही नहीं, छिपी गलती निकल सकती है। **वही हुआ।**

## क्या हुआ

पहली CI run में तीन job लाल हुए, असली गलतियों के साथ:

- **Ruby:** `errors.rb` में syntax error — code चल ही
  नहीं सकता था।
- **Dart:** test में एक ही नाम (`server`) दो बार घोषित।
- **Go:** एक ही नाम का field और method (`Error`) — SDK
  के error type `error` interface ही नहीं बन पा रहे थे।

यह शर्म की बात नहीं, यही जाँच का काम है: conformance
harness में पास होना compile होने का सबूत नहीं था, और
अब यह बात अंदाज़ा नहीं, दर्ज नतीजा है।

## अब क्या होगा

- इलाज आगे की ओर हुआ — SDK ठीक हुआ, जाँच कमज़ोर
  नहीं की गई (Wave 43 Task 345, canonical v40 से repo
  में)।
- जब तक चारों job एक ही run में हरे नहीं होते, ईमानदार
  स्थिति वही है: **Dart/Go/PHP/Ruby compile सिद्ध नहीं
  है।** Python/JS SDK CI में सिद्ध हैं।
- तब तक कोई नया SDK या parity काम गिना नहीं जाएगा।

## सीमाएँ — साफ़ बात

- हरी CI भी सिर्फ़ "compile होता है, test पास हैं"
  कहेगी — असली app में इस्तेमाल का सबूत नहीं। Users 0 हैं।
- लाल run छिपाई नहीं गई — वह GitHub Actions में दर्ज
  है, और यह guide उसी का हिसाब है।
