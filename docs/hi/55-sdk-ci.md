# 55 — SDK compile CI: चार भाषाओं की असली जाँच का रास्ता

GharBase के SDK छह भाषा में हैं: Python, JavaScript,
Dart, Go, PHP, Ruby। इनमें Python और JavaScript
चलाकर जाँचे गए हैं और CI में भी चलते हैं। बाकी चार —
Dart, Go, PHP, Ruby — अब तक सिर्फ़ लिखे और पढ़कर
जाँचे गए थे; इस machine पर उनके toolchain ही नहीं हैं,
इसलिए compile/run साबित नहीं था। यह बात हर जगह
साफ़ लिखी रही है।

## क्या बना

Wave 40 Task 315 में GitHub Actions CI के चार नए job
बने हैं — **canonical v37 से शामिल हैं, push के बाद
पहली हरी CI run ही सबूत होगी:**

- **sdk-dart**: `dart analyze`, SDK test चलाना, और
  example का native compile।
- **sdk-go**: `go vet`, `go build`, `go test`।
- **sdk-php**: हर PHP file की syntax जाँच (`php -l`),
  फिर SDK test।
- **sdk-ruby**: हर Ruby file की syntax जाँच
  (`ruby -c`), SDK test, और gemspec की जाँच
  (gem बनाकर देखना — publish कुछ नहीं होता)।

हर job की समय-सीमा है, कोई secret नहीं लगता, और
test लाल हो तो CI लाल होगा — जाँच कमज़ोर नहीं की गई।

## सीमाएँ — साफ़ बात

- **Compile अभी साबित नहीं है।** असली सबूत merge के
  बाद पहली हरी CI run होगी। अगर कोई job लाल हुआ —
  कभी compile न हुआ code है, छिपी ग़लती मुमकिन है —
  तो इलाज आगे होगा, जाँच ढीली नहीं होगी।
- तब तक नया SDK या parity का काम गिनती में नहीं
  जुड़ेगा (padding audit का नियम)।
- SDK इस्तेमाल करने वाले के लिए नियम वही है: base URL
  अंतिम पता हो, redirect पर SDK मना करता है, और
  ख़ास कामों पर `admin_password` देना होता है
  (guide 37 और 41)।
