# 58 — SDK compile CI: चार भाषाओं की असली जाँच

Guide 49 में बात थी कि Dart/Go/PHP/Ruby SDK का compile
साबित नहीं है — इस machine पर वे toolchain ही नहीं हैं।
अब उसका रास्ता बना है।

## क्या बना

Wave 40 Task 315 में CI (`.github/workflows/ci.yml`) में
चार नए job जुड़े, और canonical v37 से वे repo में हैं:

- **sdk-dart** — `dart analyze`, test चलाना, example का
  native compile।
- **sdk-go** — `go vet`, `go build`, `go test`।
- **sdk-php** — हर PHP file पर `php -l`, फिर test।
- **sdk-ruby** — हर Ruby file पर `ruby -c`, test, और
  gemspec की जाँच (`gem build`, publish कुछ नहीं)।

सब job read-only हैं, कोई secret नहीं, हर एक की समय-सीमा
10 मिनट है। Python/JS SDK पहले से CI में सिद्ध हैं।

## सबूत क्या होगा

- Job का होना सबूत नहीं है। **पहली हरी CI run ही सबूत
  होगी** जिसमें चारों job पास हों — क्योंकि यह code कभी
  compile हुआ ही नहीं, अंदर छिपी गलती निकल सकती है।
- पहली CI run लाल हुई: Ruby, Dart और Go SDK में compile
  गलतियाँ निकलीं (conformance harness उन्हें पकड़ नहीं
  सकता था)। इलाज आगे की ओर होगा — जाँच कमज़ोर नहीं की
  जाएगी, SDK ठीक होगा (Wave 43)।
- तब तक ईमानदार स्थिति यही है: Dart/Go/PHP/Ruby SDK
  conformance harness में पास हैं, **compile अभी सिद्ध
  नहीं है**। Compile gate पूरा होने तक कोई नया
  SDK या parity काम गिना नहीं जाएगा।

## सीमाएँ — साफ़ बात

- CI हरी होने पर भी यह सिर्फ़ "compile होता है और test
  पास हैं" कहेगा — असली app में इस्तेमाल का सबूत नहीं।
  Users अभी 0 हैं।
- Action version major-tag पर बँधे हैं, SHA पर नहीं —
  यह सीमा workflow में साफ़ लिखी है।
