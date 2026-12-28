# 54 — Accessibility सुधार: dashboard सबके लिए आसान

Accessibility यानी dashboard keyboard, screen-reader और
छोटी screen पर भी ठीक चले। Wave 40 Task 319 में
dashboard की जाँच हुई और सुधार बने —
**canonical v37 से शामिल हैं।**
अपना रूप board/CHANGELOG से जाँच लें।

## क्या ठीक पाया गया

- सभी text रंग दोनों theme (हल्का/गहरा) में AA contrast
  (कम से कम 4.5:1) पर थे — रंग नहीं बदले गए।
- Skip link, focus की साफ़ लकीर, 44px छूने की जगह,
  page बदलने पर focus, reduced-motion और
  forced-colors का सम्मान पहले से था।

## क्या सुधरा

- **Step-up password dialog**: अब उसका सही नाम और
  असली label है, OK बटन तीनों भाषा में है, phone पर
  चौड़ाई screen के अंदर रहती है, और बंद होने पर focus
  वहीं लौटता है जहाँ से खुला था — पहले focus गुम
  हो जाता था।
- **Screen-reader घोषणा**: पूरी सूची या पूरा report
  बार-बार नहीं पढ़ा जाएगा; सिर्फ़ ज़रूरी सूचना
  (flash/error) बोली जाएगी।
- **Progress bar**: नाम चुनी भाषा में, और संख्या
  screen-reader को भी सुनाई देगी।
- **एक जैसे नाम वाले बटन**: report देखना, reference
  साफ़ करना, CSV mapping — अब हर एक का नाम उसकी
  पंक्ति/खाने के साथ है।
- **File झलक (preview)**: खुलने पर focus शीर्षक पर,
  बंद करने पर वापस बटन पर; तस्वीर का वर्णन सिर्फ़
  file-नाम नहीं रहा।
- **चौड़ी तालिकाएँ** keyboard से scroll होंगी, और
  ग़लती का संदेश उस खाने से जुड़ा होगा जिसमें ग़लती है।

## सीमाएँ — साफ़ बात

- असली phone और असली screen-reader पर जाँच अभी
  बाकी है — यह launch gate का खुला हिस्सा है
  (guide 39)। यह सुधार उस जाँच का बदल नहीं है।
- WCAG conformance का दावा नहीं किया जा रहा।
- Dashboard हिंदी / Hinglish / English तीनों में है;
  सुधार तीनों भाषा पर लागू हैं।
