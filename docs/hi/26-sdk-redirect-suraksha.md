# 26 — SDK redirect सुरक्षा: base URL सीधा सही जगह रखिए

GharBase के SDK (JavaScript, Python, Dart, Go, PHP, Ruby) आपके
program को server से जोड़ते हैं। इनमें एक सुरक्षा नियम पक्का है:
**SDK HTTP redirect कभी follow नहीं करता।**

## Redirect क्यों ख़तरनाक था

Audit4 में यह कमी मिली थी (High): अगर server या बीच का कोई
जवाब 301/302/307 redirect देता, तो कुछ SDK login का password,
session cookie, API key और CSRF token समेत दूसरी जगह (दूसरे
origin) पर वही request दोबारा भेज देते थे। मतलब, redirect
करने वाला आपका credential पा सकता था।

## अब क्या होता है

- कोई भी 300–399 जवाब आए तो SDK typed error देता है:
  `ProtocolError`, code `redirect_refused`।
- उस जवाब की cookie भी store नहीं होती।
- यह नियम realtime (SSE) समेत हर request पर लागू है।

## आपको क्या करना है

Base URL **सीधा अंतिम पते** पर रखिए:

- सही: `https://gharbase.example.in` (जहाँ server सच में है)
- गलत: वह पता जो पहले `http://` से `https://` पर redirect
  करता हो, या `www` से बिना-`www` पर भेजता हो।

अगर `redirect_refused` error आए, तो पहले यही जाँचिए कि base
URL redirect तो नहीं कर रहा। Server API का कोई सही redirect
होता ही नहीं, इसलिए यह error लगभग हमेशा पते की गलती या
बीच में किसी गड़बड़ी का संकेत है।

## सीमाएँ

- Dart/Go/PHP/Ruby SDK का compile/run अभी उन runtime वाली
  machine पर जाँचना बाकी है; नियम code और conformance जाँच में
  पक्का है, पर यह सीमा छिपाई नहीं गई है।
- अपना custom fetch/transport देने पर, अगर वह खुद redirect
  follow करे तो SDK उसे नहीं रोक सकता — default ही इस्तेमाल
  कीजिए।
