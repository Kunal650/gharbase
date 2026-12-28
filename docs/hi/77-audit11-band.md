# 77 — ग्यारहवीं सुरक्षा जाँच का इलाज (Audit11)

Audit11 में **0 Critical · 0 High · 7 Medium · 16 Low**
मिले थे (guide 69)। यह guide इलाज की हालत है — क्या
canonical में है।

## Medium इलाज — canonical v42 में

- **Auth race**: permission बढ़ाने का फ़ैसला और लागू
  करना अब एक साथ (atomic) होता है; बिना password वाली
  बार-बार कोशिश किसी के संकुचित किए table को चुपचाप
  फिर नहीं खोल सकती।
- **Data**: namespace-prefixed OOXML rels से बाहरी
  template छिपाना बंद; scan budget में contains/search
  का असली खर्च (4x/2x भार) गिना जाता है और reference
  picker पर byte budget है; batch import में reference
  जाँच दोहराई नहीं जाती; 100 स्तर से गहरा JSON लिखते
  समय ही मना होता है, ताकि realtime/hooks न अटकें।
- **Platform**: लिपटे/समूह वाले encoded key के और रूप
  scanner और board दोनों पकड़ते हैं, candidate बनाना
  linear है, और 16 MiB से बड़ी file scan में fail-closed
  मना होती है — चुपचाप clean नहीं होती।

ये 7 Medium इलाज canonical v42 (board 281/10,000) में
हैं। Final re-audit में Medium 7/7 branch-verified थे,
फिर merge हुआ — यही क्रम हर audit में रहता है।

## Low इलाज — canonical v43 में

- **16 Low का इलाज Wave 46 Task 364 में पास हुआ, canonical v43 में है**:
  logout-all का अलग rate bucket, jobs-route से backup
  schedule का वही step-up judgement, Devanagari admin
  password के लिए base64 header, last-admin race बंद,
  duplicate step-up header मना, zip/PDF/OOXML/text में
  active-content की और शक्लें मना, delete गिनती सिर्फ़
  दिखने वाले children की, lone-surrogate और webhook
  DAG की सीमाएँ, backup verify में unlisted/symlink
  entry मना।
- Medium और Low दोनों canonical हैं, इसलिए Audit11
  पूरी बंद है। अगली जाँच Audit12 (0C/0H/6M/18L) के
  findings अभी खुले हैं — यह बात छिपाई नहीं जाएगी।

## सीमाएँ — साफ़ बात

- Scan budget के भार calibration हैं, गणितीय सबूत
  नहीं। Encoded-key जाँच पहचाने separators और एक
  encoding स्तर तक है। PDF के compressed हिस्से raw
  scan से बाहर रहते हैं।
- कोई सुरक्षा guarantee नहीं। Launch gate 17/24 पर
  BLOCKED है। Users 0, Revenue ₹0, Cost ₹0।
