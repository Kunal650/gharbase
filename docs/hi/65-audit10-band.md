# 65 — दसवीं सुरक्षा जाँच (Audit10): इलाज कहाँ पहुँचा

Guide 57 में Audit10 की कहानी थी — **Critical 0 · High 0 ·
Medium 7 · Low 14**, कुल 21 कमियाँ। यह guide इलाज की
हालत साफ़ करती है: इलाज canonical में पहुँचा या
नहीं।

## क्या canonical में है

- **7 Medium के इलाज canonical v39 में हैं** (Wave 42
  Tasks 331–332, merge v39)। इनमें शामिल हैं: हिंदी खोज
  में `id eq` से आकार-सीमा का चकमा बंद, quote-भरी line
  की धीमी जाँच का linear इलाज, PDF/DOCX encoding से
  छिपा active content मना, restore पर पुरानी API key
  हर हाल में बंद, खुली गिनती का सख़्त हिसाब, लिपटी
  base64 key की पकड़, और Teredo/ISATAP सुरंग वाले
  webhook पते मना।
- Board canonical v41 पर **275 / 10,000** है। अपना रूप
  board और CHANGELOG से जाँचें।

## Low इलाज भी canonical में

- **14 Low के इलाज canonical v40 में हैं** (Wave 43
  Task 339) — report बंद/घटाने पर step-up समेत।
  Audit10 अब पूरा canonical में ठीक है।
- इलाज की सीमाएँ भी लिखी हैं: compressed object stream
  के अंदर के PDF हिस्से अभी scan नहीं होते; लिपटी
  base64 की पकड़ बराबर-टुकड़े वाली लपेट और एक स्तर तक
  है।

## सीमाएँ — साफ़ बात

- Audit **जाँच** है, गारंटी नहीं। अगली जाँच Audit11
  (Wave 44 Task 348) में 7 Medium और 16 Low नई कमियाँ
  मिलीं और वे अभी खुली हैं — यही तरीका है, और नतीजा
  छिपेगा नहीं।
- Launch gate अभी भी पूरा पास नहीं है (guide 39) —
  24 में 17 पास, 7 बाकी।
- Users 0, Revenue ₹0, Cost ₹0 — board पर यही सच है।
