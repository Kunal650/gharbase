# 61 — दसवीं सुरक्षा जाँच (Audit10) का इलाज: Medium और Low बंद

Guide 57 में Audit10 की कमियाँ थीं: **Critical 0 · High 0 ·
Medium 7 · Low 14** — कुल 21। यह guide इलाज का ताज़ा हाल है।
पूरी रिपोर्ट canonical में `docs/audits/AUDIT10.md` में है।

## क्या ठीक हुआ

**7 Medium के इलाज Wave 42 Tasks 331–332 में बने, boss
जाँच में पास हुए, और canonical v39 से repo में हैं।**
14 Low के इलाज Wave 43 Task 339 में बने और canonical
v40 से repo में हैं — यानी Audit10 के 21/21 इलाज canonical
हैं। अपना रूप board और CHANGELOG से जाँचें।

- **Data के 3 Medium (Task 331):** हिंदी खोज में `id eq`
  filter अब सच में खोज छोटी करता है — आकार-सीमा की छूट
  बिना छोटी खोज के नहीं मिलती। Quote से भरी line की जाँच
  अब सीधी गति से चलती है, छोटी file पर भारी काम नहीं।
  PDF में hex-escape से छिपा active content और DOCX में
  entity/UTF-16 से छिपा बाहरी template अब पकड़ा जाता है।
- **Platform के 4 Medium (Task 332):** Restore पर पुरानी
  API key हर DB आकार पर बंद होती है; इलाज अटके तो restore
  साफ़ मना होता है, चालू key नहीं बचती। खुली गिनती का
  अकेला हिसाब भी अब वही सख़्त नियम मानता है — बिना सौंपे
  काम का PASS नहीं। लिपटी/समूह वाली base64 key scanner
  और board दोनों पकड़ते हैं। Webhook पता Teredo/ISATAP
  सुरंग वाले पते मना करता है जिनके अंदर निजी पता छिपे।

## क्या बाकी है

- Audit10 के 21/21 इलाज canonical हैं, पर यह गारंटी
  नहीं है — अगली जाँच (Audit11) में नई कमी मिल सकती है।
- Launch gate अभी भी 24 में 17 पास, 7 बाकी है (guide 39)।
- Users 0, Revenue ₹0, Cost ₹0 — board पर यही सच है।

## सीमाएँ — साफ़ बात

- इलाज की भी सीमा है: दबे हुए (compressed) PDF हिस्सों के
  अंदर की जाँच अभी नहीं होती; base64 पकड़ एक स्तर की
  लपेट तक है, बार-बार की encoding तक नहीं।
- Audit इलाज गारंटी नहीं है। अगली जाँच में नई कमी मिल
  सकती है, और मिले तो खुली गिनती में दिखेगी।
