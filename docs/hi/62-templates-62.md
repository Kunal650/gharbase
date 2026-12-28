# 62 — Templates अब 62: चार नए, वही सुरक्षा नियम

Guide 43 में templates 50 थे, फिर 58 हुए। अब **62** हैं —
चार नए template Wave 42 Task 334 में बने और canonical
v39 से repo में हैं — 62 templates canonical हैं।

## चार नए template

- **dry-fruit-shop** — सूखे मेवे की दुकान।
- **namkeen-shop** — नमकीन की दुकान।
- **icecream-shop-safe** — आइसक्रीम की दुकान।
- **key-making-shop-safe** — चाबी बनाने की दुकान।

हर एक में 6 table, असली `restrict` संबंध (cascade नहीं),
पैसा integer पैसे में, और नाम के आगे prefix — ताकि बासठ
template एक ही DB में साथ रह सकें। Seed data नकली और
DEMO लिखा हुआ है। Validator में **62/62 VALID** आए —
live load, अनजान/member जाँच, ग़लत reference की रोक,
restrict delete समेत।

## सुरक्षा नियम — जो नहीं मिलेगा

- **Customer table ही नहीं है।** ग्राहक का नाम, phone,
  पता किसी template में नहीं माँगा जाता — note में भी
  नहीं लिखना है। Job का code ही receipt की पहचान है।
- खाने-पीने वाली दुकानों में health/allergy की जानकारी
  नहीं; चाबी वाली दुकान में ताले की जगह या चाबी/ताले
  की पहचान नहीं।
- Phone सिर्फ़ admin-only supplier table में है।
- बिल/GST, delivery, reminder, अपने-आप घटता stock —
  ये नहीं हैं। हर template की Hindi guide में "क्या
  बिल्कुल न डालें?" पहले लिखा है, वही पहले पढ़ें।

## सीमाएँ — साफ़ बात

- Template शुरुआत का ढाँचा है, दुकान का पूरा हिसाब नहीं।
  असली data से पहले pilot की शर्तें पढ़ें (guide 51, 64)।
- Users अभी 0 हैं — कोई template असली दुकान में चला
  नहीं है। काग़ज़ register साथ रखना अब भी नियम है।
