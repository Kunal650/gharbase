# 71 — Templates अब 66: चार नए, वही सुरक्षा नियम

Guide 62 में templates 62 थे और canonical थे। अब
**66** हैं — चार नए template Wave 44 Task 353 में
बने और canonical v41 से repo में हैं — canonical में
अब 66 हैं।

## चार नए template

- **bangle-shop** — चूड़ी की दुकान।
- **agarbatti-shop** — अगरबत्ती की दुकान।
- **plastic-goods-shop** — प्लास्टिक सामान की दुकान।
- **umbrella-shop-safe** — छाते की दुकान, मरम्मत
  order भी code से।

हर एक में 6 table, असली `restrict` संबंध (cascade
नहीं), पैसा integer पैसे में, और नाम के आगे prefix —
ताकि छियासठ template एक ही DB में साथ रह सकें।
Seed data नकली और DEMO लिखा हुआ है। Validator में
**66/66 VALID** आए — live load, अनजान/member जाँच,
ग़लत reference की रोक, restrict delete समेत।

## सुरक्षा नियम — जो नहीं मिलेगा

- **Customer table ही नहीं है।** ग्राहक का नाम,
  phone, पता किसी template में नहीं माँगा जाता —
  note में भी नहीं लिखना है। Job का code ही receipt
  की पहचान है।
- चूड़ी वाली दुकान में कलाई का नाप नहीं; अगरबत्ती
  वाली में धार्मिक मान्यता नहीं; प्लास्टिक वाली में
  घर-परिवार का record नहीं; छाते वाली में आने-जाने
  या ठिकाने की जानकारी नहीं।
- Phone सिर्फ़ admin-only supplier table में है।
- बिल/GST, delivery, reminder, अपने-आप घटता stock —
  ये नहीं हैं। हर template की Hindi guide में "क्या
  बिल्कुल न डालें?" पहले लिखा है, वही पहले पढ़ें।

## सीमाएँ — साफ़ बात

- Template शुरुआत का ढाँचा है, दुकान का पूरा हिसाब
  नहीं। असली data से पहले pilot की शर्तें पढ़ें
  (guide 51, 72)।
- Users अभी 0 हैं — कोई template असली दुकान में चला
  नहीं है। काग़ज़ register साथ रखना अब भी नियम है।
