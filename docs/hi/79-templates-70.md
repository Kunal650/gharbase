# 79 — Templates अब 70 (canonical), कुल 74

Wave 46 Task 369 में चार और जुड़े, कुल **70** —
validator **70/70 VALID**, canonical v43 से repo के
मुख्य रूप में हैं। Wave 47 Task 378 में चार और जुड़े,
अब कुल **74 templates** canonical हैं।

## चार नए template

- **masala-shop** — मसाला दुकान: categories, items की
  public price list, suppliers, stock, order-code वाले
  jobs, counter sales। Customer table नहीं; health,
  allergy या खान-पान की जानकारी बिल्कुल नहीं।
- **candle-shop-safe** — मोमबत्ती दुकान, वही आकार।
  Customer data नहीं, धार्मिक मान्यता record नहीं।
- **yarn-shop** — धागा/ऊन दुकान, वही आकार। Customer
  data नहीं, शरीर के नाप record नहीं।
- **earthen-pot-shop** — मिट्टी के बर्तन की दुकान, वही
  आकार। Customer data नहीं, घर-परिवार record नहीं।

## हर template के नियम — वही पुराने

- हर template में 6 tables, 7 seed rows; असली
  `restrict` relations (cascade नहीं), पैसा integer
  paise में, prefixed table नाम ताकि सत्तरों template
  एक DB में साथ रह सकें।
- Phone सिर्फ़ admin-only supplier table में है।
  Customer का नाम, phone, पता किसी template में नहीं —
  note में भी नहीं; job code ही receipt की पहचान है।
- Seed data fake-labelled है (DEMO codes)। Hindi guide
  हर template के साथ है: setup का क्रम, "क्या बिल्कुल
  न डालें?" पहला नियम, और सीमाएँ साफ़ — बनाना/delivery
  नहीं, reminder नहीं, stock खुद नहीं घटेगा, bill/GST
  नहीं।

## सीमाएँ — साफ़ बात

- Template दुकान का register नहीं है; pilot में काग़ज़
  register साथ चलेगा।
- इस guide के चार template समेत कुल 74 canonical हैं;
  validator हर merge पर पूरी गिनती जाँचता है।
- Users 0, Revenue ₹0, Cost ₹0।
