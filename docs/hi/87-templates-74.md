# 87 — Templates 74 canonical, अब 78

Canonical v44 में **74 templates** हुए; merge v46
में अब **78 templates** हैं। Task 378 के चार:
**papad-shop**, **pickle-shop-safe**,
**balloon-shop**, **basket-shop**; Task 394 के
चार नए: **kite-shop**, **soap-shop-safe**,
**towel-shop**, **rope-shop**। Validator 78/78 पास है — हर
template असली TableAPI में load होकर जाँचा गया।

## हर template की बनावट

- Categories member-read, items की public price
  list, suppliers admin-only (phone सिर्फ़ वहीं),
  stock, order code से jobs, और दिन के counter
  totals — हर template में 6 tables।
- Relations असली `restrict` हैं (cascade नहीं),
  पैसा integer paise में, table नाम prefixed ताकि
  78 template एक ही DB में साथ रह सकें, seed data
  fake-labelled (DEMO codes)।

## क्या बिल्कुल नहीं डलेगा

- **Customer table ही नहीं है** — customer का
  नाम, phone या पता कहीं दर्ज नहीं होता, note
  में भी नहीं। Order की पहचान सिर्फ़ उसका code
  है, वही receipt पर जाएगा।
- Health/allergy/dietary जानकारी, बच्चों या
  event/guest का record, घर-परिवार की जानकारी —
  इन चारों templates में कुछ नहीं रखा जाता।

## ईमानदार सीमा

- Template दुकान का सामान/आदेश दर्ज करता है;
  सामान बनाना, delivery, reminder, bill या GST
  हिसाब नहीं करता। Stock अपने-आप नहीं घटेगा —
  बिक्री दर्ज करने पर भी stock हाथ से बदलना होगा।
- Template चुनना pilot की शुरुआत नहीं है।
  Users 0, Revenue ₹0, Cost ₹0।
