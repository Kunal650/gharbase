# 91 — Templates अब 78 canonical

Canonical v46 में **78 templates** हैं। चार नए
(Task 394, Wave 49) — **kite-shop**,
**soap-shop-safe**, **towel-shop** और
**rope-shop** — canonical हैं और validator
**78/78** पास है।

## हर template की बनावट

- Categories member-read, items की public price
  list, suppliers admin-only (phone सिर्फ़ वहीं),
  stock, order code से jobs, और दिन के counter
  totals — हर template में 6 tables, 7 seed rows।
- Relations असली `restrict` हैं (cascade नहीं),
  पैसा integer paise में, table नाम prefixed ताकि
  78 template एक ही DB में साथ रह सकें, seed data
  fake-labelled (DEMO codes)।

## क्या बिल्कुल नहीं डलेगा

- **Customer table ही नहीं है** — customer का
  नाम, phone या पता कहीं दर्ज नहीं होता, note
  में भी नहीं। Order की पहचान सिर्फ़ उसका code
  है, वही receipt पर जाएगा।
- बच्चों/event/guest का record, health/allergy/
  skin जानकारी, घर-परिवार या शरीर के नाप — इन
  चारों templates में कुछ नहीं रखा जाता।

## ईमानदार सीमा

- Template सामान बनाना, delivery, reminder, bill
  या GST हिसाब नहीं करता। Stock अपने-आप नहीं
  घटेगा — बिक्री दर्ज करने पर भी stock हाथ से
  बदलना होगा।
- Template चुनना pilot की शुरुआत नहीं है।
  Users 0, Revenue ₹0, Cost ₹0।
