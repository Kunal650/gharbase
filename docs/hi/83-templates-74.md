# 83 — Templates 74: चार नए, मनाही वही

Wave 47 Task 378 में चार और बने — validator
**74/74** — और canonical v44 से **74 templates**
canonical हैं। यह guide वही हालत साफ़ रखती है।

## नए चार

- **papad-shop** और **pickle-shop-safe**: सामान,
  दाम सूची, supplier, stock और code से order।
  Customer का नाम/phone/पता या health/allergy/
  खान-पान की जानकारी बिल्कुल नहीं।
- **balloon-shop**: बच्चे, कार्यक्रम या मेहमानों का
  record नहीं — order सिर्फ़ code से पहचाना
  जाता है।
- **basket-shop**: घर-परिवार की जानकारी नहीं।

## हर template का वही नियम

- Customer table ही नहीं है; phone सिर्फ़
  admin-only supplier table में है। Seed data
  नकली और labelled है।
- पैसा integer paise में, relations `restrict`
  (cascade नहीं), ताकि 74 template एक DB में
  साथ रह सकें।
- सीमा साफ़ है: बनाना/delivery नहीं, reminder
  नहीं, stock खुद नहीं घटेगा, bill/GST नहीं।
- Users 0, Revenue ₹0, Cost ₹0।
