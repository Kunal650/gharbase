# 89 — बारहवीं सुरक्षा जाँच (Audit12) का इलाज: हालत

Audit12 में **0 Critical · 0 High · 6 Medium ·
18 Low** मिले थे (guide 81, 85)। यह guide इलाज
की ताज़ा हालत है — जो canonical नहीं हुआ, वह
canonical नहीं लिखा जाएगा।

## Medium — canonical में बंद

- 6 Medium का इलाज (Tasks 381–382) canonical
  **v45** में है: ऊँची rate वाली API key पर
  step-up password, एक owner की सारी keys की साझा
  aggregate सीमा, MFA junk से अलग bucket,
  403/CSRF असफल कोशिशें गिनी और audit में दर्ज;
  OOXML बाहरी rel की सही XML लिखावटें पकड़ी
  जाती हैं, हर row का खर्च search budget में गिना
  जाता है, inner-zip जाँच quadratic नहीं रही।

## Low — canonical में बंद

- **18 Low का इलाज (Task 389) canonical v46 में
  है** — Audit12 अब पूरी बंद है (Medium v45 से,
  Low v46 से)।
- ईमानदार सीमा: rel जाँच अब भी regex आधारित है,
  असली XML parser नहीं; row-खर्च के अंक
  calibration हैं; एक owner के कई integrations एक
  ही rate सीमा साझा करेंगे।
- कोई सुरक्षा guarantee नहीं। Launch gate 17/24 पर
  BLOCKED है। Users 0, Revenue ₹0, Cost ₹0।
