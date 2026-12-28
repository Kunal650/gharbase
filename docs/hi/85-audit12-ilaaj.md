# 85 — बारहवीं सुरक्षा जाँच (Audit12) का इलाज: हालत

Audit12 canonical v42 पर चली और **0 Critical ·
0 High · 6 Medium · 18 Low** मिले (guide 81)।
यह guide इलाज की हालत साफ़ रखती है — जो बंद
नहीं हुआ, वह बंद नहीं लिखा जाएगा।

## Medium इलाज — canonical में बंद

- **Auth (3 Medium, Task 381)**: 600/min से ऊँची
  rate वाली API key बनाने/rotate करने पर admin को
  step-up password चाहिए; एक owner की सारी keys एक
  साझा aggregate सीमा में गिनी जाती हैं, ताकि keys
  की संख्या throughput न बढ़ा सके; MFA का दूसरा
  कदम साझा IP पर junk कोशिशों से नहीं अटकेगा;
  login के बाद की 403/CSRF असफल कोशिशें गिनी और
  audit में दर्ज होती हैं।
- **Data (3 Medium, Task 382)**: OOXML बाहरी rel
  की सही XML लिखावटें (अजीब namespace prefix,
  बिना prolog वाला UTF-16) भी पकड़ी जाती हैं;
  `search_hi` और contains जाँच में हर row का खर्च
  budget में गिना जाता है; inner-zip text जाँच
  छोटे-छोटे lines पर quadratic नहीं रही और
  compression ratio जाँच scan से पहले होती है।
- अंतिम दोबारा-जाँच (Task 383) में Medium **6/6
  branch में सिद्ध** हुए, फिर merge v45 में canonical
  हुए। हरी CI का सबूत अलग से बाकी है — वह compile
  proof है, canonical होने का दावा नहीं।

## Low और सीमा

- **18 Low भी बंद हैं**: batch Wave 49 Task 389
  में हुआ और merge v46 में canonical है। Audit12
  अब **पूरी बंद** है (6 Medium + 18 Low)।
- ईमानदार सीमा: rel जाँच अब भी regex आधारित है,
  असली XML parser नहीं; row-खर्च के अंक calibration
  हैं, सबूत नहीं; एक owner के कई integrations अब
  एक ही rate सीमा साझा करेंगे — यह जानबूझकर किया
  गया बदलाव है।
- कोई सुरक्षा guarantee नहीं। Launch gate 17/24 पर
  BLOCKED है। Users 0, Revenue ₹0, Cost ₹0।
