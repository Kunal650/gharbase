# 75 — Board single-flight अब canonical में

Guide 67 में ठंडी शुरुआत की भीड़ (cold-cache stampede)
और single-flight इलाज बताया था। वह इलाज अब
**canonical v41 में है** (Wave 44 Task 350, merge
Wave 45)।

## अब क्या होता है

- ठंडे cache पर एक ही doc की कई माँगें आएँ तो सिर्फ़
  एक बनाने का काम (regeneration) चलता है; बाकी
  माँगें उसी का जाँचा नतीजा साझा करती हैं।
- एक regeneration से तीनों साथी doc (BOARD, LEDGER,
  OPEN-BOOKS) cache होते हैं, जिनके file वाले bytes
  मेल खाएँ।
- Board की गिनती भी content-key cache से आती है:
  ledger/books का एक भी byte बदले तो नई गिनती बनती
  है। Byte-identical जाँच का नियम वैसा ही है —
  बदली हुई file अब भी परोसी नहीं जाती, tamper अब
  भी मना होता है।
- Test में 25 thread की ठंडी भीड़ पर ठीक 1
  regeneration गिना गया।

## सीमाएँ — साफ़ बात

- यह एक ही process के अंदर का इलाज है; कई instance
  चलें तो हर instance अपनी ठंडी भीड़ खुद सँभालेगा।
- इंतज़ार करने वाली माँगें एक regeneration तक रुकती
  हैं — गति सुधरी है, जादू नहीं हुआ।
- Load आँकड़े साझा machine के हैं; आकार भरोसेमंद
  है, सटीक समय नहीं।
- Users 0, Revenue ₹0, Cost ₹0 — board पर यही सच है।
