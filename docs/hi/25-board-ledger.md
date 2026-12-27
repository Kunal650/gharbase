# 25 — Honest board और ledger: काम की खुली गिनती

GharBase खुलेआम बन रहा है। कितना काम सच में पास हुआ, कितना रुका,
कितना नामंज़ूर हुआ, कितने users हैं और कितना पैसा आया — यह सब
**board** पर दिखता है, और हर काम की पंक्ति **ledger** में है।
यह guide बताती है कि ये number कैसे बनते हैं और इन पर कितना
भरोसा करें।

## Board कहाँ देखें

- Dashboard खोलिए — बिना login किए भी board दिखता है।
- Repo में `public/BOARD.md` वही board काग़ज़ पर है।
- पूरा ledger dashboard के ledger view में और `public/LEDGER.md`
  में पढ़ सकते हैं; खुला हिसाब `public/OPEN-BOOKS.md` में है।

## Number का मतलब

- **Passed / 10,000** — 10,000 का मतलब एक साथ चलने वाले agent
  नहीं है; यह कुल specialist agent-tasks की सूची है, जो waves में
  चलते हैं। कोई task तभी गिना जाता है जब boss (Muse) खुद जाँचकर
  PASS दर्ज करे। काम करने वाला खुद को PASS नहीं करता।
- **Running / Rework / Rejected / Blocked** — अधूरा, फिर से करना
  है, नामंज़ूर और रुका हुआ काम भी board पर दिखता है। असफल काम
  छिपाया नहीं जाता।
- **Users, Revenue, Cost** — ये open-books से बनते हैं, हाथ से
  लिखे नहीं जाते। शून्य है तो शून्य ही दिखेगा।

## Number हाथ से क्यों नहीं बदल सकते

Board और ledger **generated** हैं — असली record append-only
files (`ledger.jsonl`, `open-books.jsonl`) में है, हर entry के
साथ hash की कड़ी (hash chain) जुड़ी है। पुरानी entry चुपचाप
बदली जाए तो कड़ी टूटती है और board number दिखाने की जगह
"उपलब्ध नहीं" कहता है। गलती सुधारनी हो तो **नई correction
entry** जुड़ती है — गिनती नीचे भी जा सकती है, और पहले ऐसा
हुआ भी है (padding audit में 5 task de-count हुए, Rejected में
दिखते हैं)।

## सीमाएँ — साफ़ बात

- Board काम की गिनती है, quality का प्रमाणपत्र नहीं। PASS का
  मतलब है: उस task की जाँच boss ने दोबारा चलाकर देखी।
- Users/revenue शून्य हैं तो project अभी शुरुआती निर्माण में है —
  असली data डालने से पहले बाकी guides की चेतावनी पढ़िए।
- Ledger में किसी का निजी data नहीं होता; demo data नकली और
  labelled होता है।
