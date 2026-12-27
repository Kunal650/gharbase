# 28 — Audit और पारदर्शिता: कमियाँ भी खुलेआम

GharBase की सुरक्षा जाँच (audit) के नतीजे छिपाए नहीं जाते।
जो कमी मिली, वह कितनी गंभीर थी, fix हुई या नहीं — यह सब
repo में लिखा है। यह guide बताती है कि कहाँ देखें और कैसे
समझें।

## Audit कहाँ मिलेगी

- `docs/audits/` folder में audit reports हैं (जैसे
  `AUDIT4.md` और उसकी re-audit)।
- हर finding की गंभीरता लिखी होती है: **Critical** (सबसे
  गंभीर), **High**, **Medium**, **Low**।
- Fix होने पर वही report या re-audit बताती है कि कौन-सी
  finding बंद हुई और कौन-सी अभी खुली है।

उदाहरण: Audit4 में 0 Critical, 1 High (SDK redirect से
credential leak — [26-sdk-redirect-suraksha.md](26-sdk-redirect-suraksha.md)),
17 Medium और 29 Low मिले थे। High और Medium fix होकर
canonical tree में आ चुके हैं; Low की स्थिति report में
दर्ज है।

## पारदर्शिता का मतलब क्या है, क्या नहीं

- **है:** काम की गिनती, असफल/रुका काम, audit findings,
  users/revenue/cost के शून्य — सब सार्वजनिक record में
  ([25-board-ledger.md](25-board-ledger.md))।
- **नहीं है:** किसी का निजी data, password, token या असली
  ग्राहक जानकारी कभी सार्वजनिक नहीं होती। Demo data नकली
  और labelled होता है।

## सीमाएँ — साफ़ बात

- ये audit **अपनी ही टीम की जाँच** हैं, किसी बाहरी company
  का प्रमाणपत्र नहीं। बाहर की स्वतंत्र सुरक्षा जाँच अभी
  नहीं हुई है।
- Audit में "कोई Critical नहीं मिला" का मतलब यह नहीं कि
  कमी हो ही नहीं सकती — मतलब सिर्फ़ इतना है कि उस जाँच में
  नहीं मिली।
- Launch gate अभी पूरा pass नहीं है (जैसे IP India नाम
  जाँच, संपर्क email, असली phone/screen-reader test बाकी
  हैं)। इसलिए असली दुकान का असली data अभी न डालिए;
  नकली data से आज़माइए।
