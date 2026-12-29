# GharBase Pilot — सहमति और चेकलिस्ट (छापने के लिए / Printable)

> **सच पहले:** GharBase pilot-stage पर है। अभी users 0, revenue ₹0।
> Pilot **मुफ़्त** है, **14–30 दिन** का है। इसका काम पैसा कमाना नहीं —
> यह जानना है कि असली दुकान/स्कूल/NGO के काम आता है या नहीं।
> गलती हो सकती है, इसलिए **असली रजिस्टर/खाता साथ-साथ चलता रहेगा।**

---

## सहमति (Consent)

मैं समझता/समझती हूँ और सहमत हूँ कि:

1. यह एक **test pilot** है, तैयार product नहीं। Software में गलती
   हो सकती है और कुछ काम धीमा या अधूरा हो सकता है।
2. Pilot **मुफ़्त** है। Pilot के दौरान मुझसे कोई पैसा नहीं लिया
   जाएगा और खरीदने का कोई दबाव नहीं होगा।
3. मेरा **असली रजिस्टर/खाता parallel चलता रहेगा** — pilot उसी का
   बदल नहीं है। Pilot बंद हो जाए तो भी मेरा काम नहीं रुकेगा।
4. Pilot में मैं ये **कभी नहीं डालूँगा/डालूँगी**: आधार, PAN, बैंक
   विवरण, UPI PIN, OTP, password, बच्चों के record, या असली
   ग्राहकों का उधार/फोन data। शुरुआत नकली या बहुत हल्के data से होगी।
5. मेरा password सिर्फ़ मेरा है — मैं किसी को (setup करने वाले को
   भी) नहीं बताऊँगा/बताऊँगी और chat में कभी नहीं भेजूँगा/भेजूँगी।
6. Data मेरी machine पर रहेगा (server सिर्फ़ उसी computer पर,
   `127.0.0.1`)। Backup और export करके मुझे दिखाया जाएगा ताकि मैं
   अपना data लेकर जा सकूँ — lock-in नहीं है।
7. मैं **कभी भी, बिना कारण बताए, pilot छोड़ सकता/सकती हूँ।**
   छोड़ने पर मेरा data export करके दिया जाएगा और pilot folder
   मेरी marzi से हटाया जाएगा।
8. Feedback ईमानदारी से दूँगा/दूँगी — अच्छा भी, बुरा भी। बुरा
   feedback देने से कोई नुकसान नहीं होगा।
9. **Testimonial अलग बात है:** मेरा नाम/फोटो/बयान कहीं छापने से
   पहले मुझसे अलग से लिखित permission ली जाएगी। बिना permission
   कुछ नहीं छपेगा, और permission बाद में वापस भी ली जा सकती है।

Pilot code (नाम नहीं): ______________  शुरू तारीख़: ______________

Pilot का नाम: ______________________  दस्तख़त: ______________________

Setup करने वाले का नाम: ____________  दस्तख़त: ______________________

---

## Setup चेकलिस्ट (क्रम से, हर कदम पर ✓)

- [ ] Consent ऊपर पढ़कर सुनाया और sign हुआ
- [ ] Machine तय: पुराना laptop/dukaan ka computer, roz chalta ho
- [ ] Ek command chala: `python3 pilot/start_pilot.py --data ./pilot-data`
      (doctor PASS, khaali tables, backup→restore proof PASS aaya)
- [ ] Demo pehle dikhaya (`python3 pilot/demo.py --serve`) aur saaf
      bola: "ye saara data nakli hai"
- [ ] Server chala: `python3 -m gharbase serve --data ./pilot-data`
      (sirf isi machine par, internet par nahi)
- [ ] Pehla admin pilot ne khud setup token se banaya; password
      kisi ko nahi bataya
- [ ] 2–3 din sirf nakli entry se practice tay hui
- [ ] Parallel register/khata chalu rakha — band nahi kiya
- [ ] Backup banana aur restore karke dikhaya gaya
- [ ] Data export karke dikhaya gaya
- [ ] Tracker shuru: `python3 pilot/tracker.py init --pilot-code PILOT-1`
- [ ] Roz tracker me din likhna tay hua (istemal / register / madad)

## Pilot ke dauraan kabhi nahi

- Aadhaar / PAN / bank / UPI PIN / OTP / password pilot me daalna
- Asli grahak ka udhaar ya phone data daalna
- Parallel register band karna
- Pilot se paisa maangna ya kharidne ka dabav
- Bina alag likhit permission naam/photo/testimonial chhaapna

## Safalta ke mapdand (pehle se tay, 14–30 din)

Safal tabhi mana jayega jab **sab** ho: niyamit khud istemal, zero
unrecovered data loss, restore + export karke dikhaya, basic kaam
bina madad, feedback mila, zero privacy ghatna, parallel register
chalta raha. Kuch bacha to natija "beech-ka" likha jayega — safalta
ka jhootha daava nahi hoga. Data loss ya privacy ghatna hui to
natija asafal likha jayega, chhupaya nahi jayega.
