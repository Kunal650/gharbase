# Video 3 — Developer Demo Script (Hindi, lagbhag 8 minute)

**Darshak:** chhota developer jo apna backend khud chalana chahta hai.
**Screen:** terminal + dashboard, nakli data. Setup token, password,
API key, MFA secret screen par kabhi nahi — wo hissa pehle se
taiyaar nakli account se, ya blur karke.
**Khaas sach:** repo abhi public nahi hai. Is video mein clone ka
link ya download ka vaada bilkul nahi hai.

---

## 0:00–0:55 — Sach se shuruaat

[Screen: terminal band, dashboard ka pehla panna, "नकली डेटा" card.]

> नमस्ते। यह GharBase है — Hindi-first, self-hosted backend, जो
> एक पुराने लैपटॉप पर एक command से चलने के लिए बन रहा है।
> पहले सच, ताकि आप समय बर्बाद न करें। यह शुरुआती दौर का काम
> है। इस्तेमाल करने वाले शून्य हैं, आमदनी शून्य है, और इसका
> public repo अभी बना ही नहीं है — इसलिए इस वीडियो में कोई
> clone link नहीं मिलेगा। Launch की शर्तें अभी पूरी नहीं हुईं,
> और सौवें काम का public demo gate BLOCKED दर्ज है, छिपाया
> नहीं गया। यह वीडियो दिखाएगा कि क्या चलता है, क्या नहीं,
> और कहाँ हम दूसरों से पीछे हैं।

## 0:55–2:00 — Ek command, offline, koi install nahi

[Screen: terminal mein command chalao. Setup token wali line par
recording roko/blur karo. Browser mein 127.0.0.1 wala panna kholo.]

> चलाने के लिए Python 3.11 या उससे नया चाहिए। कोई package
> install नहीं करना;
> सिर्फ़ standard library है। एक command से server चालू होता
> है, और वह सिर्फ़ इसी मशीन पर सुनता है — 127.0.0.1 पर।
> पहला admin एक बार चलने वाले setup token से बनता है; कोई
> तयशुदा (default) password नहीं है। Token मैं स्क्रीन पर नहीं
> दिखाऊँगा, और आपको भी कभी नहीं दिखाना चाहिए।
> Internet बंद करके भी यह चलता है, क्योंकि dashboard की कोई
> चीज़ बाहर से नहीं आती।

## 2:00–3:10 — Table, API aur anumati (permission)

[Screen: ek nakli table banao, row jodo. Doosre nakli user se
login karke dikhao ki pehle ki row nahi dikhti. Bina login ke
table kholne par mana hona dikhao.]

> Table बनाते ही वह बंद रहती है — सिर्फ़ admin देख सकता है।
> खोलना हो तो जानबूझकर अनुमति देनी पड़ती है। यही सुरक्षित
> शुरुआत है।
> देखिए, दूसरा उपयोगकर्ता पहले की पंक्ति नहीं देख सकता, और
> बिना लॉगिन के तो बिल्कुल नहीं। हर table की REST API अपने-आप
> बनती है, और संबंध (relation) में नाम खोजकर सही पंक्ति चुननी
> पड़ती है — जुड़ी पंक्ति मिटाने पर सॉफ़्टवेयर रोक देता है।
> API key सिर्फ़ table वाले रास्तों पर चलती है; file, backup और
> बाकी काम के लिए लॉगिन ही चाहिए। यह सीमा जानबूझकर है।

## 3:10–4:10 — Hindi khoj aur file

[Screen: khoj mein `kitab` likh kar "हिंदी समझकर खोजें" dikhao;
phir aam khoj se nukta wala farq dikhao. Ek nakli file upload
karke dikhao; script file upload par mana hona dikhao.]

> खोज दो तरह की है। आम खोज ठीक वैसा ही मिलाती है जैसा लिखा है —
> नुक़्ते का फ़र्क़ भी बना रहता है। "हिंदी समझकर खोजें" वाला
> तरीका पर्याय और Hinglish समझता है, जैसे kitab लिखने पर
> पुस्तक मिलना। यह छोटा शब्द-कोश है, हर शब्द नहीं समझेगा,
> और इस पर सीमा लगी है ताकि बड़ी table अटक न जाए।
> File upload में भी बंदिश है — script या HTML जैसी file अंदर
> नहीं जाएगी, नाम बदलकर भी नहीं। हर उपयोगकर्ता सिर्फ़ अपनी
> file देख सकता है।

## 4:10–5:10 — Realtime, jobs aur webhook ki seema

[Screen: do browser window mein nakli row badlo, doosri mein
apne-aap badlaav dikhao. Jobs panna dikhao. Webhook sirf shabdon
mein — koi asli bahari pata mat daalo.]

> एक जगह बदलाव हो तो दूसरी खुली स्क्रीन पर अपने-आप दिख जाता
> है — यह realtime है। पीछे चलने वाले काम (jobs) और समय पर
> चलने वाले काम भी हैं, और server बंद करके चालू करने पर भी
> वह याद रहते हैं।
> Data बदले तो बाहर सूचना भेजने की सुविधा (webhook) है, पर
> इस समय वह admin API से है; dashboard का पन्ना canonical
> पेड़ में अभी नहीं है, filming से पहले यह फिर जाँचना होगा।
> निजी या local पते पर सूचना भेजना सॉफ़्टवेयर खुद रोकता है,
> ताकि अंदर के पते पर हमला न हो।

## 5:10–6:20 — Backup, restore aur unki chetavni

[Screen: nakli data ka backup, phir test folder mein restore.
Login dobara karna padna dikhao.]

> Backup एक फ़ाइल में बनता है, और restore करके मैंने दिखाया
> कि नकली डेटा वापस आ गया।
> चेतावनी पूरी सुनिए। आम backup एन्क्रिप्टेड नहीं है — फ़ाइल
> जिसके पास, डेटा उसके पास, password के hash समेत। पासवर्ड
> वाला एन्क्रिप्टेड विकल्प तभी है जब मशीन पर libsodium हो;
> न हो तो सुविधा साफ़ मना कर देती है, चुपचाप आम फ़ाइल नहीं
> बनाती। पासवर्ड भूले तो backup गया।
> दो बातें और — चालू session और OTP backup में कभी नहीं जाते,
> और restore पर सारी API keys और MFA बचाव कोड बंद हो जाते
> हैं। पुराना backup चोरी हुए कोड को फिर ज़िंदा नहीं करेगा।

## 6:20–7:15 — SDK aur doosron se sachchi tulna

[Screen: sdk folder ki soochi, ek chhota nakli code tukda.
Koi asli key mat dikhao.]

> JavaScript और Python के SDK हैं, बिना किसी बाहरी package के,
> और वह असली server के सामने परखे गए हैं। Browser में चलने
> वाला JavaScript हिस्सा अभी सिर्फ़ code पढ़कर जाँचा गया है,
> असली browser में परख बाकी है — यह भी सच है।
> और साफ़ कह दूँ — auth, table API, file, realtime, यह सब
> Supabase, Appwrite, PocketBase जैसे परिपक्व platform में
> बरसों से है, हमसे कहीं आगे। किसी एक सुविधा के नए होने का
> दावा हम नहीं करते। हमारा दाँव सिर्फ़ यह मेल है — Hindi-first
> अनुभव, एक पुरानी मशीन पर बिना Docker, भारत के काम के
> template, और खुला हिसाब। वह भी तभी गिना जाएगा जब बनकर
> परखा जाए।

## 7:15–8:00 — 10,000 wala sach aur aakhir

[Screen: board/card. Number board se padh kar bolo.]

> आख़िर में "दस हज़ार" वाला सच। दस हज़ार काम लहरों (waves)
> में होते हैं, एक साथ नहीं। हर काम की जाँच boss करता है,
> तभी वह गिना जाता है; असफल काम भी सूची में रहता है, और
> ग़लती पकड़ी जाए तो गिनती नीचे भी जाती है — ऐसा हो चुका है।
> बोर्ड पर [BOARD SE NUMBER] काम पूरे दर्ज हैं। इस रफ़्तार से
> यह बरसों का काम है; पूरे होने की कोई तारीख़ का वादा नहीं है।
> सुरक्षा की तीन अंदरूनी जाँच हो चुकी हैं, पर बाहर की जाँच
> अभी नहीं हुई। इसलिए असली उपयोगकर्ताओं का डेटा इस पर अभी
> मत रखिए, और इसे सीधे internet पर मत खोलिए।
> जब repo सार्वजनिक होगा, तो link और शर्तें बोर्ड के साथ
> आएँगी — उससे पहले कोई वादा नहीं। धन्यवाद।

---

## Is video mein kabhi mat bolo

- Clone/download link, jab tak repo sach mein public na ho.
- Kisi feature ke pehle/akelā hone ka daava.
- Gati (speed) ka number — maap bheed wali saajha machine par
  hua hai, quotable nahi hai.
- "Internet par khol do, surakshit hai" — HTTPS proxy ki guide
  hai, par launch gate pass nahi hai.
- Dart/Go SDK ka daava, jab tak canonical tree mein merge aur
  compile-test na ho jaye.
