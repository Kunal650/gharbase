# 16 — Dashboard सुरक्षा पन्ना — content (Hindi-first)

यह file dashboard के "सुरक्षा" पन्ने का लिखा हुआ content है।
साथ वाली `suraksha-page.html` उसी content का तैयार HTML
हिस्सा (snippet) है, Task 18 dashboard की style में —
वही class नाम (`card`, `note`, `flash error`, `grid`,
`label.check`), कोई बाहरी file नहीं, कोई inline script नहीं।
Dashboard में जोड़ते समय नीचे दी i18n तालिका के शब्द
`app.js` में डालने होंगे। ईमानदार स्थिति: dashboard में **सुरक्षा (Account)** पन्ना है
(password, session, MFA के लिए), पर नीचे वाला चार-आदतों वाला
content अभी उसमें जुड़ा **नहीं** है — content और HTML हिस्सा यहाँ
तैयार रखे हैं, जोड़ना बाकी काम है। HTTP चेतावनी वाला box असली
server हालत से जोड़कर ही दिखाना है, अंदाज़े से नहीं।

पन्ने का मक़सद डराना नहीं है। मक़सद है: मालिक को साफ़
पता हो कि सुरक्षा उसके किन चार कामों पर टिकी है, और
GharBase खुद क्या करता है और क्या नहीं करता।

---

## पन्ने का शीर्षक

**सुरक्षा — तुम्हारा data, तुम्हारी ज़िम्मेदारी**

नीचे की पंक्ति: GharBase नया code है और इसका बाहरी सुरक्षा
audit अभी नहीं हुआ है। नीचे की चार आदतें ही असली सुरक्षा हैं।

## चेतावनी वाला खाना (सिर्फ़ तब दिखे जब हालत वैसी हो)

> **ध्यान दो:** यह server अभी plain HTTP पर चल रहा है।
> अपने computer के बाहर से login करोगे तो password रास्ते
> में पढ़ा जा सकता है। Internet पर खोलने से पहले HTTPS
> लगाओ — तरीका HTTPS guide में है।

(जोड़ने वाले के लिए: यह खाना तभी दिखाना है जब server
loopback से बाहर खुला हो और HTTPS न हो। हालत पता न चले
तो खाना छिपा रखना है, झूठी चेतावनी नहीं देनी।)

## जाँच-सूची — चार काम

हर काम के साथ एक checkbox है ताकि मालिक खुद निशान लगाकर
याद रख सके। यह निशान सिर्फ़ याददाश्त के लिए है — checkbox
पर निशान लगने से सुरक्षा अपने-आप नहीं बन जाती, और पन्ना
यह साफ़ कहता है।

### 1. मज़बूत password

- [ ] Admin password लंबा वाक्य है (20+ अक्षर), नाम/मोबाइल/
      जन्मतिथि नहीं है, और यही password कहीं और नहीं चलता।
- [ ] Password किसी को नहीं बताया — "support" के नाम पर
      माँगने वाले को भी नहीं। असली support कभी password
      या OTP नहीं माँगता।
- [ ] काम छोड़कर गए साथी/कर्मचारी को password पता था, तो
      बदल दिया है।

GharBase क्या करता है: password असली रूप में कहीं नहीं
लिखा जाता, उसका scrypt hash रखा जाता है। ग़लत password
बार-बार डालने पर login कुछ देर रुक जाता है। कोई तैयार
(default) password नहीं होता।

### 2. Backup सुरक्षित जगह पर

- [ ] ताज़ा backup बना है और एक बार restore करके देखा है।
- [ ] Backup की एक प्रति इस computer से बाहर, निजी जगह
      पर है (अपनी pen-drive / अपना निजी खाता)।
- [ ] Backup किसी को WhatsApp/समूह में नहीं भेजा।

सच यह है: **backup अभी encrypted नहीं है।** Backup file
जिसके पास गई, पूरा data उसके पास गया। उसे घर की चाबी
की तरह रखो।

### 3. Update समय पर

- [ ] GharBase का नया version आया हो तो लगाया है —
      ख़ासकर जब सुधार सुरक्षा से जुड़ा हो।
- [ ] Computer/laptop का अपना update भी चालू है, और
      computer पर login password व disk encryption चालू है।

सच यह है: update अपने-आप नहीं लगता। नया version दिखे तो
लगाना तुम्हारा काम है; लगाने से पहले backup ज़रूर लो।

### 4. किसको access दिया है

- [ ] हर table की अनुमति देखी है — "सब पढ़ सकते हैं"
      सिर्फ़ वहीं दिया है जहाँ data सच में सबके लिए है।
- [ ] Public signup route है ही नहीं — पहला admin setup token से, बाकी user admin बनाता है।
- [ ] जिन लोगों को अब ज़रूरत नहीं, उनका खाता/पहुँच बंद
      कर दी है। सबके लिए एक ही साझा admin login नहीं है।

GharBase क्या करता है: नई table शुरू में सिर्फ़ admin के
लिए खुली रहती है। अनुमति तुम देते हो, तभी खुलती है।

## अगर लगे कि कोई घुस गया है — पहले यह करो

1. Computer को network से काटो (Wi-Fi बंद / तार निकालो)।
2. किसी साफ़ दूसरे उपकरण से admin password बदलो।
3. सब devices से logout करो और दिए हुए access बंद करो।
4. Backup से वह हालत वापस लाओ जो गड़बड़ से पहले की थी।
5. Project को निजी तौर पर बताओ (repo की `SECURITY.md`) —
   खुलेआम लिखने से ठीक होने से पहले कोई फ़ायदा उठा सकता है।

## GharBase क्या नहीं करता — साफ़-साफ़

- यह तुम्हारे computer को virus से नहीं बचाता।
- यह कमज़ोर password को मज़बूत नहीं बना सकता।
- Backup encrypted नहीं है (ऊपर देखो)।
- इसका बाहरी सुरक्षा audit अभी नहीं हुआ है; नया code
  internet पर रखना जोखिम है, जानकर ही रखो।

---

## जोड़ने वाले के लिए — i18n शब्द

`suraksha-page.html` में `data-i18n` कुंजियाँ दी हैं।
Dashboard में जोड़ते समय `app.js` की तीनों भाषाओं में ये
शब्द डालने हैं। हिंदी मूल है; Hinglish और English नीचे
दिए हैं ताकि जोड़ने वाले को अनुवाद न गढ़ना पड़े।

| कुंजी | हिंदी (मूल) | Hinglish | English |
|---|---|---|---|
| nav_suraksha | सुरक्षा | Suraksha | Security |
| suraksha_title | सुरक्षा — तुम्हारा data, तुम्हारी ज़िम्मेदारी | Suraksha — tumhara data, tumhari zimmedari | Security — your data, your responsibility |
| suraksha_intro | GharBase नया code है और इसका बाहरी सुरक्षा audit अभी नहीं हुआ है। नीचे की चार आदतें ही असली सुरक्षा हैं। | GharBase naya code hai aur iska bahari security audit abhi nahi hua hai. Neeche ki chaar aadatein hi asli suraksha hain. | GharBase is new code and has not had an external security audit yet. The four habits below are the real protection. |
| suraksha_http_warn | ध्यान दो: यह server अभी plain HTTP पर चल रहा है। अपने computer के बाहर से login करोगे तो password रास्ते में पढ़ा जा सकता है। Internet पर खोलने से पहले HTTPS लगाओ। | Dhyan do: ye server abhi plain HTTP par chal raha hai. Apne computer ke bahar se login karoge to password raste me padha ja sakta hai. Internet par kholne se pehle HTTPS lagao. | Warning: this server is running on plain HTTP. Logging in from outside this computer can expose your password on the way. Set up HTTPS before opening it to the internet. |
| suraksha_checklist_note | निशान सिर्फ़ याददाश्त के लिए है — निशान लगाने से सुरक्षा अपने-आप नहीं बन जाती। | Nishan sirf yaaddasht ke liye hai — nishan lagane se suraksha apne-aap nahi ban jati. | Ticking a box is only a reminder — it does not create security by itself. |
| suraksha_pw_title | 1. मज़बूत password | 1. Majboot password | 1. Strong password |
| suraksha_backup_title | 2. Backup सुरक्षित जगह पर | 2. Backup surakshit jagah par | 2. Backup in a safe place |
| suraksha_update_title | 3. Update समय पर | 3. Update samay par | 3. Updates on time |
| suraksha_access_title | 4. किसको access दिया है | 4. Kisko access diya hai | 4. Who has access |
| suraksha_incident_title | अगर लगे कि कोई घुस गया है — पहले यह करो | Agar lage ki koi ghus gaya hai — pehle ye karo | If you think someone got in — do this first |
| suraksha_limits_title | GharBase क्या नहीं करता — साफ़-साफ़ | GharBase kya nahi karta — saaf-saaf | What GharBase does not do — plainly |

बाकी लंबी पंक्तियाँ (checkbox के शब्द, "GharBase क्या करता
है" वाली पंक्तियाँ) इस file के ऊपर वाले हिस्से में हिंदी
में दी हैं; उनका Hinglish/English अनुवाद dashboard जोड़ने
वाले काम में होगा, ताकि अनुवाद एक ही जगह जाँचा जाए।
तब तक हिंदी ही दिखेगी — यह कमी छिपाई नहीं गई है।
