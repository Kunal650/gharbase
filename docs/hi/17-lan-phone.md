# 17 — Phone se GharBase: ghar/dukaan ke Wi-Fi (LAN) par

> पहले ईमानदार बात: यह तरीका सिर्फ़ **अपने घर या दुकान के अपने
> Wi-Fi** के लिए है। LAN का मतलब internet नहीं है — phone और
> laptop एक ही Wi-Fi पर हों, तभी यह चलेगा। Plain HTTP पर
> password उसी Wi-Fi पर मौजूद किसी और के लिए पढ़ा जा सकता है;
> जोखिम कम है, शून्य नहीं। काम सिर्फ़ laptop पर चल सकता है तो
> वहीं रखिए (`127.0.0.1`), वही सबसे कम जोखिम है।

## पहले ये तीन नियम

1. **Port-forwarding बिल्कुल नहीं।** Router में port 8765 internet
   की ओर कभी मत खोलिए। Plain HTTP internet पर खोलना मतलब
   password और session रास्ते में साफ़ पढ़े जा सकें। Internet से
   पहुँच चाहिए तो HTTPS वाला रास्ता अपनाइए
   ([07-https-suraksha.md](07-https-suraksha.md))।
2. **साझा या सार्वजनिक Wi-Fi पर नहीं।** Cafe, hotel, पड़ोसी या
   ग्राहकों वाले Wi-Fi पर LAN bind मत कीजिए। सिर्फ़ वह Wi-Fi
   जिसका password सिर्फ़ आपके अपने लोगों के पास है।
3. **Setup token और admin password किसी को मत दीजिए** — QR code
   में भी नहीं। QR सिर्फ़ पते (URL) का बनता है, login का नहीं।

## कदम 1 — पहले laptop पर ही admin बनाइए

LAN bind तब तक मना होता है जब तक मज़बूत password वाला पहला
admin न बन जाए। यह जान-बूझकर है: खुला server बिना मालिक के
नहीं चलता। पहले laptop पर ही चलाइए:

```bash
python3 -m gharbase serve --data ./data
```

Browser में `http://127.0.0.1:8765/` खोलकर setup token से पहला
admin बनाइए ([01-shuruaat.md](01-shuruaat.md))। Password लंबा
रखिए; `password`/`admin` जैसे शब्द password में होंगे तो server
मना कर देगा। फिर `Ctrl+C` से बंद कीजिए।

## कदम 2 — laptop का LAN पता (IP) जानिए

Phone को laptop का Wi-Fi वाला पता चाहिए, `127.0.0.1` नहीं —
वह हर machine का अपना पता होता है।

- **Windows:** Command Prompt में `ipconfig` — Wi-Fi adapter के
  नीचे `IPv4 Address`, जैसे `192.168.1.10`।
- **Mac:** System Settings → Wi-Fi → अपने network के Details में
  IP address।
- **Linux:** terminal में `hostname -I` या `ip addr` — आमतौर पर
  `192.168.x.x` या `10.x.x.x` वाला पता।

यह पता router देता है और बदल सकता है (कदम 6 देखिए)।

## कदम 3 — सही bind चुनकर चलाइए

| Bind | मतलब | कब |
|---|---|---|
| `127.0.0.1` (default) | सिर्फ़ यही laptop | सबसे कम जोखिम; phone नहीं जुड़ेगा |
| अपना LAN IP, जैसे `192.168.1.10` | सिर्फ़ उसी Wi-Fi पते पर | **सुझाया हुआ** — server सिर्फ़ उसी पते वाले नाम (Host) की बात मानता है |
| `0.0.0.0` | सभी network पतों पर | सिर्फ़ मजबूरी में — कोई भी Host नाम चल जाता है, और laptop किसी दूसरे network से जुड़ा हो तो वहाँ भी खुल जाता है |

सुझाया हुआ तरीका (अपना असली LAN IP लिखिए):

```bash
python3 -m gharbase serve --data ./data --host 192.168.1.10
```

चलने पर चेतावनी छपेगी कि यह bind loopback नहीं है — वह
चेतावनी सही है, उसे पढ़कर ही आगे बढ़िए। मज़बूत admin न हो तो
server शुरू होने से मना कर देगा और Hindi में वजह बताएगा।

## कदम 4 — phone से खोलिए

1. Phone को **उसी Wi-Fi** से जोड़िए जिस पर laptop है। Mobile
   data पर यह पता नहीं खुलेगा।
2. Phone browser में खोलिए: `http://192.168.1.10:8765/`
   (अपना IP और port लिखिए; default port 8765 है)।
3. Login कीजिए। Login cookie `HttpOnly` और `SameSite=Lax` होती
   है, पर plain HTTP पर `Secure` नहीं लग सकती — इसीलिए नियम 2
   ज़रूरी है।

**QR code:** घर के अंदर बार-बार पता लिखने से बचने के लिए URL
(`http://192.168.1.10:8765/`) का QR laptop/phone के किसी QR
बनाने वाले साधन से बनाकर दुकान के counter के **अंदर** रख सकते
हैं। QR में सिर्फ़ पता होता है, password नहीं — फिर भी उसे
बाहर/ग्राहकों की ओर मत लगाइए, क्योंकि पता जानने वाला login
पेज तक पहुँच सकता है।

## कदम 5 — Firewall

पहली बार LAN bind पर laptop का firewall पूछ सकता है:

- **Windows:** "Private network" के लिए Allow कीजिए, "Public"
  के लिए नहीं।
- **Mac:** System Settings → Network → Firewall में Python को
  incoming connections की अनुमति दीजिए।
- **Linux:** `ufw` हो तो सिर्फ़ अपने Wi-Fi range से port खोलिए,
  जैसे `sudo ufw allow from 192.168.1.0/24 to any port 8765` —
  पूरी दुनिया के लिए नहीं।

Firewall में छूट देते समय भी नियम 1 याद रखिए: यह छूट घर के
network के लिए है, router से internet की ओर port खोलना अलग
और मना है।

## कदम 6 — पता बदल जाए तो

Router कभी-कभी laptop को नया IP दे देता है; तब पुराना पता/QR
काम नहीं करेगा। `ipconfig`/`hostname -I` से नया पता देखकर
उसी से चलाइए और खोलिए। पता स्थिर रखना हो तो router की
settings में laptop के लिए DHCP reservation (हमेशा वही IP)
कर सकते हैं — यह router की सुविधा है, GharBase की नहीं, और
हर router में तरीका अलग होता है।

## गड़बड़ हो तो

| लक्षण | संभावित वजह और उपाय |
|---|---|
| Phone पर page ही नहीं खुलता (timeout) | Phone दूसरे Wi-Fi/mobile data पर है; laptop सो गया है; firewall रोक रहा है; या router में AP/client isolation चालू है (guest Wi-Fi पर आम है) — मुख्य Wi-Fi इस्तेमाल कीजिए |
| `403 host_not_allowed` / "ये पता इस server के लिए allowed नहीं है" | Server `127.0.0.1` पर चल रहा है और आप LAN पते से आ रहे हैं — कदम 3 से LAN IP bind करके फिर चलाइए। या bind किए IP से अलग IP/नाम से खोल रहे हैं |
| Server शुरू ही नहीं होता, Hindi refusal | पहला admin नहीं बना या password कमज़ोर है — कदम 1 पहले पूरा कीजिए |
| Login बार-बार मना / कुछ देर रुकने को कहता है | गलत password की कोशिशों पर rate limit लगा है। एक ही Wi-Fi के पीछे सबका बाहरी पता एक जैसा दिख सकता है, इसलिए एक की गलती दूसरों को भी कुछ देर रोक सकती है — सही password से थोड़ी देर बाद कोशिश कीजिए |
| कल चलता था, आज नहीं | Laptop का IP बदल गया (कदम 6), या laptop दूसरे Wi-Fi से जुड़ गया |
| Phone पर खुलता है, laptop पर `127.0.0.1` नहीं | LAN IP bind पर laptop से भी वही LAN पता खोलिए, या bind `0.0.0.0` कीजिए (ऊपर की चेतावनी के साथ) |

## काम हो जाए तो बंद कीजिए

Phone का काम खत्म हो तो server `Ctrl+C` से बंद कर दीजिए, या
वापस सिर्फ़ laptop वाले तरीके (`127.0.0.1`) पर चलाइए। LAN पर
खुला server बिना ज़रूरत चलता छोड़ना जोखिम बढ़ाता है, खासकर
जब laptop किसी और network से जुड़े।

## ईमानदार सीमाएँ

- यह guide उसी Wi-Fi के अंदर की पहुँच के लिए है; बाहर से
  (internet) पहुँच का रास्ता यह नहीं है और बनाना भी नहीं है।
- Plain HTTP पर बातचीत encrypted नहीं होती। उसी Wi-Fi पर कोई
  और हो तो password/session पढ़ा जा सकता है। HTTPS चाहिए तो
  [07-https-suraksha.md](07-https-suraksha.md) देखिए।
- GharBase नया code है, बाहरी सुरक्षा audit नहीं हुआ है, तैयार
  release नहीं है। संवेदनशील असली data (आधार, PAN, bank, OTP)
  शुरुआती build में डालने से बचिए।
- असली phone + असली router पर यह तरीका अभी boss की ओर से
  परखा जाना बाकी है; यहाँ के कदम local simulation और code के
  bind/Host नियमों पर आधारित हैं।
