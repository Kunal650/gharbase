# 14 — GharBase upgrade guide — backup pehle, phir update

> नियम एक ही है, हर बार: **पहले backup, फिर update, फिर जाँच।**
> Backup के बिना upgrade मत कीजिए — चाहे update कितना ही छोटा
> क्यों न लगे। यह guide हर नए version के लिए है।

पहले सच: GharBase अभी शुरुआती निर्माण में है (pre-1.0)। नए
minor version में चीज़ें बदल सकती हैं — कभी-कभी ऐसा बदलाव भी आ
सकता है जिससे पुराना तरीक़ा काम न करे। हर release के साथ
`CHANGELOG.md` में "Breaking" वाला हिस्सा ज़रूर पढ़िए: वहाँ लिखा
होता है कि क्या बदला और आपको क्या करना है। अगर वहाँ कुछ समझ न
आए, तो upgrade रोककर पहले पूछिए/पढ़िए — जल्दबाज़ी में data
ख़तरे में डालने से अच्छा है एक दिन रुकना।

## कदम 0 — अपना मौजूदा version नोट कीजिए

Terminal में, GharBase वाले folder से:

```bash
python3 -m gharbase version
python3 -m gharbase doctor
```

`version` आपका मौजूदा version दिखाता है, `doctor` Python/SQLite
की बुनियादी जाँच करता है। Version काग़ज़ पर या phone में नोट कर
लीजिए — rollback (वापस पुराने version पर जाना) के समय यही काम
आएगा।

## कदम 1 — Backup बनाइए (सबसे ज़रूरी कदम)

1. Dashboard में admin से login कीजिए और backup वाले पन्ने से
   नया backup बनाकर download कीजिए।
2. File का नाम तारीख़ के साथ रखिए, जैसे
   `gharbase-backup-2026-12-27.zip` — बाद में पहचानना आसान रहेगा।
3. **चेतावनी, साफ़ शब्दों में: यह backup file encrypted नहीं
   है।** इसमें कोई password या ताला नहीं है। यह file जिसके पास
   गई, उसके पास पूरा data गया — ग्राहकों के नाम, नंबर, हिसाब,
   सब कुछ। इसलिए:
   - इसे chat app पर मत भेजिए;
   - किसी अनजान जगह upload मत कीजिए;
   - साझा computer पर मत छोड़िए;
   - इसे ऐसे संभालिए जैसे दुकान के पूरे register वाली
     pen-drive संभालते हैं।
4. Backup को **दूसरी जगह** भी रखिए — pen-drive या दूसरे
   computer पर एक और copy। सिर्फ़ उसी laptop पर रखा backup,
   laptop ख़राब होने पर काम नहीं आएगा।
5. हो सके तो backup की जाँच भी कर लीजिए: restore की प्रक्रिया
   पहले हर file का hash (fingerprint) मिलाती है और कुछ बिगड़ा
   हो तो आगे नहीं बढ़ती — पर असली परीक्षा upgrade से पहले एक
   खाली folder में restore करके देखना है (कदम 4 का तरीक़ा)।
   समय हो तो यह परीक्षा पहले ही कर लीजिए।

एक बात और समझिए: backup में आपकी गुप्त config file और चल रहे
login session नहीं जाते — यह जान-बूझकर है, ताकि backup file
कहीं पहुँच भी जाए तो उससे कोई आपके server में login न कर सके।
Restore के बाद सबको **दोबारा login** करना होगा, यह सामान्य है।

## कदम 2 — Server बंद कीजिए

जिस terminal में server चल रहा है, वहाँ `Ctrl + C` दबाइए।
Upgrade चलते हुए server पर मत कीजिए। आपका data `--data` वाले
folder में रहता है (आम तौर पर `./data`) — उस folder को मत
मिटाइए, मत हटाइए। Upgrade में सिर्फ़ program का code बदलता है,
data folder वही रहता है, जब तक changelog में साफ़ तौर पर कोई
migration (data बदलने का कदम) न लिखा हो।

## कदम 3 — नया version लाइए

- पुराने version का code वाला folder **मिटाइए मत**। उसे ऐसे ही
  रहने दीजिए या उसका नाम बदलकर रख लीजिए, जैसे
  `gharbase-purana/`। Rollback के समय यही काम आएगा।
- नया version अलग folder में रखिए।
- नए folder से जाँच कीजिए:

```bash
python3 -m gharbase version
python3 -m gharbase doctor
```

Version नया दिखना चाहिए और doctor की जाँच पास होनी चाहिए।
कुछ गड़बड़ दिखे तो यहीं रुकिए — पुराना version अभी भी आपके
पास है, data भी सुरक्षित है।

## कदम 4 — नए version से चलाकर जाँचिए

अपने उसी data folder की ओर इशारा करके नया server चलाइए:

```bash
python3 -m gharbase serve --data ./data
```

फिर browser में `http://127.0.0.1:8765/` खोलकर आँख से जाँचिए:

- [ ] Login हो रहा है (restore के बाद दोबारा login सामान्य है);
- [ ] आपकी tables और rows दिख रहे हैं, गिनती पहले जैसी लगती है;
- [ ] Files खुल/ download हो रही हैं;
- [ ] एक छोटी-सी नई row डालकर देखिए, फिर चाहें तो मिटा दीजिए;
- [ ] Dashboard की भाषा (हिंदी/Hinglish/English) ठीक काम कर
      रही है।

सब ठीक लगे तो upgrade पूरा। पुराना code folder और कदम 1 वाला
backup कुछ दिन और संभालकर रखिए — तुरंत मत मिटाइए।

## अगर कुछ गड़बड़ हो — Rollback (वापस पुराने version पर)

घबराइए मत, और जल्दबाज़ी में data folder पर कुछ मत लिखिए।
Rollback का मतलब है: पुराना code + कदम 1 वाला backup, एक नए
खाली folder में।

1. नया server बंद कीजिए (`Ctrl + C`)।
2. पुराने version वाले folder में जाइए (कदम 3 में संभालकर रखा
   था — इसीलिए रखा था)।
3. Backup को **नए खाली folder** में restore कीजिए। Restore
   पुराने data के ऊपर नहीं लिखता; folder खाली न हो तो program
   मना कर देता है — यह आपकी सुरक्षा के लिए है:

```bash
python3 -m gharbase restore --backup gharbase-backup-2026-12-27.zip --data ./data-rollback
```

4. Restore पहले backup की पूरी जाँच करता है (हर file का hash,
   database की सेहत)। कुछ बिगड़ा होगा तो वह रुक जाएगा और कुछ
   नहीं लिखेगा — तब दूसरी copy वाला backup इस्तेमाल कीजिए।
5. पुराने version से उसी rollback folder पर server चलाइए:

```bash
python3 -m gharbase serve --data ./data-rollback
```

6. Login करके data आँख से जाँचिए। सबको दोबारा login करना
   होगा — restore के बाद पुराने session रद्द हो जाते हैं और
   नया server secret अपने-आप बनता है। यह सामान्य है, गड़बड़
   नहीं।
7. जब पक्का हो जाए कि rollback वाला data सही है, तभी उसे अपना
   मुख्य data मानिए। गड़बड़ वाले folder को तब तक मत मिटाइए जब
   तक वजह समझ न आ जाए — वह जाँच के काम आएगा।

ध्यान दीजिए: rollback में आप कदम 1 के backup के समय पर वापस
जाते हैं। Backup के बाद डाला गया data rollback में नहीं होगा —
इसीलिए backup upgrade से ठीक पहले बनाना है, हफ़्ते भर पहले का
backup इस काम के लिए नहीं है।

## ख़ास स्थितियाँ

- **Changelog में "Breaking" या migration लिखा हो:** वह कदम
  ठीक उसी क्रम में कीजिए जैसा वहाँ लिखा है, और backup कदम 1
  वाला ही रहेगा। Migration बीच में रुके तो rollback का रास्ता
  ऊपर दिया है।
- **Version छोड़कर upgrade (जैसे 0.3 से सीधे 0.5):** pre-1.0
  में यह हमेशा सुरक्षित नहीं है। बीच वाले हर minor version का
  "Breaking" हिस्सा पढ़िए; शक हो तो एक-एक version करके आगे
  बढ़िए, हर बार backup के साथ।
- **सिर्फ़ patch update (जैसे 0.3.0 से 0.3.1):** नियम के अनुसार
  patch में सिर्फ़ bug/security fix होते हैं, data का format
  नहीं बदलता। फिर भी कदम 1 वाला backup बनाइए — आदत ही सुरक्षा
  है।
- **Backup बन ही नहीं रहा:** upgrade मत कीजिए। पहले backup की
  समस्या हल कीजिए; बिना backup के आगे बढ़ना इस guide के नियम
  के ख़िलाफ़ है।
- **Server internet पर खुला है (public bind / reverse proxy):**
  upgrade के समय उसे कुछ देर बंद रखना ही ठीक है। नया version
  चलाने के बाद HTTPS और admin login फिर से जाँचिए, और Hindi
  suraksha guide एक बार फिर देख लीजिए।

## छोटी checklist (दीवार पर चिपकाने लायक)

1. Version नोट किया ✔
2. Backup बनाया, दूसरी जगह copy रखी ✔
3. Server बंद किया ✔
4. पुराना code संभालकर रखा, नया अलग folder में ✔
5. `version` + `doctor` जाँच पास ✔
6. नए version से चलाया, login/data/files आँख से जाँचे ✔
7. गड़बड़ हो तो: पुराना code + backup → नए खाली folder में
   restore → दोबारा login ✔
