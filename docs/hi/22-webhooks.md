# 22 — Webhook — data बदले तो बाहर सूचना

Webhook का मतलब है: आपकी table में row बने/बदले/मिटे, तो GharBase
आपके बताए हुए पते पर एक छोटा संदेश (JSON) भेज दे। यह GharBase की
वह एक जगह है जहाँ program जान-बूझकर internet से बात करता है, इसलिए
नियम कड़े हैं और हर नियम fail-closed है — शक हो तो संदेश नहीं जाएगा।

यह सुविधा dashboard के **Webhook** पन्ने से चलती है (सिर्फ़ admin
को दिखता है): वहाँ webhook बनाना, बदलना, बंद/चालू करना, test
भेजना, secret rotate करना, मिटाना और हाल की delivery देखना —
सब होता है। Signing secret बनते/rotate होते समय सिर्फ़ एक बार
दिखता है; सूची में पता का गुप्त हिस्सा (`?` के बाद वाला) छिपा
रहता है, और बदलते समय पता खाली छोड़ने से पुराना पता वैसा ही
रहता है। कोई webhook बनाया ही न हो, तो बाहर कोई call नहीं जाती।
पूरी तरह बंद करना हो तो server शुरू करते समय
`GHARBASE_WEBHOOKS_DISABLED=1` रखिए।

## कौन-सा पता चलेगा

- सिर्फ़ `https://` वाला पूरा public पता, port 443।
  उदाहरण: `https://hooks.example.com/gharbase`
- पता में username/password नहीं चलेगा, `#` वाला हिस्सा नहीं चलेगा।
- `localhost`, `192.168.…`, `10.…`, `169.254.169.254` जैसे
  private/local पते मना हैं — नाम से भी, नंबर से भी, घुमा-फिराकर
  लिखे नंबर (decimal/octal/hex) से भी।
- भेजते समय नाम फिर से जाँचा जाता है: DNS से मिले **सारे** पते
  public होने चाहिए, एक भी private मिला तो delivery रुक जाएगी।
  फिर connection उसी जाँचे हुए पते पर जाता है और certificate असली
  नाम से जाँचा जाता है — बीच में DNS बदलकर GharBase को घर के
  network की तरफ़ नहीं मोड़ा जा सकता।
- Receiver अगर redirect (3xx) दे, तो GharBase उसके पीछे नहीं
  जाएगा। वह delivery fail मानी जाएगी और दोबारा कोशिश होगी।

## क्या भेजा जाता है

सिर्फ़ वही खाने (fields) जो admin ने webhook बनाते समय चुने हों,
साथ में row की `id`। कोई field न चुना हो तो सिर्फ़ `id` जाएगी।
Hidden column चुना भी हो तो कभी नहीं जाएगा। `owner_id` तभी जाएगा
जब admin ने उसे साफ़ तौर पर चुना हो।

```json
{"id": "delivery-id", "event_id": "event-id",
 "event": "row.created", "table": "notes",
 "created_at": "2026-12-27T10:00:00Z",
 "data": {"id": 7, "title": "किताब"}}
```

## Signature जाँचना (receiver की तरफ़)

Webhook बनाते समय एक signing secret सिर्फ़ **एक बार** दिखता है।
उसे receiver की तरफ़ सुरक्षित रखिए; GharBase उसे दोबारा नहीं
दिखा सकता (वह database में रखा ही नहीं जाता)। हर delivery के साथ
header आता है:

```
X-GharBase-Signature: t=<unix-time>,v1=<hex>
X-GharBase-Event: row.created
X-GharBase-Delivery: <delivery-id>
X-GharBase-Attempt: 1
```

जाँच का तरीका: secret के `whsec_` के बाद वाले हिस्से को
base64url से खोलिए, फिर `"<t>.<पूरी raw body>"` पर HMAC-SHA256
लगाकर hex बनाइए और `v1` से बराबर समय (constant-time) में मिलाइए।
`t` पाँच मिनट से पुराना हो तो संदेश ठुकरा दीजिए — पकड़ा हुआ पुराना
संदेश दोबारा नहीं चलना चाहिए। Python में तैयार जाँच
`gharbase.webhooks.verify_signature` में है।

Secret बदलना हो तो rotate कीजिए — पुराना secret उसी पल बंद हो
जाता है, नया एक बार दिखता है।

## दोबारा कोशिश (retry)

Receiver बंद हो, 5xx दे, या समय पर जवाब न दे, तो delivery outbox
में रहती है और बढ़ते अंतराल से कुल 8 बार कोशिश होती है (30 सेकंड
से शुरू होकर घंटों तक)। हर कोशिश में delivery id वही रहती है —
receiver उसी id से दोहरा संदेश पहचानकर छोड़ सकता है। 8 कोशिशों के
बाद delivery dead दर्ज होती है; लगातार 20 dead deliveries पर
webhook अपने आप बंद हो जाता है और audit में दर्ज होता है।

हर कोशिश audit log में दर्ज होती है: सफल delivery `success`,
दोबारा कोशिश वाली `retry` (अगली कोशिश का समय साथ में), dead
`failure`, और बंद webhook पर रोकी गई कोशिश `denied`।

## सीमा और सावधानी

- Delivery कम-से-कम-एक-बार (at-least-once) है: receiver ने संदेश
  ले लिया पर जवाब रास्ते में खो गया, तो वही संदेश दोबारा आ सकता
  है। Delivery id से दोहराव रोकना receiver की ज़िम्मेदारी है।
- `webhooks.db` backup में **नहीं** जाता। Restore के बाद webhook
  दोबारा बनाने होंगे और receiver को नया secret देना होगा — पुराना
  backup कल के पतों पर चुपके से संदेश नहीं भेजेगा।
- चुने हुए fields में निजी जानकारी (phone, पता) डालने से पहले
  सोचिए: वह जानकारी उस बाहरी पते तक जाएगी। Audit log में सिर्फ़
  host, event, table और status दर्ज होता है — row की जानकारी या
  secret कभी नहीं।
- एक साथ ज़्यादा से ज़्यादा 20 webhook बन सकते हैं, और एक webhook
  की 1000 से ज़्यादा delivery pending नहीं रह सकतीं — उससे आगे की
  सूचना दर्ज करके छोड़ी जाती है, चुपके से नहीं।

- हर कोशिश की कुल समय-सीमा 15 सेकंड है (DNS, connection और
  धीरे-धीरे आने वाला जवाब — सब मिलाकर)। एक बार की delivery
  दौड़ भी समय-बजट में रहती है, ताकि धीमा receiver बाकी काम
  (backup, report) न रोके।
- Outbox की कुल आकार-सीमा 32 MB है। पुरानी delivered/dead
  history पहले हटती है; फिर भी जगह न हो तो नई सूचना audit में
  दर्ज करके छोड़ी जाती है।
- Fields/tables/events घटाने या URL बदलने पर उस webhook की
  pending deliveries हटा दी जाती हैं — पुरानी जानकारी नए पते
  पर नहीं जाएगी। जवाब में `pending_dropped` गिनती दिखती है।
  भेजते समय भी payload मौजूदा fields और छिपे columns के हिसाब
  से फिर छाँटा जाता है। जो कोशिश उस क्षण रास्ते में हो, वह
  वापस नहीं ली जा सकती।
- एक parent row मिटाने से जुड़ी हज़ारों child rows बदलें, तो
  सूचना सीमित संख्या में जाती है (कुछ नमूने + एक सारांश),
  लेकिन गिनती हमेशा सही दर्ज होती है।
