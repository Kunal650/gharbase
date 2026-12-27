# 20 — CSV से import (Excel/Sheets का data table में)

पुराना register Excel या Google Sheets में है? उसे CSV बनाकर
GharBase की table में ला सकते हैं। तरीका जानबूझकर दो कदम का है:
पहले **जाँच (dry-run)** — कुछ लिखा नहीं जाता; फिर आपकी पुष्टि पर
**import**।

## कदम

1. Excel/Sheets में **CSV UTF-8** चुनकर save कीजिए। सिर्फ़ "CSV"
   चुनने से हिंदी नाम बिगड़ सकते हैं — GharBase ऐसी file को साफ़
   मना करेगा और बताएगा कि UTF-8 चुनिए।
2. Dashboard में table खोलिए, नीचे **"CSV से import करो"** में file
   चुनकर **"पहले जाँच करो (dry-run)"** दबाइए। File पहले सामान्य
   upload जाँच से गुज़रती है (नीचे formula वाली बात देखें)।
3. हर header के सामने चुनिए कि वह किस column में जाए, या
   **Ignore**। नाम मिलता-जुलता हो तो GharBase खुद सुझाव देता है,
   पर अंतिम चुनाव आपका है। Mapping बदलकर फिर जाँच सकते हैं।
4. जाँच का परिणाम देखिए: कितनी rows सही, कितनी गलत — हर गलत row
   का नंबर (spreadsheet वाली असली line संख्या — खाली lines और
   कई lines में फैली quoted cell भी गिनी जाती हैं), column और
   हिंदी में कारण। पहली सही rows की झलक भी दिखती है।
5. चुनिए: **सब या कुछ नहीं** (एक भी गलती हो तो कुछ import न हो —
   यही सुरक्षित default है) या **गलत rows छोड़कर बाकी import
   करो**। फिर **Import करो** दबाइए।

Import हुई rows आपकी ही होंगी (`owner_id` आपका) — CSV में
`id`, `owner_id`, `created_at`, `updated_at` header हों तो वे
ignore होते हैं, चेतावनी के साथ। छिपे (hidden) या server-managed
column में import नहीं हो सकता। Table की अनुमति (permissions)
वैसी ही लागू होती है जैसी सामान्य row जोड़ने पर: जिसे table में
लिखने की इजाज़त नहीं, वह import भी नहीं कर सकता; सिर्फ़ लिखने
वाला (drop-box) user import नहीं कर सकता क्योंकि उसे column
दिखते ही नहीं।

## सीमाएँ (साफ़-साफ़)

- File ज़्यादा से ज़्यादा **5 MiB**, एक import में ज़्यादा से
  ज़्यादा **10,000 rows**, ज़्यादा से ज़्यादा **64 headers**, हर
  header ज़्यादा से ज़्यादा **200 अक्षर** और हर ख़ाना (cell)
  ज़्यादा से ज़्यादा **10,000 अक्षर** — ignore किए column के
  ख़ाने पर भी यही सीमा है। बड़ी file बाँटकर import कीजिए।
- गलतियों की सूची में पहली 100 गलतियाँ दिखती हैं, पर कुल संख्या
  हमेशा सही गिनी जाती है।
- Unique column की टक्कर (वही SKU/नंबर पहले से है) जाँच में नहीं,
  import के समय पकड़ी जाती है। "सब या कुछ नहीं" में टक्कर पर
  पूरा batch वापस लिया जाता है — आधी rows कभी नहीं पड़तीं।
- Import की जाँच+import मिलाकर एक घंटे में 30 बार की सीमा है।

## हर column में क्या चलेगा

| Type | CSV में उदाहरण | नियम |
|---|---|---|
| `text` | `मोहल्ला चाय`, `09876543210` | जैसा है वैसा; खाली ख़ाना = खाली (या default) |
| `int` | `500`, `-50`, `१००`, `1,00,000`, `100,000` | पूरा नंबर; देवनागरी अंक और सही भारतीय/पश्चिमी comma या space-समूह चलते हैं |
| `real` | `12.5`, `१२.५`, `1,000.50`, `1,00,000.50` | दशमलव नंबर; समूह का नियम `int` जैसा ही |
| `bool` | `हाँ`, `नहीं`, `haan`, `nahi`, `yes`, `no`, `true`, `false`, `1`, `0` | इनमें से कोई एक |
| `datetime` | `2026-12-27`, `27/12/2026`, `2026-12-27 10:30`, `2026-12-27T10:30:00` | `DD/MM/YYYY` दिन-पहले पढ़ा जाता है |
| `json` | `{"rang":"laal"}` | सही JSON |

खाली ख़ाना: ज़रूरी (required) column में गलती; बाकी में खाली
रहता है, और column का default हो तो वही पड़ता है। जो value समझ
न आए, वह row गलती में जाती है — GharBase अंदाज़ा लगाकर data
नहीं बदलता। जैसे `1,00` (100 है या 1.00?), `1 0`, `+ 5` और
`2026-W01-1` जैसी week-date जानबूझकर गलती मानी जाती हैं;
सही समूह (`1,00,000`, `100,000`, `1 00 000`) ही चलते हैं।
बहुत लंबा नंबर भी row गलती ही होगा, server की ग़लती नहीं।

Delimiter अपने-आप पहचाना जाता है: comma, semicolon (`;` — कई
भारतीय Excel में यही होता है), tab या `|`।

## Formula वाली चेतावनी (सुरक्षा)

जिस ख़ाने की शुरुआत `=` या `@` से हो, या गैर-नंबर `+`/`-` से हो
(जैसे `=SUM(...)`), वह spreadsheet में formula बनकर चल सकता है।
ऐसी CSV upload पर ही रोक दी जाती है — import तक पहुँचती ही नहीं।
साधारण ऋणात्मक नंबर (`-50`) ठीक है। अगर आपके असली text की
शुरुआत `=` से होती है, तो उसे बदलकर लिखिए (जैसे `= ` की जगह
शब्दों में)।

उल्टी दिशा में भी यही नियम है: CSV download (नीचे देखें) में
formula जैसा text ख़ाना `'` लगाकर साधारण text बनाया जाता है,
ताकि Excel उसे चलाए नहीं — `=`, `@`, `|` या बिना-अंक `+`/`-`
से शुरू ख़ाना, आगे space, tab, form-feed या NBSP जैसा छिपा
अक्षर हो तब भी। Table का JSON export भी है
(`GET /api/v1/tables/<naam>/export`, अधिकतम 10,000 rows)।

## API से

पहले file upload कीजिए (`POST /api/v1/files?filename=data.csv`),
फिर:

- जाँच: `POST /api/v1/tables/<naam>/import/preview`
  body: `{"file_id": "...", "mapping": {"Naam": "naam"}}`
  (`mapping` न दें तो सुझाव वाला mapping लगेगा)
- Import: `POST /api/v1/tables/<naam>/import`
  body: `{"file_id": "...", "mapping": {...},
  "mode": "all_or_nothing"}` या `"skip_errors"`

जवाब में `total_rows`, `valid_count`, `error_count`, `errors`
(row नंबर + हिंदी कारण), `warnings`, `sample` और import पर
`imported` + `imported_ids` मिलते हैं। हर import audit log में
लिखा जाता है। API key से भी import हो सकता है, अगर key को उस
table पर write इजाज़त हो और file key के मालिक की ही upload हो।

## क्या बिल्कुल न डालें

Import से भी वही नियम है जो बाकी GharBase पर है: Aadhaar, PAN,
bank/UPI PIN, OTP, password जैसी संवेदनशील जानकारी अभी इस
early build में न डालिए। पहले नकली data से आज़माइए, backup बनाकर
restore जाँचिए, फिर असली data सोचिए।

## CSV download (export)

Table की rows Excel/Sheets के लिए वापस भी ले जा सकते हैं:
Dashboard में table खोलकर **"CSV download करो"** दबाइए, या API से
`GET /api/v1/tables/<naam>/export.csv` लीजिए।

- सिर्फ़ वही rows और column मिलेंगे जो आप dashboard में देख सकते
  हैं — छिपा (hidden) column member को नहीं मिलेगा, दूसरे की row
  owner-only table से नहीं आएगी, और जिसे table पढ़ने की इजाज़त
  नहीं है वह export भी नहीं कर सकता।
- Formula वाला ख़ाना (`=`, `@`, `|` या बिना-अंक `+`/`-` से
  शुरू text — आगे space, tab, form-feed, NBSP जैसा छिपा अक्षर
  हो तब भी) आगे `'` लगाकर **text** बनकर जाता है, ताकि
  Excel/Sheets उसे formula समझकर चलाए नहीं। असली अंक (जैसे
  `-50`) अंक ही रहते हैं। ध्यान दें: ऐसी cell को वापस import
  करेंगे तो `'` साथ आएगा — यह सुरक्षा की कीमत है, छिपाई नहीं
  गई है।
- सीमा 10,000 rows की है। Table में ज़्यादा rows हों तो file
  अधूरी होगी — dashboard नीचे साफ़ बताएगा कि कितनी rows आईं और
  कुल कितनी हैं, और API जवाब के header
  (`X-GharBase-Exported-Rows`, `X-GharBase-Total-Rows`,
  `X-GharBase-Truncated`) में भी यही सच होगा। हर export audit log
  में लिखा जाता है।
- File UTF-8 है, शुरुआत में BOM के साथ, ताकि Windows Excel में
  हिंदी नाम बिना wizard के सही खुलें।
