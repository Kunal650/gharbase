# 21 — Hooks — row बदले तो आपका अपना function चले

Hook एक Python function है जो **server चलाने वाला (operator) खुद code
में register करता है**। जब कोई row बनती है (`row.created`), बदलती है
(`row.updated`) या मिटती है (`row.deleted`), तो चुने हुए hooks को उस
event की एक copy मिलती है।

## सबसे ज़रूरी सुरक्षा बात

- Hook सिर्फ़ code से register होता है। Dashboard, API, database या
  config से hook का code देने का **कोई रास्ता नहीं है**। कोई file
  upload करके, कोई text लिखकर या कोई नाम देकर code नहीं चलाया जा
  सकता।
- इसलिए hook वही लिखिए जो आपने खुद लिखा और पढ़ा है। Hook GharBase
  process की पूरी ताक़त से चलता है।
- Row का data member का दिया हुआ है, यानी भरोसे का नहीं है। Hook
  trusted है, पर row की value trusted नहीं है।

## Hook कब चलता है

- Row का बदलाव **पहले save (commit) होता है**, फिर hook चलता है।
- Hook बदलाव को रोक नहीं सकता, वापस नहीं ले सकता और row को बदल
  नहीं सकता। Hook की return value अनदेखी होती है।
- Hook fail हो जाए, देर करे या अटक जाए — row का बदलाव फिर भी रहता
  है और user की request fail नहीं होती। बाकी hooks भी चलते हैं।
- हर hook को event की अपनी अलग copy मिलती है। बहुत बड़ी row पर
  सिर्फ़ `{"id": ...}` वाली छोटी receipt मिलती है और
  `row_truncated` सच (true) होता है।
- Hook user की request के रास्ते में नहीं चलता: काम सीमित कतार
  (256) में जाता है और पीछे worker चलाते हैं, इसलिए धीमा hook
  request को अटका नहीं सकता। कतार भर जाए तो नया hook उस बार
  छोड़ दिया जाता है (`skipped_busy`, audit में दिखेगा)।
- Hook के अंदर से row बदलने पर hook दोबारा नहीं चलता
  (`skipped_recursion`)। Event में `depth` नाम का token आता है और
  वही token hook के thread में चलता है; hook खुद नया thread खोले तो
  token साथ ले जाना होगा (`contextvars.copy_context().run(...)` या
  दोबारा dispatch करते समय `depth=event["depth"] + 1`)। ईमानदार
  सीमा: बिना token के नया thread, दूसरा process, या HTTP/TableAPI
  से घूमकर आया बदलाव अपने-आप नहीं रुकता — operator का code भरोसे
  का है और row बदल ही सकता है। ऐसे रास्तों पर सीमा यह है कि एक
  समय पर सीमित dispatch ही चल सकते हैं (global in-flight budget);
  उससे ज़्यादा `skipped_busy` हो जाते हैं, कतार नहीं लगती।
- Event की row **लिखने वाले की नज़र** से आती है: member के बदलाव
  में छिपे column नहीं आते, पर **admin के बदलाव में छिपे column और
  `owner_id` भी हर subscribed hook को मिलते हैं**। Hook भरोसे का
  code है, फिर भी event की row को member/public जगह आगे मत
  भेजिए। Drop-box table (लिखना है, पढ़ना नहीं) पर सिर्फ़ छोटी
  receipt (`{id, owner_id}`) मिलती है — row का data नहीं।
- Event में `actor` भी आता है — बदलाव किसने किया, उसकी id (जहाँ
  बुलाने वाला code उसे देता है)।
- हर hook का नतीजा audit log में जाता है — नाम, event, table, row
  id, actor, स्थिति और समय। **Row की value audit में नहीं जाती।**

## Timeout की ईमानदार सीमा

हर hook की समय-सीमा होती है (default 5 second, ज़्यादा से ज़्यादा
30)। समय निकल जाए तो GharBase आगे बढ़ जाता है और hook `timeout`
दिखता है। पर Python का thread ज़बरदस्ती बंद नहीं किया जा सकता —
अटका hook पीछे चलता रह सकता है और उसका असर भी हो सकता है। ऐसे
thread गिनती में दिखते हैं (`zombie_threads`)। इसलिए hook का काम
छोटा रखिए और ऐसा रखिए कि दोबारा चलने से नुकसान न हो (idempotent)।

Hook एक सूचना है, वादा नहीं: process बंद हो जाए तो उस पल का hook
छूट सकता है। ज़रूरी काम के लिए jobs वाला रास्ता देखिए
([10-jobs.md](10-jobs.md))।

## Restart / restore पर hook नहीं बचता

Hook सिर्फ़ code में register होता है और याददाश्त (memory) में रहता
है — database या backup में hook की परिभाषा **नहीं** जाती। इसलिए
restore से कोई पुराना (या बिगड़ा हुआ) hook वापस नहीं आ सकता, यह
अच्छी बात है; पर इसका दूसरा पहलू यह है कि **restart या restore के
बाद hook चुपचाप गायब हो जाता है**, जब तक server चलाने वाला code
उसे दोबारा register न करे। Restart/restore के बाद admin health जवाब
में `hooks_registered` देखिए — 0 दिखे तो कोई hook नहीं चल रहा,
पहले चाहे जो चलता रहा हो।

## क्या बिल्कुल न करें

- Row की value को code, SQL, shell command, file का रास्ता या
  internet पता मानकर सीधे मत चलाइए। पहले जाँचिए, फिर इस्तेमाल
  कीजिए।
- Row में दिखा password, OTP, phone number या कोई गुप्त बात log,
  email या किसी public जगह पर मत भेजिए।
- छुपा हुआ column (hidden column) किसी ऐसी table में मत डालिए
  जिसे member पढ़ सकता है। इससे छुपी बात सबको दिख जाएगी।
- Hook में अनगिनत thread/process मत खोलिए और हमेशा के लिए मत
  अटकाइए।
- किसी और का दिया hook बिना पढ़े register मत कीजिए।
- Hook से data बदलना हो तो सामान्य TableAPI रास्ते से, अपने actor
  के साथ बदलिए — ताकि अनुमति और audit के नियम लागू रहें।

## Register करना (operator code)

```python
def dukaan_nayi_row(event):
    # event: {"event", "table", "row", "row_truncated", "actor",
    #         "depth", "ts"}
    print(event["table"], event["row"].get("id"))

app.hooks.register(
    "dukaan.nayi_row", dukaan_nayi_row,
    events=["row.created"], tables=["orders"], timeout=5)
```

`tables` न दें तो hook हर table पर चलेगा। `events` न दें तो तीनों
event पर चलेगा। एक ही नाम दोबारा register नहीं होगा।

Admin के लिए health जवाब में `hooks_registered` और hook की गिनती
दिखती है। Dashboard से hook बनाने का कोई पन्ना नहीं है — यह जानबूझकर
ऐसा है।
