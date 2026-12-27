# 11 — पुराना laptop: रोज़ की देखभाल (ops)

GharBase पुराने laptop के लिए ही बना है: सिर्फ़ Python चाहिए, चालू
होने में हल्का है, और internet के बिना एक machine पर चलता है। फिर भी
हर पुरानी machine पर जाँच नहीं हुई है — अपने laptop पर चलाकर देखना
ही असली जाँच है।

## रोज़ का नियम

- Server चालू रखना है तो laptop को नींद (sleep) में जाने से रोकिए,
  वरना दुकान के समय वह सो जाएगा। बिजली का adapter लगाकर रखिए।
- बंद करना हो तो `Ctrl + C` से साफ़ बंद कीजिए। अचानक बिजली जाने पर
  भी लिखा हुआ data database की सुरक्षा (WAL) से बचा रहता है, पर
  साफ़ बंद करना हमेशा बेहतर है।
- हफ़्ते में एक backup, एक copy laptop से अलग
  ([06-backup-restore.md](06-backup-restore.md))।

## Disk भर जाए तो क्या होगा

Disk पूरी भर जाने पर server झूठा दिलासा नहीं देता — साफ़ हिंदी error
आता है कि disk भर गई है और data ख़राब नहीं हुआ। तब:

1. Server बंद कीजिए (`Ctrl + C`)।
2. जगह खाली कीजिए — पुराने backup (पहले दूसरी जगह copy करके),
   बेकार files।
3. Server फिर चलाइए और login करके data आँख से देखिए।

ध्यान दें: disk बिल्कुल भरी हो तो login/पढ़ना भी रुक सकता है —
यह जान-बूझकर "बंद की ओर झुका" (fail-closed) व्यवहार है, ताकि
आधा-अधूरा data न लिखा जाए। इसलिए disk पूरी भरने से पहले ही जगह
रखिए; `python3 pilot/doctor.py` machine की हालत बता देता है।

## Data folder की देखभाल

- `--data` वाला folder ही सब कुछ है: database, files, backup।
  उसे हिलाना/नाम बदलना हो तो server बंद करके कीजिए, फिर नए रास्ते
  से चलाइए।
- Data folder किसी साझा (shared) जगह पर न रखिए — laptop तक पहुँच
  वाला व्यक्ति data पढ़ सकता है। Laptop का अपना password और disk
  encryption चालू रखिए।
- घड़ी (system time) बहुत ग़लत हो तो session/job के समय बिगड़ सकते
  हैं — laptop की तारीख़-समय सही रखिए।

## Update करना हो तो

पहले backup, फिर नया code, फिर जाँच — और गड़बड़ हो तो पुराने code +
backup से rollback। विस्तार upgrade guide में है (repo के docs में)।

## सीमा, साफ़-साफ़

एक process, एक SQLite database: छोटी दुकान/स्कूल/NGO की छोटी टीम
के लिए ठीक है। सैकड़ों एक-साथ users, बड़ी files (10 MB से ऊपर) या
internet पर भारी traffic — इसके लिए यह नहीं बना है, और ऐसा दावा
हम नहीं करते।
