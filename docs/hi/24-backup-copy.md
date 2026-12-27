# 24 — Backup की दूसरी copy: USB / दूसरी disk

एक ही laptop पर रखा backup, laptop ख़राब/चोरी होने पर साथ ही जाता
है। इसलिए backup की **दूसरी copy अलग जगह** रखिए — USB pen-drive,
दूसरी disk, या घर के दूसरे computer का folder।

## कैसे करें

पहले backup बनाइए ([06-backup-restore.md](06-backup-restore.md)),
फिर copy कीजिए:

```bash
python3 -m gharbase backup-copy \
  --backup ./data/backups/gharbase-backup-20261227T100000Z.zip \
  --to /media/usb/gharbase-backup \
  --keep 7
```

- `--to` वाला folder आप खुद चुनते हैं; न हो तो बन जाएगा।
- Copy के बाद **hash (SHA-256) मिलाकर जाँच** होती है। Hash न मिले तो
  बिगड़ी copy हट जाती है और Hindi में साफ़ failure दिखता है।
- `--keep 7` मतलब दूसरे folder में सबसे नई 7 copies रहेंगी, उससे
  पुरानी `gharbase-backup-*.zip/.gbenc` copies हट जाएँगी। आपकी बाकी
  files को हाथ नहीं लगता।
- **असली backup कभी नहीं मिटता** — tool उसे सिर्फ़ पढ़ता है।

## सुरक्षा नियम (tool खुद लागू करता है)

- दूसरी जगह उसी नाम की **अलग** file हो तो ऊपर नहीं लिखा जाता —
  पहले आप फैसला कीजिए।
- Backup file, दूसरा folder, या वहाँ की file अगर **link (symlink)**
  हो तो copy मना हो जाती है, ताकि copy चुपके से वहाँ न जाए जहाँ आप
  समझते ही नहीं।
- वही folder चुनने पर भी मना — दूसरी copy का मतलब ही अलग जगह है।

## ⚠️ चेतावनी

> **Plain backup encrypted नहीं है — दूसरी copy भी उतनी ही private
> रखिए।** USB दुकान के register वाली pen-drive जैसी संभालिए, किसी
> को न दीजिए। Password वाला backup चाहिए तो
> [13-encrypted-backup.md](13-encrypted-backup.md) देखिए; उसकी copy
> भी इसी tool से हो जाती है (`.gbenc`)।

## आदत बनाएँ

हफ़्ते में एक बार: backup बनाइए, USB लगाइए, copy कीजिए, USB निकालकर
अलग जगह रखिए। Copy fail हो तो message पढ़िए — USB लगी है? जगह
खाली है? असली backup हर हाल में सुरक्षित रहता है।

## सीमाएँ

- यह tool अपने-आप नहीं चलता — schedule वाला backup laptop पर बनता
  है, दूसरी copy आपको चलानी होगी (USB हमेशा लगी छोड़ना भी ठीक
  नहीं, चोरी/ख़राबी दोनों साथ जाएँगे)।
- Cloud पर upload यह tool नहीं करता — data आपके हाथ में रहे, यही
  GharBase का नियम है।
