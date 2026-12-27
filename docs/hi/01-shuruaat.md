# 01 — शुरुआत: install और पहला admin

> याद रहे: तैयार release अभी नहीं है। नीचे के command repo के root
> folder से चलते हैं। असली data अभी न डालिए।

## आपको क्या चाहिए

- पुराना laptop/desktop (Windows, Linux या Mac)।
- **Python 3.11 या नया** — बस यही एक ज़रूरत। Docker नहीं, कोई भारी
  setup नहीं, बाहर से download होने वाली library नहीं (सिर्फ़ Python
  की standard library), इसलिए internet के बिना भी चलता है।
- Data के लिए थोड़ी खाली disk जगह।

## कदम 1 — Python जाँचिए

Terminal (Windows: Command Prompt/PowerShell) में:

```bash
python3 --version
```

`Python 3.11` या ऊपर आए तो आगे बढ़िए। न आए तो python.org से install
कीजिए; Windows पर "Add Python to PATH" ज़रूर चुनिए, और वहाँ कभी-कभी
`python3` की जगह सिर्फ़ `python` लिखना पड़ता है।

Machine की जाँच के लिए बना-बनाया command भी है:

```bash
python3 -m gharbase doctor
python3 -m gharbase version
```

`doctor` Python और SQLite ठीक हैं या नहीं, हिंदी में बता देता है।

## कदम 2 — एक command से चलाइए

```bash
python3 -m gharbase serve --data ./data
```

फिर browser में खोलिए: `http://127.0.0.1:8765/`

- `127.0.0.1` मतलब "यही computer" (localhost)। GharBase जान-बूझकर
  सिर्फ़ इसी computer पर खुलता है — सुरक्षा के लिए। बाहर खोलना हो तो
  पहले [07-https-suraksha.md](07-https-suraksha.md) पढ़िए।
- `--data ./data` — आपका सारा data इस folder में रहेगा। यही folder
  आपकी संपत्ति है; इसकी copy ही backup की नींव है
  ([06-backup-restore.md](06-backup-restore.md))।
- `--port 8765` default है; बदलना हो तो `--port 9000` जैसा दीजिए।
- बंद करना हो तो terminal में `Ctrl + C`।

चालू है या नहीं, यह पता भी जाँच सकते हैं:
`http://127.0.0.1:8765/api/v1/health`

## कदम 3 — पहला admin बनाइए

कोई तैयार (default) password नहीं होता। तरीका यह है:

1. पहली बार चलने पर terminal पर एक **एक-बार का setup token** दिखता
   है। यह सिर्फ़ वहीं दिखता है, एक बार काम करता है, और **1 घंटे**
   में ख़त्म हो जाता है।
2. Dashboard के setup पन्ने पर email, मज़बूत password और वह token
   डालिए। Admin password का नियम: कम-से-कम **12 अक्षर**, और या तो
   3 तरह के अक्षर (छोटे/बड़े अक्षर, अंक, निशान) या **20+ अक्षर की
   लंबी पंक्ति**। आम password और नाम वाले शब्द मना हैं।
3. Admin बनते ही setup का दरवाज़ा हमेशा के लिए बंद — दूसरा "पहला
   admin" नहीं बन सकता। Token खो जाए और admin न बना हो, तो server
   बंद करके फिर चलाइए; नया token मिलेगा (पुराना बेकार)।

## नकली data से आज़माना हो तो

Repo में pilot demo है — नकली किराना data के साथ:

```bash
python3 pilot/doctor.py
python3 pilot/demo.py --serve
```

यह नकली (fake) data है, असली ग्राहक नहीं — सीखने के लिए है।

## आगे

- पहली table: [02-pehli-table.md](02-pehli-table.md)
- Login/users: [03-auth-users.md](03-auth-users.md)

## अभी क्या नहीं बना है

- तैयार installable release नहीं है; repo से चलाना पड़ता है।
- OTP/SMS login नहीं है (हर SMS का खर्च और नियम होते हैं)।
- Google/Facebook login और passkey नहीं है। MFA (phone के
  authenticator code वाला दूसरा ताला) है —
  [18-mfa.md](18-mfa.md) देखिए; QR code नहीं बनता, secret
  हाथ से डालना पड़ता है।
- कई server पर फैलाना (scaling) नहीं है — एक process, एक SQLite
  database; छोटी टीम के लिए है, सैकड़ों एक-साथ users के लिए नहीं।
- बाहरी सुरक्षा audit नहीं हुआ है।
