# 12 — समस्या और समाधान (troubleshooting)

पहले यह देखिए: server चालू है या नहीं —
`http://127.0.0.1:8765/api/v1/health` खोलिए। जवाब आए तो server चल
रहा है; गड़बड़ आगे की है। Error का `code` और `message_hi` पढ़िए —
वही सबसे सही सुराग है।

## "Page नहीं खुल रहा" / connection refused

- Terminal में server चल रहा है या बंद हो गया? `Ctrl + C` दब गया हो
  या laptop सो गया हो तो फिर चलाइए:
  `python3 -m gharbase serve --data ./data`
- पता सही है? `127.0.0.1` सिर्फ़ उसी computer पर खुलेगा। दूसरे
  phone/computer से खोलना है तो [07-https-suraksha.md](07-https-suraksha.md)
  पढ़िए — सीधे port खोलना ख़तरनाक है।
- Port किसी और program के पास हो तो `--port 9000` जैसा दूसरा port
  दीजिए और पता भी उसी से खोलिए।

## Setup token नहीं मिला / ख़त्म हो गया

Token सिर्फ़ server चालू करते समय terminal पर दिखता है और 1 घंटे
में ख़त्म हो जाता है। Admin अभी न बना हो तो server बंद करके फिर
चलाइए — नया token मिलेगा। Admin बन चुका हो तो setup हमेशा के लिए
बंद है; login कीजिए।

## Login नहीं हो रहा, "बहुत ज़्यादा कोशिशें" (429)

10 मिनट में 10 ग़लत कोशिशों पर रोक लगती है
([03-auth-users.md](03-auth-users.md))। सही password भी रोक के
दौरान नहीं चलेगा। थोड़ी देर रुकिए; server restart से रोक नहीं
हटेगी। एक ही Wi-Fi पर दूसरों की ग़लत कोशिशें भी रोक लगा सकती हैं।

## Password भूल गए

Email से reset की सुविधा अभी नहीं है। Admin password संभालकर रखना
ही बचाव है। दूसरा admin मौजूद हो तो वह नया user बना सकता है। कोई
रास्ता न बचे तो backup से पुरानी हालत restore करना आख़िरी उपाय है —
उसमें उस समय का password चलेगा, पर बाद का data जाएगा। यह सीमा
साफ़ लिखी है ताकि आप पहले से संभलें।

## Table दिख नहीं रही / 403 आ रहा है

Table बंद (deny-by-default) रहती है। Admin से अनुमति जाँचिए:
`read_rule`/`write_rule` और `owner_only`
([02-pehli-table.md](02-pehli-table.md))। API key से `403` आए तो
याद कीजिए — key table के नियम नहीं तोड़ती
([09-api-keys.md](09-api-keys.md))।

## File upload मना हो रहा है

- प्रकार मान्य है? सिर्फ़ photo/pdf/txt/csv/md/docx/xlsx/zip
  ([04-files.md](04-files.md))। नाम बदलकर भेजने से नहीं चलेगा,
  अंदर का प्रकार भी जाँचा जाता है।
- आकार 10 MB से ऊपर तो नहीं? कुल जगह 100 MB / 1000 files पूरी तो
  नहीं? घंटे के 20 upload पूरे तो नहीं?

## Backup/restore में अड़चन

- Restore सिर्फ़ खाली/नए folder में होता है — पुराने data पर नहीं
  लिखेगा। नया folder दीजिए।
- `backup_invalid` आए तो file बिगड़ी/बदली हुई है; दूसरी copy
  इस्तेमाल कीजिए। पहले `verify` से जाँचिए
  ([06-backup-restore.md](06-backup-restore.md))।
- Restore के बाद login दोबारा करना होगा — पुराने session जान-बूझकर
  नहीं आते।

## Disk भर गई

साफ़ हिंदी error आएगा। Server बंद करके जगह खाली कीजिए, फिर चलाइए
([11-purana-laptop-ops.md](11-purana-laptop-ops.md))।

## फिर भी न सुलझे तो

`python3 -m gharbase doctor` और `python3 pilot/doctor.py` चलाकर
देखिए। Issue खोलते समय लिखिए: क्या किया, क्या हुआ, क्या होना
चाहिए था, और error का `code`। Password, token, API key या असली
data issue में कभी न डालिए। सुरक्षा कमी हो तो `SECURITY.md` वाला
निजी तरीका अपनाइए।
