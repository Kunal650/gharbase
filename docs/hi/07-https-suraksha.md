# 07 — HTTPS और network सुरक्षा

> पहले ईमानदार बात: GharBase नया code है, बाहरी सुरक्षा audit नहीं
> हुआ है, तैयार release नहीं है। HTTPS रास्ते की बातचीत पर ताला
> लगाता है — code की कमियाँ ठीक नहीं करता। काम सिर्फ़ अपने computer
> पर चल सकता है तो वहीं रखिए; वही सबसे कम जोखिम है।

## HTTPS कब ज़रूरी है

| हालत | HTTPS? | क्यों |
|---|---|---|
| सिर्फ़ अपने computer पर (`127.0.0.1`) | नहीं | बातचीत computer से बाहर जाती ही नहीं |
| घर/दुकान के अपने Wi-Fi (LAN) | अच्छा रहेगा | उसी Wi-Fi पर कोई और हो तो plain HTTP में password पढ़ा जा सकता है; जोखिम कम है, शून्य नहीं |
| Internet पर खुला | **हाँ, बिना HTTPS बिल्कुल नहीं** | रास्ते में कई अनजान मशीनें हैं; password/session साफ़ पढ़े जा सकते हैं |

## तरीका 1 — सीधे TLS (certificate हो तो)

```bash
python3 -m gharbase serve --data ./data --host 0.0.0.0 \
  --tls-cert cert.pem --tls-key key.pem
```

Certificate/key आपकी ज़िम्मेदारी है (जैसे Let's Encrypt से)।
`0.0.0.0` का मतलब है सभी network पर खुलना — मज़बूत admin password
के बिना server ऐसा bind मना कर देता है, फिर भी सोचकर ही खोलिए।

## तरीका 2 — Reverse proxy + trusted-proxy (सुझाया हुआ)

Caddy/nginx जैसा proxy HTTPS संभाले, GharBase पीछे सिर्फ़
`127.0.0.1` पर चले:

```bash
python3 -m gharbase serve --data ./data --trusted-proxy \
  --allowed-host dukaan.example.in
```

- `--allowed-host` में सिर्फ़ अपना असली domain दीजिए (हर domain के
  लिए दोबारा)। Wildcard (`*.example.in`) मना है।
- यह mode बंद हो तो domain वाला पता जान-बूझकर मना होता है
  (DNS-rebinding हमले से बचाव) — यह गड़बड़ नहीं, सुरक्षा है।
- Mode चालू होने पर Secure cookie अपने-आप मजबूरी से चालू होती है,
  और नकली forwarded header (बाहर से भेजे गए) नहीं माने जाते — सिर्फ़
  उसी machine के proxy की बात मानी जाती है। Proxy दूसरी machine पर
  हो तो यह mode काम नहीं करेगा।
- **साझा machine पर यह mode मत चलाइए:** उसी machine का कोई दूसरा
  local user/app भी loopback port पर सीधे आकर नकली
  `X-Forwarded-For` भेज सकता है और per-IP login/MFA सीमा से बच
  सकता है (per-account सीमा फिर भी लगती है)। GharBase + proxy के
  लिए अलग machine/VM रखिए जहाँ भरोसेमंद लोग ही login करते हों।
- GharBase का port (8765) firewall से बाहर के लिए बंद रखिए, वरना
  कोई proxy को छोड़कर सीधे plain HTTP पर आ सकता है। इसीलिए
  trusted-proxy mode में `127.0.0.1` के अलावा कोई bind server
  शुरू ही नहीं होने देता; `--allow-unsafe-proxy-bind` सिर्फ़ तब
  दीजिए जब firewall से port पक्का बंद हो — ज़िम्मेदारी आपकी होगी।

## रोज़ की सुरक्षा आदतें

- Admin password लंबा और अलग रखिए ([03-auth-users.md](03-auth-users.md))।
- Backup file संभालकर — वह encrypted नहीं है
  ([06-backup-restore.md](06-backup-restore.md))।
- Laptop का अपना login password और disk encryption (BitLocker/
  FileVault/LUKS) चालू रखिए — GharBase laptop चोरी से नहीं बचाता।
- संवेदनशील असली data (आधार, PAN, bank, OTP) शुरुआती build में
  डालने से बचिए।
- सुरक्षा कमी मिले तो खुलेआम न लिखकर repo के `SECURITY.md` वाला
  निजी तरीका अपनाइए।
