# Developer setup — GharBase (हिंदी)

यह सब offline चलता है, आपके पास पहले से मौजूद tools से। GharBase
बनाने, चलाने या test करने के लिए किसी paid tool, account या service
की ज़रूरत नहीं है। Licence: code के लिए MIT, docs के लिए CC BY 4.0।

## क्या चाहिए

- Python 3.11 या नया (सिर्फ़ standard library — कोई install step नहीं,
  कोई dependency file download नहीं करनी)।
- Node 18+ सिर्फ़ JavaScript SDK के tests के लिए। Server और dashboard
  को Node नहीं चाहिए।
- Git।

अपने version जाँचिए:

```bash
python3 --version
node --version   # वैकल्पिक, सिर्फ़ JS SDK tests के लिए
```

## Code कहाँ से मिलेगा

Repo public है (owner के कहने पर, 2026-12-27)। ध्यान रहे: public
repo का मतलब production release नहीं है — launch gate
(`LAUNCH-GATE.md`) अभी पूरा पास नहीं हुआ, कोई release/tag नहीं है,
और dev instance पर असली user data नहीं डालना है।

```bash
git clone https://github.com/Kunal650/gharbase.git
cd gharbase
```

पहला contribution? `docs/contributing/GOOD-FIRST-ISSUES.md` में असली,
लिखी हुई कमियों से लिए छोटे काम हैं, हर एक के साथ acceptance check।
शुरू करने से पहले issue पर comment कीजिए (या draft number लिखकर
issue खोलिए), ताकि दो लोग एक ही चीज़ न बनाएँ।

## चलाइए

```bash
python3 -m gharbase doctor                  # पहले Python/SQLite जाँच
python3 -m gharbase serve --data ./data     # फिर http://127.0.0.1:8765/ खोलिए
```

पहली बार चलने पर local console पर एक one-time setup token छपता है
(एक घंटे में expire हो जाता है)। Dashboard के setup page पर उसी से
पहला admin बनाइए; मज़बूत password ज़रूरी है और कोई default password
नहीं है। Server `Ctrl+C` से बंद कीजिए। यह default में `127.0.0.1`
पर bind होता है — development में ऐसा ही रखिए। Dev instance को
internet पर मत खोलिए और इसमें असली data मत डालिए।

नकली data वाला demo (fake लिखा है, बाद में delete करना सुरक्षित है):

```bash
python3 pilot/doctor.py
python3 pilot/demo.py
```

## Tests चलाइए

पहले अपने बदलाव के सबसे पास वाला suite, फिर pull request से पहले
पूरा stranger check (वही commands जो CI और README के "How to verify
us" में हैं):

```bash
python3 -m unittest discover -s tests -v        # app + modules end-to-end
python3 tests/test_dashboard_static.py          # dashboard static checks
python3 tests/qa_dashboard_http.py              # dashboard live QA
python3 -m unittest discover -s tools/tests -v  # ledger/generator/scanner/books
python3 -m unittest discover -s pilot/tests -v  # pilot doctor/demo loader
python3 tools/generate_public.py --verify       # दोनों hash chains + scanners
python3 tools/generate_public.py --check        # generated files JSONL से मेल खाएँ
python3 tools/scanner.py --no-exemptions .      # secret/PII scan, launch mode
python3 templates/validate_templates.py         # templates असली table API के सामने
python3 docs/hi/check_claims.py .               # मना किए गए दावों की जाँच
python3 sdk/conformance/run_conformance.py      # दोनों SDK live server के सामने
(cd sdk/js && node --test)                      # JS SDK (Node 18+)
(cd sdk/python && python3 -m unittest discover -s tests -v)
```

Pull request में exact command और उसका result चिपकाइए। बिना चलने
वाली जाँच के "मेरी machine पर चलता है" rework के लिए वापस आएगा;
यहाँ यह सामान्य है, व्यक्तिगत नहीं।

## नए लोगों को काटने वाले नियम

- Generated files (`public/BOARD.md`, `public/LEDGER.md`,
  `public/OPEN-BOOKS.md`, `public/DECISIONS.md`, weekly reports) हाथ
  से कभी नहीं बदलते। Tools से JSONL source बदलिए, फिर regenerate
  कीजिए; वरना `--check` fail होगा।
- Numbers (tasks, users, revenue, cost) data से बनते हैं, docs में
  type नहीं होते। Doc को number चाहिए तो generated board का link
  दीजिए।
- Code, tests, issues या screenshots में कोई secret, token, `.env`
  file, personal data या असली user data नहीं। Demo data नकली हो और
  उस पर fake लिखा हो (जैसे `demo-shop@example.invalid`)।
- Cryptography हाथ से कभी नहीं बनती: सिर्फ़ standard-library या
  आज़माए हुए primitives (जैसे `hashlib.scrypt`)। नई dependency के
  लिए पहले licence check और public note चाहिए; design का लक्ष्य
  zero runtime dependencies है।
- Security वाले हिस्से (auth, sessions, uploads, permissions, rate
  limits): deny-by-default, jailed paths, hashed tokens, कोई default
  credential नहीं। Vulnerability मिली? `SECURITY.md` का रास्ता
  अपनाइए; fix से पहले exploit details के साथ public issue मत खोलिए।
- Hindi first: user को दिखने वाले शब्द और errors तीन भाषाओं में
  हैं (देवनागरी हिंदी, Hinglish, English)। सिर्फ़ English user
  message जोड़ने वाला बदलाव अधूरा है।
