# Privacy — GharBase (10,000 Agents, Ek Cloud)

Plain version first, details after. Hindi version below the English one.

## The short version

- **Your data stays on your machine.** GharBase runs on your own laptop or
  server, in one data folder you choose (`--data`). The project has no
  server of its own that your install talks to.
- **No telemetry.** The server makes no outbound network calls: no
  analytics, no crash reporting, no "phone home", no update check. The
  dashboard only talks to the GharBase server that served it, and the
  SDKs only talk to the address you give them. This was verified in the
  code at Task 55 (no HTTP client, socket client, analytics or beacon
  code in `gharbase/`; the only `fetch` calls in the dashboard are
  same-server `/api/v1/...` paths) — re-check it yourself with the grep
  in "How to verify" below. If telemetry is ever proposed, it needs a
  public decision-log entry first and must be off unless you turn it on.
- **Transparency covers the project's work, never a person.** The public
  ledger, board, decision log, weekly reports and open books describe
  tasks, decisions and money. They must never contain personal data,
  credentials, or any user's data. Demo data is fake and labelled fake.
  When transparency and privacy conflict, privacy wins and the redaction
  itself is noted (decision D-0006).

## What is stored where (on your machine)

Everything lives under the `--data` folder you pass at startup:

| File / folder | What it holds |
|---|---|
| `config.json` | Server secret + bind settings (mode 0600). Never included in a backup. |
| `gharbase.db` | Users (passwords only as scrypt hashes, never plain), hashed session tokens, your tables and rows, API-key hashes (raw keys are shown once and never stored). |
| `storage/` | Uploaded files (jailed) + their metadata. |
| `audit.db` | Audit log: who did security-relevant actions (login success/failure, permission changes, key create/revoke, backup/restore, exports), with actor, action, target, result, IP address, timestamp and request id. Secret-shaped values are redacted before writing. Admin-only to read/export. |
| `jobs.db` | Background jobs and schedules you created. |
| `rate.db` | Rate-limit counters in hashed buckets. Not backed up; budgets reset on restore. |
| `backups/` | Backups you created. **Plain backup ZIPs are not encrypted** — anyone with the file can read the data in it (password hashes included); store and move them like the data itself. Opt-in `.gbenc` backups are password-encrypted (libsodium AEAD where available); the password is never stored, and a lost password means a lost backup. The dashboard and API say which is which at download time. |

In your browser, the dashboard sets two cookies on your own server's
origin: an HttpOnly session cookie (`gb_session`, or `__Host-gb_session`
on HTTPS) and a CSRF cookie, and stores only your language choice
(`gb_lang`) in localStorage. No third-party scripts, fonts or trackers
are loaded — the dashboard is vanilla HTML/CSS/JS served by GharBase
itself.

## What the project publishes (and what it never does)

Published, by design: task ledger and honest board (passed/running/
rework/reject/blocked, users, revenue, cost — zeros shown as zeros),
decision log, weekly reports, open books (counterparties anonymised;
a PII scanner blocks PAN/Aadhaar/mobile/UPI/email/card shapes from
entering), source code, and these docs.

Never published: the owner's or any user's personal data, credentials,
tokens, private contact details, or data from anyone's GharBase install.
There are currently **0 users** and no one's data exists to publish; this
rule is written before the first user, not after.

## Your control

- You run the server, so you hold the data folder: copy it, back it up,
  export tables (admin export, capped at 10,000 rows), or delete the
  folder and the data is gone from that machine. There is no account
  with us to delete because there is no "us" server.
- Honest limits: backups are unencrypted (above); the audit log is
  tamper-evident, not tamper-proof; if you expose the server to a LAN or
  the internet, who can reach it becomes your network decision — see
  `docs/hi/07-https-suraksha.md` before doing that.

## Correction policy

Mistakes in public records are corrected in the open, never silently
edited: ledger and open-books fixes are new CORRECTION entries that
reference the original (the passed count can move down), decision
reversals are new decision entries, and generated files
(`LEDGER.md`, `BOARD.md`, `OPEN-BOOKS.md`, `DECISIONS.md`) are
regenerated from their JSONL sources — hand-edited numbers fail the
`--check` gates in CI. If a published record ever contained personal
data by mistake, removing that data comes first and the removal itself
is noted in the correction entry without repeating the data.

## How to verify

```bash
# No outbound-call code in the server; dashboard fetch = same-server only
grep -rn -E "urllib.request|urlopen|http.client|create_connection|sendBeacon|analytics|telemetry" gharbase/
grep -rn "fetch(" gharbase/dashboard/app.js
python3 tools/scanner.py --no-exemptions .   # secret/PII scan of this tree
python3 tools/decisions.py --decisions public/decisions.jsonl --verify
```

---

# गोपनीयता (Privacy) — हिंदी में

## छोटा सार

- **आपका डेटा आपकी ही मशीन पर रहता है।** GharBase आपके अपने laptop या
  server पर चलता है, उस एक data folder में जो आप चुनते हैं (`--data`)।
  इस project का अपना कोई server नहीं है जिससे आपका install बात करे।
- **कोई telemetry नहीं है।** Server बाहर कोई network call नहीं करता:
  न analytics, न crash report, न update check। Dashboard सिर्फ़ उसी
  GharBase server से बात करता है जिसने उसे भेजा, और SDK सिर्फ़ उसी पते
  पर जाते हैं जो आप देते हैं। यह बात Task 55 पर code में जाँचकर लिखी
  गई है — ऊपर "How to verify" वाले grep से आप ख़ुद भी जाँच सकते हैं।
  अगर कभी telemetry का प्रस्ताव आया, तो पहले public decision log में
  entry होगी और वह तब तक बंद रहेगा जब तक आप ख़ुद चालू न करें।
- **पारदर्शिता project के काम की है, किसी व्यक्ति की नहीं।** Public
  ledger, board, decision log, weekly report और open books में task,
  फ़ैसले और पैसे का हिसाब आता है। उनमें किसी का personal data,
  password/token या किसी user का डेटा कभी नहीं आएगा। Demo data नकली
  है और उस पर fake लिखा होता है। जहाँ पारदर्शिता और गोपनीयता टकराएँ,
  गोपनीयता जीतेगी और हटाई गई जानकारी का नोट भी लिखा जाएगा
  (फ़ैसला D-0006)।

## क्या कहाँ रखा जाता है (आपकी मशीन पर)

सब कुछ उसी `--data` folder में रहता है जो आप शुरू करते समय देते हैं:

- `config.json` — server secret और bind settings। Backup में कभी नहीं जाता।
- `gharbase.db` — users (password सिर्फ़ scrypt hash के रूप में, plain
  कभी नहीं), hashed session token, आपकी tables और rows, API-key के
  hash (असली key एक बार दिखती है, रखी नहीं जाती)।
- `storage/` — upload की गई files और उनकी जानकारी।
- `audit.db` — audit log: सुरक्षा से जुड़े काम किसने किए (login
  सफल/असफल, permission बदलाव, key बनाना/हटाना, backup/restore,
  export), साथ में IP address और समय। Secret जैसी चीज़ें लिखने से पहले
  हटा दी जाती हैं। यह सिर्फ़ admin पढ़ सकता है।
- `jobs.db` — आपके बनाए background jobs और schedules।
- `rate.db` — rate-limit की गिनती, hashed रूप में। Backup में नहीं जाता।
- `backups/` — आपके बनाए backup ZIP। **Backup encrypted नहीं है** —
  जिसके पास file है, वह उसके अंदर का डेटा पढ़ सकता है। Backup को
  डेटा जितनी ही सावधानी से रखें।

Browser में dashboard आपके अपने server पर दो cookie रखता है (session
और CSRF) और localStorage में सिर्फ़ आपकी भाषा की पसंद (`gb_lang`)।
कोई बाहरी script, font या tracker load नहीं होता।

## Project क्या प्रकाशित करता है, क्या कभी नहीं

प्रकाशित होता है: task ledger और honest board (users, revenue, cost —
शून्य है तो शून्य ही दिखेगा), decision log, weekly report, open books
(दूसरे पक्ष का नाम छिपाकर; PII scanner PAN/Aadhaar/mobile/UPI/email/
card जैसी चीज़ें घुसने ही नहीं देता), source code और ये docs।

कभी प्रकाशित नहीं होगा: मालिक या किसी user का personal data,
password/token, निजी संपर्क जानकारी, या किसी के GharBase install का
डेटा। अभी **0 users** हैं; यह नियम पहले user से पहले लिखा गया है,
बाद में नहीं।

## आपका नियंत्रण

Server आप चलाते हैं, इसलिए data folder आपके पास है: copy करें,
backup लें, table export करें (admin export, अधिकतम 10,000 rows), या
folder हटा दें तो उस मशीन से डेटा ख़त्म। हमारे पास कोई account नहीं
है जिसे delete करना पड़े, क्योंकि हमारा कोई server ही नहीं है।

ईमानदार सीमाएँ: backup encrypted नहीं है (ऊपर लिखा है); audit log
से छेड़छाड़ पकड़ी जा सकती है, रोकी नहीं जा सकती; server को LAN या
internet पर खोलना आपका network फ़ैसला है — पहले
`docs/hi/07-https-suraksha.md` पढ़ें।

## सुधार (correction) की नीति

Public record में ग़लती हो तो सुधार खुलेआम होगा, चुपके से edit नहीं:
ledger और open-books में सुधार नई CORRECTION entry से होगा (passed
count नीचे भी जा सकता है), फ़ैसला बदलना हो तो नई decision entry
बनेगी, और generated files (`LEDGER.md`, `BOARD.md`, `OPEN-BOOKS.md`,
`DECISIONS.md`) अपने JSONL source से दोबारा बनेंगी — हाथ से बदले नंबर
CI के `--check` में पकड़े जाएँगे। अगर किसी public record में ग़लती से
personal data आ जाए, तो पहले वह हटेगा और हटाने का नोट correction
entry में लिखा जाएगा, डेटा दोबारा लिखे बिना।
