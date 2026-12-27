# GharBase Dart SDK — Task 151

Wave 19 of "10,000 Agents, Ek Cloud" (GharBase: *ek laptop, pura
cloud*). Zero dependencies — sirf `dart:io` / `dart:convert` /
`dart:async`. MIT licence. Kuch pub.dev par publish nahi hua hai,
repo push nahi hua hai — woh baad ka boss gate hai.

## Jaldi shuru karo / Quickstart

```dart
import 'package:gharbase/gharbase.dart';

final gb = GharBaseClient('http://127.0.0.1:8765');
await gb.login('ram@example.com', 'mera-lamba-password');

final page = await gb.listRows('grahak',
    filters: [const GharFilter('balance', 'gte', 100)],
    sort: '-balance', limit: 20);
print(page['rows']);

// Hindi samajhkar khoj: kitab se पुस्तक bhi milegi.
final khoj = await gb.searchHi('kitabein', 'title', 'kitab');

// Realtime
final sub = gb.subscribe('grahak').listen((event) {
  print('${event.event}: ${event.data}');
});
// ... kaam khatm par:
await sub.cancel();
await gb.logout();
gb.close();
```

Flutter app mein `pubspec.yaml` mein path dependency do jab tak
publish na ho:

```yaml
dependencies:
  gharbase:
    path: ../gharbase/sdk/dart
```

## Kya-kya hai / What's inside

- **Auth/MFA:** `setup`, `login` (MFA par `MfaRequiredError` ya
  `mfaCode:`/`mfaCodeProvider:`), `completeMfaLogin`, `logout`,
  `me`, `health`, `setupStatus`. Password kadam akela session nahi
  banata — koi bypass nahi.
- **Tables:** `listTables`, `createTable`, `describeTable`,
  `setTablePermissions`, `listRows` (filter/sort/cursor),
  `iterRows`, `getRow`, `insertRow`, `updateRow`, `deleteRow`,
  `referenceOptions`.
- **Hindi search:** `searchHi` + `GharFilter(column, 'search_hi',
  term)`. Exact `search` nukta ka farq rakhta hai; fold sirf
  `search_hi` mein hai.
- **Files:** `uploadFile` (raw bytes, multipart nahi),
  `uploadFileFromPath`, `listFiles`, `downloadFile`,
  `downloadTo`, `deleteFile`. Extension allowlist client par bhi
  check hoti hai; server magic bytes + quota phir check karta hai.
- **Realtime:** `subscribe(table)` SSE stream —
  `row.created`/`row.updated`/`row.deleted`. Table zaroori hai;
  all-tables stream server par nahi hai.
- **CSV:** `previewCsvImport`, `importCsv`, `exportCsv`
  (truncation dikhta hai, chhupta nahi).
- **Webhook admin:** list/create/get/update/delete/rotate/test.
  Signing secret sirf ek baar dikhta hai — log kabhi mat karo.
- **Errors:** typed (`AuthError`, `MfaRequiredError`,
  `RateLimitError` retry-after ke saath, ...), Hindi message pehle,
  English `messageEn` mein.
- **API key:** `apiKey:` sirf table routes par jata hai — tables
  list/create, describe/permissions, rows CRUD, reference options,
  export.csv, CSV import (preview samet); server har route par key
  ke read/write/admin scope ki jaanch karta hai, isliye admin-scope
  key table bana/permissions badal sakti hai. Auth/files/webhooks/
  events par key kabhi nahi jati. **Session resume:** `sessionToken:` do,
  `gb.sessionToken` se lo — password jaisa rakho, app ki surakshit
  storage mein.

## Imaandaar seema / Honest limits

- **`dart:io` web par nahi chalta.** Flutter mobile/desktop aur
  Dart CLI/server par chalega; browser ke liye JS SDK hai.
- **Is machine par Dart nahi tha**, isliye Dart code compile/run
  karke prove nahi hua hai. Prove hua hai: static API/route check +
  live server par Dart ke exact request shapes
  (`python3 sdk/dart/conformance_check.py`). Dart wali machine par
  pehla kadam: `dart analyze` aur
  `dart run test/gharbase_test.dart`.
- Session cookie app ko khud surakshit rakhna hai; SDK disk par
  kuch nahi likhta.
- Webhook test-delivery asal external URL par is SDK se try nahi
  hui (koi external call nahi kiya gaya).

## Suraksha notes (Audit4 M1-M6)

- **API key:** `logout()` (server error par bhi) aur MFA-required
  login par API key saaf ho jati hai. `clearApiKey()` /
  `setApiKey(key)` se haath se bhi badlo; `apiKey` field ab
  final nahi hai.
- **Cookie:** sirf `gb_session` / `__Host-gb_session` rakhi jati
  hai, ek canonical cookie jati hai (https par `__Host-`, http
  par plain). `Expires`/`Max-Age<=0`/khali value delete karta
  hai, `Path`/`Secure` ka samman hota hai, `__Host-` http par
  refuse hoti hai, aur 3xx/error jawab se cookie nahi rakhi
  jati. Redirect follow nahi hota (3xx = `ProtocolError`).
- **Base URL:** sirf `http(s)://host[:port]` — userinfo, path,
  query, fragment refuse. `http://` sirf loopback
  (localhost/127.x/::1) par; dusre host ke liye https.
- **Timeout/cap:** timeout headers + body dono ko bandhta hai.
  JSON/error/download/export body cap 16 MiB
  (`PayloadTooLargeError`), SSE line/event cap 1 MiB, SSE
  `retry:` hint 250ms-30s mein bandha hai. **Timeout does not
  mean not-committed:** likhne wali request timeout ho to pehle
  check karo ki row/import ban gaya kya, phir hi dobara bhejo —
  warna duplicate ban sakta hai.

## English summary

Zero-dependency Dart client for GharBase (cookie session + CSRF,
MFA second step, table CRUD with typed filters, Hindi-aware
`search_hi`, raw-body file upload/download, SSE realtime, CSV
import/export, webhook admin). Not published to pub.dev. Dart was
not available on the build machine, so compilation is unproven;
a Python conformance harness verifies the API surface, every route
against the canonical server, and the exact wire shapes live.

## Redirect suraksha (Audit4 H1, Task 179)

Ye SDK HTTP redirect **kabhi follow nahi karta**. Server API ka
koi sahi redirect nahi hai; 301/302/303/307/308 jawab typed
`ProtocolError` (code `redirect_refused`) deta hai aur us jawab
ki cookie store nahi hoti. Isse session cookie, CSRF token, API
key aur request body (login password samet) kisi dusre origin
ko nahi ja sakte. Agar tumhara server http se https redirect
karta hai to base URL seedha `https://...` do.

English: redirects are never followed; any 3xx raises a typed
`ProtocolError` (`redirect_refused`). Point the base URL
directly at the final origin (use `https://` directly).
