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
- **API key:** `apiKey:` sirf table routes par jata hai (server
  contract). **Session resume:** `sessionToken:` do,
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

## English summary

Zero-dependency Dart client for GharBase (cookie session + CSRF,
MFA second step, table CRUD with typed filters, Hindi-aware
`search_hi`, raw-body file upload/download, SSE realtime, CSV
import/export, webhook admin). Not published to pub.dev. Dart was
not available on the build machine, so compilation is unproven;
a Python conformance harness verifies the API surface, every route
against the canonical server, and the exact wire shapes live.
