# GharBase PHP SDK — Task 165

Wave 21 of "10,000 Agents, Ek Cloud" (GharBase: *ek laptop, pura
cloud*). Zero Composer dependencies — sirf PHP 8.0+ ka built-in
stream wrapper aur ext-json (PHP 8 mein bundled). ext-curl zaroori
nahi hai. MIT licence. Kuch Packagist par publish nahi hua hai,
repo push nahi hua hai — woh baad ka boss gate hai.

**Seema imaandaari se / honest limit:** ye SDK banane wali machine
par PHP maujood nahi tha, isliye PHP compile/run yahan prove
**nahi** hua. `conformance_check.py` static API surface aur exact
request shapes (cookie + CSRF, filter encoding, raw upload, SSE,
MFA dusra kadam, search_hi) ko canonical server par live prove
karta hai. PHP wali machine par pehla kadam:

```bash
php tests/gharbase_test.php
php example/example.php http://127.0.0.1:8765
```

## Jaldi shuru karo / Quickstart

Composer bina bhi chalega — ek file require karo:

```php
<?php
require __DIR__ . '/sdk/php/src/GharBaseClient.php';

use GharBase\GharBaseClient;
use GharBase\GharFilter;

$gb = new GharBaseClient('http://127.0.0.1:8765');
$gb->login('ram@example.com', 'mera-lamba-password');

$page = $gb->listRows('grahak', [
    'filters' => [new GharFilter('balance', 'gte', 100)],
    'sort' => '-balance', 'limit' => 20,
]);
foreach ($page['rows'] as $row) {
    echo $row['name'], ' — ', $row['balance'], "\n";
}

// Hindi samajhkar khoj: kitab se पुस्तक bhi milegi.
$khoj = $gb->searchHi('kitabein', 'title', 'kitab');

// Realtime: callback false return kare to stream band.
$gb->subscribe('grahak', function ($event) {
    echo $event->event, ': ', json_encode($event->data), "\n";
    return true;
}, 30.0);

$gb->logout();
```

Composer se (path repository, jab tak publish na ho):

```json
{
  "repositories": [{"type": "path", "url": "../gharbase/sdk/php"}],
  "require": {"gharbase/gharbase-php": "*"}
}
```

## Kya-kya hai / What's inside

- **Auth/MFA:** `setup`, `login` (MFA par `MfaRequiredError` ya
  `mfa_code` / `mfa_code_provider` option), `completeMfaLogin`,
  `logout`, `me`, `health`, `setupStatus`. Password kadam akela
  session nahi banata — koi bypass nahi.
- **Tables:** `listTables`, `createTable`, `describeTable`,
  `setTablePermissions`, `listRows` (filter/sort/cursor),
  `iterRows`, `getRow`, `insertRow`, `updateRow`, `deleteRow`,
  `referenceOptions`.
- **Hindi search:** `searchHi` + `new GharFilter($col, 'search_hi',
  $term)`. Exact `search` nukta ka farq rakhta hai; fold sirf
  `search_hi` mein hai.
- **Files:** `uploadFile` (raw bytes, multipart nahi),
  `uploadFileFromPath`, `listFiles`, `downloadFile`,
  `downloadTo`, `deleteFile`. Extension allowlist client par bhi
  check hoti hai; server magic bytes + quota phir check karta hai.
- **CSV:** `previewCsvImport`, `importCsv`, `importCsvFile`,
  `exportCsv` (truncation report hota hai, chhupa nahi).
- **Webhooks (admin):** `listWebhooks`, `createWebhook`,
  `getWebhook`, `updateWebhook`, `deleteWebhook`,
  `rotateWebhookSecret`, `testWebhook`. Signing secret sirf ek
  baar dikhta hai.
- **Realtime:** `subscribe(table, callback, timeout)` SSE —
  `row.created` / `row.updated` / `row.deleted`, heartbeat skip.
  Callback `false` return kare to band; timeout par return.
- **Errors:** typed exceptions (`AuthError`, `MfaRequiredError`,
  `PermissionDeniedError`, `NotFoundError`, `ConflictError`,
  `PayloadTooLargeError`, `RateLimitError` retry-after ke saath,
  `ValidationError`, `ServerError`, `NetworkError`,
  `ProtocolError`). Message Hindi pehle, English `->messageEn`
  mein.

## Dhyaan do / Notes

- **API key** constructor option `api_key` se do; woh sirf table
  routes par `Authorization: Bearer` jata hai — tables list/create,
  describe/permissions, rows CRUD, reference options, export.csv,
  CSV import (preview samet); server har route par key ke
  read/write/admin scope ki jaanch karta hai, isliye admin-scope
  key table bana/permissions badal sakti hai. Auth/files/webhooks/
  events ko session chahiye, key wahan kabhi nahi jati.
- **Session resume:** `session_token` option se purana session
  chalao; CSRF token pehli mutation se pehle `/auth/me` se aa
  jayega. `$gb->sessionToken()` current token deta hai — password
  jaisa rakho, log mat karo.
- **TLS:** certificate verification hamesha on hai, band karne ka
  option jaan-bujhkar nahi diya gaya.
- **Shared hosting:** stream wrapper `allow_url_fopen` maangta
  hai (aam taur par on hota hai). Woh band ho to ye SDK nahi
  chalega — server par setting on karni hogi.
- **Subscribe blocking hai:** PHP request ke andar lambe samay tak
  sunna web worker bandh deta hai; CLI script / cron se chalao,
  ya chhota timeout do.

## Suraksha notes (Audit4 M1-M6)

- **API key:** `logout()` (server error par bhi) aur
  MFA-required login par API key saaf ho jati hai.
  `clearApiKey()` / `setApiKey($key)` se haath se bhi badlo.
- **Cookie:** sirf `gb_session` / `__Host-gb_session` rakhi jati
  hai, ek canonical cookie jati hai (https par `__Host-`, http
  par plain). `Expires`/`Max-Age<=0`/khali value delete karta
  hai, `Path`/`Secure` ka samman hota hai, `__Host-` http par
  refuse hoti hai, aur 3xx/error jawab se cookie nahi rakhi
  jati. Redirect follow nahi hota (3xx = `ProtocolError`).
- **Base URL:** sirf `http(s)://host[:port]` — userinfo, path,
  query, fragment refuse. `http://` sirf loopback
  (localhost/127.x/::1) par; dusre host ke liye https.
- **Timeout/cap:** overall deadline body ko bhi bandhti hai
  (stream wrapper ka timeout har read par bachi deadline se
  phir set hota hai; ek read ki granularity tak farq mumkin
  hai). JSON/error/download/export body cap 16 MiB
  (`PayloadTooLargeError`), SSE line/event cap 1 MiB, SSE
  `retry:` hint 250ms-30s mein bandha hai. **Timeout does not
  mean not-committed:** likhne wali request timeout ho to pehle
  check karo ki row/import ban gaya kya, phir hi dobara bhejo —
  warna duplicate ban sakta hai.

## Test / Conformance

```bash
php tests/gharbase_test.php        # offline unit tests (PHP chahiye)
python3 conformance_check.py       # static + live-shape, bina PHP ke
```

Conformance harness canonical server ko localhost par chalata hai,
nakli data istemaal karta hai, koi external call nahi karta.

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
