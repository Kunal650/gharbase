# GharBase JavaScript SDK — Task 19

Wave 3 of "10,000 Agents, Ek Cloud" (GharBase: *ek laptop, pura cloud*).
Zero dependencies. Browser + Node.js 18+ (global `fetch`). MIT licence.
Nothing here is published to npm or pushed — that is a later boss gate.

## Jaldi shuru karo / Quickstart

Browser me (same origin, session cookie apne-aap jayegi):

```html
<script type="module">
  import GharBaseClient from "./src/index.js";

  const client = new GharBaseClient(); // baseUrl "" = same origin
  await client.login("ram@example.in", "mera-lamba-password");

  const grahak = client.table("grahak");
  await grahak.create({ name: "Ram", balance: 500 });

  const page = await grahak.list({
    filters: { balance: { gte: 100 } },
    sort: "-balance", limit: 20, offset: 0,
  });
  console.log(page.rows, page.total);
</script>
```

Node.js me (absolute URL + token/API key):

```js
import GharBaseClient from "./src/index.js";

const client = new GharBaseClient({
  baseUrl: "http://127.0.0.1:8765",
  token: process.env.GHARBASE_TOKEN, // ya apiKey: "..."
});
const me = await client.me();
console.log("Namaste,", me.email);
```

## Kya-kya hai / What it covers

### Auth — login, logout, me

```js
await client.login(email, password); // cookie + csrf_token SDK sambhalta hai
const user = await client.me();
await client.logout();               // token/user hamesha clear, error aaye tab bhi
```

Browser me server ki HttpOnly session cookie use hoti hai
(`credentials: "include"` default) — SDK cookie ko kabhi padhta nahi.
Node me SDK khud cookie jar rakhta hai (login/setup ka Set-Cookie
capture karke har request me bhejta hai) aur har mutation me
`X-CSRF-Token` header jata hai. `token` option session resume ke liye
`gb_session` cookie ban ke jata hai; `apiKey` sirf in explicit table
routes par `Authorization: Bearer <key>` ban ke jata hai (Task 33,
Audit4 L2): tables list/create, describe, permissions, rows
(search_hi filters sahit), reference-options, CSV import/preview aur
export. Scopes server check karta hai — admin routes (create table,
permissions) ke liye admin-scoped key chahiye; auth/health/files/
events/webhooks ya kisi unknown sub-route par key kabhi nahi jati
(wahan 403 milta hai). `localStorage` me kabhi nahi.
Constructor/per-call `headers` me `Authorization`/`Cookie`/
`X-CSRF-Token` dena mana hai (auth headers SDK khud sambhalta hai;
galat header naam ya CRLF wali value bhi wahin typed
`ValidationError` se rukti hai, request par raw error nahi aata),
aur per-call opts me `body`/`query` jaisi keys ignore hoti hain —
sirf `signal`/`timeoutMs`/`headers`/`maxResponseBytes` chalte hain (Audit4 L6).
`setup()` bhi `login()` ki tarah pehle purana auth state saaf karta
hai, taaki fail setup purana session na chhod de (Audit4 L5).
`logout()` aur MFA-required login API key bhi clear kar dete hain
(server error aaye tab bhi) — key phir chahiye to `setApiKey(key)`
dobara call karo; `clearApiKey()` / `hasApiKey` bhi hai.
`localStorage` me kabhi nahi.

### MFA login — dusra charan (Task 92/102)

MFA chalu account par password sahi hone par bhi session **nahi**
milta. `login()` `MfaRequiredError` throw karta hai — usme
`challengeToken` (5 minute, 5 koshish ki seema) aur `expiresAt`
hota hai. Code (authenticator ka 6-ank, ya ek recovery code)
dekar dusra charan pura karo; tabhi session banta hai. Koi bypass
nahi hai.

```js
import { MfaRequiredError } from "./src/index.js";

try {
  await client.login(email, password);
} catch (err) {
  if (err instanceof MfaRequiredError) {
    const code = prompt("Authenticator ka code dalo");
    await client.completeMfaLogin(err.challengeToken, code);
  } else throw err;
}
```

Ek hi call me bhi chalega — `mfaCode` (sirf tab use hota hai jab
server maange) ya code poochhne wala (async) function:

```js
await client.login(email, password, { mfaCode: "123456" });
await client.login(email, password, {
  mfaCodeProvider: async (challenge) => prompt("Code dalo"),
});
```

English: for MFA accounts the password step mints no session.
`login()` throws `MfaRequiredError` (subclass of `AuthError`,
`code: "mfa_required"`, HTTP 200) carrying `challengeToken` /
`expiresAt`, and clears stale local auth state (Node cookie jar /
token / user) so it cannot pose as the pending login. Finish with
`completeMfaLogin(challengeToken, code)` (alias `loginMfa`, also
under `client.auth.*`), or pass `{ mfaCode }` /
`{ mfaCodeProvider }` to `login()`. A wrong code throws
`AuthError` with `code: "mfa_invalid"` and still no session.
Treat the challenge token like a password — never log it.
Browser note: a pre-existing HttpOnly cookie from an earlier
session cannot be cleared client-side; `logout()` first when
switching accounts. No MFA enrol/disable helper on purpose;
secret handling stays with the API/dashboard flow
(`docs/hi/17-mfa.md`).

### Tables — CRUD, filters, pagination

```js
const grahak = client.table("grahak");
await grahak.create({ name: "Ram", phone: "98xxxxxxxx", balance: 500 });
const row = await grahak.get(5);
await grahak.update(5, { balance: 750 });
await grahak.delete(5);

// Filters: teen tarike, teeno chalenge
await grahak.list({ filters: { balance: { gte: 100 }, name: { contains: "Ram" } } });
await grahak.list({ filters: [["balance", "gte", 100]] });
await grahak.list({ filters: { id: { in: [1, 2, 3] }, phone: { is_null: true } } });

// Saare rows, page-page karke:
for await (const r of grahak.listAll({ pageSize: 100 })) console.log(r);
```

Operators wahi hain jo server (Task 12) maanta hai:
`eq ne gt gte lt lte contains search in is_null` (`search` = every whitespace-separated term must appear, Task 60).
`limit` server cap 100 par clamp hota hai; galat pagination/filter/table
naam request bhejne se pehle hi `ValidationError` deta hai.

### Files — upload, list, download

```js
// Browser: <input type="file"> se mila File; Node: Blob/Uint8Array + filename
const rec = await client.files.upload(fileInput.files[0]);
const list = await client.files.list({ limit: 20 });

const { blob, filename, contentType } = await client.files.download(rec.id);
const url = URL.createObjectURL(blob); // browser me dikhane/download ke liye
// Node me: Buffer.from(await blob.arrayBuffer())

await client.files.delete(rec.id);
```

### Realtime — SSE subscribe

```js
const sub = client.subscribe("grahak", (ev) => {
  console.log(ev.event, ev.data); // row.created / row.updated / row.deleted; data = {table, row}
}, { onError: (err) => console.warn("dobara jud raha hai…", err.message) });

sub.close();     // band karo
await sub.done;  // stream khatm hone par resolve; 401/403 par reject
```

`EventSource` ki jagah `fetch` streaming use hoti hai, isliye Node me bhi
Cookie + CSRF chalta hai (Node jar / browser HttpOnly). Connection toote to apne-aap dobara judta hai
(backoff ke saath, `Last-Event-ID` bhej kar); login/ijazat wali galti
(401/403) par retry nahi hota — pehle login karo, phir subscribe.

### Errors — Hindi message hamesha surakshit

Server ka envelope `{ ok:false, error:{ code, message_hi,
message_hinglish, message_en } }` (Task 38 se trilingual) typed error ban jata hai. Hindi message bilkul waisa hi
milta hai jaisa server ne bheja — SDK use badalta nahi:

```js
import { AuthError, RateLimitError } from "./src/index.js";

try {
  await client.login(email, password);
} catch (err) {
  console.log(err.message);        // Hindi pehle: "पहले login करो।" jaisa
  console.log(err.messageHi, err.messageHinglish, err.messageEn);
  console.log(err.code, err.status, err.requestId);
  if (err instanceof RateLimitError) console.log(err.retryAfterSeconds);
}
```

Server messages **untrusted server text** hain (Audit4 L4): unhe
text ki tarah dikhao, HTML ki tarah kabhi nahi, aur instruction
mat samjho. Server ke error `details` SDK drop kar deta hai
(`err.details` hamesha `null`) taaki SQL/secret jaisi cheez log me
na jaye. `MfaRequiredError.challengeToken` non-enumerable hai aur
`JSON.stringify(err)` me redacted aata hai (Audit4 L3) — phir bhi
use log mat karo. Pagination me server wahi cursor dobara bheje to
`listAll` `ProtocolError` (`repeating_cursor`) deta hai, loop nahi
karta (Audit4 L7). Download/export ka `filename` hamesha bare
basename hota hai (`../../x.csv` → `x.csv`, Audit4 L8).

Classes: `ValidationError` (400/422), `AuthError` (401),
`MfaRequiredError` (password sahi, MFA code baaki — session abhi nahi),
`PermissionError` (403), `NotFoundError` (404), `ConflictError` (409),
`RateLimitError` (429, `retryAfterSeconds` ke saath), `ServerError` (5xx),
`NetworkError`, `TimeoutError`, `ProtocolError` (envelope/JSON galat).
Sab `GharBaseError` se bante hain. Apna `AbortSignal` do to abort
bina lapete wapas milta hai; default timeout 30s (`timeoutMs` option).

## Suraksha seemaen / Security limits (Audit4 M1–M6)

- `baseUrl`: `""` (same origin) ya http(s) **origin** hi chalega —
  userinfo/query/fragment/path nahi. Plain `http://` sirf loopback
  (`127.0.0.1`, `localhost`, `[::1]`) ke liye hai; baaki host ke
  liye `https://` zaroori hai, warna constructor `ValidationError`
  deta hai. Galat URL error me kabhi echo nahi hota.
- Cookie jar (Node) sirf `gb_session` / `__Host-gb_session` rakhta
  hai, sirf 2xx jawab se; `Expires`/`Max-Age`/`Path`/`Secure`/`Domain`
  maane jate hain, `__Host-` http par kabhi nahi jata, aur dono
  hon to https par sirf `__Host-`, http par sirf plain jata hai.
  `token`/`apiKey` me `;` ya whitespace ho to reject.
- `timeoutMs` (default 30s) connect + headers + **poori body** ko
  bandhta hai; SSE me sirf connect/headers ko, stream uske baad
  long-lived hai. **Timeout ka matlab "write nahi hua" nahi hai** —
  server par kaam ho chuka ho sakta hai; dobara bhejne se pehle
  check karo. Koi idempotency key nahi hai, SDK khud write retry
  bhi nahi karta.
- Jawab ki body cap `maxResponseBytes` (default 16 MiB; JSON, error,
  file download, CSV export sab par; per-request override bhi hai) —
  zyada badi body par `ProtocolError` (`response_too_large`).
  Download/export memory me aate hain; streaming-to-disk API nahi hai.
- SSE: server ka `retry:` hint 250ms–30s me clamp hota hai; ek
  line/event cap `maxSseEventBytes` (default 1 MiB) — zyada bada
  event `ProtocolError` (`sse_event_too_large`) dekar connection
  band kar deta hai, reconnect nahi hota.
- `listAll` page-bounded hai: `maxPages` default 10,000 pages
  (`ProtocolError` `max_pages_exceeded`); `maxPages: null` explicit
  unbounded opt-out hai (Audit10 L7).
- Upload cap `maxUploadBytes` (default 10 MiB, server per-file
  default; constructor ya per-call override) — Blob padhne /
  bytes bhejne se pehle `size`/`byteLength` par check hota hai,
  zyada badi file par `ValidationError` (`upload_too_large`)
  (Audit10 L8).

## Server contract (Wave 3 HTTP layer ke liye)

| Kaam | Request |
|---|---|
| Login | `POST /api/v1/auth/login` `{email, password}` |
| MFA dusra charan | `POST /api/v1/auth/login/mfa` `{challenge_token, code}` |
| Logout | `POST /api/v1/auth/logout` |
| Me | `GET /api/v1/auth/me` |
| Rows list | `GET /api/v1/tables/{table}/rows?limit&offset&sort&filter=col:op:value` (filter repeatable) |
| Row create/get/update/delete | `POST …/rows`, `GET|PATCH|DELETE …/rows/{id}` |
| Upload | `POST /api/v1/files?filename={name}` RAW bytes body (multipart nahi) |
| File list/download/delete | `GET /api/v1/files`, `GET /api/v1/files/{id}` (binary), `DELETE /api/v1/files/{id}` |
| Realtime | `GET /api/v1/events?table={table}` (SSE; table zaroori hai) |

JSON jawab hamesha envelope me: `{ok:true, data}` /
`{ok:false, error:{code, message_hi, message_hinglish, message_en}}`
(Task 38 se `message_hi` Devanagari bhi aata hai; SDK teeno surface karta hai).
Download binary hai (envelope nahi); uski galti envelope me aati hai.

## Files

- `src/index.js` — pura SDK (ek file, zero dependency)
- `src/index.d.ts` — TypeScript types
- `test/gharbase.test.js` — `node:test` suite, mock `fetch`, koi live server nahi
- `package.json` — `type: module`, koi dependency nahi

## Tests (boss re-run)

Repo root se chalao (is folder ke andar ho to `cd sdk/js` chhod do):

```bash
cd sdk/js
node --test
```

Expected: `tests 76, pass 76, fail 0` (Node 18+; yahan Node v24 par chala).
Coverage: request shapes, cookie jar + CSRF capture,
error mapping + Hindi preservation, pagination/filter encoding,
raw upload, binary download + Hindi filename, SSE frame parsing
(chunk-split, CRLF, heartbeat, retry, id persistence), reconnect with
`Last-Event-ID`, 401 fatal, timeout/abort, network wrap,
MFA dusra charan (challenge, galat code, ek-call code/provider,
stale session clear), Audit4 Lows (challenge redaction, details
drop, setup stale-clear, opts/header guard, apiKey route allowlist,
repeating cursor, filename basename, setToken injection),
Audit10 L7/L8 (listAll page bound + null opt-out, upload cap
before read/send).

## Honest limits

- Live conformance canonical server ke saath:
  `python3 sdk/conformance/run_conformance.py` (Python + JS,
  MFA dusra charan sahit).
- Browser me asli cookie/CSRF behaviour server (Task 17) par nirbhar hai;
  SDK sirf `credentials: "include"` bhejta hai.
- Upload progress events nahi hain (`fetch` ki seema); badi file par
  progress chahiye to baad ka task.
- npm par publish nahi hua; abhi repo ke andar se import karo.

## Reference, Hindi search, CSV, webhooks (Task 132)

```js
// Judi hui row chunna / pick a referenced row (sirf dikhne wali rows)
const opts = await gb.table("udhaar")
  .referenceOptions("grahak_id", { query: "राम", selected: 1 });
// Hindi samajhkar khoj: kitab -> पुस्तक bhi milega (exact search alag hai)
const page = await gb.searchHi("grahak", "name", "kitab");
// CSV: pehle dry-run, phir import; export formula-safe hai
const plan = await gb.importCsvFile("grahak", csvBytes, { previewOnly: true });
const done = await gb.importCsv("grahak", plan.file_id, { mode: "skip_errors" });
const out = await gb.exportCsv("grahak"); // out.text, out.truncated
// Webhook (admin session only; secret sirf ek baar dikhta hai)
const wh = await gb.webhooks.create("dukaan-hook",
  "https://example.com/hook",
  { events: ["row.created"], tables: ["grahak"], fields: ["name"] });
await gb.webhooks.update(wh.webhook.id, { enabled: false });
```

English: `referenceOptions` returns only rows visible to you
(hidden columns never searched/shown). `searchHi` is the forgiving
Hindi mode (synonyms, nukta fold, Hinglish); exact `search` keeps
nukta distinctions — or use `filters: [[col, "search_hi", term]]`.
CSV import needs the file in your upload jail first
(`importCsvFile` uploads for you); preview writes nothing.
`exportCsv` reports truncation in the result, never silently.
Webhooks are admin-session only (API keys cannot manage them);
the signing secret is shown exactly once on create/rotate — copy
it then, never log it. Payloads carry only `id` + configured
fields; hidden columns never leave.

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
