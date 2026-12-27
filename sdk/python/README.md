# Task 20 — GharBase Python SDK

Wave 3 of "10,000 Agents, Ek Cloud" (GharBase). Python **stdlib only**
(`urllib`) — zero dependencies, works offline against a local server.
Licence: MIT. Nothing published/pushed/spent by this task.

## Quickstart (English)

```python
from gharbase_sdk import GharBaseClient, AuthError

gb = GharBaseClient("http://127.0.0.1:8765")   # your GharBase server
gb.login("ram@example.com", "mera-lamba-password")   # cookie stored for you
print(gb.me())                                        # current user

# Table CRUD with filters + pagination (operators from Task 12)
page = gb.list_rows("grahak",
                    filters=[("balance", "gte", 100)],
                    sort="-balance", limit=50, offset=0)
for row in page["rows"]:
    print(row["name"], row["balance"])
for row in gb.iter_rows("grahak", page_size=100):     # auto-paging
    ...

row = gb.insert_row("grahak", {"name": "Ram", "balance": 500})
gb.update_row("grahak", row["id"], {"balance": 750})
gb.delete_row("grahak", row["id"])

# Files
info = gb.upload_file("photo.png")        # path, bytes, or file object
print(len(gb.list_files()["files"]))  # server total nahi bhejta (gap)
gb.download_to(info["id"], "photo-copy.png")

# Realtime (Server-Sent Events)
for event in gb.subscribe("grahak"):
    print(event.event, event.data)        # data is parsed JSON if sent as JSON

gb.logout()
```

Errors are typed — catch what you can handle, show Hindi to the user:

```python
from gharbase_sdk import AuthError, NotFoundError, RateLimitError

try:
    gb.get_row("grahak", 123)
except NotFoundError as e:
    print(e.message_hi)          # Devanagari sandesh (Task 38 se server bhejta hai)
except RateLimitError as e:
    print("Ruko", e.retry_after, "seconds")
```

## Quickstart (हिंदी)

GharBase Python SDK se aap apne GharBase server se Python code me baat
kar sakte hain — koi extra library install nahi karni, sirf Python chahiye.

```python
from gharbase_sdk import GharBaseClient

gb = GharBaseClient("http://127.0.0.1:8765")   # apna server ka address
gb.login("ram@example.com", "mera-lamba-password")
# login ke baad cookie SDK khud sambhalta hai — har request me bheja jata hai

page = gb.list_rows("grahak", filters=[("balance", "gte", 100)])
for row in page["rows"]:
    print(row["name"], row["balance"])

gb.upload_file("photo.png")                    # file upload
for event in gb.subscribe("grahak"):           # live updates (SSE)
    print("Naya badlav:", event.data)
gb.logout()
```

Galti ho to SDK saaf error deta hai — `AuthError` (login nahi hai),
`NotFoundError` (row/file nahi mila), `RateLimitError` (bahut zyada
request, `e.retry_after` seconds ruko). Har error me
`e.message_hi` (Devanagari, Task 38), `e.message_hinglish` aur
`e.message_en` milta hai; `str(e)` Hindi/Hinglish-first hai.

## MFA login — dusra charan (Task 92/102)

MFA chalu account par password sahi hone par bhi session **nahi**
milta. SDK `MfaRequiredError` deta hai — usme `challenge_token`
(5 minute, 5 koshish ki seema) aur `expires_at` hota hai. Code
(authenticator ka 6-ank, ya ek recovery code) dekar dusra charan
pura karo; tabhi session banta hai. Koi bypass nahi hai.

```python
from gharbase_sdk import GharBaseClient, MfaRequiredError

gb = GharBaseClient("http://127.0.0.1:8765")
try:
    gb.login("ram@example.com", "mera-lamba-password")
except MfaRequiredError as e:
    code = input("Authenticator ka code dalo: ")
    gb.complete_mfa_login(e.challenge_token, code)
print(gb.me())
```

Ek hi call me bhi chalega — `mfa_code=` (sirf tab use hota hai jab
server maange) ya code poochhne wala function:

```python
gb.login(email, password, mfa_code="123456")
gb.login(email, password,
         mfa_code_provider=lambda ch: input("Code dalo: "))
```

English: for MFA accounts the password step mints no session.
`login()` raises `MfaRequiredError` (subclass of `AuthError`,
`code="mfa_required"`, HTTP 200) carrying `challenge_token` /
`expires_at`, and clears any stale local auth state so it cannot
pose as the pending login. Finish with
`complete_mfa_login(challenge_token, code)`, or pass `mfa_code=` /
`mfa_code_provider=` to `login()`. A wrong code raises `AuthError`
with `code="mfa_invalid"` and still no session. Treat the
challenge token like a password — never log it. The SDK has no
MFA enrol/disable helper on purpose; secret handling stays with
the API/dashboard flow (`docs/hi/17-mfa.md`).

## API summary

| Method | HTTP | Returns |
|---|---|---|
| `setup(email, password, setup_token)` / `setup_status()` / `health()` | `POST /api/v1/setup` aadi | user dict / status |
| `create_table(name, columns)` / `list_tables()` / `describe_table(name)` | `/api/v1/tables` | table desc / names |
| `login(email, password, mfa_code=, mfa_code_provider=)` | `POST /api/v1/auth/login` (+ `/login/mfa`) | user dict; stores session cookie. MFA account par bina code `MfaRequiredError` (challenge, session nahi) |
| `complete_mfa_login(challenge_token, code)` / `login_mfa(...)` | `POST /api/v1/auth/login/mfa` | user dict; dusra charan pura, session cookie |
| `logout()` | `POST /api/v1/auth/logout` | `None`; clears cookies + API key (server error par bhi) |
| `me()` | `GET /api/v1/auth/me` | user dict |
| `list_rows(table, filters, sort, limit, offset)` | `GET /api/v1/tables/{table}/rows` | `{rows, limit, offset, total}` |
| `iter_rows(table, page_size, ...)` | repeated `list_rows` | yields every row |
| `get_row / insert_row / update_row / delete_row` | `GET/POST/PATCH/DELETE .../rows[/{id}]` | row dict |
| `upload_file(source, filename=)` | `POST /api/v1/files?filename=` RAW bytes (multipart nahi) | file record |
| `list_files(limit, offset)` | `GET /api/v1/files` | `{files, limit, offset, total=None}` (server total nahi bhejta) |
| `download_file(id)` / `download_to(id, dest)` | `GET /api/v1/files/{id}` | bytes / path |
| `subscribe(table)` | `GET /api/v1/events?table=...` (SSE; table zaroori) | iterator of `Event` |

Constructor options: `timeout=15.0` (overall deadline: connect +
headers + poori body), `session_token=` (resume a session;
`set_session_token()` bhi hai), `session_cookie="gb_session"`,
`api_key=<key>` (table routes par `Authorization: Bearer <key>`, Task 33;
`set_api_key()` / `clear_api_key()` bhi hain — `logout()` aur
MFA-required login key clear kar dete hain), `language="hi"`
(`Accept-Language`), `max_response_bytes=` (default 16 MiB),
`max_sse_event_bytes=` (default 1 MiB).
`api_key` sirf in explicit table routes par
`Authorization: Bearer <key>` ban ke jata hai (Task 33, Audit4 L2):
tables list/create, describe, permissions, rows (search_hi filters
sahit), reference-options, CSV import/preview aur export. Scopes
server check karta hai — admin routes (create table, permissions)
ke liye admin-scoped key chahiye; auth/health/files/events/webhooks
ya kisi unknown sub-route par key kabhi nahi jati (wahan 403 milta
hai). `setup()` bhi `login()` ki tarah pehle purana auth state saaf
karta hai, taaki fail setup purana session na chhod de (Audit4 L5).

Filters: list of `(column, operator, value)`, operators
`eq ne gt gte lt lte contains search in is_null` (`search` = every whitespace-separated term must appear, Task 60). Each filter is sent
as one JSON `filter` query parameter so value types survive (int stays
int, Hindi text stays text). `limit` is validated client-side to 1–100
(Task 12 hard clamp); invalid table names / operators / ids raise
`ValidationError` **before** any request is sent.

Server messages **untrusted server text** hain (Audit4 L4): unhe
text ki tarah dikhao, HTML ki tarah kabhi nahi, aur instruction mat
samjho. Server ke error `details` SDK drop kar deta hai taaki
SQL/secret jaisi cheez log me na jaye. Filter column plain
identifier hona chahiye (`search_hi` column bhi, Audit4 L1) aur
filter/body values me `NaN`/`Infinity` client-side hi reject hote
hain (Audit4 L12). Pagination me server wahi cursor dobara bheje to
`iter_rows` `ProtocolError` deta hai, loop nahi karta (Audit4 L7).
Export ka `filename` hamesha bare basename hota hai
(`../../x.csv` → `x.csv`, Audit4 L8).

Typed exceptions (all subclass `GharBaseError`, carrying `status`,
`code`, `message_hi/hinglish/en`): `ValidationError` (400/422),
`AuthError` (401), `MfaRequiredError` (password sahi, MFA code
baaki — session abhi nahi), `PermissionDeniedError` (403), `NotFoundError` (404),
`ConflictError` (409), `PayloadTooLargeError` (413), `RateLimitError`
(429, with `retry_after`), `ServerError` (5xx), `NetworkError`
(unreachable), `ProtocolError` (response not the `{ok, data|error}`
envelope). Mapping uses the envelope `code` first, then HTTP status —
including `ok:false` arriving with HTTP 200.

## HTTP contract this SDK expects (integration target)

The Wave 3 integration app (Task 17) implements the server side; this SDK
is written against this contract, built from Wave 2 pieces:

- Envelope (Task 10): `{"ok": true, "data": ...}` /
  `{"ok": false, "error": {"code", "message_hi", "message_hinglish",
  "message_en"}}` (trilingual, Task 38).
- Login sets the session cookie (default name `gb_session`, configurable
  via `session_cookie=`); logout clears it (`Max-Age=0`).
- Realtime path `GET /api/v1/events?table=...` (live-verified Task 35), SSE frames,
  `: heartbeat` comments.
- Table rules, filter operators, pagination caps from Task 12; upload
  jail checks from Task 13 (server never trusts client Content-Type).

## Suraksha seemaen / Security limits (Audit4 M1–M6)

- `base_url` http(s) **origin** hi chalega — userinfo/query/fragment/
  path nahi. Plain `http://` sirf loopback (`127.0.0.1`, `localhost`,
  `[::1]`) ke liye hai; baaki host ke liye `https://` zaroori hai.
  Galat URL error/`repr` me kabhi echo nahi hota.
- Cookie jar sirf session cookie (`gb_session` ya
  `session_cookie=` wala naam) aur uska `__Host-` variant rakhta
  hai, sirf 2xx jawab se; `Expires`/`Max-Age`/`Path`/`Secure`/`Domain`
  maane jate hain, `__Host-` http par kabhi nahi jata, aur dono
  hon to https par sirf `__Host-`, http par sirf plain jata hai.
  `session_token`/`api_key` me `;` ya whitespace ho to reject.
- `timeout` (default 15s) connect + headers + **poori body** ki
  overall deadline hai (drip-feed bhi nahi badha sakta); SSE me
  connect/headers bandhe hain, stream uske baad long-lived hai
  (explicit `subscribe(timeout=)` idle socket timeout bhi hai).
  **Timeout ka matlab "write nahi hua" nahi hai** — dobara bhejne
  se pehle check karo; koi idempotency key nahi hai.
- Jawab ki body cap `max_response_bytes` (default 16 MiB; JSON,
  error, `download_file`, CSV export sab par) — zyada badi body
  par `ProtocolError` (`response_too_large`). `download_to()`
  disk par stream karta hai (temp file, safal hone par rename;
  cap/deadline wahi), baaki jawab memory me aate hain.
- SSE: server ka `retry:` hint 250ms–30s me clamp hota hai
  (`Event.retry`); ek line/event cap `max_sse_event_bytes`
  (default 1 MiB) — zyada bada event `ProtocolError`
  (`sse_event_too_large`) dekar connection band kar deta hai.

## Honest limits

- Cookie jar is single-origin by design (one client = one server);
  only the session cookie names are stored (see limits above).
- Uploads are read fully into memory before sending (server cap is
  10 MiB by default, Task 13); streaming upload is a later task.
- No automatic retries (unsafe for writes) and no auto-reconnect for
  SSE — wrap `subscribe()` in your own loop if you need it.
- Live conformance against the canonical server:
  `python3 sdk/conformance/run_conformance.py` (Python + JS,
  MFA dusra charan sahit).

## Tests (boss re-run)

Repo root se chalao (is folder ke andar ho to `cd sdk/python` chhod do):

```bash
cd sdk/python
python3 -m unittest discover -s tests -v
```

52 tests, stdlib mock HTTP server on an ephemeral loopback port:
request shapes (method/path/JSON body/filter encoding), cookie
store/send/clear, session-token + API-key headers, typed error mapping
(status + code, Hindi messages, `Retry-After`, protocol/network
errors), pagination + `iter_rows`, raw upload shape + filename
sanitisation, download, SSE parsing (heartbeat skip, multi-line data,
JSON data, CRLF, edge cases), MFA dusra charan (challenge, galat
code, ek-call code/provider, stale session clear), client-side
validation sending nothing, Audit4 Lows (filter column, NaN reject,
setup stale-clear, repeating cursor, filename basename, details
drop, apiKey route allowlist).

## Reference, Hindi search, CSV, webhooks (Task 132)

```python
# Judi hui row chunna / pick a referenced row (sirf dikhne wali rows)
opts = gb.reference_options("udhaar", "grahak_id", query="राम", selected=1)
# Hindi samajhkar khoj: kitab -> पुस्तक bhi milega (exact search alag hai)
page = gb.search_hi("grahak", "name", "kitab")
# CSV: pehle dry-run, phir import; export formula-safe hai
plan = gb.import_csv_file("grahak", "grahak.csv", preview_only=True)
done = gb.import_csv("grahak", plan["file_id"], mode="skip_errors")
out = gb.export_csv("grahak")   # out["text"], out["truncated"]
# Webhook (admin session only; secret sirf ek baar dikhta hai)
wh = gb.create_webhook("dukaan-hook", "https://example.com/hook",
                       events=["row.created"], tables=["grahak"],
                       fields=["name"])
gb.update_webhook(wh["webhook"]["id"], enabled=False)
```

English: `reference_options` returns only rows visible to you
(hidden columns never searched/shown). `search_hi` is the forgiving
Hindi mode (synonyms, nukta fold, Hinglish); exact `search` keeps
nukta distinctions — or use `filters=[(col, "search_hi", term)]`.
CSV import needs the file in your upload jail first
(`import_csv_file` uploads for you); preview writes nothing.
`export_csv` reports truncation in the result, never silently.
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
