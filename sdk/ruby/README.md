# GharBase Ruby SDK — Ek laptop, pura cloud

Ruby se apne GharBase server se baat karo: login/MFA, tables,
Hindi khoj (`search_hi`), files, CSV, webhooks aur realtime.
Sirf Ruby standard library (`net/http`) — **zero gems**, koi
`gem install` nahi chahiye. Ruby 3.0+.

> **Imaandaar seema (Task 172):** ye SDK us machine par likha gaya
> jahan Ruby maujood nahi tha (`ruby: command not found`),
> isliye Ruby code wahan run karke prove **nahi** hua. Wire
> shapes (cookie + CSRF, filter encoding, raw upload, SSE, MFA
> dusra kadam, `search_hi`) Python conformance harness se asli
> canonical server par prove hain:
> `python3 sdk/ruby/conformance_check.py`. Ruby wali machine par
> pehla kadam: `cd sdk/ruby && ruby -Ilib test/gharbase_test.rb`.
> Kuch publish nahi hua hai; gemspec sirf local hai, RubyGems par
> kuch nahi gaya.

## Shuruaat / Quick start

Repo ke andar se seedha use karo:

```ruby
$LOAD_PATH.unshift("sdk/ruby/lib") # ya ruby -I sdk/ruby/lib
require "gharbase"

gb = GharBase::Client.new("http://127.0.0.1:8765")
gb.login("ram@example.com", "mera-lamba-password")
page = gb.list_rows("grahak",
                    filters: [["balance", "gte", 100]],
                    sort: "-balance", limit: 50)
page["rows"].each do |row|
  puts "#{row['name']} #{row['balance']}"
end
```

Ya apne Gemfile mein local path se:

```ruby
gem "gharbase", path: "sdk/ruby"
```

## Login aur MFA

Password sahi hone par bhi MFA wale account ka session turant
nahi banta. Bina code ke `login` `GharBase::MfaRequiredError`
deta hai (challenge token ke saath); phir:

```ruby
begin
  user = gb.login(email, password)
rescue GharBase::MfaRequiredError => e
  user = gb.complete_mfa_login(e.challenge_token, code)
end
```

Ya ek hi call mein: `mfa_code: "123456"`, ya
`mfa_code_provider: ->(challenge) { ... }` jo challenge lekar
code de. Challenge token ko password jaisa rakho — log kabhi mat
karo. Koi bypass nahi hai: session tabhi banta hai jab server
dusra kadam maan le.

Session resume: `GharBase::Client.new(url, session_token: token)`
— CSRF token pehli mutation se pehle `/auth/me` se khud aa
jayega. API key: `api_key: key` — key sirf table routes par
jaati hai, baaki routes par server 403 deta hai isliye SDK wahan
bhejta hi nahi. `logout` aur MFA-required login API key bhi
saaf kar dete hain (Audit4 M1); phir chahiye to `set_api_key(key)`
dobara karo, `clear_api_key` se khud hata sakte ho.

`base_url` sirf origin hona chahiye
(`https://example.com` ya `http://127.0.0.1:8765`) — userinfo,
query, fragment ya path nahi chalega, aur plain `http` sirf
loopback (localhost/127.x/::1) par chalega taaki password/session
cleartext na jaye (M3). Cookie jar sirf session cookie rakhta
hai, sirf 2xx jawab se; `__Host-` cookie http par nahi jaati
(M2). HTTPS par certificate verification hamesha on hai;
redirects follow nahi hote.

`timeout:` connect + headers + poori body ka overall deadline
hai (M5) — timeout ka matlab ye nahi ki write hua hi nahi;
dobara bhejne se pehle check karo, idempotency key nahi hai.
Response body 16 MiB par capped hai (`max_response_bytes:`) aur
ek SSE line/event 1 MiB par (`max_sse_event_bytes:`); isse badi
file download/export SDK mana kar dega (M6). SSE `retry:` hint
250–30000 ms mein clamp hota hai (M4).

## Tables, filters, Hindi khoj

- `list_rows`, `each_row` (block ya Enumerator, cursor paging
  khud), `get_row`, `insert_row`, `update_row`, `delete_row`
- `list_tables`, `create_table`, `describe_table`,
  `set_table_permissions` (admin; table deny-by-default hoti hai)
- Filter operators: `eq ne gt gte lt lte contains search
  search_hi in is_null` — value JSON bankar jaati hai, isliye
  number number rehta hai aur Hindi text Hindi.
- `search_hi("kitabein", "title", "kitab")` — किताब से
  पुस्तक/kitab/book bhi milega, क़िला/किला ek ho jayenge.
  Sirf isi mode mein; exact `search`/`contains` nukta ka farq
  rakhta hai.
- `reference_options` — reference column ka picker; sirf wahi
  rows jo tumhe dikhne ki ijaazat hai, chhipe column kabhi nahi.

Dusre ki row `GharBase::NotFoundError` deti hai, missing row
jaisi hi — ye jaan-bujhkar hai (IDOR bandish).

## Files, CSV, webhooks, realtime

- `upload_file("note.txt", bytes)` — raw body, multipart nahi.
  Extension allowlist client par bhi check hoti hai
  (png/jpg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx); server magic
  bytes aur quota phir check karta hai.
  `upload_file_from_path(path)` local file ke liye hai.
- `list_files`, `download_file`, `download_to`, `delete_file`
- `preview_csv_import` (dry-run, kuch likha nahi jata),
  `import_csv`, `import_csv_bytes`, `export_csv` — export
  formula-safe hai aur truncation `export["truncated"]` mein
  dikhta hai, chhupa nahi.
- Webhooks (admin session): `list_webhooks`, `create_webhook`,
  `get_webhook`, `update_webhook`, `delete_webhook`,
  `rotate_webhook_secret`, `test_webhook`. Signing secret ek hi
  baar dikhta hai. URL public HTTPS hona chahiye; private/local
  pata server Hindi error ke saath rok deta hai.
- `subscribe("kitabein") { |event| ... }` — SSE stream;
  `row.created / row.updated / row.deleted` events. Ye call
  block karti hai jab tak server band na kare ya block se
  `break` na karo. Ek Client par ek hi stream chalao. Table ka
  naam zaroori hai; all-tables stream server par hai hi nahi.

## Errors

Sab error `GharBase::Error` se bante hain; typed subclass rescue
karo: `ValidationError`, `AuthError`, `MfaRequiredError`,
`PermissionDeniedError`, `NotFoundError`, `ConflictError`,
`PayloadTooLargeError`, `RateLimitError` (`retry_after` seconds
ke saath), `ServerError`, `NetworkError`, `ProtocolError`.

`error.message` Hindi-first hai (`message_hi`, phir Hinglish,
phir English) kyunki padhne wala dukaan wala hai; `message_en`
logs ke liye alag rakha hai.

## English summary

Standard-library-only Ruby client for a self-hosted GharBase
server: cookie+CSRF auth with TOTP MFA second step, table CRUD
with typed filters and cursor paging, Hindi-aware `search_hi`,
reference picker options, jailed raw-body file upload, CSV
import/export, SSRF-guarded webhook admin, and SSE realtime.
Audit4 Mediums M1–M6 parity (Task 190): API key cleared on
logout/MFA-required, session-only cookie jar from 2xx only,
origin-only base URL with loopback-only http, SSE retry clamp,
overall timeout deadline, and 16 MiB / 1 MiB buffering caps.
Known limit, stated plainly: written on a machine without Ruby,
so running the Ruby code is not yet proven there — run
`ruby -Ilib test/gharbase_test.rb` first on a Ruby machine; wire
shapes are proven against the real server by
`conformance_check.py`. Nothing is published to RubyGems; the
gemspec is local only.

Licence: MIT (see repo `LICENSE`).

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
