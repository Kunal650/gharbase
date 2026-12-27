# GharBase Go SDK — Ek laptop, pura cloud

Go se apne GharBase server se baat karo: login/MFA, tables,
Hindi khoj (`search_hi`), files, CSV, webhooks aur realtime.
Sirf Go standard library — **zero dependencies**, koi `go get`
nahi chahiye. Go 1.21+.

> **Imaandaar seema (Task 157):** ye SDK us machine par likha gaya
> jahan Go toolchain maujood nahi tha, isliye `go vet`/`go test`
> yahan chalakar prove **nahi** hua. Wire shapes (cookie + CSRF,
> filter encoding, raw upload, SSE, MFA dusra kadam, `search_hi`)
> Python conformance harness se asli canonical server par prove
> hain: `python3 sdk/go/conformance_check.py`. Go wali machine par
> pehla kadam: `cd sdk/go && go vet ./... && go test ./...`.
> Kuch publish nahi hua hai; module path `gharbase/sdk/go` local
> hai, public repo banne par badlega.

## Shuruaat / Quick start

```go
package main

import (
	"context"
	"fmt"
	"log"

	gharbase "gharbase/sdk/go"
)

func main() {
	ctx := context.Background()
	gb, err := gharbase.NewClient("http://127.0.0.1:8765")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := gb.Login(ctx, "ram@example.com", "mera-lamba-password", nil); err != nil {
		log.Fatal(err)
	}
	page, err := gb.ListRows(ctx, "grahak", &gharbase.ListOptions{
		Filters: []gharbase.Filter{
			{Column: "balance", Op: gharbase.OpGTE, Value: 100},
		},
		Sort:  "-balance",
		Limit: 50,
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, row := range page.Rows {
		fmt.Println(row["name"], row["balance"]) // balance json.Number hai
	}
}
```

Local use ke liye apne `go.mod` mein:

```
require gharbase/sdk/go v0.0.0
replace gharbase/sdk/go => ./sdk/go
```

## Login aur MFA

Password sahi hone par bhi MFA wale account ka session turant
nahi banta. Bina code ke `Login` `*MFARequiredError` deta hai
(challenge token ke saath); phir:

```go
user, err := gb.Login(ctx, email, password, nil)
var mfaErr *gharbase.MFARequiredError
if errors.As(err, &mfaErr) {
	user, err = gb.CompleteMFALogin(ctx, mfaErr.ChallengeToken, code)
}
```

Ya ek hi call mein: `&gharbase.LoginOptions{MFACode: "123456"}`
ya `MFACodeProvider` function jo challenge lekar code de.
Challenge token ko password jaisa rakho — log kabhi mat karo.
Koi bypass nahi hai: session tabhi banta hai jab server dusra
kadam maan le.

Session resume: `gharbase.WithSessionToken(token)` — CSRF token
pehli mutation se pehle `/auth/me` se khud aa jayega.
API key: `gharbase.WithAPIKey(key)` — key sirf table routes par
jaati hai (tables list/create, describe/permissions, rows CRUD,
reference options, export.csv, CSV import preview samet); server
har route par key ke read/write/admin scope ki jaanch karta hai,
isliye admin-scope key table bana/permissions badal sakti hai.
Auth/files/webhooks/events par server 403 deta hai isliye SDK
wahan bhejta hi nahi.

## Tables, filters, Hindi khoj

- `ListRows`, `IterRows` (callback, cursor paging khud), `GetRow`,
  `InsertRow`, `UpdateRow`, `DeleteRow`
- `ListTables`, `CreateTable`, `DescribeTable`,
  `SetTablePermissions` (admin; table deny-by-default hoti hai)
- Filter operators: `eq ne gt gte lt lte contains search
  search_hi in is_null` — value JSON bankar jaati hai, isliye
  number number rehta hai aur Hindi text Hindi.
- `SearchHi(ctx, table, column, "kitab", nil)` — किताब से
  पुस्तक/kitab/book bhi milega, क़िला/किला ek ho jayenge.
  Sirf isi mode mein; exact `search`/`contains` nukta ka farq
  rakhta hai.
- `ReferenceOptions` — reference column ka picker; sirf wahi
  rows jo tumhe dikhne ki ijaazat hai, chhipe column kabhi nahi.

Dusre ki row `*NotFoundError` deti hai, missing row jaisi hi —
ye jaan-bujhkar hai (IDOR bandish).

## Files, CSV, webhooks, realtime

- `UploadFile(ctx, "note.txt", bytes)` — raw body, multipart
  nahi. Extension allowlist client par bhi check hoti hai
  (png/jpg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx); server magic
  bytes aur quota phir check karta hai.
- `ListFiles`, `DownloadFile`, `DownloadTo`, `DeleteFile`
- `PreviewCSVImport` (dry-run, kuch likha nahi jata),
  `ImportCSV`, `ImportCSVBytes`, `ExportCSV` — export formula-safe
  hai aur truncation `Truncated` mein dikhta hai, chhupa nahi.
- Webhooks (admin session): `ListWebhooks`, `CreateWebhook`,
  `GetWebhook`, `UpdateWebhook`, `DeleteWebhook`,
  `RotateWebhookSecret`, `TestWebhook`. Signing secret ek hi
  baar dikhta hai. URL public HTTPS hona chahiye; private/local
  pata server Hindi error ke saath rok deta hai.
- `Subscribe(ctx, "kitabein")` — SSE channel; `row.created /
  row.updated / row.deleted` events. Context cancel karne se
  connection band aur channel band. Table ka naam zaroori hai;
  all-tables stream server par hai hi nahi.

## Errors

Sab error `*gharbase.Error` se bante hain; `errors.As` se typed
wrapper pakdo: `*ValidationError`, `*AuthError`,
`*MFARequiredError`, `*PermissionDeniedError`, `*NotFoundError`,
`*ConflictError`, `*PayloadTooLargeError`, `*RateLimitError`
(`RetryAfter` seconds ke saath), `*ServerError`,
`*NetworkError`, `*ProtocolError`.

`err.Error()` Hindi-first hai (`message_hi`, phir Hinglish, phir
English) kyunki padhne wala dukaan wala hai; `MessageEn` logs ke
liye alag rakha hai.

## Suraksha notes (Audit4 M1-M6)

- **API key:** `Logout` (server error par bhi) aur MFA-required
  login par API key saaf ho jati hai. `ClearAPIKey()` /
  `SetAPIKey(key)` se haath se bhi badlo.
- **Cookie:** sirf `gb_session` / `__Host-gb_session` rakhi jati
  hai, ek canonical cookie jati hai (https par `__Host-`, http
  par plain). `Expires`/`Max-Age<=0`/khali value delete karta
  hai, `Path`/`Secure` ka samman hota hai, `__Host-` http par
  refuse hoti hai, aur 3xx/error jawab se cookie nahi rakhi
  jati. Redirect follow nahi hota (3xx = `ProtocolError`);
  custom `http.Client` clone hota hai, mutate nahi.
- **Base URL:** sirf `http(s)://host[:port]` — userinfo, path,
  query, fragment refuse. `http://` sirf loopback
  (localhost/127.x/::1) par; dusre host ke liye https.
- **Timeout/cap:** `http.Client.Timeout` headers + body dono ko
  bandhta hai (custom client mein `Timeout: 0` matlab context
  ke siwa koi bound nahi). JSON/error/download/export body cap
  16 MiB (`PayloadTooLargeError`), SSE line/event cap 1 MiB
  (stream band ho jata hai), SSE `retry:` hint 250ms-30s mein
  bandha hai. **Timeout does not mean not-committed:** likhne
  wali request timeout ho to pehle check karo ki row/import ban
  gaya kya, phir hi dobara bhejo — warna duplicate ban sakta
  hai.

## English summary

Standard-library-only Go client for a self-hosted GharBase
server: cookie+CSRF auth with TOTP MFA second step, table CRUD
with typed filters and cursor paging, Hindi-aware `search_hi`,
reference picker options, jailed raw-body file upload, CSV
import/export, SSRF-guarded webhook admin, and SSE realtime.
Numbers decode as `json.Number`. Known limit, stated plainly:
written on a machine without a Go toolchain, so compilation is
not yet proven there — run `go vet ./... && go test ./...` first
on a Go machine; wire shapes are proven against the real server
by `conformance_check.py`. Nothing is published; the module path
is local until the public repo exists.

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
