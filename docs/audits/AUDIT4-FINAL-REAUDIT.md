# Task 189 — Audit4 Final Re-audit (Wave 24)

Boss: Muse. Internal re-audit, not external/independent. Nothing
pushed/published/spent (₹0). Fake data, loopback only.
Auditor does not PASS itself; boss verification owed.
Date: 2026-12-27.

**Ek line:** Audit4 ke High + saare 16 bache Medium ke fix ab
boss-PASS branches (179–182) mein maujood aur maine khud
re-verify kiye, lekin canonical v19 (pushed, board 156) mein wo
abhi bhi OPEN hain — fix merge (v20, Task 185 in-progress) ke
baad hi canonical band honge. 29 Low abhi OPEN hain.

## Targets

- Canonical: `wave23/task177-merge-v19/repo`, board
  **156/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 5**
  (pushed to Kunal650/gharbase per Wave 23 report).
- Fix branches (sab ke REPORT.md maujood, boss ledger mein PASS):
  179 H1, 180 board/docs, 181 webhook, 182 SDK Mediums —
  sab canonical v18 (board 150) base par.
- Wave 24 snapshot: Task 185 merge v20 in-progress hai (repo
  board 162, JS mein `redirect_refused` present dikha) lekin
  koi REPORT/boss-PASS nahi — isliye v20 ko canonical nahi gina.
  Task 187 Lows-1 repo hai, REPORT nahi; Task 188 Lows-2 ka
  folder snapshot par nahi tha. Lows fix gine nahi gaye.

## Method / evidence (auditor khud re-ran)

1. **H1 live probe** (`probes/probe_h1.py` + `probe_h1.mjs`,
   output `probes/probe-output.txt`, sirf booleans):
   - Canonical v19 Python: 302 par doosre origin ko
     cookie+Bearer+CSRF gaya; 307 urllib follow nahi karta.
   - Canonical v19 JS: 307 POST cookie+CSRF, 302 cookie+CSRF,
     307 login par **password body** doosre origin ko.
     Bearer fetch runtime ne strip kiya.
   - Branch 179 JS+Python: teeno case mein **B-hit NONE**,
     typed `ProtocolError` code `redirect_refused`.
   - Static: canonical PHP `follow_location=1, max_redirects=5`
     (open shape), Dart `followRedirects=false` (held);
     branch 179 Go `ErrUseLastResponse`, PHP `follow_location=0`
     ×2, Dart/Ruby typed `redirect_refused` present.
     Go/Dart/PHP/Ruby compile abhi bhi unproven (runtime nahi).
2. **Branch regression suites auditor re-ran:**
   180 board Audit4 tests **6/6 OK**; 181 webhook Audit4
   **11/11 OK**; 182 JS **54/54**, Python **44/44**;
   179 JS **44/44**, Python **33/33**.
3. **Canonical-open evidence:** v18→v19 mein `webhooks.py`,
   `board.py`, `app.py`, `table_api.py`, JS/Dart/Go/PHP SDK
   client files **byte-identical**, Python SDK files identical
   (Ruby SDK v19 mein naya aaya, Audit4 scope se bahar tha;
   uska redirect typed-refusal sirf branch 179 mein hai).
   v19 `app.py` public-docs route abhi bhi unbounded
   `doc.read_bytes()`, symlink/verification check nahi.
   Identical file = finding state carry-forward (inference,
   H1/board-docs chhodkar dobara live-probe nahi).
4. **Merge-overlap warning:** 179 aur 182 dono same SDK client
   files chhoote hain (JS/Python/Dart/Go/PHP) — kisi ek branch
   mein H1+Mediums dono nahi hain (182 mein sirf Go/PHP
   redirect band hai, JS/Python H1 nahi). v20 merge ko dono
   ka union banana hoga aur H1 probe + SDK suites merged tree
   par dobara chalane honge; ek branch ko dusre par overwrite
   karna fix kho dega. 180/181 dono `app.py` chhoote hain.

## Counts

| Jagah | Critical | High | Medium | Low |
|---|---|---|---|---|
| Audit4 (v17+branches) | 0 | 1 | 17 | 29 |
| Canonical v19 OPEN | 0 | **1** | **16** | **29** |
| Canonical v19 FIXED | — | 0 | 1 (board page, Task 167) | 0 |
| Boss-PASS branch mein fix verified | — | 1 (179) | 16 (180:6, 181:4, 182:6) | 0 |
| Fix abhi kahin verified nahi | — | 0 | 0 | **29** |

Matlab: High+Medium ka fix kaam pura hai, canonical band hona
sirf v20 merge + merged-tree verification par atka hai.
Low 29/29 open — Wave 24 Tasks 187/188 ka scope.

## Per-finding state

Legend: OPEN-C = canonical v19 open · FIXED-C = canonical fixed ·
FIXED-B179/180/181/182 = branch mein fix, auditor re-verified,
merge owed.

### High (1)
- **A4-H1 SDK redirect credential leak** — OPEN-C (JS+Python
  live confirm upar; PHP static open, Go static same shape,
  Dart held, Ruby typed-refusal nahi). FIXED-B179 (JS/Python
  live clean; Go/PHP/Dart/Ruby static + native tests likhe,
  compile owed).

### Medium (17)
Webhook/reports/force:
1. Webhook no total deadline — OPEN-C · FIXED-B181 (15s total
   deadline, stale-claim conditional finish; 11/11 re-ran)
2. Delete amplification — OPEN-C · FIXED-B181 (bulk update,
   bounded effects, exact count)
3. Outbox byte-cap nahi — OPEN-C · FIXED-B181 (32MiB shared
   budget, history prune)
4. Pending payload narrowing revoke nahi — OPEN-C ·
   FIXED-B181 (pending drop + delivery-time re-filter)

Board/public-docs:
5. Public docs unverified static — OPEN-C · FIXED-B180
   (verified markers, stale ⇒ 503; marker-based, byte-equal
   re-render nahi — branch limit)
6. Symlink escape — OPEN-C · FIXED-B180 (lstat + O_NOFOLLOW)
7. FIFO/unbounded read — OPEN-C · FIXED-B180 (O_NONBLOCK,
   8MiB cap)
8. Board cache HEAD-ANCHORS ignore — OPEN-C · FIXED-B180
   (content SHA-256 cache key)
9. Board error raw entry_id echo — OPEN-C · FIXED-B180
   (line index only)
10. Scanner ReDoS — OPEN-C · FIXED-B180 (1024-char cap,
    bounded email regex, fold lock ke bahar)
11. Board page failures chhupata — **FIXED-C** (Task 167
    failure cards v18 se canonical)

SDKs:
12. API key logout/MFA-pending ke baad zinda — OPEN-C ·
    FIXED-B182 (5 SDK; Ruby Task 190 parity scope)
13. Cookie jar attrs ignore — OPEN-C · FIXED-B182
14. Base-URL validation weak/userinfo leak — OPEN-C ·
    FIXED-B182
15. JS SSE retry unbounded — OPEN-C · FIXED-B182
    (250ms–30s clamp sab parsers mein)
16. Timeout body bound nahi, no idempotency — OPEN-C ·
    FIXED-B182 (body deadline; idempotency key nahi bana,
    README mein timeout≠not-committed warning — partial
    by design, branch report mein saaf)
17. Unbounded response/SSE buffering — OPEN-C · FIXED-B182
    (16MiB response cap, 1MiB SSE cap)

### Low (29) — sab OPEN-C, koi verified fix nahi
Webhook/reports/force (9): unicode suffix bypass; masked-URL
PATCH token destroy; create-disabled briefly enabled; denied
attempts unaudited; report run-now dedupe nahi; picker label
untruncated; bidi/zero-width names; force UI impact preview
nahi; stored report JSON verbatim.
Board/public-docs (8): attempt-lying rate; board.py schema
lax; shared api_anon NAT bucket; no ETag/Range; 404 probing
unrated/non-GET 404; `//`/encoded canonicalise; markdown
inline no disposition; board tab refresh nahi.
SDKs (12): filter grammar injection; API-key prefix scope;
MFA challenge serialization; error details verbatim; setup
stale auth; JS opts override; repeating cursor loop;
Content-Disposition filename; Go client footguns; Dart/PHP
SSE 3xx (179 Dart typed-refusal se aadha band, PHP bhi 179
mein — Low alag se recount nahi kiya); PHP CRLF headers;
misc validation gaps.
Kuch Low 179/182 ke kaam se incidental band ho sakte hain,
lekin per-Low verification is task mein nahi hua — isliye
29/29 OPEN gina, kam nahi dikhaya.

## Gate impact

Kuch unblock nahi hua. Canonical server par Critical/High
nahi, lekin H1 + 16 Medium public repo (v19) mein live hain
jab tak v20 merge push nahi hota — SDK promotion se pehle
merged-tree par H1 probe clean hona zaroori hai. Task-100/
launch BLOCKED hi hai (IP India, contact email,
phone/screen-reader owed).

## Limits

- v20/187 snapshot state hai; ye report likhte samay badal
  sakta hai. Canonical = v19 hi gina gaya.
- Identical-file findings dobara live-probe nahi kiye
  (H1/board-docs chhodkar); branch suites re-ran, poori
  app suite har branch par dobara nahi chalayi.
- Dart/Go/PHP/Ruby compile/run unproven. Phone/screen-reader
  owed. Ruby SDK Mediums parity Task 190 scope hai.
- Boss re-run:
  `cd wave24/task189-reaudit/probes && python3 probe_h1.py <sdk/python> <label> && node probe_h1.mjs <sdk/js/src/index.js> <label>`
  (canonical v19 par B-hit aana chahiye; branch 179 / merged
  v20 par NONE).
