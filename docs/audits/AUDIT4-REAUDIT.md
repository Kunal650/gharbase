# Task 183 — Audit4 Re-audit (Wave 23)

Boss: Muse. Internal re-audit, not external. Nothing pushed/spent (₹0).
Fake data, loopback only. Auditor does not PASS itself; boss verification owed.
Date: 2026-12-27.

**Ek line:** canonical v18 mein Audit4 ka High abhi bhi OPEN hai (live
probe se confirm), 16/17 Medium aur 29/29 Low OPEN hain; sirf board
page wala Medium fix hua. Fix branches (179/180/181) in-progress hain —
unka code snapshot mein dikh raha hai, lekin koi REPORT/boss-PASS nahi,
isliye unhe FIXED nahi gina gaya.

## Targets

- Canonical: `wave22/task169-merge-v18/repo`, board **150/10,000 ·
  0 users · ₹0/₹0 · Blocked 1** (pushed, CI green per Wave 22 report).
- Audit4 target tha v17 (board 144) + board branch (Task 167) + PHP
  branch (Task 165). Dono branches v18 mein merge ho chuke hain, isliye
  unke findings ab **canonical** hain, branch-only nahi.
- Fix branches snapshot (koi REPORT.md nahi, kaam chal raha tha):
  179 H1, 180 board/docs, 181 webhook, 182 SDK Mediums.
  177 merge v19 mein bhi abhi code diff nahi tha snapshot par.

## Method / evidence

1. `diff -rq` v17→v18: `gharbase/webhooks.py`, `reports.py`,
   `board.py`, `table_api.py` aur `sdk/js|python|dart|go`
   **byte-identical**; `sdk/php` Task 165 branch se identical.
   `app.py`/dashboard badle (Task 167 board UI merge).
   Identical file = Audit4 finding state carry-forward, ye mera
   inference hai, dobara probe nahi — sirf H1 aur board-docs route
   live/code-probe kiye.
2. H1 live probe (naya, `probes/probe_h1.py` + `probe_h1.mjs`,
   output `probes/probe-output.txt`, sirf booleans):
   - Canonical v18 Python: 302 GET par doosre origin ko
     cookie+Bearer+CSRF gaya. 307 POST/login par B-hit nahi
     (urllib 307 follow nahi karta) — Audit4 se match.
   - Canonical v18 JS: 307 POST cookie+CSRF+body, 302 cookie+CSRF,
     307 login par password body doosre origin ko. Bearer fetch
     runtime ne strip kiya. Audit4 se match.
   - Task 179 snapshot par wahi probe: JS+Python dono mein
     **B-hit NONE**, typed `ProtocolError` (redirect refused).
     Go static: `CheckRedirect=ErrUseLastResponse`; PHP static:
     `max_redirects=1` + typed error; Dart pehle se held.
     Go/PHP/Dart compile abhi bhi unproven (runtime nahi).
3. Board public-docs route v18 `app.py` code-read: `_PUBLIC_DOCS`
   allowlist hai lekin `doc.read_bytes()` unbounded, symlink
   resolve/lstat check nahi, ledger verification nahi — Audit4
   M1–M3 ab canonical mein OPEN.
4. Fix-branch snapshot diffs vs v18 (code only): 179 = 5 SDK client
   files; 180 = `app.py`+`board.py`+`audit_log.py` (M1–M3 verified
   doc bytes/O_NOFOLLOW/size cap, M4 HEAD-ANCHORS cache key,
   M5 entry_id echo band, M6 scan cap/ReDoS regex); 181 =
   `webhooks.py` (M1 total deadline, M2 aggregated audit,
   M3 byte cap, M4 narrowing re-check); 182 = **koi code diff nahi**
   snapshot par.

## Counts

| Jagah | Critical | High | Medium | Low |
|---|---|---|---|---|
| Audit4 (v17+branches) | 0 | 1 | 17 | 29 |
| Canonical v18 OPEN | 0 | **1** | **16** | **29** |
| Canonical v18 FIXED | — | 0 | 1 (board page) | 0 |
| Fix-branch snapshot mein code present (unverified) | — | 1 (179) | 10 (180: 6, 181: 4) | 0 gine |
| Fix branch abhi shuru nahi (snapshot) | — | — | 6 SDK (182) | 29 |

## Per-finding state

Legend: OPEN-C = canonical v18 open · FIXED-C = canonical fixed ·
WIP-179/180/181 = fix code snapshot mein, boss-PASS nahi ·
NOT-STARTED = snapshot par code nahi.

### High (1)
- **A4-H1 SDK redirect credential leak** — OPEN-C (JS+Python live
  confirm upar; Go/PHP static same shape; Dart held). WIP-179:
  JS/Python probe clean, Go/PHP static fix present.

### Medium (17)
Webhook/reports/force (canonical files identical):
1. Webhook no total deadline — OPEN-C · WIP-181
2. Delete amplification — OPEN-C · WIP-181 (aggregated audit dikha;
   poora fix boss ko verify karna hai)
3. Outbox byte-cap nahi — OPEN-C · WIP-181
4. Pending payload narrowing revoke nahi — OPEN-C · WIP-181

Board/public-docs:
5. Public docs unverified static — **branch→OPEN-C** (v18 merge) · WIP-180
6. Symlink escape — **branch→OPEN-C** · WIP-180
7. FIFO/unbounded read — **branch→OPEN-C** · WIP-180
8. Board cache HEAD-ANCHORS ignore — OPEN-C · WIP-180
9. Board error raw entry_id echo — OPEN-C · WIP-180
10. Scanner ReDoS — OPEN-C · WIP-180
11. Board page failures chhupata — **FIXED-C** (Task 167 failure
    cards v18 mein; browser QA 35/35 Wave 22)

SDKs (js/python/dart/go identical, php ab canonical):
12. API key logout/MFA-pending ke baad zinda — OPEN-C · NOT-STARTED (182)
13. Cookie jar attrs ignore — OPEN-C · NOT-STARTED
14. Base-URL validation weak/userinfo leak — OPEN-C · NOT-STARTED
15. JS SSE retry unbounded — OPEN-C · NOT-STARTED
16. Timeout body bound nahi, no idempotency — OPEN-C · NOT-STARTED
17. Unbounded response/SSE buffering — OPEN-C · NOT-STARTED

### Low (29) — sab OPEN-C, snapshot par koi fix code nahi gina
Webhook/reports/force (9): unicode suffix bypass; masked-URL PATCH
token destroy; create-disabled briefly enabled; denied attempts
unaudited; report run-now dedupe nahi; picker label untruncated;
bidi/zero-width names; force UI impact preview nahi; stored report
JSON verbatim.
Board/public-docs (8): attempt-lying rate; board.py schema lax;
shared api_anon NAT bucket; [branch→canonical] no ETag/Range;
404 probing unrated/non-GET 404; [branch→canonical] `//`/encoded
canonicalise; [branch→canonical] markdown inline no disposition;
board tab refresh nahi.
SDKs (12): filter grammar injection; API-key prefix scope; MFA
challenge serialization; error details verbatim; setup stale auth;
JS opts override; repeating cursor loop; Content-Disposition
filename; Go client footguns; Dart/PHP SSE 3xx; PHP CRLF headers;
misc validation gaps. (Ruby SDK Wave 22 branch hai, v18 mein nahi —
Audit4 scope se bahar, uska redirect shape alag se check owed.)

## Gate impact

Kuch unblock nahi hua. Canonical server par Critical/High nahi,
lekin H1 SDK-side OPEN hai — SDK promotion se pehle 179 ka
boss-verified merge zaroori. Board M1–M3 ab canonical hain, isliye
180 merge v19 se pehle/ke saath aana chahiye, warna public repo
mein wo teen Medium live rahenge. Task-100/launch BLOCKED hi hai
(IP India, contact email, phone/screen-reader owed).

## Limits

- Fix branches moving targets the; snapshot state hai, final nahi.
  182/177 snapshot ke baad shuru ho sakte hain.
- Identical-file findings dobara live-probe nahi kiye (H1/board-docs
  chhodkar); state diff-evidence par hai.
- Dart/Go/PHP/Ruby compile unproven. Phone/screen-reader owed.
- Boss re-run: `cd wave23/task183-reaudit/probes && python3 probe_h1.py && node probe_h1.mjs`
  (canonical v18 par B-hit aana chahiye; fix branch par NONE).
