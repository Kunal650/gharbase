# Audit4 — GharBase (Task 171, Wave 22)

Boss: Muse. Internal audit, not external/independent. Nothing
published, pushed, or spent (₹0). Fake data, loopback/temp only.
Auditor does not pass this report; boss verification owed.

**Ek line mein (Hindi first):** ek High mila — SDK redirect par
session cookie/CSRF doosre origin ko bhej deta hai; canonical server
surfaces (webhook/reports/force/board) mein koi Critical/High nahi,
lekin branch public-docs route merge se pehle 3 Medium fix maangta hai.

## Target and entry criteria

- Canonical tree copy: `wave22/task171-audit4/repo` = v17
  (`wave21/task161-merge-v17/repo`), board **144/10,000 · 0 users ·
  Revenue ₹0 · Cost ₹0 · Blocked 1**, ledger 265 entries.
- Branch code audited + labelled: board/public-docs
  (`wave21/task167-board-ui/repo`, v16 base), PHP SDK
  (`wave21/task165-php-sdk/repo/sdk/php`). Branch findings block
  their own merge, not the canonical verdict.
- Baseline (auditor re-ran): scanner `--no-exemptions` clean;
  claims 0/110 docs; app suite discover exit 0; no `innerHTML`,
  `eval`, `shell=True`, or TLS-verification-off pattern in
  `gharbase/` + `sdk/` (regex `.exec(` only).
- Dart/Go/PHP compile NOT proven (no runtimes locally) — static
  audit only for those; JS/Python live-probed.
- Probe evidence: `probes/webhook-reports-force/`,
  `probes/board-public-docs/`, `probes/sdks/` (scripts, outputs,
  FINDINGS.md each — part of this report; probe files stay in the
  Task 171 folder, this report is merged into canonical v19 at
  Task 177).

## Counts (deduplicated)

**Critical 0 · High 1 · Medium 17 · Low 29 = 47 findings.**

Slice counts: webhook/reports/force 0/0/4/9, board/public-docs
0/0/7/8, SDKs 0/1/6/12. No cross-slice duplicates found.

## High

### A4-H1 — SDK redirects leak session cookie + CSRF cross-origin
Actor: attacker controlling a redirect from the configured base URL
(compromised/misconfigured server, plain-http MITM, open-redirect on
the host) — or a user pointed at a hostile base URL.
JS proven live: 307 resends body (incl. login password) + cookie +
CSRF to attacker origin (Bearer stripped by fetch runtime only).
Python proven: 302 sends cookie+Bearer+CSRF. Go/PHP-branch same
shape static. Dart held (`followRedirects=false` — the model fix).
Fix: never follow redirects with credentials (Dart shape) in all
SDKs, or strip Cookie/CSRF/Authorization + body on cross-origin
redirect. Regression: two-origin probe, attacker origin receives
no cookie/CSRF/Bearer/password on 301/302/303/307/308.

## Medium (17)

Canonical server (webhook/reports/force):
1. **Webhook delivery no total deadline** — trickling receiver /
   hanging DNS stalls sequential `deliver_due`, zombies the 60s
   job; at 4-zombie cap whole queue stalls; stale-claim reclaim
   can duplicate/corrupt attempts.
2. **Delete amplification unbounded per child** — probe: 300
   set_null children → 301 jobs + 301 webhook deliveries; past
   caps, per-child dropped-audit flood.
3. **Outbox count-capped, not byte-capped** — 1000×60KB ≈60MB one
   endpoint, ~1.2GiB pending across 20; 30-day history unbounded;
   member row churn fills disk.
4. **Pending payloads not revoked on narrowing** — `phone` still
   delivered to new host after admin sets `fields=[]`/changes URL/
   hides column.

Board (canonical + branch):
5. **[branch] Public docs unverified static files** — stale/fake
   BOARD.md (9999/10000) served 200 verbatim; still served when
   ledger corrupt → board unavailable. Merge blocker.
6. **[branch] Symlink escape** — `LEDGER.md` → outside file served
   unauth; no resolve/lstat check. Merge blocker.
7. **[branch] FIFO/oversize doc** — FIFO blocks handler thread
   indefinitely; unbounded `read_bytes()` (20MiB whole per request).
   Merge blocker.
8. **[both] Board cache key excludes HEAD-ANCHORS.json** — anchor
   tamper/delete invisible; same-size+mtime ledger swap served as
   current `ok`.
9. **[both] Board error echoes raw `entry_id`/`seq`** — secret-shaped
   values bypass scanner via error path to public board.
10. **[both] Scanner ReDoS** — dotted text 100k chars >15s in
    `_scan_entry_text`, unbounded reason/role, under board cache lock.
11. **[canonical] Board page hides failures** — rejected 5/blocked 1/
    net/progress/links not rendered (API has them). Branch UI fixes;
    merge only after 5–7.

SDKs:
12. **API key survives `logout()` + MFA-pending** — all five SDKs
    (live JS/Python); table/CSV/reference access continues.
13. **Cookie jar ignores Domain/Path/Secure/Expires**, stores any
    name (incl. error/redirect responses), sends all always;
    expired cookie resurrected, `__Host-` accepted over http.
14. **Base-URL validation weak** — JS none (`javascript:`, userinfo,
    query/fragment accepted); plain http non-loopback silent
    everywhere; userinfo password leaks into errors/repr.
15. **JS SSE `retry:` unbounded** — `retry:` with a huge value (twelve 9s) → 156
    reconnects in 2.5s (setTimeout overflow).
16. **Timeout doesn't bound body** — JS 3s vs 500ms limit proven;
    Dart/Python/PHP drip shapes; Go held. No idempotency key, so
    retrying timed-out write can duplicate.
17. **Unbounded response/SSE buffering** — all five; malicious
    server OOM; JS O(n²) buffer.

## Low (29, bundled)

Webhook/reports/force (9): unicode `。` blocked-suffix bypass
(delivery IP check still blocks); masked URL PATCHed back via API
destroys query token (UI safe); "create disabled" briefly enabled;
denied attempts unaudited; report run-now no dedupe/rate (15 runs →
15 unpruned `.eml`); picker labels untruncated (~5MB at limit 500);
bidi/zero-width webhook names; force-delete UI no impact preview;
stored report JSON verbatim without schema validation.

Board/public-docs (8): attempt-lying inflates first-attempt rate;
board.py laxer than tooling (unknown fields, future dates);
shared `api_anon` 60/min bucket NAT lockout; [branch] no
ETag/Range/compression; 404 probing unrated, non-GET 404 not 405;
[branch] `//`/encoded names canonicalise to doc; [branch] markdown
inline without Content-Disposition; board tab never refreshes.

SDKs (12): filter-column grammar injection (Py/Dart/Go, PHP
operator too); API key sent to table-admin/CSV/reference/search_hi;
MFA challenge via default serialization (JS/Go/PHP); JS
`err.details` verbatim; `setup()` keeps stale auth; JS per-call
opts override body/headers; repeating `next_cursor` loops forever;
Content-Disposition filename unsanitised; Go client mutation/map
leaks; Dart/PHP SSE 302-as-stream; PHP CRLF header values (static);
misc type-validation gaps.

Full per-finding actor/repro/fix/regression: probe FINDINGS.md files.

## Held defences (probed)

SSRF shape/IP/DNS-mixed/rebind/redirect refusal; webhook secret
shown-once + query masking + hidden-field stripping; member/anon/
API-key refusal on webhook/report routes; CSRF on slice mutations;
API-key force-delete refusal; required-reference force refusal zero
mutation; picker owner/hidden/wildcard privacy; reports
aggregates-only + path jail + 0600/0700; dashboard textContent-only
(zero innerHTML both trees); 33 traversal variants leak nothing
(jsonl/anchors/decisions 404); hash-chain tamper → unavailable;
CSP/nosniff/no-store; XFF spoof ignored; no TLS-off anywhere (PHP
verify_peer=true); no session before MFA step 2; API key never to
webhooks/files/SSE/auth; JS prototype pollution resisted; no
auto-retry of writes; Dart redirect-off.

## Verdict / gate impact

Canonical v17 server: **no Critical/High** — Audit3 closure holds,
no regression of A3-H1 found. A4-H1 is SDK-side: fix before SDKs are
promoted for real use. Board branch Mediums 5–7 were merge-blockers at audit time; that
branch was merged into canonical v18 (Task 169) before this report
landed in v19, so fixing 5–7 is Wave 23 work (Task 180). PHP SDK
inherits H1/12–17 shapes.
Task-100/launch gate unchanged: still BLOCKED (IP India, contact
email, phone/screen-reader owed) — Audit4 adds SDK redirect fix to
the pre-promotion list, does not unblock anything.
