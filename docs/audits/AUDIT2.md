# Task 69 — Second Security Audit (Red-Team) of Canonical v4

Project: 10,000 Agents, Ek Cloud (GharBase) · Wave 9 · Auditor role: security
reviewer (boss Muse verifies; this report does not pass itself).
Scope: canonical v4 tree `wave8/task57-merge-v4/repo` only, read-only.
Nothing in the repo was modified, fixed, published, pushed, or spent.
Fake data only, local ephemeral-port servers and temp dirs only.

**Honest scope limits.** This is an *internal* audit by the project's own
agents, not an external/independent security audit, and must never be
described as one. Wave 8 branch work not yet merged into v4 (scrypt
semaphore Task 59, FTS search Task 60, encrypted backup Task 61, dashboard
keys/jobs UI Task 62) is **not** in this tree and was not audited here;
search in v4 is the `contains` LIKE scan. No real browser click test, no
real LAN/public wire test (sandbox blocks non-loopback TCP; proxy peer
cases were simulated at handler level), no real domain/TLS, no old-laptop
hardware. Probes ran on a slow shared VM; timings are shape only.

## Verdict in one line

The Wave 3 audit's Highs are closed and the core (deny-by-default tables,
owner isolation, upload jail, CSRF/CORS/Host checks, exact rate limits,
scanner-clean tree) held under direct attack — but v4 has **two new Highs**
(API-key revocation can be undone by rotating the dead key; hidden table
columns leak to members over SSE after an admin write) and a long Medium
tail around credential lifecycle, lockout DoS, and transparency-tooling
semantics. Not safe to expose beyond loopback until the Highs and the
credential-lifecycle Mediums are fixed.

## Findings by severity

| Severity | Count |
|---|---:|
| Critical | 0 |
| High | 2 |
| Medium | 17 |
| Low | 19 |
| **Total** | **38** |

No Critical: no unauthenticated RCE, auth bypass, or cross-owner row read
was found. Both Highs need an authenticated member (H1 also a revoked/
expired key id; H2 an admin writing a row with hidden columns).

---

## High

### H1. Rotating a revoked/expired API key resurrects it — revocation can be undone by the member
`gharbase/api_keys.py:623-645` — `rotate_key` never checks `old.revoked_at`
or expiry. Expired keys get a fresh default TTL; never-expiring revoked
keys stay never-expiring; rotating the same dead key id repeatedly mints a
new live key every time. Confirmed over HTTP: admin
`DELETE /api/v1/api-keys/{id}` → 200, key use → 401; member
`POST /api/v1/api-keys/{id}/rotate` → **201**, resurrected key writes rows
→ **201**. This defeats revocation as a compromise/abuse response. Only
admin-scoped keys are indirectly protected (re-minting them needs an admin
actor). **Fix:** refuse rotate when revoked/expired (and decide whether a
rotated-away key may ever mint again); regression test admin-revoke →
member-rotate must fail.

### H2. Hidden table columns leak to members through SSE after an admin write
`gharbase/table_api.py` `_row_to_dict` correctly omits hidden columns for
non-admins but includes them for admins; `gharbase/app.py:859-868`
`publish_row_event` publishes the actor's returned row unchanged to both
`table.<table>` and `table.<table>.owner.<owner_id>`. Repro: owner-only
member table with hidden non-writable `secret` default `HIDDEN-VALUE`;
member insert returns no `secret`; admin updates the member's row; the
member's owner-topic SSE payload contains `'secret': 'HIDDEN-VALUE'` (and
`owner_id`). On a non-owner-only member-readable table, every subscribed
member receives it. **Fix:** publish per-audience row representations
(redact hidden columns and foreign `owner_id` for non-admin topics), with
an SSE payload test.

---

## Medium

### M1. Member can self-mint effectively unlimited API access
`api_keys.py:102` allows `rate_limit_per_minute` up to 1,000,000;
`create_key` applies no actor-based cap on rate, TTL (`ttl_seconds: null`
= never expires), scope breadth (`write:*`), or per-owner key count;
`app.py` `_api_keys_route` has no rate check and the key path in `_actor`
skips the `api_user` limiter. Observed: member created 30 never-expiring
keys at 1,000,000/min each (HTTP 201 for `write:*` + null TTL + 1M/min).
Table permission rules still apply, so this is rate/exfiltration/DoS and
credential-lifetime, not a permission bypass. **Fix:** actor-based caps
(member rate ceiling, max TTL, max keys per owner), rate-limit key
management routes.

### M2. No in-product credential rotation or eviction path
Auth routes are only setup/login/me/logout/create-user;
`POST /auth/change-password`, `/auth/logout-all`, deactivate → **404**.
Library `change_password` revokes other sessions but keeps the current
token unrotated (a stolen current session survives), does not touch API
keys, and re-login does not revoke old sessions; deactivated owners' keys
revive on reactivation; no per-user session cap (50 minted, all valid).
A user/admin who suspects compromise cannot rotate or evict from the
product. **Fix:** password-change + logout-all + deactivate routes,
rotate kept session, revoke keys on password change/deactivation.

### M3. Login lockout is a cheap account-lockout DoS with dishonest Retry-After
`auth.py:668-706` refuses admission while `failures >= threshold` for the
whole 600 s window regardless of `locked_until` (backoff is mostly dead
code). Fake-clock repro: 10 wrong passwords, then the victim's *correct*
password is refused at t+0 (Retry-After 60), t+61 (Retry-After 1), t+300
(1), t+599 (1), accepted only at t+601. Ten attempts per 10 minutes from
anywhere keep the victim out indefinitely; the HTTP login preset shares
the per-account property. **Fix:** honour `locked_until`, honest
Retry-After, reconsider per-account-only lockout (IP+account weighting).

### M4. Trusted-proxy mode does not refuse a non-loopback bind
`proxy.py validate_proxy_settings` checks allowed-host/TLS combination,
not bind address; `serve()` only warns. `GharBaseApp(host="0.0.0.0",
trusted_proxy=True, allowed_hosts=["example.com"])` constructs without
refusal; simulated direct remote request with `Host: example.com` and
`Origin: http://example.com` passes host/origin checks (XFF from
non-loopback is correctly ignored). If the port is reachable, the TLS
proxy and its limits can be bypassed and a stolen session used over plain
HTTP. Any local process can also spoof XFF via loopback (by design;
state it as a hard requirement). **Fix:** refuse trusted-proxy +
non-loopback bind in the constructor.

### M5. Write-without-read permission combo allows cross-owner update/delete and returns the victim row
With `read_rule="admin"`, `write_rule="member"`, `owner_only=False`:
member describe/get/list → PermissionDenied, but member UPDATE of another
member's row → OK with post-update contents returned, DELETE → OK, insert
returns the new row. Write paths never check read permission. The combo
may be intentional shared-table config, but the semantics are dangerous
and unwarned. **Fix:** reject or loudly warn on the combination; never
return rows the actor cannot read.

### M6. Closing/reopening the job queue runs a timed-out job concurrently with its zombie
Zombie tracking is in-memory only (`jobs.py:491-660`). Repro: job sleeping
1.2 s, timeout 0.1 s → zombie; `close()` releases the owner lock while
the thread still runs; reopening the same DB starts the retry —
`max concurrent executions 2`. This defeats the Task 54 M4 protection
across in-process close/reopen, e.g. the restore service-reopen path.
**Fix:** zombie state survives reopen in-process, or refuse reopen while
prior zombies live.

### M7. One poisoned schedule row blocks all cron; zero-interval rows fire every tick
`scheduler.py:240-327` trusts persisted rows: stored `daily_at="99:99"`
raises unhandled `AttributeError` in `tick()` every time, and later due
schedules (name order) never fire; stored `interval_seconds=0` fires on
every tick, bypassing `MIN_INTERVAL_SECONDS=10`. Relevant because
`jobs.db` arrives via restored backups without revalidation; a
zero-interval `backup.create` would enqueue backups continuously.
**Fix:** revalidate rows in `tick()`, isolate per-schedule failures.

### M8. Decision log has no hash chain — history editable/truncatable undetectably
`tools/decisions.py:73-131` validates IDs/dates/shapes/scanner only; no
`prev_hash`/`hash`. Changing entry 1's title to `REWRITTEN HISTORY`
validated; deleting the last entry validated. `generate_public.py` does
not generate DECISIONS, so its `--check` does not cover `DECISIONS.md`.
**Fix:** chain decisions like ledger/books; include in generate/check.

### M9. Decision rendering is raw Markdown/HTML injection
`tools/decisions.py:133-165` interpolates title/decision/reason/
alternatives/`reverses` without `chain.md_escape`. Observed rendered fake
`## FAKE BOARD 9999/10000` heading, `<script>`, tracking image, external
link, `@mention`, bold fake revenue, `<img onerror>`. GitHub sanitizes
some HTML; headings/links/images/mentions remain. Validation also
accepted date `20261227` and boolean task ref `True`. **Fix:** md_escape
every field; strict field types.

### M10. Hash chains do not detect tail truncation or whole-chain rewrite
`tools/chain.py`, `tools/ledger.py:109-125`, `gharbase/board.py:152-175`
verify internal consistency only; hash is unkeyed, no anchored head.
Truncating a 5-PASS ledger to 2 entries verified and folded as 2 passed;
truncating open-books to the opening entry verified as ₹0/0 users;
`build_board()` returned `status:"ok"` on truncated files despite its
docstring claiming truncated sources become unavailable. A from-genesis
forged chain rendered a fake board line. Only external anchoring (head
hash in git history) detects this — say so everywhere the claim is made,
and fix the board docstring/behaviour mismatch.

### M11. Ledger semantics allow PASS without assignment and correction-created PASS
`tools/ledger.py:252-308` folds verdicts without requiring
ASSIGNED/DELIVERED; `boss:"Muse"` is a string check. Direct `PASS` for
task 9999 appended and counted; `ASSIGNED` + `CORRECTION
revised_verdict:"PASS"` counted; repeat correction to PASS accepted.
Category budgets unenforced (801 PASS in the 800-budget category folded
as `801 / 800`). Unknown extra fields stored (no allowlist). **Fix:**
state-machine validation, budget enforcement or explicit overflow rule,
field allowlist.

### M12. Open-books corrections can inflate totals; user identity is string-exact
`tools/open_books.py:255-304` does not bound a correction by the corrected
amount or limit repeat corrections: ₹1 revenue + two +₹999,999 corrections
against the same entry → revenue 199,999,900 paise. `User #1` / `#01` /
`#001` counted as 3 users. **Fix:** bound cumulative corrections, canonical
user identity.

### M13. Scanner bypass shapes (ledger + open-books)
With exemptions disabled, `tools/scanner.py` missed: lowercase/spaced PAN,
bare/dashed Aadhaar, grouped mobiles (`98 7654 3210`, `+91 98 7654 3210`),
Devanagari-digit mobile, unknown-suffix UPI (a name at an unknown bank suffix), dotted
card, pure-hex 64-char secret, lowercase 40-char token, entity-encoded
key (`&#115;k-...`), zero-width/newline-split key, unquoted password
assignment. `open_books.py`'s narrower scanner missed more (Slack tokens,
high-entropy, grouped PII, dotted cards). A ledger brief with
`&#115;k-... https://evil.example @victim **₹999**` appended cleanly and
`chain.md_escape` left entity/URL/mention/bold intact (entity renders as
decoded key prefix; URL autolinks; mention notifies). `md_escape` also
misses `#123` refs, emphasis, bidi controls (U+202E), and backtick
escaping is unsafe inside code spans. Scanner is a known-shape gate (its
own stated limit) — but these shapes are cheap to add, and md_escape gaps
are spoofing, not just missed secrets.

### M14. HEAD responses include bodies on non-static routes — keep-alive desync
`app.py` passes `head_only=True` but only static serving uses it.
Observed `HEAD /health` → `Content-Length: 427` **and** the 427-byte body;
`HEAD /api/v1/board` 1,795-byte body; `HEAD /nope` 175-byte error body;
pipelined HEAD+GET misaligns for compliant clients/proxies. **Fix:**
propagate head_only through `_ok`/`_fail`.

### M15. Unauthenticated board endpoint is an uncached CPU sink; health/board unrated
`GET /api/v1/board` folds and hash-verifies the full ledger + open-books
on every request (~25 ms CPU measured at 56 passed; grows linearly toward
10,000 entries), with no cache and no rate limit (the `api_anon` preset
exists but is never applied). ~40 req/s saturates a core on this VM
shape; on a public bind this is a cheap unauthenticated DoS that worsens
as the project succeeds. **Fix:** cache keyed on file mtime/head hash;
apply `api_anon` to health/board/static.

### M16. SSE authorization checked only at subscribe; no per-user cap
`app.py` events route checks permission once, then streams without
rechecking table permissions, owner-only status, session validity, or
user active status — tightening permissions or revoking the session does
not stop an established stream. Global cap is 500 subscribers with no
per-user cap, so one member can exhaust the bus (api_user limit slows
opening, ~2 minutes). **Fix:** periodic reauthorization/session check in
the stream loop; per-user subscriber cap.

### M17. Restoring an older backup resurrects revoked API keys
Backup scrubbing covers `sessions`/`setup_tokens` (byte-checked: session
hash absent from archive), but `api_keys` rows are backed up as-is and
restore does not revoke them. Restoring a backup taken before a key was
revoked makes the original raw key validate again. Combined with H1,
revocation is fragile. **Fix:** on restore, revoke all restored API keys
(or require explicit re-activation), and say so in the restore summary.

---

## Low

1. **Secure mode accepts plain `gb_session` cookie**, defeating `__Host-`
   overwrite protection (cookie-tossing fixation shape); duplicate cookies
   last-wins; duplicate `Authorization` first-wins, unlike refused
   duplicate Host/Origin/Content-Length.
2. **Password policy accepts low-entropy passwords**, incl. admin strong:
   `Password1234`, `aaaaaaaaa1`, fullwidth/homoglyph evasions
   (`gharbаse12345` Cyrillic а), 20 spaces + `a`, `abab…`, `Qwertyuiop1!`.
3. **Scrypt parameter product uncapped** (DB-write required): tampered
   `p=16` costs ~6.8 s/login (~13×); weak `n=2` shape accepted; salt
   length unbounded. Memory is saved by maxmem; CPU is not.
4. **Multi-instance races** (app claims single-process): two
   `AuthService` instances on one DB both created a first admin from one
   setup token; login reservations split across instances (16×401 vs
   threshold 10). Real only if a second instance can co-run.
5. **Latent footguns:** `rate_limit.client_ip` takes first XFF entry with
   no loopback check (unused by app.py — loaded gun next to the correct
   `proxy.resolve_client_ip`); `gb_test_` keys accepted on live routes;
   scope errors echo attacker input; setup checks password policy before
   token (policy oracle); 5 junk setup POSTs exhaust the signup budget
   and lock setup from that IP for an hour.
6. **Realtime events retain a mutable payload reference** — mutating after
   publish changes queued events; subscribers share the object.
7. **Job enqueue accepts `delay_seconds=inf`** (permanent queue slot),
   `nan` delay raises raw `sqlite3.IntegrityError`, NaN payload values
   stored as non-standard JSON. Admin/module-level only.
8. **`list_schedules()` always exposes payloads**, unlike jobs
   `get()`/`dead_letter()` default redaction. No HTTP route yet.
9. **Global SSE event IDs leak cross-topic activity volume** via ID gaps.
10. **Duplicate JSON keys / non-standard numbers in ledger entries**
    (`"event":"REJECT","event":"PASS"`, `seq:1.0`, extra-field `NaN`)
    validate and count as PASS; canonicalisation emits `{"x":NaN}`.
11. **Dead `gb_csrf` cookie fallback** in dashboard: server never sets it;
    a tossed malformed cookie makes `decodeURIComponent` throw and breaks
    mutations; malformed hash route similarly throws. Self/cookie-tossing
    DoS, not XSS.
12. **Authenticated GET downloads/exports ignore Origin** (backup download,
    table export, audit export returned 200 with evil Origin). Impact is
    mainly forced top-level download under SameSite=Lax.
13. **Unauthenticated health disclosure**: version, uptime, bind type,
    trusted-proxy flag, `needs_setup`, registered job names, job/audit
    counts, disk-low; `Server: GharBase/0.2.0`; corrupt-board detail
    echoes attacker-shaped category strings. No paths/stack traces seen.
14. **Wildcard bind disables Host/rebinding defence** (`0.0.0.0` accepts
    `Host: evil.example`); loopback parsing accepts `localhost.` and any
    port. Partly inherent to LAN serving; document + consider allowlist.
15. **Header/Content-Length parsing inconsistencies**: duplicate
    `X-CSRF-Token`/`Content-Type` first-wins; `Content-Length: 1_0` and
    `+10` accepted as 10 (proxy-disagreement shape).
16. **Path normalization discrepancies**: `//api//v1//tables`,
    `/api%2fv1%2ftables`, absolute-form URLs route successfully — proxy
    ACL mismatch shapes, not direct unauthenticated access.
17. **Runtime board validation diverges from tooling**: `gharbase/board.py`
    skips scanner/boss/field/approved-by checks; it returned `ok` with
    numbers for entries the tools reject. Two board paths can disagree.
18. **Scanner exemption/file-skip gaps**: one `scan-allow:` marker exempted
    two distinct keys on a line; secret shapes in `x.png`, NUL-prefixed
    `x.txt`, and `.git/` were skipped as binary/ignored and scanned clean.
19. **Resource-cap gaps (admin/module level)**: repeated backup creation
    has no retention cap (disk fill by compromised admin or M7 schedule);
    manifest `directories` not counted against `max_entries`; zip-extract
    directory/inode count not quota-charged; storage `expected_size`
    under-reservation hazard for non-HTTP callers (HTTP route mitigates).

## Known residuals (documented, not counted as new findings)

Unique-column cross-owner existence oracle (warned in `describe_table`);
backups unencrypted and labelled (encrypted backup is Task 61, not in
v4); audit-append failures log but do not block requests; disk-full
fail-closed limiter blocks reads/login with honest Hindi error; zombie
job threads cannot be killed, only bounded/visible; scanner catches known
shapes only; `contains` search scans (FTS is Task 60, not in v4) but
owner-scoped totals held (cross-owner contains total = 0).

## Attacks that FAILED (held)

- **Tables/IDOR/injection:** cross-owner get/list/update/delete denied or
  empty with `total=0`; mass assignment of `owner_id`/`id`/hidden columns
  rejected; SQL injection via filter value/column/sort rejected or literal;
  hidden-column filter/sort as member rejected; `contains "%"` not a
  wildcard; borrowed/tampered cursors cannot widen owner scope; anonymous
  writes denied; limit clamped, offset capped.
- **API keys:** scope escalation (read→write, cross-table, global list)
  403; member minting admin scope or keys for others denied (canonical
  owner id holds against `01`/` 1 `/`1.0`); key in query string 401; keys
  cannot mint keys or use session routes; no session fallback when a key
  is presented; error oracle uniform (`invalid_api_key` for malformed/
  unknown/revoked/expired); per-key rate limit exact under concurrency;
  scope-denied attempts consume no budget.
- **Auth/session:** setup token single-use, re-issue invalidates, expiry
  generic, 8-thread race → exactly 1 admin (single instance); idle +
  absolute expiry enforced; deactivation kills sessions; password change
  kills other sessions; fresh token per login; CSRF/Origin enforced incl.
  `Origin: null` and text/plain login CSRF; user enumeration shape and
  timing uniform (dummy verify); login throttle exact under concurrency
  (50 concurrent → 10×401/40×429).
- **Proxy/rate-limit:** XFF ignored when proxy off or peer non-loopback;
  last-entry rule defeats pre-seeding; malformed XFF discarded whole;
  `X-Forwarded-Host` never trusted; host allowlist exact in trusted mode.
- **HTTP/dashboard:** CORS preflight 405 with no ACAO; method override
  ignored; TRACE/lowercase method 501 JSON; static/file/backup traversal
  (encoded, backslash, NUL, semicolon) 404; GET-with-body and pipelined
  error bodies do not desync (except HEAD, M14); chunked refused; no
  dashboard XSS sink (`textContent` throughout, strong CSP, HttpOnly
  session, CSRF in memory, localStorage only language); `.html`/SVG/script
  uploads rejected; errors bounded JSON, no stack traces or paths.
- **Transparency:** hash-chain edit/delete-middle/reorder/insert rejected;
  concurrent appends (24 ledger / 24 books) fork-free under file lock;
  typed board numbers via query/extra fields do not change counts;
  session/setup-token hashes byte-absent from backup archives.
- **Jobs/realtime:** unregistered/shell-like job names rejected; payload
  redacted by default; subscriber cap enforced; no cross-topic delivery
  (ID-gap leak only, Low 9).

## Suggested fix order

1. H1 rotate-refuses-dead-keys + M17 restore revokes keys (revocation
   must mean revocation).
2. H2 per-audience SSE row redaction + M16 stream reauthorization/caps.
3. M2 credential-rotation routes + M1 key caps + M3 lockout semantics.
4. M4 refuse trusted-proxy non-loopback bind; M14 HEAD bodies; M15 board
   cache + anon rate limit.
5. M5 unsafe permission combo; M6 zombie reopen; M7 schedule revalidation.
6. Transparency bundle M8–M13 + Low 10/17/18 (chain decisions, escape
   rendering, state-machine/budget/correction rules, scanner shapes,
   honest truncation claims).
7. Low bundle as hardening capacity allows.
