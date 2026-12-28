# Audit11 — Task 348 (Wave 44)

Target: canonical **v39** (`wave43/task337-merge-v39/repo`, copied read-only to
`wave44/task348-audit11/repo/`), board **262/10,000 · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked 1 · Rejected 17**. Date: 2026-12-28 (IST).
Boss: Muse. Nothing pushed/published/spent; no external calls; fake data only.
This task does not self-PASS; boss verification owed.

Baseline (coordinator-run): scanner `--no-exemptions` clean; claim check
**0 forbidden / 265 docs**.

Audits 1–10 are not re-reported. Audit10 (0C/0H/7M/14L): Mediums fixed in
canonical v39; Lows fixed in Wave 43 Task 339 branch, **not in v39**, so they
may still reproduce there — slices noted reproductions without counting them.

## Severity counts

**Critical 0 · High 0 · Medium 7 · Low 16 = 23 new findings**

| Slice | C | H | M | L | Report |
|---|---:|---:|---:|---:|---|
| Auth | 0 | 0 | 1 | 6 | `probes/auth/FINDINGS.md` |
| Data | 0 | 0 | 4 | 6 | `probes/data/FINDINGS.md` |
| Platform | 0 | 0 | 2 | 4 | `probes/platform/FINDINGS.md` |

All findings below were live-probed by the slice workers; full evidence,
file:line, impact and fix direction are in the slice reports.

## Mediums (7)

### Auth
- **M1** Permission-widening step-up is check-then-act (judged outside the
  write lock): a spam of session-only no-op PATCHes re-widened a table a legit
  admin had just narrowed, with no password, in 1/15 natural-timing trials.

### Data
- **M1** OOXML external-relationship scan evaded by namespace-prefixed
  `<r:Relationship>` — external attachedTemplate accepted; unprefixed control
  refused.
- **M2** Scan budgets under-charge `lower()` + count/page double evaluation
  (in-budget `contains` over 99 MB ≈ 3.59 s); `reference_options` `q` has no
  byte budget (≈2.51 s at 120/min).
- **M3** `insert_many` re-validates every reference cell from scratch under
  the writer lock (2,000×8 refs ≈ 2.71 s; 10k-row import ≈13 s blocking all
  writes).
- **M4** Deeply-nested JSON value (depth 500, ~1 KB) inserts fine but crashes
  SSE publish with uncaught `RecursionError` after commit, skipping
  hooks/webhooks.

### Platform
- **M1** Scanner/board encoded-key evasion remains: wrapped/grouped/colon hex
  and non-uniform/short-group/separator wrapped base64 of a key scan clean
  (Audit10 M3 fix recognises only uniform whitespace-wrapped base64; hex pass
  is contiguous-only).
- **M2** Wrapped-base64 candidate generation DoS (new in the Audit10 M3 fix):
  40 KB of repeated `Aa1B ` tokens ≈ 0.95 s CPU, yielded-cap never fires on
  repeats, scanner file read unbounded; 1 MB extrapolates to ~25 s CPU.

## Lows (16)

### Auth (6)
- **L1** Shared `credential_change` bucket (10/hr): a stolen session burns it
  with 10 empty step-ups; victim's logout-all and correct-password change
  then 429 for ~1 h (eviction blocked).
- **L2** Jobs-route backup acts bypass backup-route judgements:
  `backup.scheduled` enqueue retention=7 pruned scheduled backups 20→7 with
  no password; `backup.create` via jobs churns/prunes manual backups at
  30/min vs `backup_manage` 10/hr.
- **L3** Devanagari/non-Latin-1 admin password can never pass
  `X-Admin-Password` header step-up (UTF-8 header → mojibake → 401): backup
  download/audit export/restore-upload locked out; body step-up works.
- **L4** Last-active-admin guard check-then-act: natural simultaneous
  deactivate held 10/10, but a barrier-widened window left 0 active admins.
- **L5** Duplicate `X-Admin-Password`/`X-Backup-Password`/`X-Confirm-Restore`
  headers first-wins (correct-then-wrong → 200), unlike refused duplicate
  auth headers.
- **L6** `AuthConfig.validate()` accepts scrypt_n up to 2^20 but the hasher
  refuses ≥2^18 and 2^17 raises raw `ValueError`; embedder-config only.

### Data (6)
- **L1** Zip inner dangerous-extension list misses macro/exec formats
  (`.docm/.xlsm/.pptm` with vbaProject, `.hta/.lnk/.msi/.scr/.wsf` accepted
  and extractable).
- **L2** PDF active scan misses `/AA`, `SubmitForm`, `ImportData`, `GoToR`,
  XFA auto-actions.
- **L3** OOXML part contents unscanned: xlsx DDE formulas,
  `connections.xml`/queryTables/pivotCache, docx
  `INCLUDETEXT`/`DDEAUTO`/`LINK` fields accepted.
- **L4** Text/md HTML check misses `<img onerror>`, `<iframe>`,
  `javascript:` hrefs, `ontoggle` (contained by attachment/nosniff/CSP; the
  policy claim does not hold).
- **L5** Datetime offset overflow (`0001-01-01T00:00+14:00`) raw
  `OverflowError` in table API + CSV preview; preview blesses reference
  `-5`/`0`, then import fails.
- **L6** Delete response `children_nullified` exact-counts other owners'
  set_null children to the deleter (count oracle; restrict path was
  minimised).

### Platform (4)
- **L1** Lone-surrogate strings escape as raw `UnicodeEncodeError` in jobs
  enqueue (admin route), realtime publish (bypasses stub fallback, skips
  hooks/webhooks), webhook rebuild (poisoned delivery loops in `sending`
  forever), and tools/chain (traceback instead of `ChainError`).
- **L2** Webhook `_json_safe` expands shared-reference DAGs before the
  64 KiB cap (depth-18 DAG ≈ 7.42 s; trusted/in-process only).
- **L3** Jobs `dead_letter()` has no limit: 200 poisoned dead rows × 100 KB
  `last_error` ≈ 20.2 MB peak materialised.
- **L4** Backup `verify_backup` accepts unlisted directory entries, including
  symlink-typed ones, contradicting its exact-contents claim (restore itself
  ignores them).

## Held (probed, no finding)

- Auth: step-up coverage incl. scope/owner spellings and admin-key widening,
  shared step-up lockout, MFA replay/recovery single-use/self-reset/disable
  lockout, OTP purpose/supersede/attempts/Gmail folding, login throttle,
  session cap, password-change revocation+rotation, key Bearer-only/
  deactivated-owner, CSRF/origin/duplicate-cookie/`__Host-` cookie,
  deactivate/activate gating.
- Data: cursor exhaustive vs offset (all types/directions/NULLs),
  punctuation-needle FTS, Audit10 M2/M3 fixes (quote-dense CSV linear, PDF
  hex-escape/plain rels refused), hidden columns, IDOR same-NotFound, CSV
  formula predicate/export, storage jail traversal/owner isolation, quota
  contributor split, SSE redaction/routing/stub.
- Platform: Audit10 Medium fixes (restore revoke, task_ledger strict fold,
  Teredo/ISATAP + translated/compatible/NAT64/6to4 refusal, uniform wrapped
  base64 caught), backup scrub freelist, encrypted-backup AEAD/KDF caps,
  webhook pinning/signing, scheduler DST + missed-run, hooks never-raises,
  board chain/anchors/cache, config/proxy fail-closed spellings, dashboard
  XSS/mdSafeHref/mdParse perf, SDK redirect/TLS/caps (Dart/Go/PHP/Ruby
  static), realtime bounds.

## Gate

Nothing unblocks: Task-100/launch gate stays **BLOCKED (17/24)**. Fix-first
order suggested: auth M1 (step-up race) + data M1/M4 (upload evasion,
post-commit crash), then data M2/M3 (scan/write-lock DoS shapes), platform
M1/M2 (scanner evasion + its own DoS).
