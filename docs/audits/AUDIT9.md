# Audit9 — GharBase canonical v32

Date: 2026-12-28 · Task 291 · Target: canonical v32 copy
(`wave37/task291-audit9/repo/`, board **230/10,000 · 0 users · ₹0/₹0 ·
Blocked 1 · Rejected 9**). No push/spend/external calls. Not self-PASSed;
boss verification owed.

## Counts (NEW findings only)

**Critical 0 · High 0 · Medium 12 · Low 18 = 30**

| Slice | C | H | M | L | Report |
|---|---:|---:|---:|---:|---|
| Auth | 0 | 0 | 3 | 5 | probes/auth/FINDINGS.md |
| Data | 0 | 0 | 5 | 5 | probes/data/FINDINGS.md |
| Platform | 0 | 0 | 4 | 8 | probes/platform/FINDINGS.md |

Baseline coordinator-run: scanner `--no-exemptions` clean, claims
0/209 docs. Audit8 High+15 Mediums fixed in v32, not re-reported.
Audit8 19 Lows fixed in Wave36 branches 283/284, not yet merged —
not counted new. Platform slice attempt 1 errored (truncation, no
output); attempt 2 completed.

## Mediums (12)

Auth:
1. API-key step-up bypass by scope spelling (`admin`/`ADMIN:*`/padded
   canonicalise to `admin:*`, raw check misses) + uncapped admin finite
   TTL = immortal key without step-up. Coordinator live-verified
   normalize_scopes probe.
2. Step-up password guessing: no per-account failure lockout; route
   buckets (300/min, 30/min×surfaces) far above login throttle.
3. Backup-schedule disable + retention prune to 1 needs no step-up.

Data:
4. `search_hi` verify quadratic LIKE/GLOB (47.2s @300 rows needle-1000;
   fallback 28.7s inside 2MiB budget).
5. Quota undercount: NULL/reference charged 0, unique 1× —
   physical/accounted up to 28.2×.
6. Per-insert full scans: `gb_charge` MAX(seq) + `gb_usage` sum
   unindexed; insert_many per-row check under writer lock.
7. OOXML rels quadratic regex: 205KB crafted .docx, 57.2s validation.
8. Zip inner PDF/DOCX scanned before total/ratio caps: 327KB upload
   forced ~300MB decompress+scan.

Platform:
9. Jobs claim re-materialises every due payload per job (200×60KiB
   noop = 14.9s; unregistered due jobs re-fetched every poll forever).
10. Board fold divergence runtime vs tools (superseded-correction:
    runtime passed=1, tools passed=0/rejected=1); correction-created
    PASS accepted by task_ledger path.
11. JSONL append onto file lacking trailing newline merges entries,
    corrupts ledger/open-books/decisions chain.
12. JS SDK SSE reconnect budget resets on event-then-close
    (maxReconnects=3 → 534 fetches/700ms mocked).

## Lows (18)

Auth 5: MFA completion race vs eviction; enrolment future-TOTP;
session-only destructive acts (non-admin deactivate, webhook
delete/rotate/test, audit export); audit actor identity/growth;
api_keys.verify owner-active defence-in-depth.
Data 5: contains FTS global timing oracle; no aggregate filter scan
budget; inner-zip .png/extensionless content-check miss; deep-path
zip O(depth²); committed-file orphans never reconciled.
Platform 8: scanner symlinked-dir silent skip exit 0; scanner
hex-encoded key miss; proxy Host port ValueError→500; backup hardlink
alias of config.json bypasses excludes; empty weird dir fails whole
backup / corrupt DB raw traceback; Python SDK SSE quadratic lines
(+Dart/Ruby static); Dart/Go/PHP/Ruby upload-from-path unbounded;
JS SDK timeoutMs >2^31-1 overflow.

## Held (probed/code evidence, slice reports)

Setup token, login throttling/dummy scrypt, session rotation/eviction,
MFA challenge≠session/replay CAS, OTP HMAC caps, API-key member caps/
cross-owner NotFound/test-key refusal, XFF trusted-proxy only, CSRF/
cookie hardening, audit hash-chain; IDOR same-NotFound, hidden columns
absent/refused everywhere incl. SSE stub, restrict/force rules, Audit8
data fixes, formula/zip-slip refusals, realtime queue bounded; backup
hash/strict manifest, encrypted AEAD, webhook DNS pinning, SDK redirect
refusal (per slice reports).

## Gate

Nothing unblocks: Task-100/launch BLOCKED (17/24, Task 264). Audit9
adds a fix list only. Fix-first: auth M1 (step-up bypass), platform
M2/M3 (board/ledger integrity), data M4/M5 (upload DoS).
