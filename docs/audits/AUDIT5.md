# Audit5 — GharBase (Task 195, Wave 25)

Boss: Muse. Internal audit, not external/independent. Nothing
published, pushed, or spent (₹0). Fake data, loopback/temp only.
Auditor does not pass this report; boss verification owed.

**Ek line mein (Hindi first):** koi Critical/High nahi — Audit4 ka
High canonical mein band hai (SDK redirect probe saaf); lekin 16
Medium mile, sabse gambhir restore-path bypass aur member API-key
kabhi-expire-na-hona (NaN ttl).

## Target and entry criteria

- Canonical tree copy: `wave25/task195-audit5/repo` = v20
  (`wave24/task185-merge-v20/repo`), board **162/10,000 · 0 users ·
  Revenue ₹0 · Cost ₹0 · Blocked 1**, ledger 301 entries.
- Audit4 High+Mediums fixed in this tree; Audit4 Lows fixed in
  branches (Tasks 187/188) not yet merged — not re-reported unless
  regression. Platform M4/M5 are Audit4-fix residuals, labelled.
- Baseline (auditor re-ran): scanner `--no-exemptions` clean;
  claims 0/126 docs; no `innerHTML`/`eval(`/`shell=True`/TLS-off
  pattern in `gharbase/`+`sdk/`. App suite discover timed out at
  240s on shared VM (inconclusive, not counted).
- Dart/Go/PHP/Ruby compile NOT proven (no runtimes) — JS/Python
  SDK live-probed only.
- Probe evidence: `probes/auth/`, `probes/data/`, `probes/platform/`
  (FINDINGS.md + scripts + outputs each).

## Counts (deduplicated)

**Critical 0 · High 0 · Medium 16 · Low 22 = 38 findings.**
Slice counts: auth 0/0/3/8, data 0/0/5/3, platform 0/0/8/11.

## Medium (16)

Auth:
1. Member API key `ttl_seconds: NaN` never expires (live 201,
   `expires_at: null`, key works) — bypasses admin-only never-expiry.
2. No per-account MFA guess cap across challenges (30 wrong guesses,
   6 challenges, rotating IPs, no cap).
3. Multi-instance races: same MFA challenge+TOTP and same email OTP
   both succeed on two instances (no CAS/BEGIN IMMEDIATE).

Data:
4. search_hi global work, cap visible-only (40k other-owner rows
   0.19–0.23s; timing oracle).
5. CSV import shape-error blowup (~2.6M error dicts from ≤5MiB).
6. Storage CSV validation memory (4× parse; inner zip CSV 100MiB RAM
   before quota).
7. Upload-jail formula check weaker than export (misses `|` etc.).
8. API-key CSV import skips reference-target scope check (existence
   probing into unread target).

Platform:
9. `./config.json`/`./email.db`/`./webhooks.db`/`./outbox/…`
   restore_path bypass — crafted backup writes attacker config+OTP DB.
10. Public docs marker-substring verification — BOARD.md edited to
    9999 + fake secret line still served (board says 162). (Task 180
    limit, now proven exploitable shape.)
11. Jobs stored rows never revalidated — poison payload crashes
    process_due; stored timeout/retries override registered caps.
12. Webhook header-trickle deadline residual (Audit4 M1): 1s deadline,
    returned 14.99s; watchdog close() ≠ shutdown().
13. Stale `sending` delivery sent to NEW URL after narrowing
    (Audit4 M4 residual), pending_dropped=0.
14. NAT64 local-use `64:ff9b:1::/48` embedding bypasses is_public_ip
    (169.254.169.254 embedding judged public).
15. Backup DB restore_path mismatch — integrity check on different
    file than manifest database entry.
16. create_backup fragile: FIFO hang, hash-then-write race silently
    invalid, `--out`=live DB overwrites DB with ZIP.

## Low (22)

Auth (8): unicode-digit TOTP/non-ASCII CSRF 500; shared aggregate IP
bucket lockout; trusted-proxy XFF from any local process; IPv6
allowed-host unbracketed never matches; login_throttle unbounded;
admin key for future owner id activates later; config validation gaps
(negative lockout, scrypt_n=2^30, 1-char OTP secret); admin self-reset
MFA guesses bypass attempt gate in auth layer.
Data (3): hidden unique column named to members; `contains` needle
unbounded; extract collisions raw OSError.
Platform (11): resolver thread accumulation; poisoned webhook rows
crash enqueue/deliver; verify_signature TypeError + empty secret;
hooks unregister/generator/aliasing; realtime queued events after
close; reports prune retention=0 no-op; board invalid-UTF8/huge
amount crash; encrypted-backup hostile KDF ValueError + no decrypt
size cap; verify_backup BadZipFile not BackupError; backup_copy
keep+1; jobs owner lock symlink alias.

## Held defences (probed)

SDK JS/Python redirect regression clean 301–308+SSE (attacker 0 hits,
no cookie/Bearer/CSRF/password, fixated cookie not stored); setup-token
single-use; session cap/revoke; MFA no-session/IP-binding/replay;
API-key scope/revoked-rotate; owner isolation identical NotFound;
hidden columns; restrict/force rules; picker own-only; webhook SSRF
mixed-DNS block, secret shown-once; zip-slip refusal; encrypted
wrong-password/trailing/truncation refusal; reports aggregates-only.

## Honest limits

Data-slice storage/CSV/import Mediums code-evidenced, live probe not
run this turn. App suite baseline inconclusive (240s timeout, shared
VM). Dart/Go/PHP/Ruby static only. Gate unchanged: Task-100/launch
BLOCKED (IP India, contact email, phone/screen-reader owed); Audit5
adds fix list, unblocks nothing.
