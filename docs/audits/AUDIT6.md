# Audit6 — GharBase canonical v23 (board 180/10,000 · 0 users · ₹0/₹0 · Blocked 1)

Date: 2026-12-28 · Task 219 · Boss: Muse · No push/spend. Baseline: scanner
`--no-exemptions` clean, claims 0/144 docs, no innerHTML/eval/TLS-off patterns.
Audit5 Mediums verified fixed in v23, not re-reported.

## Counts: Critical 0 · High 0 · Medium 9 · Low 37 = 46 new findings

- Auth (0/0/3/11): [probes/auth/FINDINGS.md](probes/auth/FINDINGS.md)
- Data (0/0/3/9): [probes/data/FINDINGS.md](probes/data/FINDINGS.md)
- Platform (0/0/3/17): [probes/platform/FINDINGS.md](probes/platform/FINDINGS.md)

## Mediums (9)

Auth:
1. Stolen admin session mints new admins — `POST /auth/users` no password
   step-up, no rate limit; persists past password change/logout-all.
2. Unauthenticated setup junk grows audit log unrated (disk-fill/audit-DoS).
3. Multi-instance API-key rotate duplicates — 2 live keys from one rotate.

Data:
4. CSV JSON NaN/Infinity poison — stored, re-emitted as invalid API JSON.
5. No table-data quota — member/write key can fill disk; search text ~30×.
6. Export materialises 10,000 rows before 16 MiB cap (176 MB peak measured);
   JSON export no byte cap.

Platform:
7. Restore revocation hardcodes `gharbase.db` — custom-DB restore leaves API
   keys unrevoked while reporting sessions revoked (CLI/library).
8. Crafted backup lands DB at `config.json`/`email.db`/`webhooks.db` via
   manifest-database exemption (CLI/library; app mitigates).
9. Webhook re-filter leak — extra payload keys + `webhook.test` verbatim,
   bypassing field/hidden filtering (poisoned-row model).

## Lows (37)

Bundled in slice reports: login backoff reset, unrated invalid-token attempts,
MFA challenge surviving logout-all, OTP send/refund shapes, rate-limiter
bucket issues, unbounded-int/surrogate 500 class, PDF preview crash,
active-content gaps, datetime mixing, search_hi budget truncation, hooks
thread leak, reports retention, backup-copy symlink, board correction
state-machine holes, stale Hindi FAQ count, etc.

## Held defences

Setup token single-use, challenge ≠ session, recovery/OTP single-use,
owner-partitioned search_hi, hidden-column refusals, restrict/force
integrity, public-doc byte-verify refuses tampered board, scheduler poison
row disabled safely, templates 22/22 valid, SDK redirect refusal holds.

## Gate impact

No Critical/High. Task-100/launch remains BLOCKED (16/24; IP India, contact
email, phone/screen-reader owed). Audit6 adds fix list only; nothing unblocked.
Audit5 Lows residuals still present, uncounted here (Wave 27 Tasks 211/212
branches fix them, merge owed).
