# Audit7 — GharBase canonical v26 (board 194/10,000 · 0 users · ₹0/₹0 · Blocked 1)

Date: 2026-12-28 · Task 243 · Boss: Muse · No push/spend. Baseline:
scanner `--no-exemptions` clean, claims 0/160 docs, no innerHTML/eval/TLS-off
patterns. Audit6 Mediums verified fixed in v26, not re-reported. Audit6 Lows
(37, fixed in unmerged branches Tasks 235/236) not re-reported as new.

## Counts: Critical 0 · High 0 · Medium 14 · Low 28 = 42 new findings

- Auth (0/0/2/7): [probes/auth/FINDINGS.md](probes/auth/FINDINGS.md)
- Data (0/0/6/7): [probes/data/FINDINGS.md](probes/data/FINDINGS.md)
- Platform (0/0/6/14): [probes/platform/FINDINGS.md](probes/platform/FINDINGS.md)

## Mediums (14)

Auth:
1. Step-up route-local — stolen admin session mints cross-owner
   never-expiring `admin:*` API key / member / deactivates other admin,
   surviving password change.
2. Unauthenticated denied-audit paths (login/MFA/reports/webhooks) grow
   hash-chained audit log unrated (+60 rows per 60 junk requests each).

Data:
3. CSV `skip_errors` + quota: HTTP 413 yet rows landed, no publish events,
   retry duplicates.
4. Quota accounted bytes understate physical DB ~3.2–3.6× (256 MiB cap
   ≈ 0.9 GiB disk).
5. Wide-row page materialisation: list/export page no byte cap, ~770 MB
   extrapolated peak at max shape.
6. Shared-table update charges row owner's quota, not actor's.
7. SSE silently drops legal rows >64 KiB, no resync signal.
8. Zip validation CPU: inner CSV parsed 4×, ~80 s at caps per upload.

Platform:
9. CLI plain restore revocation crashes on schema-variant DB after swap,
   restored sessions/keys live.
10. Audit-log newline injection forges/hides incident-card lines
    (unauthenticated via login email).
11. Webhook hidden-field filter fails open when `hidden_fields` is a string.
12. Scanner secret split across lines evades default/docs scan.
13. Board secret-shape subset accepts Stripe/Slack/UPI/connection-string
    secrets into public ledger, regeneration publishes them.
14. Backup create/verify + jobs enqueue routes have no rate limits.

## Lows (28)

Bundled in slice reports: MFA-reset keys live, OTP Gmail-variant bucket,
dashboard secret persistence, TOTP future-window burn, quota-total leak,
unextractable archives 500, SSE filter writer-thread cost, audit redaction
gaps, prune NaN, config/tmp-symlink, scanner blind spots, board
RecursionError, jobs/webhook NaN shapes, backup-download TOCTOU, etc.

## Held defences

Setup token single-use, challenge ≠ session, CSRF/Origin refusals, session
cap under concurrency, hidden-column absence, IDOR same-NotFound, SSE
per-subscriber redaction, export formula-safety, storage jail/zip caps,
SDK redirect refusal, Audit6 Medium fixes live-verified.

## Gate impact

No Critical/High. Task-100/launch remains BLOCKED (15/24 at Task 240;
IP India, contact email, phone/screen-reader owed). Audit7 adds fix list
only; nothing unblocked.
