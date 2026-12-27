# Audit8 — GharBase canonical v29 (board 212/10,000 · 0 users · ₹0/₹0 · Blocked 1)
Date: 2026-12-28 · Task 267 · Boss: Muse · No push/spend. Baseline:
scanner `--no-exemptions` clean, claims 0/183 docs. Audit7 Mediums fixed
in v29, not re-reported. Audit7 Lows (28, Wave33 Tasks 259/260 branches)
not re-reported as new.
## Counts: Critical 0 · High 1 · Medium 15 · Low 19 = 35 new findings
- Auth (0/0/1/2): probes/auth/FINDINGS.md
- Data (0/1/7/6): probes/data/FINDINGS.md
- Platform (0/0/7/11): probes/platform/FINDINGS.md
## High (1)
Data: quadratic regex `_REAL_RE` — crafted CSV cell hangs upload/export/
import (50k digits = 65s storage scan; legal 10 MiB upload extrapolates
to hours).
## Mediums (15)
Auth: step-up still route-local for restore/download/webhook-create/
permission-widening — stolen admin session persists via attacker DB.
Data: contains/search LIKE quadratic needle (18.7s); insert_many defaults
materialised before quota (302 MB peak); quota factors understate small-
value physical DB 2.49–5.83×; hidden column named `truncated` leaks via
SSE stub; cursor paging breaks wide-text sort (server rejects own cursor);
page byte budget undercounts JSON escaping 5.99× (49.9 MB); shrink-credit
misattribution transfers charge to grower.
Platform: backup verify quadratic dirs×files; case/Windows-variant secret
paths bypass excludes/restore-preserved; append tooling accepts entries
board rejects (permanent board brick); webhook is_public_ip accepts
fec0::/10 + ORCHIDv2; JS SDK SSE reconnect budget resets on headers;
webhook outbox byte accounting full scan per write; scanner+board miss
Razorpay/GitLab/npm/PyPI/SendGrid/Telegram + encoded secret shapes.
## Lows (19)
Bundled in slice reports: download Lax/rate, step-up audit cap, CSV scan
false positives, search_hi double-count, SSE topic growth, row-id reuse,
preview memory, .md formula scan, scanner gate bypasses, RecursionError
escapes, jobs/hooks traps, webhook listing crashes, backup-copy modes,
board cache singleflight, scheduler TypeErrors, retention trust, Python
SDK unbounded upload, decisions .tmp symlink overwrite.
## Held defences
Setup token single-use, challenge ≠ session, CSRF/Origin, hidden-column
absence (except truncated-name collision), IDOR same-NotFound, export
formula-safety, storage jail, SDK redirect refusal, backup hash/strict
manifest, encrypted-backup AEAD, webhook DNS pinning, board hash-chain.
## Gate impact
Task-100/launch remains BLOCKED (17/24 at Task 264; IP India, contact
email, phone/screen-reader owed). Audit8 adds fix list only.
