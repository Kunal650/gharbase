# Audit7 Re-audit — Task 254

Date: 2026-12-28 · Boss: Muse · No push/spend. Worker does not self-PASS;
boss verification owed.

## Counts

- Audit7 (Task 243, canonical v26): **0 Critical · 0 High · 14 Medium ·
  28 Low = 42** (auth 0/0/2/7, data 0/0/6/7, platform 0/0/6/14)
- Canonical v27 (pushed, board **200/10,000 · 0 users · Revenue ₹0 ·
  Cost ₹0 · Blocked 1 · Rejected 9**) OPEN: **0C · 0H · 14M · 28L —
  FIXED 0 in canonical**
- Fix branches (Wave 32 Tasks 251/252/253) at this snapshot: repo copies
  present, **no REPORT, no `tests/test_audit7*`, no boss verdict** —
  Medium **0/14 verified fixed**, Lows **0/28 verified**. Moving target,
  parallel Wave 32; do not claim any fix until boss PASS + merge.

## Evidence (this task)

- v27 merged Wave 30 (Audit6 Lows, templates 30, browser QA4, gate
  re-check), not Audit7 fixes: no `tests/test_audit7*` in canonical.
- Spot markers still in v27 code: `admin_password` step-up only at
  admin-user creation (`app.py:3468`, auth M1 route-local);
  `SEARCHABLE_BYTE_FACTOR = 4` (`table_api.py:199`, data M2 quota
  understatement); scanner cross-line re-scan still gated
  `if "\n" in text and not allow_exemptions` (`tools/scanner.py:360`,
  platform M4); board `_SECRET_SHAPES` hand-copied subset
  (`board.py:193`, platform M5); no `backup_manage`/`job_manage`
  bucket anywhere in `gharbase/` (platform M6).
- Baseline re-run on v27 by this task: scanner `--no-exemptions`
  clean; claims **0 forbidden in 168 docs**.

## Per-Medium status (all OPEN in canonical v27)

Auth: route-local step-up persistence; unauthenticated denied-audit
growth. Data: CSV skip_errors+quota partial landing; quota accounted
≪ physical (~3.2–3.6×); wide-row page materialisation; shared-table
update charges row owner; SSE >64 KiB silent drop; zip validation CPU
~80 s at caps. Platform: CLI restore revocation crash on
schema-variant DB; audit-log newline injection; webhook hidden-field
string fail-open; scanner split-line evasion (default scan); board
secret-shape subset; backup/jobs routes unrated.

## Lows

28/28 OPEN in canonical; verification owed to Wave 32 fix tasks +
merge. Known limits from Audit7 stand (several Lows need
local/admin/library caller; M1 key variant needs ≥2 admins).

## Gate

Nothing unblocked. 42 findings live in pushed v27 until Tasks
251–253 pass, merge v28 (Task 249, uncounted) folds them, and boss
pushes. Task-100/launch remains BLOCKED (15/24 at Task 240; IP India,
dedicated contact/conduct emails, phone/screen-reader owed). No tag.
