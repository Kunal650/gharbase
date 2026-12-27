# Merge v27 notes — Task 241 (Wave 31, 2026-12-28, UNCOUNTED)

Canonical v27 built from canonical v26
(`wave30/task233-merge-v26/repo`, board 194/10,000, Blocked: 1),
merging Wave 30 branches 235 Audit6 Lows batch 1, 236 Audit6
platform Lows batch 2, 237 Audit6 final re-audit, 238 templates
batch of four, 239 browser QA4, 240 gate re-check 2. Branch
trees 235/236/238 were based on canonical v25; 3-way merged vs
that true base. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v26 notes alongside.

## Board (generated, not typed)

**200 / 10,000 tasks passed (2%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 389 entries, head
`631e0a6f6307`. Wave 30 Tasks 235-240 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE30-REPORT.md` boss verdicts (date
2026-12-28 IST): 194 + 6 = 200. Tasks 233 (merge v26) and 234
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit6 Lows batch 1 (235): auth L1-L11 + data L1-L9 (backoff
  escalation, rated unauthenticated failures, logout-all kills
  MFA challenges, strict email shape, OTP send edges, rate
  limiter edges, throttle race, IPv4-mapped IP folding; int64/
  surrogate bounds, PDF/OOXML active-content refusal, datetime
  UTC normalisation + migration, fair search_hi budget, CSV
  edges, bidi/zero-width handling).
- Audit6 platform Lows (236): hooks worker/queue retire on
  unregister, reports/backup-copy/backup-manifest/jobs/
  scheduler/webhook/board/books Low fixes, FAQ board count now
  checker-enforced against BOARD.md.
- Audit6 final re-audit (237): merged as
  `docs/audits/AUDIT6-FINAL-REAUDIT.md` (snapshot: v25 carried
  46 findings open in canonical, Medium fixes 9/9 verified in
  branches). Audit6 Mediums merged at v26; Lows merged here —
  Audit6 is now fully fixed in canonical.
- Templates batch (238): stationery-shop, furniture-shop,
  toy-shop-safe, shoe-store — 30 templates total, no customer
  table in any, validator ALL VALID.
- Browser QA4 (239): harness + report in `tools/browser-qa/`
  (qa_browser4.py, REPORT-task239.md); board ever-counts +
  pagination 23/23 on v25, search merge-preview 36/36, no
  product bug. Real phone/screen-reader still owed.
- Gate re-check 2 (240): merged as
  `docs/audits/GATE-RECHECK2-task240.md` — Task-100 gate
  15 PASS / 9 OPEN, still BLOCKED. Its two CI regressions
  (attempt-2 fixture, stale ever-rejected count) were fixed by
  boss in the push tree and are in canonical v26/v27.
- Conflicts: `gharbase/table_api.py` 3 hunks unioned (Audit6
  data-M1 `allow_nan=False` + Lows RecursionError/surrogate
  checks; `_migrate_datetime_utc()` + `_init_usage()` both run);
  CHANGELOG Wave 30 sections unified above Wave 29.
- Merge-found stale test fixed, no assertion weakened: Task 236
  hooks-retire test asserted no hook-worker threads globally,
  but earlier suites leave their own workers alive; scoped to
  its own unique hook names (first full run 1087 tests, 1 fail;
  re-run 1087/1087 OK). FAQ count synced 188 -> 200 (Task 236
  checker enforces FAQ = BOARD).
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  synced 194 -> 200, templates 26 -> 30, Audit6 Mediums+Lows
  fixed stated honestly. No check weakened. No tag/release.
- QA/demo artefacts cleaned after runs.

## Suites (run locally on final tree)

App 1087/1087 OK (re-run after hooks-test scoping) · dashboard
static ALL PASSED · live QA 239/239 · tools 134/134 · pilot
11/11 + demo PASS + rehearsal all segments PASS · Python SDK
52/52 · JS SDK 66 pass / 0 fail · conformance Python+JS rc=0 ·
Dart 126/126 · Go 127/127 · PHP 129/129 · Ruby 120/120 (all
compile owed, no toolchains) · browser click-through re-run on
v27: 35/35 + 44/44 + 34/34 · templates ALL VALID (30) · claims
0 forbidden in 168 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` · node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 15/24 at Task 240). Dart/Go/PHP/Ruby compile still owed.
