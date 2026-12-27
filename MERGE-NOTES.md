# Merge v26 notes — Task 233 (Wave 30, 2026-12-28, UNCOUNTED)

Canonical v26 built from canonical v25
(`wave29/task225-merge-v25/repo`, board 188/10,000, Blocked: 1),
merging Wave 29 branches 227 Audit6 auth Mediums, 228 Audit6 data
Mediums, 229 Audit6 platform Mediums, 230 Audit6 re-audit,
231 de-count corrections (already in the v25 ledger — not applied
twice), 232 board ledger search. All branches based on canonical
v24; 3-way merged vs that true base. Routine merge, **uncounted**
under the Task 120 padding-audit rule. Nothing pushed by this task
(boss pushes); repo is LIVE at https://github.com/Kunal650/gharbase,
CI green. Users 0, revenue Rs0, cost Rs0. v2-v25 notes alongside.

## Board (generated, not typed)

**194 / 10,000 tasks passed (1.94%) - 0 users - Revenue Rs0 -
Cost Rs0 - Blocked: 1 - Rejected: 9** — ledger 377 entries, head
`695f03a8b418`. Wave 29 Tasks 227-232 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE29-REPORT.md` boss verdicts (date
2026-12-28 IST): 188 + 6 = 194. Tasks 225 (merge v25) and 226
(clean-clone) uncounted, no PASS entries; this merge likewise.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.
Board counts PASS only; Task 100 BLOCKED.

## Merge decisions

- Audit6 auth Mediums (227): admin creation needs acting admin's
  own password step-up + `credential_change` rate bucket; junk
  setup POSTs spend a separate `setup_junk` bucket (30/min/IP)
  before any audit row, post-setup junk not audited; API-key
  rotation claims the old key with an atomic conditional UPDATE
  (exactly one replacement across instances), key creation
  count+insert under `BEGIN IMMEDIATE`. Member creation stays
  session-only (rate-limited), stated in CHANGELOG.
- Audit6 data Mediums (228): CSV/table JSON NaN/Infinity refused,
  stored poison fails clean, API JSON never emits non-finite,
  CSV export sanitises pre-fix poison; table-data quota
  (per-owner 200,000 rows / 256 MiB accounted, per-table 500,000
  rows / 1 GiB, searchable text charged 4x, HTTP 413 Hindi);
  CSV/JSON export streams under a 16 MiB byte budget with honest
  `truncated` flag.
- Audit6 platform Mediums (229): restore revocation follows the
  manifest `database_path` (custom-DB restore really revokes);
  crafted backups cannot land the database at runtime/secret
  paths (verify refuses, plain secret entries ignored); webhook
  delivery rebuilds payload from an allowlist, poisoned
  `webhook.test` payload never sent.
- Audit6 re-audit (230): merged as `docs/audits/AUDIT6-REAUDIT.md`
  (snapshot: v24 carried all 46 findings open; Medium fixes are
  227-229 above). Audit6 Lows (37) remain open, Wave 30 work —
  not claimed fixed.
- De-count corrections (231): the 4 CORRECTION entries
  (128/130/147/183) were already folded into the v25 ledger at
  Task 225; branch public files were not merged again, only its
  CHANGELOG section (rewritten to say so).
- Board search (232): Hindi-first search box on the rendered
  ledger view, AND matching, Devanagari digit folding, nukta
  distinct, pagination over matches, no server change.
- Conflicts: only `gharbase/dashboard/app.js` i18n lines (3,
  hi/hinglish/en) — unioned Task 221 ever-count keys (in v25)
  with Task 232 `ledger_search_*` keys; `node --check` OK.
  `gharbase/app.py` touched by 227+228 merged clean 3-way.
- Fixture fix included: Task 226 clean-clone found the synthetic
  ledger fixture in `test_audit5_board_jobs_task205.py` missing
  the attempt-2 ASSIGNED entry (Task 212 fold rule); boss fix
  re-applied here (it was lost when v25 was rsynced over the
  push tree), `corrects` renumbered L-000005 -> L-000006.
- Merge-found stale tests fixed, no assertion weakened:
  ever-rejected shipped count 5 -> 9 (Task 224 de-counts);
  public rate surfaces now include `setup_junk` at 30/min,
  others stay 60/min.
- CHANGELOG unified Wave 29 sections 227-232; README/
  LAUNCH-GATE/VERSIONING/SECURITY/release/contributing synced
  188 to 194, Audit6 Mediums fixed / Lows open stated honestly.
  No check weakened. No tag/release created.
- QA/demo artefacts cleaned after runs.

## Suites (run locally on final tree)

App 1012 tests exit 0 - dashboard static ALL PASSED - live QA
239/239 - tools 134/134 - pilot 11/11 + demo PASS + rehearsal
all segments PASS - Python SDK 52/52 - JS SDK 66 pass / 0 fail -
conformance Python+JS rc=0 - Dart 126/126 - Go 127/127 -
PHP 129/129 - Ruby 120/120 (all compile owed, no toolchains) -
browser click-through 35/35 + 44/44 + 34/34 - templates
ALL VALID (26) - claims 0 forbidden in 160 docs -
generate/build verify+check OK - decisions 10 OK -
open-books Rs0/Rs0/0 - scanner clean incl. `--no-exemptions` -
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 16/24). Audit6 Lows (37) open (Wave 30 Tasks 235-236).
Dart/Go/PHP/Ruby compile still owed.
