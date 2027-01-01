# Merge v120 notes — Task 697 (Wave 124, 2027-01-01, UNCOUNTED)

Canonical v120 built from canonical v119
(`wave123/task693-merge-v119/repo`, board 446/10,000, Blocked: 1,
Rejected: 24), merging Wave 123 counted branches Task 695
(Audit36 Medium fix) and Task 696 (schema-health overview). Both
branches were based on canonical v118, so both were merged 3-way
against that base. Tasks 693 (merge v119) and 694 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v119 notes alongside.

## Board (generated, not typed)

**448 / 10,000 tasks passed (4.48%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 932 entries,
head `10e3ef95073d`; open-books head `52bae3bb7347`. Tasks 695
and 696 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE123-REPORT.md` boss verdicts (446 + 2 = 448; seq 929–932).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit36 Medium fixed canonical, Lows 8 open.** Audit35 fully
fixed canonical.

## Merged

- **695 Audit36 Medium M1 fix** (shared Audit28 shape table
  extended identically in its four mirrors — audit_log, scanner,
  board, jobs — plus scanner/jobs provider-gate widening;
  names 2263→2574, i18n 591→751, arms/triggers 98→118;
  live jobs 37/38 next payloads refused at enqueue;
  deliberate remainder `survey_number` and the bare
  token.token.token shape only).
- **696 Schema-health overview** (Hindi
  `#/schema-health-overview`, admin-only, counts/rates-only
  over table list, per-table describe (first 50), quota
  aggregate and latest report totals; table/column names and
  row data never stored or rendered; zero backend changes).
- Docs synced 446→448 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit36 status now Medium
  fixed, Lows open). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 696, then 695, above Wave 122.
- Dashboard naive 3-way conflicted at shared anchors (i18n
  lines, state/nav/clearers, function bodies), so
  schema-health was rebuilt sequentially on v119 (i18n
  segments before settings-health segments in all 3 locales,
  state/nav/route/clearers after people-health, 43/43
  sections, `clearSchhOv` in `clearPerUserState` alongside
  clearPhOv/clearShhOv/clearMhOv/clearAhOv/clearShOv),
  `node --check` OK, no conflict markers, pinned by
  `tests/test_merge_v120_regressions_task697.py`.
- Stale board pins 446→448 (23 files); dashboard section
  pin 42→43. One superseded pin updated to stronger
  behaviour: Audit36 status in the v119 regression test now
  reads Medium fixed Task 695, Lows open. Fixed and re-run
  green.
- App suite in 4 parallel chunks: **4,184 tests** —
  1087/5 failures, 1001/3, 988/2, 1108/1, under shared-VM
  parallel load. Apart from the superseded pin, all failures
  are timing bounds (PDF/OOXML/scanner fast shapes), a
  recovery-code restore check, or the fuzz small-run board
  warm-up timeout, v95–v119 same class, not a merge
  regression. Isolated re-run of the 10 non-fuzz failures:
  10/10 green; fuzz board timeout remained; no bound raised.

## Verification

- New 695/696 + regressions + related 23/23 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19 ·
  Python SDK 52/52 · JS 78 pass · conformance rc=0 ·
  Dart/Go/PHP/Ruby unchanged from v119 (no local toolchains,
  CI runs them) · templates 78 ALL VALID · claims 0/442 docs ·
  generate/build verify+check OK · decisions 10 OK ·
  open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions`
  full tree (1,172 files; 4-worker parallel, both modes, all
  chunks rc=0 checked directly; MERGE-NOTES.md re-scanned
  clean rc=0 after writing) · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 697 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold perf
  still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit36 Lows 8 open,
pilot startable not started, users 0, ₹0/₹0. Flag: Padding
Audit 6 overdue (Task 550/600 triggers passed, gate
unchanged).

Nothing pushed — boss syncs v120 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.
