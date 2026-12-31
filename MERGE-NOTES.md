# Merge v104 notes — Task 633 (Wave 108, 2026-12-31, UNCOUNTED)

Canonical v104 built from canonical v103
(`wave107/task629-merge-v103/repo`, board 414/10,000, Blocked: 1,
Rejected: 24), merging Wave 107 counted branches Task 631
(Audit31) and Task 632 (schema overview milestone). Both
branches were based on canonical v102, so both were merged
3-way against that base. Tasks 629 (merge v103) and 630
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v103 notes alongside.

## Board (generated, not typed)

**416 / 10,000 tasks passed (4.16%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 868 entries,
head `b7b51a0cd703`. Tasks 631 and 632 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE107-REPORT.md` boss verdicts (414 + 2 = 416).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
Audit31 recorded open; Audit30 fully fixed canonical.

## Merged

- **631 Audit31** (report-only, branch diff-identical to
  v102; `docs/audits/AUDIT31.md` recorded — 0C/0H/4M/9L,
  findings **open**, Mediums fix Wave 108 Task 635;
  Audit30 fully fixed canonical).
- **632 schema overview** (Hindi `#/schema-overview`,
  admin-only, counts-only, table/column names and row data
  never stored/rendered, zero backend changes).
- Docs synced 414→416 (README/SECURITY/LAUNCH-GATE/
  VERSIONING/release-notes/tag-checklist/Hindi FAQ,
  `qa_browser6.py` board expectation; README/SECURITY
  Audit31 status recorded open). Boss scanner-comment fix
  in v94 `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only (632, then 631 Audit31 entry,
  above Wave 106); dashboard `app.js`/`index.html` clean
  3-way. Dashboard section pin 31→32 (schema-overview
  section) in the v102 regression test; stale board pins
  414→416.
- Real bug found by the app suite, pre-existing in v103:
  Task 628 added `if extra:` to both live `_req` helpers
  in `tools/fuzz_harness.py` but the `extra=None`
  parameter to only one, so the unknown-keys fuzz target
  NameError'd on construction. Parameter added; pinned
  by `tests/test_merge_v104_regressions_task633.py`. The
  small-run fuzz test then reached the known board
  cold-fold timeout instead.
- Ledger append note: the first append attempt was
  refused by the board fold scanner — the caller dict's
  field order concatenated into a secret-shaped string
  across field boundaries. Same entry appended cleanly
  with base fields first; no text changed, no check
  weakened.
- App suite in 4 parallel chunks: **3724 tests** — 1222
  OK; 1071 with 4 timing failures + 3 board-timeout
  errors; 826 with the harness NameError above; 605 with
  the section pin above. Timing failures re-run isolated
  green; board errors are the known cold-fold timeout
  under shared-VM parallel load — v95–v103 same, not a
  merge regression. No bound raised.

## Suites

New 632 + regressions + related 16/16 · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot 19/19
+ restore-proof PASS · Python SDK 52/52 · JS 78 pass ·
conformance rc=0 · Dart/Go/PHP/Ruby unchanged from v103
(CI runs them) · browser QA 35/35 (board 416), QA2 board
checks failed on board load, QA6 33/34 (only board-load
check failed) · templates 78 ALL VALID · claims 0/422
docs · generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · **scanner clean incl.
`--no-exemptions` full tree, exit code 0 checked
(4-worker parallel, both modes)** · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 633 did not complete: board
cold-fold exceeds the 10s client/warm-up timeout on this
VM under parallel load (v95–v103 same, not a merge
regression); no bound raised.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag); Task 100
BLOCKED; Audit31 findings open; pilot startable, not
started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v104 and
verifies CI.**
