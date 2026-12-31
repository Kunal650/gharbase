# Merge v95 notes — Task 597 (Wave 99, 2026-12-31, UNCOUNTED)

Canonical v95 built from canonical v94
(`wave98/task593-merge-v94/repo`, board 396/10,000, Blocked: 1,
Rejected: 24), merging Wave 98 counted branches Task 595
(security audit 28) and Task 596 (reports overview milestone).
Both branches were based on canonical v93, so both were merged
3-way against that base. Tasks 593 (merge v94) and 594
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v94 notes alongside.

## Board (generated, not typed)

**398 / 10,000 tasks passed (3.98%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 832 entries,
head `e93d6ad4980a`. Tasks 595 and 596 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE98-REPORT.md` boss verdicts (396 + 2 = 398).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check and --verify OK.

## Merged

- Audit28 (595): report-only, branch diff-identical to v93;
  `docs/audits/AUDIT28.md` recorded — 0 Critical / 0 High /
  6 Medium / 9 Low, findings **open**, Mediums fix Wave 99
  Task 599. Audit27 fully fixed canonical.
- Reports overview (596): Hindi `#/reports-overview`,
  admin-only, counts-only over the existing admin reports
  status; report names/error text never rendered; zero
  backend changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 396→398 (Audit28 recorded
  open); `qa_browser6.py` board expectation synced 396→398.
  No check weakened.
- Boss scanner-comment fix in v94 `tools/scanner.py`
  (flagged example removed after v94 push) kept.

## Conflicts / merge fixes

- CHANGELOG ordering only (596 reports overview, then 595
  Audit28 entry, above Wave 97); dashboard `app.js` /
  `index.html` clean 3-way (26/26 sections, one VIEWS with
  reports-overview). No merge fixes needed.

## Suites on final tree

- App **3485 tests**: first full run 1 failure — stale
  board pin in `test_merge_v94_regressions_task593`
  (`test_board_396`); pin updated to 398, suite re-run
  for that file 6/6 OK, no other failures in 3485.
  Second full run same single failure before the pin fix.
- Dashboard static ALL PASSED · `node --check` OK ·
  live QA **239/239** (board cold-fold ~10s timeout
  reproduced twice under parallel load first, no bound
  raised; isolated re-run green) · tools **134/134** ·
  pilot **19/19** + demo/rehearsal/restore-proof PASS ·
  Python SDK **52/52** · JS SDK **78 pass** ·
  conformance rc=0 (JS 82/82) · Dart/Go/PHP/Ruby trees
  unchanged from v94 (CI runs them) · browser
  **35/35+44/44+34/34** (board 398) · templates
  **78 ALL VALID** · claims **0/410 docs** ·
  generate/build verify+check OK · decisions 10 OK ·
  open-books ₹0/₹0/0 · scanner clean incl.
  `--no-exemptions` full tree (4-worker parallel scan,
  exit code 0 checked, not tail) · fuzz seed 597 ×200
  **50,800 runs, 0 crashes** · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Artefacts cleaned (`__pycache__`, browser-QA chrome
  profiles/data/screenshots/results, pilot demo-data,
  ledger lock removed).

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit28 findings open (6 Medium / 9 Low); pilot
startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v95.**
