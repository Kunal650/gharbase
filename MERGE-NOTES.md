# Merge v74 notes — Task 513 (Wave 78, 2026-12-30, UNCOUNTED)

Canonical v74 built from canonical v73
(`wave77/task509-merge-v73/repo`, board 354/10,000, Blocked: 1,
Rejected: 24), merging Wave 77 counted branches Task 511
(Security Audit21) and Task 512 (Hindi onboarding milestone).
Both branches were based on canonical v72; Task 511 was
report-only (branch diff-identical to v72) and Task 512 touched
only dashboard files plus its test, so both merged clean against
v73. CHANGELOG Wave 77 sections (512, then 511) inserted above
Wave 76. Tasks 509 (merge v73) and 510 (clean-clone) uncounted,
no PASS entries. Routine merge, **uncounted**. Nothing pushed by
this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v73 notes alongside. 953 files,
artefacts cleaned.

## Board (generated, not typed)

**356 / 10,000 tasks passed (3.56%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 748 entries,
head `04f0a78659d7`. Tasks 511 and 512 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE77-REPORT.md` boss verdicts
(354 + 2 = 356). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit21 (511): recorded `docs/audits/AUDIT21.md` —
  0 Critical / 0 High / 5 Medium / 16 Low on v72 (auth 0/0/2/8,
  data 0/0/1/4, platform 0/0/2/4). Findings are **open** in this
  tree; Mediums fix is Wave 78 Task 515. Audit20 is fully fixed
  canonical.
- Hindi onboarding (512): dashboard first-run flow (`#/start`,
  nav "शुरुआत") — starter-pack chooser creating empty
  admin-only tables through the normal table API (no seed rows,
  no permission widening), first-row step, backup reminder with
  real count; new admin with no tables lands there after
  setup/login; step state read from the server; accessibility
  (labelled radio group, aria-current, aria-live, tick-in-text,
  forced-colors, big touch targets); trilingual hi/hinglish/en.
  Zero backend changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 354→356 (audit count Twenty→Twenty-one;
  stale v2–v72 merge-notes line corrected); `qa_browser6.py`
  board expectation synced 354→356. No check weakened.

## Conflicts

- None in code. `CHANGELOG.md`: Wave 77 sections (512, then
  511) above Wave 76.
- Artefacts cleaned (pilot demo-data at repo root — scanner
  correctly blocked on it before cleanup — browser
  chrome-profile/data-qa/screenshots, `__pycache__`, ledger
  lock).

## Merge fixes

None needed. Recorded run history, not hidden: the first full
app run was killed by a runtime restart partway (no summary);
the re-run completed green. Browser QA6 first attempts failed
server-up because this merge worker pointed its `./repo` symlink
one level too high (`No module named gharbase`); with the correct
symlink it passed 34/34. No bound raised, no check weakened.

## Suites — all run locally on the final tree

- App **2760/2760 OK** (1848.5s re-run under heavy parallel
  load; first run restart-killed above) · dashboard static
  ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  all segments PASS + restore proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart/Go/PHP/Ruby SDK trees unchanged from v73 (diff clean;
  compile CI-proven since v48 per Task 504; no local toolchains)
- Browser click-through re-run on v74: **35/35 + 44/44 +
  34/34** (board 356)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  382 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  demo-data cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag. Audit21 findings open (Mediums fix Task 515).
Pilot startable, not started.
