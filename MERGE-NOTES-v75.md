# Merge v75 notes — Task 517 (Wave 79, 2026-12-30, UNCOUNTED)

Canonical v75 built from canonical v74
(`wave78/task513-merge-v74/repo`, board 356/10,000, Blocked: 1,
Rejected: 24), merging Wave 78 counted branches Task 515
(Audit21 Mediums fix) and Task 516 (mobile dashboard milestone).
Both branches were based on canonical v73, so they were merged
3-way against that base. CHANGELOG Wave 78 sections (516, then
515) inserted above Wave 77. Tasks 513 (merge v74) and 514
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes); repo
is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v74 notes alongside. 957 files,
artefacts cleaned.

## Board (generated, not typed)

**358 / 10,000 tasks passed (3.58%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 752 entries,
head `d06a8fab6154`. Tasks 515 and 516 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE78-REPORT.md` boss verdicts
(356 + 2 = 358). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit21 Mediums fix (515): Mediums 5/5 — backup family
  dedicated lock (eviction no longer queues behind snapshot),
  MFA recovery codes work during TOTP lockout (no renewal),
  upload validation speed on quote/tag-dense shapes, audit-log
  redaction core quoted/XML/provider shapes, IDNA2003
  transitional refusal in the Python SDK and SMTP host.
  Audit21 Lows 16 are **open** in this tree (fix Wave 79
  Task 519). Audit20 is fully fixed canonical.
- Mobile dashboard (516): phone-first dashboard (<=640px) —
  bottom thumb nav with safe-area padding, 48px touch targets,
  16px inputs (no focus zoom), rows table becomes labelled
  cards (`data-label` per column). Desktop unchanged.
  Real-phone test still owed (gate 17/24).
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 356→358 (stale v2–v73 merge-notes line
  corrected); `qa_browser6.py` board expectation synced
  356→358. No check weakened.

## Conflicts

- `gharbase/dashboard/app.css`: Task 512 onboarding CSS and
  Task 516 mobile CSS both appended at end of file; unioned
  (both blocks kept whole). `app.js` merged clean 3-way.
- `CHANGELOG.md`: Wave 78 sections (516, then 515) above
  Wave 77.
- Artefacts cleaned (browser chrome-profile/screenshots/
  data-qa/results, pilot demo-data, `__pycache__`, ledger lock).

## Merge fixes

None needed. Recorded run history, not hidden: the first full
app run was interrupted by a runtime restart partway (no
summary, output log empty); the re-run completed green
(2793 tests, exit 0, 24m42s under heavy parallel load).
No bound raised, no check weakened.

## Suites — all run locally on the final tree

- App **2793/2793 OK** (re-run; first run restart-interrupted
  above) · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  all segments PASS + restore proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python/JS rc=0 (gaps_fixed=True)
- Dart/Go/PHP/Ruby SDK trees unchanged from v74 (diff clean;
  compile CI-proven since v48 per Task 504; no local toolchains)
- Browser click-through re-run on v75: **35/35 + 44/44 +
  34/34** (board 358)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  383 docs**
- generate_public verify/check OK · build_public verify/check
  OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate 17/24 (IP India check, dedicated contact/conduct
emails, phone/screen-reader, boss clean-clone of final tree,
launch decision, no tag). Task 100 BLOCKED. Audit21 Lows 16
open. Pilot startable, not started.
