# Merge v78 notes — Task 529 (Wave 82, 2026-12-30, UNCOUNTED)

Canonical v78 built from canonical v77
(`wave81/task525-merge-v77/repo`, board 362/10,000, Blocked: 1,
Rejected: 24), merging Wave 81 counted branches Task 527
(Audit22 Mediums fix) and Task 528 (reports dashboard
milestone). Both branches were based on canonical v76, so
they were merged 3-way against that base. CHANGELOG Wave 81
sections (528, then 527) inserted above Wave 80. Tasks 525
(merge v77) and 526 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v77 notes alongside. Artefacts cleaned.

## Board (generated, not typed)

**364 / 10,000 tasks passed (3.64%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 764 entries,
head `5dbb9042063d`. Tasks 527 and 528 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE81-REPORT.md` boss verdicts
(362 + 2 = 364). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit22 Mediums fix (527): 7/7 — password change no longer
  clears the MFA attempt lock (recovery during lockout kept);
  backup snapshot reconciles storage metadata with payload
  bytes; restore-from-upload staging refuses mutating writes
  typed 503; zip inner-image walk buffered/linear with honest
  charge; audit-log redaction bare prefixed assignments +
  next provider shapes + Audit22 dict keys; scanner
  comment-strip linear; JS/Go/Dart/Ruby/PHP SDKs refuse
  IDN/deviation hosts typed. **Audit22 Lows 11 remain open**
  (fix Wave 82 Task 531).
- Reports dashboard (528): health strip with plain-language
  warnings, live schedule preview, per-table activity bars,
  copy button, history filter, empty-state steps — existing
  aggregates-only payload, zero backend changes, trilingual.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 362→364 (Audit22 Mediums fixed, Lows open);
  `qa_browser6.py` board expectation synced 362→364. No check
  weakened.

## Conflicts

CHANGELOG ordering (528, then 527, above Wave 80) and
dashboard `app.css` appends (Task 524 wizard + Task 528
reports) unioned; dashboard `app.js`/`index.html` merged
clean 3-way. All Task 527 files clean vs the v76 base.
Artefacts cleaned (browser chrome-profile/screenshots/data/
results, pilot demo-data, `__pycache__`, ledger lock).

## Recorded run history

Browser QA first scored 32/35 twice under heavy shared-VM
load (reference-picker async load), then 35/35 isolated; the
same script scored 35/35 on the v77 tree. No bound raised,
no check weakened.

## Suites — everything run on the final tree

- App **2890/2890 OK** · dashboard static ALL PASSED · live
  QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python/JS rc=0
- Dart **129** · Go **130** · PHP **132** · Ruby **125**
  (conformance harnesses; compile not proven locally, no
  toolchains — CI runs them)
- Browser click-through **35/35 + 44/44 + 34/34** (board 364)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  387 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader test, boss clean-clone of final tree,
launch decision, no tag. Audit22 Lows 11 open. Pilot
startable, not started.
