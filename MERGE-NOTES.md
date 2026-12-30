# Merge v79 notes — Task 533 (Wave 83, 2026-12-30, UNCOUNTED)

Canonical v79 built from canonical v78
(`wave82/task529-merge-v78/repo`, board 364/10,000, Blocked: 1,
Rejected: 24), merging Wave 82 counted branches Task 531
(Audit22 Lows fix) and Task 532 (fuzzing round 37). Both
branches were based on canonical v77, so they were merged
3-way against that base. CHANGELOG Wave 82 sections (532,
then 531) inserted above Wave 81. Tasks 529 (merge v78) and
530 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v78 notes alongside. Artefacts
cleaned.

## Board (generated, not typed)

**366 / 10,000 tasks passed (3.66%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 768 entries,
head `de5dd13e7460`. Tasks 531 and 532 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE82-REPORT.md` boss verdicts
(364 + 2 = 366). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit22 Lows fix (531): 11/11 — onboarding step 2 judged by
  a bounded rows probe, not table existence; CSV wide-row
  delimiter-count refusal before materialisation, export
  fast path, starter-pack collision schema/permission
  warning, set_null delete budget refusal, `search_hi` fold
  (café/cafe, ॐ/ओम, Arabic-Indic digits); scanner UTF-16/32
  sniff + real decoding, nameprep-ignored host chars refused
  (webhook/proxy/Python-SDK/SMTP), encrypted-backup password
  NFC with legacy raw fallback, pilot symlinked data-dir
  refusal, proxy numeric-IP spellings refused. **Audit22 is
  now fully fixed canonical** (Mediums v78 Task 527).
- Fuzzing round 37 (532): reachable-surface only, registry
  218 → 224 targets; SDK base_url DNS names bounded in all
  six SDKs (total ≤253, label 1..63, no edge hyphens);
  backup/report schedule settings refuse unknown keys typed,
  never echoed.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 364→366 (Audit22 fully fixed; stale
  Audit21-Lows-open README line corrected, Audit22 added to
  the audit list); `qa_browser6.py` board expectation synced
  364→366. No check weakened.

## Conflicts

CHANGELOG ordering only (532, then 531, above Wave 81);
dashboard `app.js`, `tools/scanner.py`, `gharbase/app.py`,
all six SDK clients 3-way clean. Artefacts cleaned (browser
chrome-profile/data/screenshots/results, pilot demo-data at
repo root, `__pycache__`, ledger lock).

## Recorded run history

First scanner runs correctly blocked on pilot `demo-data`
artefact at repo root before cleanup; re-run clean. App suite
ran under heavy shared-VM parallel load; no bound raised, no
check weakened, no merge fixes needed.

## Suites — everything run on the final tree

- App **2936/2936 OK** · dashboard static ALL PASSED · live
  QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** rc=0
- Dart **129** · Go **130** · PHP **132** · Ruby **125**
  (conformance harnesses; compile not proven locally, no
  toolchains — CI runs them)
- Browser click-through **35/35 + 44/44 + 34/34** (board 366)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  388 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 37+36 seed 532×200: **2,400 runs, 0 crashes**

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader tests, boss clean-clone of final tree,
launch decision, no tag. Pilot startable, not started.
