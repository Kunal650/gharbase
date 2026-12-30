# Merge v85 notes — Task 557 (Wave 89, 2026-12-30, UNCOUNTED)

Canonical v85 built from canonical v84
(`wave88/task553-merge-v84/repo`, board 376/10,000, Blocked: 1,
Rejected: 24), merging Wave 88 counted branches Task 555
(Audit24 Lows fix) and Task 556 (fuzzing round 39). Both
branches were based on canonical v83, so they were merged
3-way against that base. CHANGELOG Wave 88 sections (556,
then 555) inserted above Wave 87. Tasks 553 (merge v84) and
554 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v84 notes alongside. Artefacts cleaned
(pilot demo-data, browser-QA profiles/screenshots/results,
`__pycache__` removed).

## Board (generated, not typed)

**378 / 10,000 tasks passed (3.78%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 792 entries,
head `7b9369d0f6de`. Tasks 555 and 556 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE88-REPORT.md` boss verdicts
(376 + 2 = 378). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit24 Lows fix (555): restore-password, row-form draft,
  MFA status DOM text and activity filter clear on
  logout/session-death/user-switch; slash-separator handler
  shapes and PDF `/URI` dangerous schemes refused; CSV
  preview NFC post-normalisation judging; `search_hi`
  plural/oblique stems + Indic/fullwidth digit folds; APNG
  `fcTL` geometry vs IHDR canvas refused; backup next secret
  files + editor/runtime copies excluded both ways; scheduler
  poisoned `enabled=2` lists honest invalid; pilot tracker
  strict schema/dedupe/typed `TrackerError`; generated-
  Markdown escape widened (ANSI/controls/tag/invisibles/`$`);
  webhook special-use suffixes refused at config time;
  Go/Dart/PHP/Ruby SDK parity (underscore host, Ruby port-0,
  Dart/Ruby empty userinfo; code+harness only, CI runs them).
  **Audit24 now fully fixed canonical.**
- Fuzzing round 39 (556): unknown JSON keys refused typed 400
  (key never echoed) on webhook create/PATCH, table
  permissions PATCH, backup create, encrypted backup and CSV
  import/preview — no more silently saved defaults/no-ops
  (all-events/enabled webhook, plain backup, default CSV
  mode/mapping). Six new reachable-surface targets, registry
  230 → 236. Sort absurd shapes and user admin-action absurd
  ids already refused typed/bounded (held, now pinned).
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 376→378 (Audit24 fully
  fixed; README PASS-through corrected to Task 556, Wave 88);
  `qa_browser6.py` board expectation synced 376→378. No check
  weakened.

## Conflicts / merge fixes (real)

- CHANGELOG ordering only (556, then 555, above Wave 87) and
  dashboard `app.js` activity-filter clear: 551 and 555 both
  cleared the same filter on the same path; kept one copy
  (555 form). `board.py` (555 Markdown escape vs 551/552
  credential shapes + prefilters), `storage.py` and
  `webhooks.py` merged clean 3-way.
- First full app run: **3118 tests, 1 error** — real merge
  interaction. Task 555's clear path calls `resetRowForm()`,
  which calls the row form's `.reset()`; Task 551's Node
  stub-DOM `El` had no `reset()` (a real form element method),
  so its `setUpClass` died and its 7 stub tests never ran.
  Fixed by adding `reset()` to the stub (harness fidelity,
  no check weakened; docstring updated — 555 fixed the rest
  of that Low). Isolated re-run of both auth suites green
  (20/20), then full re-run green (below). No bound raised.

## Suites — everything run on the final tree

- App **3125/3125 OK** (full re-run after the stub fix;
  first run 3118 tests, 1 error as above) · dashboard
  static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart **131** · Go **131** · PHP **133** · Ruby **126**
  conformance harnesses (compile/run not proven locally, no
  toolchains — CI runs them; SDK trees changed by Task 555
  parity fixes)
- Browser click-through **35/35 + 44/44 + 34/34** (board 378)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  396 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 557 ×200 all targets: **47,200 runs, 0 crashes**
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
pilot startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
