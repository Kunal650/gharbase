# Merge v37 notes — Task 321 (Wave 41, 2026-12-28, UNCOUNTED)

Canonical v37 built from canonical v36
(`wave40/task313-merge-v36/repo`, board 245/10,000, Blocked: 1,
Rejected: 17), merging Wave 40 branches 315 SDK compile CI
milestone, 316 browser QA8, 317 fuzzing round 5, 318 Hindi
guides 49-52, 319 accessibility audit, 320 load v10. Branch
trees 315/317/318/319 were based on canonical v35; 316 and 320
repo copies were unmodified v35 (harnesses outside). Changed
files 3-way merged vs the true v35 base. Routine merge,
**uncounted** under the padding-audit rule. Nothing pushed by
this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v36 notes alongside.

## Board (generated, not typed)

**251 / 10,000 tasks passed (2.51%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 515 entries,
head `564266d33c63`. Wave 40 Tasks 315-320 appended
ASSIGNED+PASS via `ledger.append_entry` from `WAVE40-REPORT.md`
boss verdicts (245 + 6 = 251). Tasks 313 (merge v36) and 314
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- SDK compile CI milestone (315): GitHub Actions jobs
  `sdk-dart`, `sdk-go`, `sdk-php`, `sdk-ruby` added to
  `.github/workflows/ci.yml` (Dart analyse + unit tests +
  native example compile, Go vet/build/test, PHP lint + unit
  tests, Ruby syntax + minitest + gem build; read-only
  permissions, no secrets). **Compile is CI-pending, not
  proven** — no Dart/Go/PHP/Ruby toolchain on this machine;
  the first green CI run after boss push is the proof, and a
  red SDK job would be fixed forward, never by weakening the
  check. README verify block synced to the exact CI commands.
- Browser QA8 (316): merged as `tools/browser-qa/qa_browser8.py`
  + `REPORT-task316.md` (30/30 on canonical v35: login-bounce
  fix both halves, backup-schedule disable step-up, step-up
  lockout with 429 + Retry-After, session alive). Harness
  hardcodes the v35 board count, like qa_browser6; not re-run
  on v37.
- Fuzzing round 5 (317): six new seeded targets (config
  load/bind gate, webhook signing + payload sanitiser, hooks
  dispatch, encrypted-backup decrypt, restore-path
  classification, password policy/hash); two finding classes
  fixed — typed-error leaks on absurd/non-string inputs and
  alias/control acceptance (config host controls, archive
  restore-path controls, fold non-idempotence, email header
  controls). Control-char backup entry names now fail verify,
  stated honestly.
- Hindi guides 49-52 (318): SDK compile CI status,
  accessibility status, pilot consent, Audit9 transparency;
  merge-pending wording synced at merge (Audit9 fully fixed
  since v36, CI jobs and accessibility fixes canonical here,
  compile still CI-pending, real phone/screen-reader owed).
- Accessibility audit (319): masked step-up dialog accessible
  name/real label/localised OK/layout CSS/focus return;
  whole-list live regions removed; progress-bar
  `aria-valuetext` and language-following board label;
  context-named repeated controls; file-preview focus;
  keyboard-scrollable named table regions; validation
  `aria-describedby`; target heights; `inputmode="numeric"`.
  Contrast re-measured AA in both themes, palette unchanged.
  No conformance claim; real phone/screen-reader still owed.
- Load v10 (320): merged as `tools/load-v10/` (measured on
  v35: 1,555 phased requests x2, 0 errors, zero 5xx;
  step-up lockout shape exact under concurrent guessing).
- CHANGELOG Wave 40 sections 315-320 unified; README/
  LAUNCH-GATE/VERSIONING/release/contributing/FAQ synced
  245→251. No check weakened.

## Conflicts and merge fixes

- `docs/hi/README.md` (1 hunk): guide index rows 45-48 (v36)
  vs 49-52 (Task 318, based on v35) — unioned in order.
- `gharbase/auth.py`, `gharbase/backup.py`,
  `gharbase/dashboard/app.js`, `README.md`: 3-way clean
  (fuzz5 typed-error guards and a11y dashboard changes sit
  beside the v36 Audit9-Low changes without overlap).
- CHANGELOG: four Wave 40 prepends (315/317/318/319)
  hand-unified with new 316/320 sections; stale
  branch/merge-pending wording synced.
- Artefacts cleaned (browser chrome profile/screenshots/
  results, demo-data, `__pycache__`, ledger lock).

## Suites — all run locally on the final tree, no red suite

- App **1393/1393 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **69 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** ·
  Ruby **120/120** (conformance harnesses; compile CI-pending,
  no toolchains locally)
- Browser click-through re-run on v37: **35/35 + 44/44 +
  34/34** (qa_browser/2/3; qa_browser8 hardcodes v35 board,
  not re-run — its surface was measured on v35)
- Templates **ALL VALID (58)** · claims **0 forbidden in
  248 docs**
- `generate_public --verify/--check` OK ·
  `build_public --verify/--check` OK · open-books ₹0/₹0/0 ·
  decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI workflow YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Dart/Go/PHP/Ruby compile proof awaits the first
green CI run of the new SDK jobs after boss push.
