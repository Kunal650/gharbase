# Merge v55 notes — Task 437 (Wave 59, 2026-12-28, UNCOUNTED)

Canonical v55 built from canonical v54
(`wave58/task433-merge-v54/repo`, board 319/10,000, Blocked: 1,
Rejected: 22), merging Wave 58 counted Tasks 435 (Audit15
Mediums fix) and 436 (fuzzing round 19). Branches were based on
canonical v53; 3-way merged against that base. Tasks 433 (merge
v54) and 434 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v54 notes alongside.

## Board (generated, not typed)

**321 / 10,000 tasks passed (3.21%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 672 entries,
head `2e17586d4d0a`. Wave 58 Tasks 435, 436 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE58-REPORT.md` boss verdicts (319 + 2 = 321).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit15 Mediums (435): 5/5 fixed — auth M1 duplicate
  user-create write-transaction leak (rollback; BEGIN inside
  try), auth M2 step-up acts hold `_write_lock` across session
  revalidation + step-up + act (webhooks, deactivate/activate,
  MFA, backup restore/download, audit export, table widening,
  cross-owner revoke), data M1 OOXML active scan
  extension-agnostic (renamed `.dat` DDE/DDEAUTO refused),
  platform M1 non-database entry restoring to `gharbase.db`
  refused in verify, platform M2 credential-trigger detection
  normalises SQL comments + OR-clause. Audit15 Lows 14 open.
- Fuzzing round 19 (436): 6 new targets
  (totp_code_normalize, preview_archive_text,
  webhook_retry_after, api_key_scope_hash, app_disk_full_chain,
  realtime_cap_name); typed-error leaks and nonsense acceptance
  refuse typed or fail closed; harness registry unioned with
  rounds 12-18.
- CHANGELOG Wave 58 sections 436-435 placed above Wave 57
  (435's branch heading above the intro moved into place,
  "(branch)" wording synced); README/SECURITY/LAUNCH-GATE/
  VERSIONING/release/tag-checklist/Hindi FAQ synced 319 to 321,
  Audit15 Mediums fixed / Lows open stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 58 sections (436, then 435) above
  Wave 57.
- `tools/fuzz_harness.py`: round 18 (v54) and round 19 (436)
  docstring/seeds/target functions/registry unioned, both kept.
- `gharbase/app.py` (435 + 436), `gharbase/backup.py` and
  `gharbase/storage.py` (435 vs v54 fuzz18): 3-way clean.
- Artefacts cleaned (browser chrome profile/screenshots/
  results, pilot demo-data, `__pycache__`, ledger lock).

## Suites — all run locally on the final tree

- App **2002/2002 OK** (1224s shared VM, no timing errors)
- Dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v55: **35/35 + 44/44 +
  34/34**
- Templates **ALL VALID (78)** · claims **0 forbidden in
  353 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 19+18 re-run seed 436 x200: 2,400 runs,
  0 crashes; new suites 435 (45) + round19 (11) in app count

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit15 Lows 14 open (Wave 59 Task 439). Ruby compile proof
awaits a green CI run after the boss push (Dart/Go/PHP already
green in CI per Task 406; Ruby gemspec authors fix is in tree
since v48). Pilot ready, not started; users 0.
