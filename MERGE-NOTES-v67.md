# Merge v67 notes — Task 485 (Wave 71, 2026-12-29, UNCOUNTED)

Canonical v67 built from canonical v66
(`wave70/task481-merge-v66/repo`, board 343/10,000, Blocked: 1,
Rejected: 22), merging Wave 70 counted Tasks 483 (Audit19
Mediums fix) and 484 (fuzzing round 31). Branches were based on
canonical v65; 3-way merged against that base. Tasks 481
(merge v66) and 482 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v66 notes alongside.

## Board (generated, not typed)

**345 / 10,000 tasks passed (3.45%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 720 entries,
head `7471734a29ae`. Wave 70 Tasks 483, 484 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE70-REPORT.md` boss verdicts (343 + 2 = 345).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit19 Mediums fix (483): 7/7 fixed — cross-instance
  step-up/mutation revalidation inside the act transaction
  (auth M1/M2, incl. last-admin judged in-txn); OOXML DTD
  scan and PDF preview made linear (data M1/M2); `search_hi`
  short-Latin verify charged honestly (data M3); audit-log
  redaction next shape set (platform M1); backup
  verify/restore bounded zip count before materialisation
  via `_zipbound` (platform M2). Audit19 Lows 18 open.
  Audit18 is fully fixed canonical (Mediums v64, Lows v65).
- Fuzzing round 31 (484): 6 new targets
  (enc_backup_absurd_paths, preview_pdf_object_helpers,
  app_dict_sanitise_cap, jobs_result_screen_depth,
  realtime_expansion_cap_absurd, storage_style_srcset_scan);
  typed refusals / fail-closed (encrypted-backup path and
  password validated before temp creation, PDF name tokens
  matched literally with cap-bounded object scope, absurd
  dict caps sanitise to None, poisoned job-result keys drop,
  absurd expansion cap fails closed, CSS unescape drops
  surrogates); harness registry unioned with rounds 12-30
  (188 targets).
- CHANGELOG Wave 70 sections 484, then 483, placed above
  Wave 69; README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 343 to 345, Audit19 Mediums
  fixed / Lows open stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 70 sections (484, then 483) above
  Wave 69.
- `tools/fuzz_harness.py`: round 30 (v66) and round 31
  (484) docstring/seeds/target functions/registry unioned,
  both kept (3 conflict hunks, all union resolutions).
- `gharbase/preview.py` (483+484): 483's linear
  `_pdf_strip_streams` kept, 484's `_pdf_name`/`_pdf_data`
  validation unioned into `_pdf_object_body` (literal
  `re.escape` pattern, last-definition-only scan kept).
  `gharbase/app.py`/`storage.py` (483+484) 3-way clean.
  All other branch files clean vs v65 base.
- `tools/browser-qa/qa_browser6.py`: board expectation
  synced 343 to 345 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data at repo root, browser
  profile/screenshots/data/results, `__pycache__`, ledger
  lock).

## Merge fixes (real bugs found by the full run)

- First completed full app run: 2555 tests, 1 failure +
  2 errors (an earlier run under heavy shared-VM load also
  exited 1, summary tail lost, recorded not hidden).
  (1) Write acts on a closed table API leaked raw
  `sqlite3.ProgrammingError`: 483's new `_begin_write`
  executed on the connection before the closed check.
  `_check_open()` now runs first; typed `GharBaseError`
  restored, no check weakened. (2) Two encrypted-backup
  fixtures used a missing `.gbenc` file: fuzz round 31
  validates path existence before decrypt/temp creation
  (stricter), so the fixtures now create the file and the
  original canonical-entry refusal / temp-beside-enc-file
  pins hold. Failing modules re-ran 5/5 OK; full app
  re-run green below.

## Suites — all run locally on the final tree

- App **2555/2555 OK** (383s re-run after the merge fixes
  above) · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v67: **35/35 + 44/44 +
  34/34** (board 345; browser1 first ran 32/35 under shared
  load, isolated re-run 35/35)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  369 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup; first scan correctly blocked on pilot
  demo-data) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 31+30 re-run seed 484 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss
clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 17/24). Audit18 fully fixed
canonical; Audit19 Mediums fixed here, Lows 18 open. Ruby
compile proof awaits green CI after boss push.
