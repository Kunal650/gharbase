# Merge v68 notes — Task 489 (Wave 72, 2026-12-29, UNCOUNTED)

Canonical v68 built from canonical v67
(`wave71/task485-merge-v67/repo`, board 345/10,000, Blocked: 1,
Rejected: 22), merging Wave 71 counted Tasks 487 (Audit19
Lows fix) and 488 (fuzzing round 32). Branches were based on
canonical v66; 3-way merged against that base. Tasks 485
(merge v67) and 486 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v67 notes alongside.

## Board (generated, not typed)

**347 / 10,000 tasks passed (3.47%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 724 entries,
head `9aa928ef9d85`. Wave 71 Tasks 487, 488 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE71-REPORT.md` boss verdicts (345 + 2 = 347).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit19 Lows fix (487): 18/18 fixed — last-admin guard
  inside `set_user_active`'s BEGIN IMMEDIATE (auth L1);
  API-key aggregate ceiling owner-total, no scope-class
  multiply (auth L2); login + step-up shared guessing
  budget (auth L3); password change clears account-scoped
  throttle rows in-txn (auth L4); OOXML/text/PDF/zip/image
  active-content and geometry hardening, quota charge
  5/4x + 16 with table-count/schema caps, realtime
  trailing-newline refusal, spoofing-char set extended
  (data L1-L8); scanner+board provider shapes mirrored
  (prefilters 54 to 63, pinned equal), jobs credential
  screening, canonical webhook timestamp spelling, typed
  backup errors, encrypted-backup deny-list normalisation,
  invalid-date backup-copy stamps prunable (platform
  L1-L6). **Audit19 is now fully fixed canonical
  (Mediums v67, Lows here).**
- Fuzzing round 32 (488): 6 new targets
  (ledger_field_texts_dag, pilot_load_demo_absurd_paths,
  sdk_secret_id_bound, audit_metadata_tail_absurd,
  jobs_scrub_result_string_absurd,
  app_etag_shown_evil_str); typed refusals / fail-closed
  (ledger field-text walk visit/depth/key budgeted, pilot
  paths typed, SDK secret/id bounded, absurd audit
  metadata segments not-a-tail, non-text job result string
  redacts whole and long text caps at 65536, evil str
  subclass cannot crash etag matching or CSV echo);
  harness registry unioned with rounds 12-31 (194 targets).
- CHANGELOG Wave 71 sections 488, then 487 (auth/data/
  platform), placed above Wave 70; README/SECURITY/
  LAUNCH-GATE/VERSIONING/release/tag-checklist/Hindi FAQ
  synced 345 to 347, Audit19 fully fixed stated. No check
  weakened.

## Conflicts

- `CHANGELOG.md`: Wave 71 sections (488, then 487) above
  Wave 70; branch "parallel / not in this tree" wording
  synced to canonical.
- `tools/fuzz_harness.py`: round 31 (v67) and round 32
  (488) docstring/seeds/target functions/registry unioned,
  both kept (4 conflict hunks, all union resolutions).
- `gharbase/auth.py` + `gharbase/app.py` (483 in v67 +
  487): both slices fixed the last-admin guard in the act
  transaction under different exception names. Union:
  actor rechecked first inside the BEGIN IMMEDIATE (483,
  evicted actor refused before the last-admin judge),
  joining a caller's transaction kept (487 own-txn), and
  `LastAdminError` (487) is a subclass of
  `LastAdminRefused` (483) so both spellings catch the
  same raise; HTTP maps it to 409. The friendly count
  pre-check stays removed (483 semantics).
- `gharbase/encrypted_backup.py` (484 in v67 + 487): kept
  fuzz round 31's stricter validate-before-temp shape
  (encodable bounded path, password shape, typed
  missing-file refusal, bounded echo), which subsumes
  487's typed missing-parent refusal.
- `gharbase/jobs.py` (484 in v67 + 488): kept round 32's
  scrub (non-text redacts whole, surrogate-safe, 65536
  cap), subsuming round 31's non-text guard.
- `tools/browser-qa/qa_browser6.py`: board expectation
  synced 345 to 347 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data at repo root, browser
  profile/screenshots/data/results, `__pycache__`, ledger
  lock).

## Merge fixes (real bugs found by the full run)

- First completed full app run: 2634 tests, 2 failures
  (an earlier run was interrupted by a runtime restart and
  a duplicate suite process from that restart had to be
  killed; both recorded, not hidden). (1) The Task 487
  HTTP race pin paused at the friendly count pre-check
  that Task 483 removed: the pin now pauses at
  `set_user_active` entry and expects the evicted-actor
  refusal (401, actor rechecked before the last-admin
  judge), with the zero-admin invariant still asserted
  (one active admin remains, target still active).
  (2) The Audit7 backup-copy pin planted a "future" copy
  stamped 20990100, an invalid date (day 00) that Task
  487 L6 now prunes first by design: the fixture uses
  valid future dates (20990101-03) so the pin stays about
  future-dated copies not displacing legit ones. Failing
  tests re-ran 2/2 OK; full app re-run green below. No
  check weakened.

## Suites — all run locally on the final tree

- App **2634/2634 OK** (re-run after the merge fixes
  above) · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v68: **35/35 + 44/44 +
  34/34** (board 347)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  370 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 32+31 re-run seed 488 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss
clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 17/24). Audit19 fully fixed
canonical. Ruby compile proof awaits green CI after boss
push.
