# Merge v61 notes — Task 461 (Wave 65, 2026-12-29, UNCOUNTED)

Canonical v61 built from canonical v60
(`wave64/task457-merge-v60/repo`, board 331/10,000, Blocked: 1,
Rejected: 22), merging Wave 64 counted Tasks 459 (Audit17
Mediums fix) and 460 (fuzzing round 25). Branches were based on
canonical v59; 3-way merged against that base. Tasks 457 (merge
v60) and 458 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v60 notes alongside.

## Board (generated, not typed)

**333 / 10,000 tasks passed (3.33%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 696 entries,
head `140515f8e68b`. Wave 64 Tasks 459, 460 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE64-REPORT.md` boss verdicts (331 + 2 = 333).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit17 Mediums (459) 5/5 fixed: non-step-up mutating routes
  revalidate session/API key inside the write lock after the
  body read (evicted upload leaves no stored file);
  cross-instance API-key verify re-reads under `BEGIN IMMEDIATE`
  with busy timeout (typed rate-limit, never raw lock error)
  and session validation re-reads after the policy check; zip
  entry cap enforced before materialisation (EOCD/ZIP64 +
  bounded central-directory walk, lying counts refused) at
  upload, inner-OOXML and archive preview; audit-log redaction
  covers passphrase/mnemonic, verification/reset/string code,
  connection-string/URI-userinfo passwords and Basic auth;
  jobs close/reopen adopts a still-running in-process attempt
  instead of concurrent duplicate execution. Audit17 Lows 27
  open.
- Fuzzing round 25 (460): 6 new targets
  (backup_trigger_sql, jobs_credential_key,
  audit_hash_eq_consistent, scanner_decode_helpers,
  reports_aggregate_connect, identity_sqlite_path); typed
  refusals / fail-closed; harness registry unioned with
  rounds 12-24 (152 targets).
- CHANGELOG Wave 64 sections 460-459 placed above Wave 63
  (459 "branch" wording synced; 460 parallel-branch note
  dropped); README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 331 to 333, Audit17 Mediums
  fixed / Lows open stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 64 sections (460, then 459) above
  Wave 63.
- `tools/fuzz_harness.py`: round 24 (v60) and round 25 (460)
  docstring/seeds/target functions/registry unioned, both
  kept (4 conflict hunks, all union resolutions).
- `gharbase/audit_log.py` (456+459+460), `auth.py` and
  `storage.py` (456+459), `jobs.py` (459+460): 3-way clean.
  All other branch files clean vs v59 base.
- `tools/browser-qa/qa_browser6.py`: board expectation synced
  331 to 333 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser chrome
  profile/screenshots/data/results, `__pycache__`, ledger
  lock). The first full-tree scanner run correctly blocked on
  the pilot demo's generated `demo-data/`; after cleaning it,
  both scanner modes are clean on the final tree. One runtime
  restart interrupted the first re-run; recorded, not hidden.

## Suites — all run locally on the final tree

- App **2273/2273 OK** (2261s under shared-VM load) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v61: **35/35 + 44/44 +
  34/34** (browser6 first failed on the missing
  `tools/browser-qa/repo` link it expects; with the link in
  place it passed 34/34, board 333)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  361 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree) ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 25+24 re-run seed 460 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit16 fully fixed canonical; Audit17 Mediums
fixed here, Lows 27 open. Ruby compile proof awaits green CI
after boss push.
