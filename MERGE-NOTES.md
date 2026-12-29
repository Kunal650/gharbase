# Merge v59 notes — Task 453 (Wave 63, 2026-12-29, UNCOUNTED)

Canonical v59 built from canonical v58
(`wave62/task449-merge-v58/repo`, board 327/10,000, Blocked: 1,
Rejected: 22), merging Wave 62 counted Tasks 451 (Audit16
Lows fix) and 452 (fuzzing round 23). Branches were based on
canonical v57; 3-way merged against that base. Tasks 449 (merge
v58) and 450 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v58 notes alongside.

## Board (generated, not typed)

**329 / 10,000 tasks passed (3.29%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 688 entries,
head `3b5cfc9a300f`. Wave 62 Tasks 451, 452 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE62-REPORT.md` boss verdicts (327 + 2 = 329).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit16 Lows (451): 22/22 fixed (auth 4, data 12, platform
  6) — report retention judgement counts uncapped history,
  logout-all cutoff, poisoned credential rows fail closed,
  stemless-dotfile/PDF-/AF/entity-C0/formula/storage hardening,
  jobs payload credential keys, audit chain ts_epoch, scanner
  + board provider shapes. **Audit16 now fully fixed
  canonical (Mediums v58, Lows here).**
- Fuzzing round 23 (452): 6 new targets
  (totp_counter_generate, config_save_repr,
  rate_session_stored, backup_manifest_shape,
  board_verified_doc_dir, preview_pdf_size_handle); typed
  refusals / fail-closed; harness registry unioned with
  rounds 12-22.
- CHANGELOG Wave 62 sections 452-451 placed above Wave 61;
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 327 to 329, Audit16 fully
  fixed stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 62 sections (452, then 451) above
  Wave 61.
- `tools/fuzz_harness.py`: round 22 (v58) and round 23 (452)
  docstring/seeds/target functions/registry unioned, both
  kept.
- `gharbase/app.py`: 447 (in v58) and 451 both touched the
  report-schedule and jobs-route destructive judgements;
  union kept the write-lock/revalidation serialisation AND
  the uncapped history-count judgement.
- `gharbase/api_keys.py`: 447 transaction-leak fix and 451
  poisoned-scopes refusal unioned in `verify()`.
- `gharbase/board.py`, `config.py`, `preview.py`,
  `rate_limit.py`: 451 and 452 both touched these; 3-way
  merges applied cleanly.
- `tools/browser-qa/qa_browser6.py`: stale expectations
  synced (board 218 to 329; masked-dialog label now read from
  aria-label) so the click-through runs on this tree.
- All other branch files 3-way clean vs v57 base.
- Artefacts cleaned (browser chrome profile/screenshots/
  data/results, pilot demo-data, `__pycache__`, ledger lock).

## Suites — all run locally on the final tree

- App **2190/2190 OK** (exit 0; first run interrupted by a
  runtime restart before completing, recorded not hidden;
  completed re-run green under heavy shared-VM load) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v59: **35/35 + 44/44 +
  34/34**
- Templates **ALL VALID (78)** · claims **0 forbidden in
  358 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 23+22 re-run seed 452 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit16 fully fixed canonical. Ruby compile
proof awaits green CI after boss push.
