# Merge v82 notes — Task 545 (Wave 86, 2026-12-30, UNCOUNTED)

Canonical v82 built from canonical v81
(`wave85/task541-merge-v81/repo`, board 370/10,000, Blocked: 1,
Rejected: 24), merging Wave 85 counted branches Task 543
(Audit23 Lows fix) and Task 544 (fuzzing round 38). Both
branches were based on canonical v80, so they were merged
3-way against that base. CHANGELOG Wave 85 sections (544, then
543) inserted above Wave 84. Tasks 541 (merge v81) and 542
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v81 notes alongside. Artefacts
cleaned.

## Board (generated, not typed)

**372 / 10,000 tasks passed (3.72%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 780 entries,
head `e4f1738308e1`. Tasks 543 and 544 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE85-REPORT.md` boss verdicts
(370 + 2 = 372). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit23 Lows fix (543): 10/10 fixed — poisoned MFA attempt
  counters count as full budget with rollback; backup
  skipped-file summary surfaced in result/audit/CLI/dashboard;
  API-key mint retry outside the service lock with bounded
  verify wait; wizard mapping/mode change drops stale preview;
  zip inner denylist next shapes; `search_hi` anusvara fold;
  hidden-column bytes charge a sentinel contributor; backup
  secret excludes + restore classifier next shapes; reports
  symlinked-component refusal; jobs credential-key next
  shapes. **Audit23 is now fully fixed canonical.**
- Fuzzing round 38 (544): reachable-surface only, registry
  224 → 230 targets; unknown JSON keys on setup/table/
  api-key/user creates refused typed 400 (key never echoed,
  setup token not burned); jobs limit error no longer echoes
  the caller value.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 370→372 (Audit23 fully fixed);
  `qa_browser6.py` board expectation synced 370→372. No check
  weakened.

## Conflicts

`gharbase/jobs.py` conflicted in 4 places: Task 539 (Audit23
Mediums, in v81) and Task 543 (Lows) had both widened the
same credential key lists (final segments, pairs, separator-
free suffixes) and the result-scrub assignment regex.
Unioned — every name/pair/suffix from both sides kept, and
the regex keeps 543's specific names first (so
`password_hint` is not eaten as `password`) with 539's
optional prefix segment and separator arms. CHANGELOG
ordering only; all other files merged clean 3-way.

## Merge environment (recorded honestly)

First two full-suite attempts died on home-disk quota
exceeded (workspace over quota from parallel work; exit 120,
no test failure recorded), and a runtime restart killed a
chunked re-run after chunks 1–2 passed. Suites below were
then run on the final tree with `TMPDIR` on tmpfs; the app
suite ran as 6 module chunks (same 253 test modules
discover would load) under heavy shared-VM load. No bound
raised, no check weakened. First fuzz run timed out building
the board target under load (not a crash); re-run clean.
Browser QA6 first scored 33/34 on this worker's stale board
expectation (370 in the script body); synced to 372 and
re-run 34/34.

## Suites — everything run on the final tree

- App **3033/3033 OK** (6 chunks: 493+510+490+479+549+512,
  all exit 0) · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart/Go/PHP/Ruby SDK trees unchanged from v81 (diff clean;
  compile not proven locally, no toolchains — CI runs them)
- Browser click-through **35/35 + 44/44 + 34/34** (board 372)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  392 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 545 ×200 all targets: **46,000 runs, 0 crashes**
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
pilot startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
