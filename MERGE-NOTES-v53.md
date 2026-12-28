# Merge v53 notes — Task 429 (Wave 57, 2026-12-28, UNCOUNTED)

Canonical v53 built from canonical v52
(`wave56/task425-merge-v52/repo`, board 315/10,000, Blocked: 1,
Rejected: 22), merging Wave 56 counted Tasks 427 (board
cold-fold performance fix) and 428 (fuzzing round 17).
Branches were based on canonical v51; 3-way merged against
that base. Tasks 425 (merge v52) and 426 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v52 notes alongside.

## Board (generated, not typed)

**317 / 10,000 tasks passed (3.17%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 664 entries,
head `8d7781c01641`. Wave 56 Tasks 427, 428 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE56-REPORT.md` boss verdicts (315 + 2 = 317).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Board cold-fold performance (427): exact-semantics speedups
  only — plain-ASCII normalize fast path, necessary-condition
  secret-shape prefilters, bounded cache of successful scans
  (failures never cached), cheaper encoded-run bookkeeping,
  no duplicate base64url variant scan. Cold fold ~15.5s
  isolated to ~3.7s; differential check identical verdicts
  and board. No check weakened, no timeout raised.
- Fuzzing round 17 (428): 6 new targets (app_etag_query,
  backup_path_classify, webhook_secret_derive,
  report_render_helpers, audit_redact_helpers,
  auth_policy_helpers); absurd shapes refuse typed or fail
  closed; harness registry unioned with rounds 12-16.
- CHANGELOG Wave 56 sections 428-427 placed above Wave 55;
  README/LAUNCH-GATE/VERSIONING/release/tag-checklist/Hindi
  FAQ synced 315 to 317. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 56 sections (428, then 427) above
  Wave 55.
- `gharbase/board.py`: fuzz16 type-check + surrogate
  replacement (v52) kept, 427 ASCII fast path inserted after
  the type check (ASCII text has no surrogates, so the order
  is semantics-identical).
- `gharbase/auth.py`: Audit14 L3 both-leet-folds (v52) kept
  with fuzz17 guards (non-text/overlong refusal, surrogate
  refusal, empty candidate excluded from both folds).
- `tools/fuzz_harness.py`: round 16 (v52) and round 17 (428)
  docstring/seeds/functions/registry unioned, both kept.
- **Merge fix (real bug):** first run of the new suites
  failed 7 — Task 423 had inserted 6 provider token shapes
  (hf_/dop_v1_/shpat_/gsk_/xai-/sbp_) in the MIDDLE of
  `_SECRET_SHAPES` (v52), while 427's parallel
  `_SHAPE_PREFILTERS` table was built against the old
  27-shape order, so every shape after the insertion point
  got the wrong necessary-condition prefilter and real
  secret shapes (JWT, bearer, credential assignments) were
  silently skipped. Fixed by inserting the 6 matching
  prefilters at the same position (table 27 to 33, lengths
  pinned equal by `test_board_perf_task427`) and warning in
  the table comment that mid-list insertions must insert
  their prefilter too. Recorded here, not hidden. New
  suites 55/55 after the fix; full app suite green below.
- Artefacts cleaned (pilot demo-data, browser
  profile/results/screenshots, ledger lock, `__pycache__`);
  first scanner run flagged only the pilot demo-data.

## Suites — all run locally on the final tree

- App **1932/1932 OK** (3093s shared VM, no timing errors
  this run) · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v53: **35/35 + 44/44 +
  34/34**
- Templates **ALL VALID (78)** · claims **0 forbidden in
  350 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (after artefact
  cleanup) · `node --check` OK · CI jobs exactly `[test,
  sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz round 17 targets re-run seed 428 x200: 1,200 runs,
  0 crashes (two earlier runs under heavy shared load each
  recorded 1 slow app-import case over the 2000ms budget,
  the flake Task 428 also noted; clean re-run as load fell)

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit14 fully fixed canonical (v52). Board cold-fold
performance fix is canonical here (Task 427). Ruby compile
proof awaits a green CI run after the boss push (Dart/Go/PHP
already green in CI per Task 406; Ruby gemspec authors fix
is in tree since v48). Pilot ready, not started; users 0.
