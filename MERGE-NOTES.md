# Merge v52 notes — Task 425 (Wave 56, 2026-12-28, UNCOUNTED)

Canonical v52 built from canonical v51
(`wave55/task421-merge-v51/repo`, board 313/10,000, Blocked: 1,
Rejected: 22), merging Wave 55 counted Tasks 423 (Audit14 Lows
fix) and 424 (fuzzing round 16). Branches were based on
canonical v50; the v50 base for the 3-way merge was recovered
from the push-tree git history (canonical v50 commit) because
the local wave54 tree had been cleaned. Tasks 421 (merge v51)
and 422 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss
pushes); repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v51 notes alongside.

## Board (generated, not typed)

**315 / 10,000 tasks passed (3.15%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 660 entries,
head `126e4cd02ad2`. Wave 55 Tasks 423, 424 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE55-REPORT.md` boss verdicts (313 + 2 = 315).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit14 Lows 12/12 (423): delete-effects counts judge
  `actor.is_admin`; `change_password` refuses new == current;
  password policy folded-variant checks; PDF OpenAction
  residual evasions fail-closed; tab/CR/LF scheme refusal;
  picker/export regression pins; SSE/realtime knob typing;
  disabled-webhook test-ping refusal + Retry-After HTTP-date;
  ledger fold attempt/date regression refusal; shared
  loopback normaliser; scanner/board provider-token shapes.
  **Audit14 now fully fixed canonical (Mediums since v51,
  Lows here).**
- Fuzzing round 16 (424): 6 new targets
  (storage_active_scan, webhook_stored_lists,
  board_normalize_scan, realtime_freeze, jobs_path_error,
  chain_anchor_render); absurd shapes refuse typed/fail
  closed; harness registry unioned with rounds 12-15.
- CHANGELOG Wave 55 sections 423-424 placed above Wave 54;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  Hindi FAQ synced 313 to 315, Audit14 fully fixed stated.
  No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 55 sections (424, then 423) above
  Wave 54; Wave 54 section's "Lows still open" synced.
- `tools/fuzz_harness.py`: round 15 (v51) and round 16 (424)
  docstring/seeds/registry unioned, both kept.
- `gharbase/proxy.py`: fuzz15 typed proxy-settings gate kept,
  bind check switched to 423's shared
  `normalise_loopback_host`.
- `gharbase/storage.py`: Audit14 M2 formula docstring/fast
  path kept, fuzz16 non-text fail-closed + `_scan_text`
  inserted after the docstring.
- All other branch files 3-way merged clean against the v50
  base. Artefacts cleaned (browser data/results, ledger lock,
  `__pycache__`).
- **Merge fix (real bug):** first full app run 1910 tests,
  9 errors — 7 board-module socket timeouts (below) and 2
  real: fuzz16 made `_canonical_db_path` text-only, refusing
  the `pathlib.Path` shipped callers/tests pass, turning
  `PersistentJobQueue(Path(...))` into a JobError. PathLike
  (str-valued) accepted again via `os.fspath`; bytes/empty/
  surrogate/absurd still refuse; pin added to the round-16
  suite. Recorded here, not hidden.
- **Honest flake/perf record:** board cold-fold timeouts
  under heavy shared-VM load (loadavg ~15): live QA and
  browser board checks timed out on first runs, then passed
  on re-run as load fell (live QA 239/239, browser 44/44,
  board modules 28/28 isolated). Pre-existing, growing with
  ledger size; board-fold performance fix is Wave 56 Task 427.
  No timeout raised, no check weakened.

## Suites — all run locally on the final tree

- App **1910 tests, 9 errors** (2 real merge bug fixed
  above + 7 board timing timeouts; board modules 28/28 on
  isolated re-run; new suites 423 (39) + fuzz16/15 = 66/66)
  · dashboard static ALL PASSED · live QA **239/239**
  (re-run)
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance rc=0 (Python 83/83, JS 82/82)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v52: **35/35 + 44/44 +
  34/34** (qa_browser2/3 first runs board-timeout under
  load, re-runs green)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  349 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`
- Fuzz round 16 targets re-run seed 424 x200: 1,200 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit14 fully fixed canonical. Board cold-fold performance
fix in Wave 56 (Task 427). Ruby compile proof awaits a green
CI run after the boss push (Dart/Go/PHP already green in CI
per Task 406; Ruby gemspec authors fix is in tree since v48).
Pilot ready, not started; users 0.
