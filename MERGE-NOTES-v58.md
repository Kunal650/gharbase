# Merge v58 notes — Task 449 (Wave 62, 2026-12-29, UNCOUNTED)

Canonical v58 built from canonical v57
(`wave61/task445-merge-v57/repo`, board 325/10,000, Blocked: 1,
Rejected: 22), merging Wave 61 counted Tasks 447 (Audit16
Mediums fix) and 448 (fuzzing round 22). Branches were based on
canonical v56; 3-way merged against that base. Tasks 445 (merge
v57) and 446 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v57 notes alongside.

## Board (generated, not typed)

**327 / 10,000 tasks passed (3.27%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 684 entries,
head `f179a3c6037e`. Wave 61 Tasks 447, 448 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE61-REPORT.md` boss verdicts (325 + 2 = 327).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit16 Mediums (447): 6/6 fixed — API-key verify
  write-transaction leak closed; schedule/job step-up acts
  serialised under the write lock with actor revalidation;
  authenticate/MFA cross-instance stale-proof rechecks;
  encrypted restore no longer empties a pre-existing
  destination on a wrong password; audit-log redaction and
  scanner/board fold now recognise the product's own
  `whsec_` / `gb_live_` / `gb_test_` shapes (prefilter table
  kept in step, lengths pinned equal). Audit16 Lows 22 open.
- Fuzzing round 22 (448): 6 new targets
  (proxy_port_forwarded, csv_header_scan,
  storage_ooxml_helpers, app_chain_dicts,
  reports_prune_clean, board_encoded_error); typed-error
  leaks and nonsense acceptance refuse typed or fail closed;
  harness registry unioned with rounds 12-21.
- CHANGELOG Wave 61 sections 448-447 placed above Wave 60;
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 325 to 327, Audit16 Mediums
  fixed / Lows open stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 61 sections (448, then 447) above
  Wave 60.
- `tools/fuzz_harness.py`: round 21 (v57) and round 22 (448)
  docstring/seeds/target functions/registry unioned, both
  kept.
- `gharbase/app.py`, `gharbase/board.py`, `tools/scanner.py`:
  447 and 448 both touched these; 3-way merges applied
  cleanly (447 first, then 448 against the v56 base).
- All other branch files 3-way clean vs v56 base.
- Artefacts cleaned (browser chrome profile/screenshots/
  data/results, pilot demo-data, `__pycache__`, ledger lock).

## Merge fix (real bug)

First completed full app run: **2107 tests, 11 failures +
1 error** (an earlier run was interrupted by a runtime restart
before completing; the 2107-test run is the completed re-run).
Root cause: fuzz round 22's key-dict sanitiser judged
id/owner_id int-only and timestamps text-only, but real
ApiKeyInfo carries 32-hex ids, digit-string owner ids and
float timestamps, so every minted key id nulled and
rotate/revoke returned 404. Fixed in `gharbase/app.py`:
bounded text ids, digit-string owner ids within cap and
finite bounded timestamps pass through; absurd shapes still
sanitise to None. Pin added to the round-22 suite; recorded
in CHANGELOG, not hidden. The 9 failing modules re-ran
86/86 OK, and the full app suite re-ran green on the final
tree (below). No check weakened, no bound raised.

## Suites — all run locally on the final tree

- App **2107/2107 OK** (896s; see merge fix above for the
  first completed run) · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v58: **35/35 + 44/44 +
  34/34** (first qa_browser run 32/35 under shared load;
  isolated re-run 35/35, no code changed)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  357 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 22+21 re-run seed 448 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit15 fully fixed canonical; Audit16 Mediums fixed here,
Lows 22 open. Ruby compile proof awaits a green CI run after
the boss push (Dart/Go/PHP already green in CI per Task 406;
Ruby gemspec authors fix is in tree since v48). Pilot ready,
not started; users 0.
