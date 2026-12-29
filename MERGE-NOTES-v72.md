# Merge v72 notes — Task 505 (Wave 76, 2026-12-29, UNCOUNTED)

Canonical v72 built from canonical v71
(`wave75/task501-merge-v71/repo`, board 351/10,000, Blocked: 1,
Rejected: 24), merging Wave 75 counted Tasks 503 (pilot-start
milestone) and 504 (gate milestone). Both branches were based on
canonical v70; Task 503 files and Task 504 docs merged clean
against that base (no code overlap with v71). Tasks 501 (merge
v71) and 502 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v71 notes alongside. 948 files,
artefacts cleaned.

## Board (generated, not typed)

**353 / 10,000 tasks passed (3.53%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 742 entries,
head `bdf95aeb1b69`. Tasks 503, 504 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE75-REPORT.md` boss verdicts
(351 + 2 = 353). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Pilot-start milestone (503): `pilot/start_pilot.py` one-command
  pilot preparation (doctor, non-empty-folder refusal, template
  schema+permissions with no seed rows, empty/private-table
  verify, backup→restore proof, Hindi next steps, manifest
  `prepared_not_started`); printable Hindi
  `pilot/CONSENT-AND-CHECKLIST-hi.md`; `pilot/restore_proof.py`
  re-run PASS; `pilot/tracker.py` honest outcome tracker
  (safal/beech-ka/asafal/adhura, counts only, no names). Pilot is
  startable, **not started**; no outreach, users 0.
- Gate milestone (504): `docs/gate-prep/` phone/screen-reader
  10-minute Hindi pack and IP India check prep (both owner steps,
  neither done yet). Honest findings recorded: gate still
  BLOCKED 17/24, no criterion closed; first fully-green CI was
  v48 (Ruby/SDK compile proof done, old "awaits green CI" line
  stale); HEAD CI red since v52 (19 runs, SDK jobs green, only
  `test` job's 2 tests — Python 3.12.16 `is_loopback` change on
  IPv4-mapped forms vs `normalise_loopback_host` fail-closed
  intent). Fix is Wave 76 Task 507 (uncounted small fix).
- CHANGELOG Wave 75 sections 504, then 503, above Wave 74.
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 351→353 (stale README through-Task-496 and
  v2–v70 lines, tag-checklist Rejected 22 corrected).
  `qa_browser6.py` board expectation synced 351→353. No check
  weakened.

## Conflicts

- None in code. `CHANGELOG.md`: Wave 75 sections (504, then 503)
  above Wave 74; Task 504 section written at merge (branch was
  docs-only).
- Artefacts cleaned (browser chrome-profile/data-qa/screenshots,
  `__pycache__`, ledger lock).

## Merge fixes

None needed. First full app run green. (One scanner run was
interrupted by a runtime restart and re-run clean, recorded not
hidden.)

## Suites — all run locally on the final tree

- App **2750/2750 OK** (1701s, shared VM) · dashboard static ALL
  PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** (8 new Task 503) + demo
  PASS + rehearsal all segments PASS + restore proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart/Go/PHP/Ruby SDK trees unchanged from v71 (diff clean;
  conformance 128/129/131/124 from v71, compile CI-proven since
  v48 per Task 504; no local toolchains)
- Browser click-through re-run on v72: **35/35 + 44/44 + 34/34**
  (board 353)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  378 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz all targets seed 505×20: **4,120 runs, 0 crashes**

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag. HEAD CI red since v52 — fix Task 507, then
green CI is the fresh proof. Pilot startable, not started.
