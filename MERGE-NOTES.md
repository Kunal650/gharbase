# Merge v73 notes — Task 509 (Wave 77, 2026-12-30, UNCOUNTED)

Canonical v73 built from canonical v72
(`wave76/task505-merge-v72/repo`, board 353/10,000, Blocked: 1,
Rejected: 24), merging Wave 76 branches Task 507 (CI green fix,
**uncounted** small fix) and Task 508 (fuzzing round 35, counted).
Both branches were based on canonical v71; their code files merged
clean against v72 (no overlap), CHANGELOG Wave 76 sections
(508, then 507) inserted above Wave 75. Tasks 505 (merge v72),
506 (clean-clone) and 507 uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v72 notes alongside. 951 files,
artefacts cleaned.

## Board (generated, not typed)

**354 / 10,000 tasks passed (3.54%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 744 entries,
head `59b7b674ee20`. Task 508 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE76-REPORT.md` boss verdicts
(353 + 1 = 354). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- CI green fix (507, uncounted): `normalise_loopback_host` no
  longer delegates to `ipaddress.is_loopback`, whose answer for
  IPv4-mapped forms flipped between Python 3.12.3 (False) and
  CI's 3.12.16 (True) — HEAD CI red from v52, bind/Host gate
  silently wider than its fail-closed docstring (found Task 504).
  Explicit allowlist now: IPv4 127/8 and exactly `::1`; every
  IPv4-embedding IPv6 form is non-loopback on every Python
  version. Peer checks still fold mapped forms where wanted.
  The first green CI after the boss push is the fresh proof;
  this merge does not claim it.
- Fuzzing round 35 (508): reachable-surface only (Padding
  Audit 5 cap) — admin table schema, member row write, member
  cursor token, unauthenticated auth codes, admin API-key
  create, unauthenticated HTTP path/query; registry 212
  targets. Huge client-supplied names were echoed whole into
  refusal messages; name echoes in `table_api` refusals are
  now bounded (`_short_echo`). Refusals unchanged.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 353→354; `qa_browser6.py` board expectation
  synced 353→354. No check weakened.

## Conflicts

- None in code. `CHANGELOG.md`: Wave 76 sections (508, then
  507) above Wave 75.
- Artefacts cleaned (browser chrome-profile/data-qa/screenshots,
  pilot demo-data, `__pycache__`, ledger lock).

## Merge fixes

None needed. First full app run: 2756 tests, 1 failure —
`test_small_run_no_crashes_all_targets` hit its 60s fuzz
deadline under heavy shared-VM load (6,863/8,480 runs, 0
crashes; isolated re-run OK in 17.4s, no bound raised).
Full app re-run green: **2756/2756 OK** (899s). Recorded, not
hidden.

## Suites — all run locally on the final tree

- App **2756/2756 OK** (re-run; first run 1 timing failure
  above) · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  all segments PASS + restore proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart/Go/PHP/Ruby SDK trees unchanged from v72 (diff clean;
  compile CI-proven since v48 per Task 504; no local toolchains)
- Browser click-through re-run on v73: **35/35 + 44/44 +
  34/34** (board 354)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  380 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree) ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz round 35 seed 508×200: **1,200 runs, 0 crashes**

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag. HEAD CI red since v52 — Task 507 fix is in
this tree; first green CI after boss push is the fresh proof.
Pilot startable, not started.
