# Merge v115 notes — Task 677 (Wave 119, 2027-01-01, UNCOUNTED)

Canonical v115 built from canonical v114
(`wave118/task673-merge-v114/repo`, board 436/10,000, Blocked: 1,
Rejected: 24), merging Wave 118 counted branches Task 675
(Audit34 Lows fix) and Task 676 (fuzz round 49). Both branches
were based on canonical v113, so both were merged 3-way against
that base. Tasks 673 (merge v114) and 674 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v114 notes alongside.

## Board (generated, not typed)

**438 / 10,000 tasks passed (4.38%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 912 entries,
head `46b1b440a85c`; open-books head `52bae3bb7347`. Tasks 675
and 676 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE118-REPORT.md` boss verdicts (436 + 2 = 438; seq 909–912).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit34 fully fixed canonical** (Medium Task 671, Lows
Task 675).

## Merged

- **675 Audit34 Lows 9/9** (embedded-image geometry judged,
  PNG compressed ancillary bounded, zip-inner next
  container/build set refused; backup next secret files
  excluded with restore parity, probe shipped 2,177/2,718 →
  1/2,718; webhook/SDK next suffix/DDNS/metadata refused
  across all six SDKs; pilot combined assembly no longer
  `safal`, report cross-field validation tightened,
  jobs/scanner dense-shape CPU gated with 25,781-text
  differential 0 diffs, IDNA divergence 18 → 0).
- **676 fuzz round 49** (reachable-surface only, registry
  290 → 296; dry-run / tenant-scope / identity-assertion /
  alternate-token / field-filter / transfer-semantic headers
  on `/api/v1` now refused typed 400 instead of silently
  ignored — 41 header names, any method).
- Docs synced 436→438 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit34 status now
  Medium fixed Task 671, Lows fixed Task 675). Boss
  scanner-comment fix in v94 `tools/scanner.py` kept. No
  check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 676, then 675, above Wave 117.
  All other 3-way merges clean, including `gharbase/jobs.py`
  and `tools/scanner.py` (675 CPU gates onto the v114
  Audit34-widened shape table), SDK JS/Python tests, and
  `gharbase/app.py`/`tools/fuzz_harness.py`; no conflict
  markers, pinned by
  `tests/test_merge_v115_regressions_task677.py`.
- Two superseded pins updated to the stronger behaviour
  (found by the full suite, fixed and re-run green):
  `other/credentials.db` moved from legit to secret in
  `test_audit23_platform_lows_task543.py` (Audit34 L1:
  bare credentials.db anywhere is secret now), and
  `test_integration.py` actor-spoof test now expects the
  fuzz49 typed 400 `bad_request` for identity-assertion
  headers instead of 403/201-ignore.
- Stale board pins 436→438 (18 merge-regression files);
  Audit34 status pins in v113/v114 merge regression tests
  updated.
- App suite in 4 parallel chunks: **4,077 tests** —
  1051/4 failures, 935/2, 971 OK, 1120/3 (the 3 above,
  fixed). Remaining failures are timing bounds
  (PDF/OOXML/scanner shapes) or the fuzz small-run board
  warm-up timeout under shared-VM parallel load, v95–v114
  same, not a merge regression. Isolated re-run of the 5
  timing failures: 5/5 green; fuzz small-run still timed
  out on board cold-fold; no bound raised.

## Suites

New 675/676 + regressions + related 77/77 · static ALL PASSED ·
`node --check` OK · tools tests rc=0 · pilot tests rc=0 ·
Python SDK 52/52 · JS 78 pass · conformance rc=0 ·
Dart/Go/PHP/Ruby changed by 675 (no local toolchains, CI
runs them) · templates 78 ALL VALID · claims 0/436 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · **scanner clean incl.
`--no-exemptions` full tree (1,149 files), exit code 0
checked (4-worker parallel, both modes, all chunks rc=0)** ·
CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 677 timed out on board cold-fold
(`GET /api/v1/board`), same known class; board cold-fold
perf still needs a real fix, no bound raised.

## Remaining blockers (unchanged)

Launch gate 17/24 (IP India, contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag), Task 100 BLOCKED, Audit34 fully fixed
canonical, pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers passed,
gate unchanged).

**Nothing pushed — boss syncs v115 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.**
