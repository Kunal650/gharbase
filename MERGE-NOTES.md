# Merge v121 notes — Task 701 (Wave 125, 2027-01-02, UNCOUNTED)

Canonical v121 built from canonical v120
(`wave124/task697-merge-v120/repo`, board 448/10,000, Blocked: 1,
Rejected: 24), merging Wave 124 counted branches Task 699
(Audit36 Platform Lows, partial 5/8) and Task 700 (fuzz51).
Both branches were based on canonical v119, so both were
merged 3-way against that base. Tasks 697 (merge v120) and
698 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v120 notes alongside.

## Board (generated, not typed)

**450 / 10,000 tasks passed (4.5%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 936 entries,
head `8691938b44a2`; open-books head `52bae3bb7347`. Tasks 699
and 700 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE124-REPORT.md` boss verdicts (448 + 2 = 450; seq 933–936).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit36 Medium + Platform Lows fixed canonical; Auth L1 and
Data L1–L2 (3 Lows) remain open** — Task 699 was partial 5/8
and must not be recorded as Lows 8/8. Audit35 fully fixed
canonical.

## Merged

- **699 Audit36 Platform Lows L1–L5** (backup next secret
  excludes + restore parity, probe 1/5,090 shipped notes.txt
  only; webhook + six SDK next suffix/DDNS/metadata refusals;
  pilot calendar-density verdict tightening; report combined
  aggregate caps tightened; scrub/scanner dense-shape CPU
  gates only, no leak-table contents).
- **700 Fuzz round 51** (search-page / ownership /
  priority-SLA / workflow-approval / plan-quota /
  feature-flag / cache-semantic headers typed-refused on
  every route, 47 header names, registry 303 → 310;
  plain Cache-Control/Pragma/Priority/X-Timezone/X-Locale
  stay advisory).
- Docs synced 448→450 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit36 status now
  Medium + Platform Lows fixed, Auth+Data Lows (3) open).
  Boss scanner-comment fix in v94 `tools/scanner.py` kept.
  No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 700, then 699, above Wave 123.
- All other 3-way merges clean, including `gharbase/jobs.py`
  and `tools/scanner.py` (699 CPU gates onto the v120
  Audit36-Medium-widened shape table; the 695+699 union
  differential pins in the Audit36 platform tests re-ran
  green), SDK clients/tests, `gharbase/app.py` /
  `tools/fuzz_harness.py`. No conflict markers, pinned by
  `tests/test_merge_v121_regressions_task701.py`.
- Stale board pins 448→450 (24 files). Superseded pins
  updated to stronger behaviour, fixed and re-run green:
  Audit36 status in the v119/v120 regression tests now reads
  Platform Lows fixed Task 699, Auth+Data Lows (3) open;
  two sparse pilot assemblies (Audit25 span-30 and Audit28
  window-boundary fixtures) now verdict beech-ka under the
  Task 699 calendar-density rule instead of safal, while
  the genuine dense safal pins beside them still pass.
- App suite in 4 parallel chunks: **4,208 tests** —
  1066/2 failures, 973/1, 1017/3, 1152/4, under shared-VM
  parallel load. Apart from the superseded pins above, all
  failures are timing bounds (PDF/OOXML/scanner fast
  shapes) or the fuzz small-run board warm-up timeout,
  v95–v120 same class, not a merge regression. Isolated
  re-run of the 10 failed methods: 9/10 green, fuzz board
  timeout remained; no bound raised.

## Verification

- New 699/700 + regressions + related 40/40 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  + restore-proof PASS (fake data) · Python SDK 52/52 ·
  JS 78 pass · conformance rc=0 (JS 82/82) · Dart/Go/PHP/
  Ruby changed by 699 (no local toolchains, CI runs them) ·
  templates 78 ALL VALID · claims 0/444 docs ·
  generate/build verify+check OK · decisions 10 OK ·
  open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions`
  full tree (1,177 files; 4-worker parallel, both modes,
  all chunks rc=0 checked directly; MERGE-NOTES.md included
  in the scanned tree) · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 701 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit36 Auth+Data
Lows 3 open, pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).

Nothing pushed — boss syncs v121 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.
