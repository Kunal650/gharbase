# Merge v128 notes — Task 729 (Wave 132, 2027-01-02, UNCOUNTED)

Canonical v128 built from canonical v127
(`wave131/task725-merge-v127/repo`, board 462/10,000, Blocked: 1,
Rejected: 24), merging Wave 131 counted branches Task 727
(Audit39, report-only) and Task 728 (report-rhythm overview).
Both branches were based on canonical v126, so both were
merged 3-way against that base. Tasks 725 (merge v127) and
726 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v127 notes alongside.

## Board (generated, not typed)

**464 / 10,000 tasks passed (4.64%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 964 entries,
head `bf3348780b71`; open-books head `52bae3bb7347`. Tasks 727
and 728 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE131-REPORT.md` boss verdicts (462 + 2 = 464; seq 961–964).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit39 recorded open** (0C/0H/1M/10L, fixes follow).
Audit36, Audit37 and Audit38 fully fixed canonical.

## Merged

- **727 Audit39** (report-only, branch diff-identical to
  v126; `docs/audits/AUDIT39.md` recorded — 0 Critical /
  0 High / 1 Medium / 10 Low, findings **open**).
- **728 Report-rhythm overview** (Hindi `#/report-rhythm-overview`,
  admin-only, counts/rates/sizes/times-only, report names
  and error text never stored/rendered, zero backend
  changes).
- Docs synced 462→464 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit39 status recorded
  open). Boss scanner-comment fix in v94 `tools/scanner.py`
  kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 728, then Audit39 recorded, above
  Wave 130. Dashboard `app.js`/`index.html` clean 3-way
  (48/48 sections, `clearRrOv` in `clearPerUserState`),
  `node --check` OK, no conflict markers, pinned by
  `tests/test_merge_v128_regressions_task729.py`.
- Stale board pins 462→464 (31 test files) and dashboard
  section pin 47→48 (open+close counts, 10 files), re-run
  green. No other superseded pins.
- App suite in 4 parallel chunks: **4,345 tests** —
  1147/14, 1004/4+2, 1058/14+1, 1136/2 failures+errors
  under shared-VM parallel load (first run killed by a
  runtime restart, re-run whole). Failures are timing bounds
  (PDF/OOXML/scanner fast shapes), HTTP/subprocess timeouts
  and the fuzz small-run board warm-up, v95–v127 same class,
  not a merge regression (727 is report-only, 728 dashboard
  only). Isolated re-run of all 31 failed methods: 17/31
  green, remaining 12 timing failures marginal over bound
  plus fuzz board and trusted-proxy subprocess timeouts
  under continuing shared load; no bound raised.

## Verification

- New 728 + regressions + related 24/24 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby unchanged from v127 (no
  local toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/454 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 729 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit39 findings open,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
