# Merge v122 notes — Task 705 (Wave 126, 2027-01-02, UNCOUNTED)

Canonical v122 built from canonical v121
(`wave125/task701-merge-v121/repo`, board 450/10,000, Blocked: 1,
Rejected: 24), merging Wave 125 counted branches Task 703
(Audit37, recorded open) and Task 704 (storage-health overview).
Both branches were based on canonical v120, so both were
merged 3-way against that base. Tasks 701 (merge v121) and
702 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v121 notes alongside.

## Board (generated, not typed)

**452 / 10,000 tasks passed (4.52%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 940 entries,
head `0f4de683c342`; open-books head `52bae3bb7347`. Tasks 703
and 704 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE125-REPORT.md` boss verdicts (450 + 2 = 452; seq 937–940).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit37 recorded open (0C/0H/1M/9L), fixes follow.**
Audit36 Medium + Platform Lows fixed canonical; Auth L1 and
Data L1–L2 (3 Lows) remain open. Audit35 fully fixed
canonical.

## Merged

- **703 Audit37** (report-only, branch diff-identical to
  v120; `docs/audits/AUDIT37.md` recorded — 0 Critical /
  0 High / 1 Medium / 9 Low, findings **open**; Medium is
  next leak shapes across the audit/scanner/board/jobs
  mirrors with live jobs storing next payloads verbatim).
- **704 Storage-health overview** (Hindi
  `#/storage-health-overview`, admin-only, counts/rates/
  sizes/times-only over quota, own file list (first 100),
  backup aggregate, admin health disk state and latest
  report file totals; table, file and backup names never
  stored or rendered; zero backend changes).
- Docs synced 450→452 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit37 status now
  recorded open). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 704, then 703, above Wave 124.
- Dashboard `app.js`/`index.html` clean 3-way (44/44
  sections, `clearSthOv` in `clearPerUserState` alongside
  clearSchhOv/clearPhOv/clearShhOv/clearMhOv/clearAhOv/
  clearShOv), `node --check` OK, no conflict markers,
  pinned by `tests/test_merge_v122_regressions_task705.py`.
- Stale board pins 450→452 and dashboard section pin
  43→44 (25 files); fixed and re-run green. No superseded
  pins.
- App suite in 4 parallel chunks: **4,216 tests** —
  1034/1 failure, 1040/4, 1056/1, 1086/2, under shared-VM
  parallel load. All failures are timing bounds
  (PDF/OOXML fast shapes) or the fuzz small-run board
  warm-up timeout, v95–v121 same class, not a merge
  regression. Isolated re-run of the 7 failed methods:
  6/7 green, fuzz board timeout remained; no bound raised.

## Verification

- New 704 + regressions + related 20/20 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby unchanged from v121 (no
  local toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/445 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 705 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit37 findings open,
Audit36 Auth+Data Lows 3 open, pilot startable not started,
users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
