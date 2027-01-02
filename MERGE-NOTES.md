# Merge v123 notes — Task 709 (Wave 127, 2027-01-02, UNCOUNTED)

Canonical v123 built from canonical v122
(`wave126/task705-merge-v122/repo`, board 452/10,000, Blocked: 1,
Rejected: 24), merging Wave 126 counted branches Task 707
(Audit37 Platform Medium M1 fix) and Task 708 (jobs-queue
overview). Both branches were based on canonical v121, so both
were merged 3-way against that base. Tasks 705 (merge v122) and
706 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v122 notes alongside.

## Board (generated, not typed)

**454 / 10,000 tasks passed (4.54%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 944 entries,
head `3715412bc39c`; open-books head `52bae3bb7347`. Tasks 707
and 708 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE126-REPORT.md` boss verdicts (452 + 2 = 454; seq 941–944).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit37 Medium fixed canonical; Lows (9) open.**
Audit36 Medium + Platform Lows fixed canonical; Auth L1 and
Data L1–L2 (3 Lows) remain open. Audit35 fully fixed
canonical.

## Merged

- **707 Audit37 Medium fix** (Platform M1 next leak shapes
  closed across the audit/scanner/board/jobs mirrors;
  counted probe sections to 0, live jobs 63/64 refused;
  Audit37 Lows 9 remain open).
- **708 Jobs-queue overview** (Hindi
  `#/jobs-queue-overview`, admin-only, counts/rates/
  times-only over the jobs aggregate (latest 50), admin
  health detail and latest report job totals; job and
  schedule names and error text never stored or rendered;
  zero backend changes).
- Docs synced 452→454 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit37 status now
  Medium fixed, Lows open). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 708, then 707, above Wave 125.
- Dashboard `app.js`/`index.html` union rebuilt
  sequentially (v122 plus Task 708 additions at their
  anchors; i18n lines merged by key, 57 new keys per
  language; 45/45 sections, `clearJqOv` in
  `clearPerUserState` alongside clearSthOv), `node
  --check` OK, no conflict markers, pinned by
  `tests/test_merge_v123_regressions_task709.py`.
- Stale board pins 452→454, dashboard section pin
  44→45 and Audit37 status pins updated to stronger
  behaviour (26 files); fixed and re-run green. No other
  superseded pins.
- App suite in 4 parallel chunks: **4,235 tests** —
  1159/18, 1012/7, 1016/7, 1048/1 failures+errors under
  shared-VM parallel load (a first suite run was killed
  by a runtime restart and re-run whole). Failures are
  timing bounds (PDF/OOXML/scanner fast shapes), HTTP
  timeouts, the fuzz small-run board warm-up timeout and
  board-route timeouts, v95–v122 same class, not a merge
  regression. Isolated re-run of the 22 non-board/fuzz
  failed methods: 22/22 green; the 7 board + 2 fuzz
  methods remain the known board cold-fold timeout; no
  bound raised.

## Verification

- New 707/708 + regressions + related 31/31 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  · Dart/Go/PHP/Ruby unchanged from v122 (no
  local toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/447 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 709 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit37 Lows 9 open,
Audit36 Auth+Data Lows 3 open, pilot startable not started,
users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
