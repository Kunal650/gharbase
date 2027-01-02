# Merge v125 notes — Task 717 (Wave 129, 2027-01-02, UNCOUNTED)

Canonical v125 built from canonical v124
(`wave128/task713-merge-v124/repo`, board 456/10,000, Blocked: 1,
Rejected: 24), merging Wave 128 counted branches Task 715
(Audit38 recorded open, report-only) and Task 716 (backup
restore-readiness overview). Both branches were based on canonical
v123, so both were merged 3-way against that base. Tasks 713
(merge v124) and 714 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v124 notes alongside.

## Board (generated, not typed)

**458 / 10,000 tasks passed (4.58%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 952 entries,
head `ec0047428d4e`; open-books head `52bae3bb7347`. Tasks 715
and 716 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE128-REPORT.md` boss verdicts (456 + 2 = 458; seq 949–952).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit38 recorded open** (0C/0H/1M/11L, `docs/audits/AUDIT38.md`,
findings open, fixes follow). Audit36 and Audit37 fully fixed
canonical. Audit35 fully fixed canonical.

## Merged

- **715 Audit38 recorded** (report-only; branch tree
  diff-identical to v123; `docs/audits/AUDIT38.md` recorded —
  0 Critical / 0 High / 1 Medium / 11 Low, findings **open**,
  fixes follow in later waves).
- **716 Backup restore-readiness overview** (Hindi
  `#/backup-readiness-overview`, admin-only, counts/rates/
  sizes/times-only over backup aggregate, admin health disk
  state, latest report backup figures and latest-50 audit
  backup/restore events; backup names and error text never
  stored or rendered; zero backend changes).
- Docs synced 456→458 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit38 status recorded
  open). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 716, then Audit38 recorded, above
  Wave 127. Dashboard `app.js`/`index.html` 3-way merged
  clean (46/46 sections, `clearBrOv` in `clearPerUserState`),
  `node --check` OK, no conflict markers, pinned by
  `tests/test_merge_v125_regressions_task717.py`.
- Stale board pins 456→458 (28 test files) and dashboard
  section pin 45→46 (open and close counts), re-run green.
  No other superseded pins.
- App suite in 4 parallel chunks: **4,277 tests** —
  1101/9, 962/9, 1053/16, 1161/6+1 failures+errors under
  shared-VM parallel load (first run killed by runtime
  restart, re-run whole). Apart from the section pin above,
  failures are timing bounds (PDF/OOXML/scanner fast shapes),
  the fuzz small-run board warm-up timeout and one board
  bucket error, v95–v124 same class, not a merge regression.
  Isolated re-run of the 40 failed methods: merge/dashboard
  methods green after the section-pin fix (40/40 with related);
  timing/board methods still failed under continuing shared
  load; no bound raised.

## Verification

- New 716 + regressions + related 40/40 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby unchanged from v124 (no local
  toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/449 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 717 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit38 findings open,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
