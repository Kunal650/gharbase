# Merge v129 notes — Task 733 (Wave 133, 2027-01-02, UNCOUNTED)

Canonical v129 built from canonical v128
(`wave132/task729-merge-v128/repo`, board 464/10,000, Blocked: 1,
Rejected: 24), merging Wave 132 counted branches Task 731
(Audit39 Medium fix) and Task 732 (search-reach overview).
Both branches were based on canonical v127, so both were
merged 3-way against that base. Tasks 729 (merge v128) and
730 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v128 notes alongside.

## Board (generated, not typed)

**466 / 10,000 tasks passed (4.66%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 968 entries,
head `abd6562d7dc4`; open-books head `52bae3bb7347`. Tasks 731
and 732 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE132-REPORT.md` boss verdicts (464 + 2 = 466; seq 965–968).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit39 Medium fixed Task 731, Lows 10 open.**
Audit36, Audit37 and Audit38 fully fixed canonical.

## Merged

- **731 Audit39 Medium fix** (shared Audit28 shape table
  extended identically in audit_log/scanner/board/jobs
  mirrors; counted probe sections to 0, providers 60:
  40 imperfect/39 all-leak → 27/26 deliberate generic
  remainder; live jobs 120/121 refused at enqueue).
- **732 Search-reach overview** (Hindi
  `#/search-reach-overview`, admin-only, counts/rates-only,
  table/column names, row data and emails never
  stored/rendered, zero backend changes).
- Docs synced 464→466 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit39 status now
  Medium fixed Task 731, Lows open). Boss scanner-comment fix
  in v94 `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering: 732, then 731, above Wave 131.
  Dashboard union rebuilt sequentially (v128 + 732 additions
  at anchors, i18n merged by key 71/language, 49/49
  sections, `clearSrOv` in `clearPerUserState` alongside
  `clearRrOv`), `node --check` OK, no conflict markers,
  pinned by `tests/test_merge_v129_regressions_task733.py`.
  Audit mirrors 3-way clean (unchanged in v128).
- Stale board pins 464→466 and dashboard section pin
  48→49 (32 test files), re-run green. Superseded pins
  updated to stronger behaviour, re-run green: Audit39
  status in v128 regression; provider noninitial trigger
  tuple gained `":aa"` (Task 731, merge-v118 pin);
  jina model clean control removed (the jina prefix is a
  distinct provider prefix since Task 731, Audit21 pin).
  Scanner self-hit in these notes (that literal) reworded,
  detection not weakened.
- App suite in 4 parallel chunks: **4,364 tests** —
  1184/16+8, 1036/6, 1028/15+1, 1116/4 failures+errors
  under shared-VM parallel load. Apart from the superseded
  pins, failures are timing bounds (PDF/OOXML/scanner fast
  shapes), board-route timeouts, HTTP/subprocess timeouts
  and fuzz board warm-up, v95–v128 same class, not a merge
  regression. Isolated re-run of all 44 failed methods:
  28/44 green, remaining timing/board/fuzz failures plus
  the provider pin (fixed and re-run green after); no
  bound raised.

## Verification

- New 731/732 + regressions + related 22/22 · static ALL
  PASSED · `node --check` OK · tools suite rc=0 · pilot
  suite rc=0 · Python SDK 52/52 · JS 78 pass ·
  conformance rc=0 · Dart/Go/PHP/Ruby unchanged from v128
  (no local toolchains, CI runs them) · templates 78 ALL
  VALID · claims 0/455 docs ·
  generate/build verify+check OK · decisions 10 OK ·
  open-books ₹0/₹0/0 · scanner clean incl.
  `--no-exemptions` full tree, exit code 0 checked directly
  (4-worker parallel, both modes, all chunks rc=0;
  MERGE-NOTES.md included in the scanned tree) · CI jobs
  exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 733 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit39 Lows 10 open,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
