# Merge v124 notes — Task 713 (Wave 128, 2027-01-02, UNCOUNTED)

Canonical v124 built from canonical v123
(`wave127/task709-merge-v123/repo`, board 454/10,000, Blocked: 1,
Rejected: 24), merging Wave 127 counted branches Task 711
(Audit37 Lows 9/9 fix, incl. still-open Audit36 Auth/Data Lows)
and Task 712 (fuzz52). Both branches were based on canonical
v122, so both were merged 3-way against that base. Tasks 709
(merge v123) and 710 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v123 notes alongside.

## Board (generated, not typed)

**456 / 10,000 tasks passed (4.56%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 948 entries,
head `36b4dcaba025`; open-books head `52bae3bb7347`. Tasks 711
and 712 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE127-REPORT.md` boss verdicts (454 + 2 = 456; seq 945–948).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit36 and Audit37 fully fixed canonical** (Audit36 Medium
Task 695, Platform Lows Task 699, Auth+Data Lows Task 711;
Audit37 Medium Task 707, Lows Task 711). Audit35 fully fixed
canonical.

## Merged

- **711 Audit37 Lows fix** (Auth L1 + Audit36 Auth L1: 148
  identity-assertion headers refused every route; Data L1 +
  Audit36 Data L2: PDF amplifying chains 12/13 stored → 0/13;
  Data L2 + Audit36 Data L1: zip-inner 419/424 → 0/424; Data
  L3 CSV pipe-formula marked; Platform L1 backup shipped
  2,025/2,858 → 1/2,858, restore parity 0; Platform L2
  webhook/SDK suffix/DDNS/metadata/embedded-IP accept-both
  → 0; Platform L3 pilot combined-next beech-ka; Platform
  L4 report combined-next refused; Platform L5 scrub CPU
  gated).
- **712 Fuzz52** (visibility-share / money-payment /
  geo-device / import-export / tags-labels / notify-channel /
  attribution-source headers, 49 names, refused typed 400 in
  the hoisted block on every route; registry 310 → 317).
- Docs synced 454→456 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit36+Audit37 status
  now fully fixed). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 712, then 711 slices, above
  Wave 126.
- `gharbase/app.py` header-refusal union: Task 711 identity
  set and Task 712 fuzz52 set both kept sequentially in the
  hoisted block (overlap `X-Permissions`/`X-Group` refuses
  either way), pinned by
  `tests/test_merge_v124_regressions_task713.py`.
  `gharbase/jobs.py` and `tools/scanner.py` 3-way merged
  clean (711 CPU gates onto the v123 Audit37-Medium shape
  table).
- Stale board pins 454→456 (27 files) and superseded status
  pins updated to stronger behaviour: Audit36/37 status in
  v121/v122/v123 regression tests; Audit33 LEGAL label
  `sharp` flipped to refused by Task 711 registrable-label
  matching (LEGAL 32 → 31), re-run green.
- App suite in 4 parallel chunks: **4,269 tests** —
  1047/7, 1069/3, 1063/1, 1090/1 failures+errors under
  shared-VM parallel load. Apart from the superseded pins
  above, failures are timing bounds (PDF/OOXML fast shapes)
  and the fuzz small-run board warm-up timeout, v95–v123
  same class, not a merge regression. Isolated re-run of
  the 6 non-board timing methods: 6/6 green; the fuzz
  method remains the known board cold-fold timeout; no
  bound raised.

## Verification

- New 711/712 + regressions + related 50/50 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby changed by 711 (no local
  toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/448 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 713 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, pilot startable not
started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
