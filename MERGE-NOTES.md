# Merge v127 notes — Task 725 (Wave 131, 2027-01-02, UNCOUNTED)

Canonical v127 built from canonical v126
(`wave130/task721-merge-v126/repo`, board 460/10,000, Blocked: 1,
Rejected: 24), merging Wave 130 counted branches Task 723
(Audit38 Lows fix) and Task 724 (fuzz53). Both branches were
based on canonical v125, so both were merged 3-way against
that base. Tasks 721 (merge v126) and 722 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v126 notes alongside.

## Board (generated, not typed)

**462 / 10,000 tasks passed (4.62%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 960 entries,
head `1204518ac77d`; open-books head `52bae3bb7347`. Tasks 723
and 724 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE130-REPORT.md` boss verdicts (460 + 2 = 462; seq 957–960).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit38 fully fixed canonical** (Medium Task 719, Lows
Task 723). Audit36 and Audit37 fully fixed canonical.

## Merged

- **723 Audit38 Lows 11/11 fix** (auth identity-assertion
  headers + login-CSRF signals; data PDF judge, zip-inner
  next-next set, handler schemes, OOXML non-XML parts;
  platform backup secret set, webhook/SDK suffix/DDNS/
  metadata/embedded-IP sets, pilot/report stacking, scanner
  provider-dense CPU gate).
- **724 Fuzz53** (49 translation/print-render/clone-merge/
  pin-favourite/reaction-rating/relation-link/order-position
  headers refused typed 400 on every route; registry
  317 → 324).
- Docs synced 460→462 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit38 status now
  Medium fixed Task 719, Lows fixed Task 723). Boss
  scanner-comment fix in v94 `tools/scanner.py` kept. No
  check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering: 724, then 723, above Wave 129. All
  3-way file merges clean (app.py 723+724 header sets union;
  scanner.py 719 shape table + 723 CPU helper), no conflict
  markers, pinned by
  `tests/test_merge_v127_regressions_task725.py`.
- Merge fix (real regression in 723, not a pin): the
  trie-factored scheme gate lost the long-s spelling, so a
  java-script href with U+017F for s no longer gated as
  active. `_DANGEROUS_WORD_RE` and `_MD_SCHEME_GATE_RE` now
  spell s as [s + U+017F]; verdict restored, benign stays
  benign.
- Stale board pins 460→462 (30 test files). Superseded pins
  updated to stronger behaviour, re-run green: Audit38
  status in v125/v126 regression tests; metadata.docker
  (and metadata.consul) SDK accepts flipped to refused in
  Audit33/34/35/36 platform tests; .circleci/notes.txt
  stored flipped to refused (whole .circleci dir, Audit35
  data test); pilot 3-weakness boundary safal flipped to
  beech-ka (Audit36 platform test); OOXML pad.bin fixtures
  moved to the exempt printerSettings1.bin shape (generic
  .bin parts now refuse, Audit9/Audit26 data tests).
- App suite in 4 parallel chunks: **4,337 tests** —
  1090/12+4, 982/3+1, 1110/12, 1155/1 failures+errors under
  shared-VM parallel load. Apart from the superseded pins
  and the long-s gate fix above, failures are timing bounds
  (PDF/OOXML/scanner fast shapes) and the fuzz small-run
  board warm-up, v95–v126 same class, not a merge
  regression. Isolated re-run of all 31 failed methods:
  30/31 green, fuzz board timeout remained; no bound raised.

## Verification

- New 723/724 + regressions + related 57/57 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby changed by 723 (no local
  toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/452 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 725 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
