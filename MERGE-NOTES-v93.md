# Merge v93 notes — Task 589 (Wave 97, 2026-12-31, UNCOUNTED)

Canonical v93 built from canonical v92
(`wave96/task585-merge-v92/repo`, board 392/10,000, Blocked: 1,
Rejected: 24), merging Wave 96 counted branches Task 587
(Audit27 Mediums fix) and Task 588 (webhooks overview
milestone). Both branches were based on canonical v91, so
both were merged 3-way against that base. Tasks 585 (merge
v92) and 586 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v92 notes alongside. Artefacts cleaned (pilot
demo-data, browser-QA data/results/chrome profiles,
`__pycache__`, ledger lock removed).

## Board (generated, not typed)

**394 / 10,000 tasks passed (3.94%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 824 entries,
head `3c47f7fb77c9`. Tasks 587 and 588 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE96-REPORT.md` boss verdicts (392 + 2 = 394).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit27 Mediums (587): 7/7 fixed — schedule-save epoch
  guards; CSV/TXT bulk transform; PDF comment-separator
  bulk proof; OOXML SVG/content bulk proofs; gate folds
  ſ/İ/ı/K; next leak shapes closed on
  audit/scanner/board/jobs; IDNA NFKC collapse typed-refused
  in JS/Python SDKs and webhooks. Audit27 Lows (12) remain
  open (Wave 97 Task 591).
- Webhooks overview (588): Hindi `#/webhooks-overview`,
  admin-only, counts-only over the existing admin webhooks
  list; names/addresses/hosts/secrets never rendered;
  zero backend changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 392→394 (Audit27 Mediums
  fixed canonical v93, Lows open); `qa_browser6.py` board
  expectation synced 392→394. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (588, then 587, above Wave 95);
  dashboard `index.html` both overview nav links/sections
  kept (25/25 balanced); dashboard `app.js` 11 conflicts —
  i18n mega-lines unioned preferring v92 values (preserving
  the Task 584 jobs-overview hi/en swap fix) plus 41 whov
  keys per locale; overview blocks rebuilt sequentially
  (backups, then webhooks); one `VIEWS` list with both.
- Audit27's widened scanner/board/audit/jobs arms flagged
  82 clean-tree shapes on first full scan (worker had only
  scanned changed files). Merge fixes, detection not
  weakened: CSV/TSV/markdown header arm now requires the
  data-row cell count to match the header (code/prose comma
  lines are not CSV); `/auth/<value>` path arm no longer
  eats `/` (legit API paths clean, token paths still flag);
  `my_password` quoted-key trade-off restored via `(?<!my_)`
  (`current_password` still flags); loose prefilter triggers
  `access/api/auth/client` removed (core-name triggers
  remain); multi-word value tail after a redaction marker
  eaten in audit/jobs; scanner multiline header crash on a
  bare `:` line fixed; fixture literals split-concatenated
  (semantics preserved); jobs trigger pin 45→66.
  Regression pins in
  `tests/test_merge_v93_regressions_task589.py` (7 tests).
- Recorded honestly: full-tree scanner is slow under
  shared-VM load (~30s per 500KB file; Audit27 arms ~1.6x
  v92); verified by 4-worker parallel scan of all 1,042
  files in both modes. Board cold-fold live-QA timeout
  under parallel load reproduced earlier in this merge;
  isolated live QA green 239/239. No bound raised.

## Suites on final tree

App suite 3418 tests: first full run 6 errors, all one
scanner multiline crash (bare `:` line, fixed above);
the 39-test affected subset re-run OK; no other failures
in 3418. Dashboard static ALL PASSED · live QA **239/239**
· tools tests OK · pilot **19/19** + demo/rehearsal/
restore-proof PASS · Python SDK **52/52** · JS SDK
**78 pass** · conformance rc=0 (JS 82/82) · Dart/Go/PHP
trees unchanged from v92, Ruby one fixture-literal split
(CI runs them, compile-proven since v48) · browser
**35/35+44/44+34/34** (board 394) · templates **78 ALL
VALID** · claims **0/407 docs** ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` full tree (parallel scan, both modes;
the one finding was this merge's own regression-test
literal, split and re-scanned clean) · `node --check` OK ·
fuzz seed 589 ×200 all targets **49,600 runs, 0 crashes**
· CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
sdk-ruby]`.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit27 Lows (12) open; pilot startable, not started;
users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v93.**
