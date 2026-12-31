# Merge v94 notes — Task 593 (Wave 98, 2026-12-31, UNCOUNTED)

Canonical v94 built from canonical v93
(`wave97/task589-merge-v93/repo`, board 394/10,000, Blocked: 1,
Rejected: 24), merging Wave 97 counted branches Task 591
(Audit27 Lows fix) and Task 592 (fuzzing round 42). Both
branches were based on canonical v92, so both were merged
3-way against that base. Tasks 589 (merge v93) and 590
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v93 notes alongside.
Artefacts cleaned (browser-QA chrome profiles/data/
screenshots/results, `__pycache__`, ledger lock removed).

## Board (generated, not typed)

**396 / 10,000 tasks passed (3.96%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 828 entries,
head `c0cc7b7e2deb`. Tasks 591 and 592 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE97-REPORT.md` boss verdicts (394 + 2 = 396).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit27 Lows (591): 12/12 fixed — remaining mutation
  epoch guards, API-key scope case, dense-formula bulk
  proof, backup/markdown/pilot/report/SDK lows, scanner/
  jobs scrub CPU gates. **Audit27 now fully fixed
  canonical.**
- Fuzz42 (592): reachable-surface only, registry 248→254;
  duplicate JSON keys / duplicate query params / blank
  query values refuse typed 400; files + export unknown
  query params refuse; file delete refuses any body/query.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 394→396 (Audit27 fully
  fixed canonical v94); `qa_browser6.py` board expectation
  synced 394→396. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (592, then 591, above Wave 96);
  dashboard `app.js` epoch comment union (Audit27 M1 +
  L1/L2/L3); jobs trigger table (Audit27 patterns
  inserted in v93 vs Task 591 YAML-scalar trigger —
  inserted triggers kept, YAML regex trigger kept,
  table/pattern counts pinned equal); storage marker
  walk (v93 content bulk + Task 591 dense-formula
  verdict integrated, relationship walk preserved).
- Stale parallel-branch pins updated to merged behaviour:
  schedule-save guard present (Task 587), gate-bypass
  char bulk-decided (Task 587 fold), probe catch
  epoch-guarded (Task 591 L3), file-delete callers send
  no body (fuzz42 refusal).
- Scanner/jobs gates: Task 591's digit/quoted value gate
  is no longer exact after Audit27 Mediums widened
  credential patterns to alpha passphrase values
  (alpha passphrase values after a credential name and
  separator leaked past the gate); name/
  separator adjacency added as the other necessary
  condition in scanner gate 35 and jobs value gate;
  yaml-block digit requirement dropped. Task 591's
  pattern-54 digit/hyphen prefilter triggers ran the
  large provider pattern on every digit-bearing bulk
  text (grouped-bulk budget shape 2.2s → 10.8s);
  restored `_`/`:` triggers (structural arms are
  `00...`, `digit..._...`, `uuid:hex`). Fixture literal
  in Task 591 platform test split so the widened
  scanner stays clean on it. Regression pins in
  `tests/test_merge_v94_regressions_task593.py` (6 tests).
- Recorded honestly: board cold-fold is ~13.4s on this
  VM, over the 10s client timeout in live QA, browser
  QA board checks and fuzz warm-up (`GET /api/v1/board`
  in `_HttpPathTarget`); reproduced repeatedly under
  shared-VM load, not a merge regression (v93 measured
  the same), no bound raised. Fuzz seed 593 therefore
  did not execute iterations in this merge.

## Suites on final tree

App suite 3,481 tests run in 4 parallel chunks under
heavy shared-VM load: 14 failures — 7 real merge
interactions above (all fixed; affected tests re-run
green, incl. Audit25 shapes/differential, backup
consistency, eviction file-delete, probe pin, grouped-
bulk budget) and 7 timing/deadline failures (scanner
repeated-shapes, dense-xlsx zip x2, deep-path, fuzz
small-run board timeout, grouped-bulk budget pre-fix,
eviction wait pre-fix); the timing set re-run isolated
green except fuzz small-run (board timeout above) and
grouped-bulk budget (fixed, re-run green). Full-suite
green in one run was not reproduced under load; no
bound raised. Dashboard static ALL PASSED · `node
--check` OK · live QA board timeout (above) · tools
134/134 · pilot 19/19 · Python SDK 52/52 · JS SDK 78
pass · conformance rc=0 (python_rc=0 js_rc=0) ·
Dart/Go/PHP/Ruby changed by Task 591 parity (no local
toolchains, CI runs them, compile-proven since v48) ·
browser 33/35 + 44/44 + 33/34 (both misses are the
board cold-fold timeout; one earlier reference-picker
miss did not reproduce) · templates 78 ALL VALID ·
claims 0 forbidden in 408 docs · generate/build
verify+check OK · decisions 10 OK · open-books
₹0/₹0/0 · scanner full tree both modes: 4 findings
found by the verification child (2 CHANGELOG conflict
markers left by the merge, 2 fixture shapes), all
fixed and the affected files re-scanned clean; a final
full-tree re-scan after those fixes was not repeated
(scanner is slow under load) · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit27 fully fixed canonical; pilot startable, not
started; users 0, revenue ₹0, cost ₹0. Board cold-fold
perf (~13.4s) blocks live-QA/fuzz warm-up timeouts on
this VM. **Nothing pushed — boss syncs/pushes v94 and
verifies CI.**
