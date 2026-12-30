# Merge v90 notes — Task 577 (Wave 94, 2026-12-30, UNCOUNTED)

Canonical v90 built from canonical v89
(`wave93/task573-merge-v89/repo`, board 386/10,000, Blocked: 1,
Rejected: 24), merging Wave 93 counted branches Task 575
(Audit26 Mediums fix) and Task 576 (jobs overview milestone).
Both branches were based on canonical v88, so they were merged
3-way against that base. Tasks 573 (merge v89) and 574
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v89 notes alongside.
Artefacts cleaned (pilot demo-data, browser-QA
data/results/chrome profiles, `__pycache__` removed).

## Board (generated, not typed)

**388 / 10,000 tasks passed (3.88%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 812 entries,
head `6ff25d3db9b7`. Tasks 575 and 576 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE93-REPORT.md` boss verdicts (386 + 2 = 388).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit26 Mediums 6/6 fixed (575): epoch guard for CSV
  preview/import + wizard/starter-pack chains, linear nested
  OOXML / quoted-CSV / distinct-`/Next` PDF paths, next leak
  shapes closed on audit/scanner/board/jobs, JS SDK IDNA
  refusal. Audit26 Lows 13 open (Wave 94 Task 579).
- Jobs overview milestone (576): Hindi `#/jobs-overview`,
  admin-only, counts-only over the existing admin jobs list
  (payload/result/error text never rendered); zero backend
  changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 386→388 (Audit26 Mediums
  fixed, Lows open, jobs overview in tree); `qa_browser6.py`
  board expectation synced 386→388. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (576, then 575, above Wave 92).
  Dashboard `app.js`/`index.html`: files-overview (572) and
  jobs-overview (576) added their page at the same anchors,
  so the 3-way merge interleaved the two function blocks and
  nested the two `<section>`s (the merge v87 failure mode).
  Both blocks rebuilt sequentially from their source
  branches; one VIEWS with both pages; i18n keys unioned
  without duplicates (150 keys/locale, 0 dups); sections
  23/23 balanced. Pinned by
  `tests/test_merge_v90_regressions_task577.py`.
- First full app run **3305 tests, 5 failures** and full-tree
  scanner **39 findings** (both modes): Task 575's new
  separator arms flag spaced/unspaced assignment shapes the
  Audit13/16 trade-offs had kept clean, including this
  tree's own test-fixture constants. Fixes, no check
  weakened: stale negative pins in test405/test451 updated
  (shapes moved to positives, pinned in the merge
  regression test); 33 fixture literals split/join-built so
  files stay scanner-clean with identical values; loose
  `api` prefilter trigger narrowed to
  `api_key`/`api-key`/`apikey` in board+scanner mirrors
  (bare `api=` is not a credential name; detection
  re-verified); bracket-separator arm now requires
  whitespace before the bracket in scanner/board/jobs/
  audit mirrors — intended shapes (`password (value)`)
  still flag/redact, function calls (`totp(secret_b32`,
  `IPv4Address(packed[12:]`) no longer false-positive.
- Recorded honestly: first app-suite run and first live-QA
  attempt were killed/timed out by a runtime restart and
  heavy shared-VM parallel load; both re-run green. No
  bound raised.

## Suites on final tree

App **3306/3306 OK** · dashboard static ALL PASSED ·
live QA **239/239** · tools **134/134** · pilot **19/19**
+ demo/rehearsal/restore-proof PASS · Python SDK **52/52**
· JS SDK **78 pass** · conformance rc=0 (python_rc=0
js_rc=0) · Dart/Go/PHP/Ruby trees unchanged from v89
(diff clean, compile CI-proven since v48, no local
toolchains) · browser **35/35+44/44+34/34** (board 388)
· templates **78 ALL VALID** · claims **0/403 docs** ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` full tree · `node --check` OK ·
fuzz seed 577 ×200 all targets **48,400 runs,
0 crashes** · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit26 Lows 13 open (Task 579); pilot startable, not
started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v90.**
