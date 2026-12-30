# Merge v88 notes — Task 569 (Wave 92, 2026-12-30, UNCOUNTED)

Canonical v88 built from canonical v87
(`wave91/task565-merge-v87/repo`, board 382/10,000, Blocked: 1,
Rejected: 24), merging Wave 91 counted branches Task 567
(Audit25 Lows fix) and Task 568 (fuzzing round 40). Both
branches were based on canonical v86, so they were merged
3-way against that base. Tasks 565 (merge v87) and 566
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v87 notes alongside.
Artefacts cleaned (pilot demo-data, browser-QA
profiles/screenshots/data/results, `__pycache__` removed;
a stray duplicate `gharbase/app.js` copy in the Task 567
branch tree, byte-identical to its dashboard file, was
not merged).

## Board (generated, not typed)

**384 / 10,000 tasks passed (3.84%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 804 entries,
head `481d0f29847b`. Tasks 567 and 568 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE91-REPORT.md` boss verdicts (382 + 2 = 384).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit25 Lows 15/15 fixed (567): health/`loadMe` epoch
  guard, poisoned OTP fail-closed, RCDATA handler hide,
  zip-inner secret names, protocol-handler schemes,
  `search_hi` folds, restore prefix collision, backup
  secret excludes, webhook suffixes, JS SDK unknown
  options, pilot tracker span, markdown flatten, SDK
  parity, scanner encoded-pass budget. **Audit25 is now
  fully fixed canonical.**
- Fuzzing round 40 (568, reachable-surface only, registry
  242 targets): unknown JSON keys refused typed 400 on
  jobs enqueue, API-key/webhook actions and backup
  verify/restore bodies.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 382→384 (Audit25 fully
  fixed, fuzz40 in tree); `qa_browser6.py` board
  expectation synced 382→384. No check weakened.

## Conflicts / merge fixes (real)

- CHANGELOG conflict: Wave 91 sections ordered 568, then
  567, above Wave 90 (567's stale "merge will union"
  wording updated). Dashboard `app.js` comment conflict
  unioned (health-page guard + secret-reveal guard).
  JS SDK test vectors unioned (Audit25 M3 collapse hosts
  + L7 numeric TLD). `board.py`, `storage.py`,
  `sdk/js/src/index.js`, `tools/scanner.py` merged clean
  3-way.
- First full app run: **3243 tests, FAILED (3 failures)**
  after a runtime restart killed an earlier attempt
  (recorded honestly; re-run in full). One real failure:
  Task 567's encoded-scan budget charged the same
  squashed run once per encoding spec
  (base64+base32hex+hex), so the Audit11 clean shape
  (125 KB text, one 100k run) spent 300k against the
  262144 budget and tripped the finding reserved for
  >262K grouped bulk. Fix: budget accounting dedupes
  identical squashed runs (the contiguous pass already
  deduped identical tokens); every spec still decodes,
  and grouped bulk still fails closed. Pinned by new
  `tests/test_merge_v88_regressions_task569.py`. The
  other two failures were timing bounds under shared-VM
  load (zip extract 4.29s vs 4.0s; deep-path 5.71s vs
  5.0s), both green isolated with the regression tests
  (5/5 OK). No bound raised.

## Suites — everything run on the final tree

- App **3243 tests, 3 failures as above** (1 fixed,
  2 timing flakes isolated green; new Task 567/568
  suites 48/48 OK) · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS +
  rehearsal PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **78 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart/Go/PHP/Ruby SDK trees changed by Task 567 parity
  work (compile/run not proven locally, no toolchains —
  CI runs them; compile CI-proven since v48)
- Browser click-through **35/35 + 44/44 + 34/34** (board
  384)
- Templates **ALL VALID (78)** · claims **0 forbidden**
  (doc count in the merge summary; this notes file
  included in the final claims run)
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 569 ×200 all targets: **48,400 runs,
  0 crashes**
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
pilot startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
