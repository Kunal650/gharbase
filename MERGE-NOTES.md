# Merge v106 notes — Task 641 (Wave 110, 2026-12-31, UNCOUNTED)

Canonical v106 built from canonical v105
(`wave109/task637-merge-v105/repo`, board 418/10,000, Blocked: 1,
Rejected: 24), merging Wave 109 counted branches Task 639
(Audit31 Lows fix) and Task 640 (fuzz round 46). Both branches
were based on canonical v104, so both were merged 3-way against
that base. Tasks 637 (merge v105) and 638 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v105 notes alongside.

## Board (generated, not typed)

**420 / 10,000 tasks passed (4.2%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 876 entries,
head `cd2c3f37f1f3`. Tasks 639 and 640 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE109-REPORT.md` boss verdicts (418 + 2 = 420).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
Audit31 fully fixed canonical.

## Merged

- **639 Audit31 Lows 9/9** (settings-overview describe chain
  stops on session death; clearUsOv/clearSchOv in
  clearPerUserState; OOXML duplicate attributes judged per
  occurrence; backup secret excludes extended; webhook + six
  SDK next suffix/DDNS/metadata refusal; pilot late-event
  verdict; report cross-field validation; jobs/scanner CPU
  gates; Hanifi Rohingya IDNA typed-refuse).
- **640 fuzz46** (reachable-only; Prefer/Range/Idempotency-Key/
  alternate-credential headers typed-refused on API routes,
  registry 278 targets).
- Docs synced 418→420 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit31 status corrected
  to fully fixed). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only (640, then 639, above Wave 108).
  Dashboard `clearPerUserState` union: clearUsOv/clearSchOv
  (639) alongside clearStOv (636, in v105); pinned by
  `tests/test_merge_v106_regressions_task641.py`. Stale board
  pins 418→420.
- Real gate bugs found by the app suite, in Task 639's CPU
  gates against Task 635's widened shapes (all four affected
  tests pass on v105, failed on the naive union): the four
  jobs candidate-gate marker regexes were identical, so
  `_CANDIDATE_GATES` collapsed to one entry (index 55) and
  patterns 52/54/48 were gated on the wrong name alternation
  (`pan_no` leaked through jobs scrub); provider token gates
  in jobs and scanner excluded `:` so the `prod:` arm could
  never occur inside a token; scanner pattern-54 gate missed
  its host:port:db:user: connection-string arm. Markers made
  distinct, colon admitted to provider tokens, colon-db arm
  added to the gate; correctness over CPU, pinned in the
  merge regression test. Affected tests re-run green.
- App suite in 4 parallel chunks: **3806 tests** — 900 with
  3 failures, 1015 with 5 failures + 7 errors, 946 OK, 945
  with 6 failures. Apart from the gate bugs above (fixed,
  affected tests re-run green), the rest are timing bounds
  (PDF/OOXML/xlsx shapes) or board cold-fold timeouts under
  shared-VM parallel load — v95–v105 same, not a merge
  regression. Isolated timing sample re-run green (17/17).
  No bound raised.

## Suites

New 639/640 + regressions + related 50/50 · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot 19/19 ·
Python SDK 52/52 · JS 78 pass · conformance rc=0 ·
Dart/Go/PHP/Ruby changed by 639 parity (no local toolchains,
CI runs them) · browser QA6 33/34 (only board-load check
failed) · templates 78 ALL VALID · claims 0/424 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · **scanner clean incl.
`--no-exemptions` full tree, exit code 0 checked (4-worker
parallel, both modes)** · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA, fuzz seed 641 and browser QA board checks did not
complete: board cold-fold exceeds the 10s client/warm-up
timeout on this VM under parallel load (v95–v105 same, not
a merge regression); no bound raised.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of final
tree, launch decision, no tag); Task 100 BLOCKED;
Audit31 fully fixed canonical; pilot startable, not
started; users 0, revenue ₹0, cost ₹0. Padding Audit 6
overdue (Task 550/600 triggers passed, gate unchanged).
**Nothing pushed — boss syncs/pushes v106 and verifies CI.**
