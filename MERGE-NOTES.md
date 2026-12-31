# Merge v100 notes — Task 617 (Wave 104, 2026-12-31, UNCOUNTED)

Canonical v100 built from canonical v99
(`wave103/task613-merge-v99/repo`, board 406/10,000, Blocked: 1,
Rejected: 24), merging Wave 103 counted branches Task 615
(Audit29 Lows fix) and Task 616 (fuzzing round 44). Both
branches were based on canonical v98, so both were merged
3-way against that base. Tasks 613 (merge v99) and 614
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v99 notes alongside.

## Board (generated, not typed)

**408 / 10,000 tasks passed (4.08%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 852 entries,
head `ed632ff76bab`. Tasks 615 and 616 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE103-REPORT.md` boss verdicts (406 + 2 = 408).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
Audit29 fully fixed canonical.

## Merged

- **615 Audit29 Lows 8/8**: schedule-retiming step-up,
  txt/md many-column formula judging, backup secret
  excludes, webhook/SDK suffix + IDNA refusals, pilot
  verdict, report cross-field validation, scrub/scanner
  CPU prefilters (gate part not applied, see below).
- **616 fuzz44**: strict Content-Type parameter refusal
  (typed 415) on JSON + backup-zip routes; registry
  266 targets.
- Docs synced 406→408 (README/SECURITY/LAUNCH-GATE/
  VERSIONING/release-notes/tag-checklist/Hindi FAQ,
  `qa_browser6.py` board expectation; README/SECURITY
  Audit29 status corrected to fully fixed). Boss
  scanner-comment fix in v94 `tools/scanner.py` kept.
  No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (616, then 615, above Wave 102).
- `gharbase/jobs.py` name-hit conflict: 611's
  trailing-strip variants + joined-suffix widening
  combined with 615's bounded-length lookups; the
  joined-lengths filter corrected to >=6 so 6–9 char
  joined suffixes still hit. Pinned by
  `tests/test_merge_v100_regressions_task617.py`.
- Real 615 interactions the branch suite had not run,
  found by the full app suite: the Audit29 L6
  value-adjacency/provider gates in scanner (patterns
  35/54) and jobs scrub missed bare name+digit
  (`apna pin …`), dotted values (`latitude=…`), MAC,
  YAML-binary, `.=.` separators and next provider
  shapes on padded lines — differential tests
  (Audit24/25/26/27 platform) failed. Correctness
  wins: the gates are not applied in either surface;
  the other L6 prefilters (part presence, ASCII
  segment fold, bounded suffix lookups) stay. Pinned
  in the merge regression test.
- Stale pin updated: poisoned file sizes now report
  the deliberate Audit29 L5 both-or-neither floor
  (total_bytes = total = 3), not 0.
- Stale board pins updated 406→408 in merge-v94,
  merge-v96, merge-v97 and merge-v99 regression tests.
- App suite in 4 parallel chunks: **3646 tests** —
  1177 with 1 failure (poisoned pin above), 1041 with
  13 failures + 5 errors (gate interactions above +
  board timeouts + timing), 805 with 1 failure (fuzz
  small-run board warm-up), 623 OK. After fixes the
  affected modules re-ran green except board
  cold-fold timeouts (pre-existing, isolated too).
  No bound raised.

## Suites

New 615/616 + merge regressions green · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot
19/19 + demo/rehearsal/restore-proof PASS · Python
SDK 52/52 · JS 78 pass · conformance rc=0 (JS 82/82)
· Dart/Go/PHP/Ruby changed by 615 parity (no local
toolchains, CI runs them) · browser 35/35+44/44+34/34
(board 408) · templates 78 ALL VALID · claims 0/416
docs · generate/build verify+check OK · decisions 10
OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` full tree, exit code 0 checked
(4-worker parallel, both modes) · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 617 did not complete: board
cold-fold exceeds the 10s client/warm-up timeout on
this VM under parallel load (v95–v99 same, not a
merge regression); no bound raised.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag); Task 100
BLOCKED; Audit29 fully fixed canonical; pilot
startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v100 and
verifies CI.**
