# Merge v97 notes — Task 605 (Wave 101, 2026-12-31, UNCOUNTED)

Canonical v97 built from canonical v96
(`wave100/task601-merge-v96/repo`, board 400/10,000, Blocked: 1,
Rejected: 24), merging Wave 100 counted branches Task 603
(Audit28 Lows fix) and Task 604 (fuzzing round 43). Both
branches were based on canonical v95, so both were merged
3-way against that base. Tasks 601 (merge v96) and 602
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v96 notes alongside.

## Board (generated, not typed)

**402 / 10,000 tasks passed (4.02%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 840 entries,
head `20c972590c9f`. Tasks 603 and 604 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE100-REPORT.md` boss verdicts (400 + 2 = 402).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated. Audit28 fully fixed canonical v97.

## Merged

- **603 Audit28 Lows 9/9**: clipboard-copy and
  reference-picker debounce epoch guards; txt/md
  comma/semicolon/pipe-cell formula refusal with prose
  preserved; backup next secret-file excludes with restore
  parity; webhook/SDK next suffix, embedded-private-IP
  resolver-name and punctuation-label refusal; markdown
  private-use/noncharacter/enclosing-mark strip in both
  twins; pilot window anchored; report duplicate/schedule
  cross-checks; scanner/jobs scrub CPU prefilters with
  identical verdicts.
- **604 fuzz43** (reachable-surface only, registry 260
  targets): query parameters on API routes that take none,
  and empty query segments, refuse typed 400 instead of
  being silently ignored.
- Docs synced 400→402, qa_browser6 board synced. Boss
  scanner-comment fix in v94 `tools/scanner.py` kept.
  No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (604, then 603, above Wave 99).
- Python SDK `client.py`: Audit28 Mediums (599, in v96)
  and Lows (603) both added host-validation blocks at the
  same anchor — conflict resolved by keeping both checks
  sequentially. Pinned by
  `tests/test_merge_v97_regressions_task605.py`.
- App suite full run: **3572 tests, 3 failures** — one
  stale board pin (`test_board_400` in merge-v94
  regressions; updated to 402, re-run green with the
  v96/v97 regression files, 14/14) and two timing/slow
  failures under shared-VM load (grouped-bulk scanner
  budget 5.65s vs 5s bound — the same test fails isolated
  on the v96 tree at 5.53s, pre-existing, not a merge
  regression; fuzz small-run slow cases on
  `jobs_credential_key`). No bound raised. A first full
  run was killed by a runtime restart with its log lost;
  the run above is the complete re-run.

## Suites

New 603/604 suites + merge regressions 44/44 · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot 19/19 +
demo/rehearsal/restore-proof PASS · Python SDK 52/52 ·
JS 78 pass · conformance rc=0 (JS 82/82) · Dart/Go/PHP/Ruby
changed by 603 parity (no local toolchains, CI runs them) ·
browser 35/35+44/44+34/34 (board 402; QA2 first run 43/44,
re-run 44/44) · templates 78 ALL VALID · claims 0/412 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions`
full tree (exit code checked) · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 605 did not complete: board
cold-fold exceeds the 10s client/warm-up timeout on this
VM under parallel load (reproduced twice for live QA;
v95/v96 same, not a merge regression); no bound raised.

## Blockers unchanged

Launch gate BLOCKED 17/24, Task 100 BLOCKED, Audit28 fully
fixed canonical, pilot startable not started, users 0, ₹0/₹0.
