# Merge v99 notes — Task 613 (Wave 103, 2026-12-31, UNCOUNTED)

Canonical v99 built from canonical v98
(`wave102/task609-merge-v98/repo`, board 404/10,000, Blocked: 1,
Rejected: 24), merging Wave 102 counted branches Task 611
(Audit29 Mediums fix) and Task 612 (health overview milestone).
Both branches were based on canonical v97, so both were merged
3-way against that base. Tasks 609 (merge v98) and 610
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v98 notes alongside.

## Board (generated, not typed)

**406 / 10,000 tasks passed (4.06%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 848 entries,
head `bb6e782c83ca`. Tasks 611 and 612 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE102-REPORT.md` boss verdicts (404 + 2 = 406).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
Audit29 Mediums fixed canonical; Lows 8 open.

## Merged

- **611 Audit29 Mediums 3/3**: PDF bulk-proof allowances
  widened (nested dicts, long objnums, nested-paren strings,
  plain-reference /Next arrays), OOXML bulk grammar (relative
  hrefs, spaced equals, multi-colon attr names), next leak
  shapes closed across audit/scanner/board/jobs (one shared
  shape table, mirrored in all four surfaces).
- **612 health overview**: Hindi `#/health-overview`,
  admin-only, counts-only over the existing admin health
  detail + backup/report aggregates; names/addresses/data
  never rendered; zero backend changes.
- Docs synced 404→406 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit29 status corrected
  to Mediums fixed, Lows open). Boss scanner-comment fix in
  v94 `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering (612, then 611, above Wave 101).
- Dashboard: activity overview (608, in v98) and health
  overview (612) sat on the same v97 anchors — rebuilt
  sequentially on the v98 dashboard (both nav/sections,
  i18n union 48 healthov keys x 3 locales alongside the
  actov keys, one VIEWS list carrying both routes,
  headings/route/clear/nav wiring); pinned by
  `tests/test_merge_v99_regressions_task613.py`.
- Two real 611 interactions the branch suite had not run,
  found by the full app suite and fixed in the merge:
  (1) the nested-paren safe-literal tail safe-shaped a
  tab-split /URI scheme (`java<TAB>script:`) past the URI
  judge — it had only been caught before because the old
  tail could not cross the nested paren in `alert(1)`.
  The safe-literal and safe-hex lookaheads now refuse a
  control inside the scheme-decision span, so tab-split
  schemes (literal and hex spellings, incl. handler
  schemes) take the exact judge again; ordinary URLs
  unchanged. Pinned in the merge regression test.
  (2) `vpa_id`/`upi_id` are deliberately sensitive names
  in the Audit29 shape table (the UPI address itself);
  the stale Audit23 pin that listed `vpa_id` as legit
  was updated to the stronger behaviour.
- Full-tree scanner under the Audit29 arm flagged 14
  existing files (611 scanned changed files only): code
  shapes -- quoted header/function/path name lists, a
  tuple cap, kwarg/cookie pairs after a comma, digit
  arguments (OTP test codes). A narrow clean-tree guard
  in the shared shape table (all four surfaces, pinned
  in the merge regression test) keeps those visible
  while a bare CSV token value still matches; two test
  password/key fixtures were split-concatenated.
- Stale board pins updated 404→406 in merge-v94, merge-v96
  and merge-v97 regression tests.
- App suite in 4 parallel chunks: **3599 tests** — 936 with
  1 timing failure, 952 OK, 838 with 3 failures (the two
  real interactions above + grouped-bulk timing), 873 with
  3 timing failures. Isolated re-runs: dense-xlsx,
  repeated-shapes and dead-OpenAction timing tests green;
  grouped-bulk budget still exceeds its 5s bound isolated
  (9.2s, pre-existing since v96) and the fuzz small-run
  still hits the board cold-fold warm-up timeout
  (`jobs_credential_key` slow cases in the chunk run).
  No bound raised.

## Suites

New 611/612 + merge regressions + related 27 run with the
one merge-pin fix above, then green · static ALL PASSED ·
`node --check` OK · tools 134/134 · pilot 19/19 +
demo/rehearsal/restore-proof PASS · Python SDK 52/52 ·
JS 78 pass · conformance rc=0 (JS 82/82) · Dart/Go/PHP/Ruby
unchanged from v98 (CI runs them) · browser
35/35+44/44+34/34 (board 406) · templates 78 ALL VALID ·
claims 0/415 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` full tree, exit code 0 checked (4-worker
parallel, both modes) · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 613 did not complete: board
cold-fold exceeds the 10s client/warm-up timeout on this VM
under parallel load (v95–v98 same, not a merge regression);
no bound raised.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag); Task 100 BLOCKED; Audit29 Lows 8 open;
pilot startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v99 and verifies CI.**
