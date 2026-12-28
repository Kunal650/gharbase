# Merge v42 notes — Task 362 (Wave 46, 2026-12-28, UNCOUNTED)

Canonical v42 built from canonical v41
(`wave45/task354-merge-v41/repo`, board 275/10,000, Blocked: 1,
Rejected: 17), merging Wave 45 branches 356 Audit11 auth+data
Medium fixes, 357 Audit11 platform Medium fixes, 358 Audit11
final re-audit (report-only), 359 Hindi guides 69-72, 360
browser QA11 (harness/report, repo copy unmodified), 361 load
v14 (harness/report, repo copy unmodified). All branches were
based on canonical v40; changed files 3-way merged vs that true
base. Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v41 notes alongside.

## Board (generated, not typed)

**281 / 10,000 tasks passed (2.81%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 575 entries,
head `0454cff9375e`. Wave 45 Tasks 356-361 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE45-REPORT.md` boss verdicts (275 + 6 = 281). Tasks 354
(merge v41) and 355 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit11 auth+data Mediums (356): permission widening judged
  and applied atomically under the write lock (no session-only
  re-widen after concurrent narrowing); OOXML namespace-prefixed
  external-rel refusal; contains/search 4x and search_hi shadow
  verify 2x scan charges plus reference-picker `q` byte budget;
  `insert_many` reference validation memoised across the batch;
  JSON depth >100 refused at write, realtime publish typed
  refusal so hooks/webhooks are never skipped post-commit.
- Audit11 platform Mediums (357): scanner/board encoded-key
  pass widened (wrapped/grouped hex, non-uniform/short-group/
  punctuation/QP wrapped base64, same printable-segment +
  key-shape gate); candidate generation linear; scanner file
  reads capped at 16 MiB, fail-closed past it. **Audit11
  Mediums 7/7 now fixed canonical; 16 Lows still open.**
- Audit11 final re-audit (358):
  `docs/audits/AUDIT11-FINAL-REAUDIT.md`, canonical v40 open at
  snapshot, Medium branches 7/7 verified by re-run.
- Hindi guides 69-72 (359): Audit11 transparency (Mediums
  canonical here, Lows open), SDK compile CI fixes (canonical
  since v40, green run still the proof), templates 66
  (canonical since v41), pilot status (ready, not started,
  users 0); merge-pending wording synced at merge. **72 Hindi
  guides.**
- Browser QA11 (360): `tools/browser-qa/qa_browser11.py` +
  REPORT-task360.md, 32/32 on v40 (report-schedule step-up in
  the real UI).
- Load v14 (361): `tools/load-v14/`, measured on v40 (2,250
  requests x2, zero 5xx; Audit10 Lows measured under load).
- CHANGELOG Wave 45 sections 356-361 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  synced 275 to 281, Audit11 Mediums fixed / Lows open stated.
  No check weakened.

## Conflicts and merge fixes

- No textual conflicts: `gharbase/app.py`,
  `gharbase/csv_import.py`, `gharbase/board.py` and
  `docs/hi/README.md` 3-way clean vs v40 base (index rows
  69-72 unioned after 65-68, blank line removed).
- `CHANGELOG.md`: three Wave 45 prepends hand-unified in
  descending task order, sections for report/harness-only
  Tasks 358/360/361 added, stale branch wording synced
  (guides 69/71, Audit11 section).
- Artefacts cleaned (pilot demo-data, browser chrome
  profile/screenshots/results, `__pycache__`, ledger lock).
  The first scanner run in the suite flagged only the pilot
  demo-data artefact; after cleaning, scanner and
  `--no-exemptions` both clean on the final tree.
- Browser click-through qa_browser2 failed once under parallel
  load (null textContent mid-flow) and passed 44/44 on re-run;
  recorded here, not hidden.

## Suites — all run locally on the final tree, no red suite

- App **1517/1517 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — SDK compile fixes canonical since v40, green CI
  run still owed after the boss push; no toolchains locally)
- Browser click-through re-run on v42: **35/35 + 44/44 +
  34/34** (qa_browser/2/3; qa_browser2 44/44 on re-run)
- Templates **ALL VALID (66)** · claims **0 forbidden in
  292 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss
clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 17/24). Audit11 Lows (16) open.
Dart/Go/PHP/Ruby compile proof awaits a green CI run of
the SDK jobs after the boss push of this tree.
