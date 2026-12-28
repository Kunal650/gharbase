# Merge v44 notes — Task 379 (Wave 48, 2026-12-28, UNCOUNTED)

Canonical v44 built from canonical v43
(`wave47/task371-merge-v43/repo`, board 288/10,000, Blocked: 1,
Rejected: 17), merging Wave 47 branches 373 Audit12
(report-only, repo copy unmodified), 374 Hindi guides 77-80,
375 browser QA13 (harness/report, repo copy unmodified),
376 load v16 (harness/report, repo copy unmodified),
377 fuzzing round 10, 378 4-template batch to 74 templates.
Branches 373-377 were based on canonical v42 and 378 on the
Task 369 tree; changed files 3-way merged vs those true
bases. Routine merge, **uncounted**. Nothing pushed by this
task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v43 notes alongside.

## Board (generated, not typed)

**294 / 10,000 tasks passed (2.94%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 601 entries,
head `e955256476b8`. Wave 47 Tasks 373-378 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE47-REPORT.md` boss verdicts (288 + 6 = 294). Tasks 371
(merge v43) and 372 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit12 (373): `docs/audits/AUDIT12.md`, 0 Critical /
  0 High / 6 Medium / 18 Low, findings **open** in this
  tree (API-key rate ceiling, MFA bucket burn, unrated
  403/CSRF probing; OOXML rel spellings, `search_hi`
  per-row cost, inner-zip quadratic). Fixes are Wave 48
  Tasks 381-382.
- Hindi guides 77-80 (374): Audit11 closure (Mediums
  canonical v42, Lows canonical since v43 — fully fixed),
  SDK compile CI Ruby IPv6-loopback fix canonical since
  v43 (compile still unproven, first green run is the
  proof), templates 70 canonical since v43 (74 here),
  pilot status (not started, users 0, no outreach);
  merge-pending wording synced at merge (guides 77/78/79
  and index rows). **80 Hindi guides.**
- Browser QA13 (375): `tools/browser-qa/qa_browser13.py` +
  REPORT-task375.md, 24/24 on v42 (Audit11 Mediums in
  the real UI).
- Load v16 (376): `tools/load-v16/`, measured on v42
  (2,315 requests x2, zero 5xx; Audit11 data Mediums
  under load).
- Fuzzing round 10 (377): 6 new targets (preview
  metadata, jobs enqueue, scheduler daily, identity IP,
  report outbox, table coerce/decode); typed refusals /
  fail-closed bounds throughout, harness registry unioned
  with round 9.
- Templates batch 15 (378): papad-shop, pickle-shop-safe,
  balloon-shop, basket-shop — **74 templates**, no
  customer tables/data by design.
- CHANGELOG Wave 47 sections 373-378 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/
  contributing/FAQ synced 288 to 294, Audit12 open
  stated. No check weakened.

## Conflicts and merge fixes

- `gharbase/jobs.py`: Task 364 and fuzz round 10 both
  added the same lone-surrogate encode-inside-try fix
  with different comments; kept the Audit11 L1 comment,
  behaviour identical.
- `tools/fuzz_harness.py`: round 9 and round 10 target
  functions and registry entries unioned (both added at
  the same anchor points); header round list synced.
- `docs/hi/README.md`: guide index 73-76 vs 77-80
  unioned in order; stale index wording synced (Audit11
  Medium+Low canonical, templates 74).
- `CHANGELOG.md`: Wave 47 sections hand-unified in
  descending task order, sections for report/harness-only
  Tasks 373/375/376 added, stale branch wording in the
  guides section synced.
- Artefacts cleaned (browser screenshots/results, pilot
  demo-data, `__pycache__`, ledger lock). Scanner runs
  flagged only the pilot demo-data artefact; after
  cleaning, scanner and `--no-exemptions` both clean on
  the final tree.
- **First app-suite run exited 1** under parallel
  shared-VM load; the failure detail was lost to output
  tail-truncation in the merge harness (recorded here,
  not hidden). Full re-run on the same final tree:
  **1579/1579 OK**. No code changed between the runs.

## Suites — all run locally on the final tree

- App **1579/1579 OK** (re-run; first run exit 1 under
  parallel load, detail not captured — see above) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — green CI run still owed after the boss push;
  no toolchains locally)
- Browser click-through re-run on v44: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (74)** · claims **0 forbidden in
  315 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit12 Mediums/Lows open. Dart/Go/PHP/Ruby compile proof
awaits a green CI run after the boss push. Pilot ready,
not started; users 0.
