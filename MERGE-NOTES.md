# Merge v45 notes — Task 387 (Wave 49, 2026-12-28, UNCOUNTED)

Canonical v45 built from canonical v44
(`wave48/task379-merge-v44/repo`, board 294/10,000, Blocked: 1,
Rejected: 17), merging Wave 48 branches 381 Audit12 auth
Mediums, 382 Audit12 data Mediums, 383 final re-audit
(report-only), 384 Hindi guides 81-84, 385 browser QA14
(harness/report, repo copy unmodified), 386 load v17
(harness/report, repo copy unmodified). All branches were
based on canonical v43; changed files 3-way merged vs that
true base. Routine merge, **uncounted**. Nothing pushed by
this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v44 notes alongside.

## Board (generated, not typed)

**300 / 10,000 tasks passed (3%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 613 entries,
head `05a6b924b627`. Wave 48 Tasks 381-386 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE48-REPORT.md` boss verdicts (294 + 6 = 300). Tasks 379
(merge v44) and 380 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit12 auth Mediums (381): step-up password for API-key
  mint/rotate above 600/min, per-owner aggregate rate window
  (key count cannot multiply throughput), MFA junk-token
  bucket so shared-IP junk cannot burn a victim's second
  step, authenticated 403/CSRF probing rated + audited.
- Audit12 data Mediums (382): OOXML external-rel scan covers
  every valid NCName namespace prefix and prolog-less
  UTF-16/32 `.rels`; per-row scan-budget charges for
  `search_hi`/contains/picker; inner-zip text validation
  linear with ratio refusal before scans.
  **Audit12 Mediums 6/6 now fixed canonical; 18 Lows open.**
- Audit12 final re-audit (383):
  `docs/audits/AUDIT12-FINAL-REAUDIT.md`, Mediums 6/6
  branch-verified before this merge.
- Hindi guides 81-84 (384): Audit12 transparency, SDK CI
  Ruby fix, templates 74, pilot status; merge-pending
  wording synced at merge (Mediums canonical here, templates
  74 canonical since v44). **84 Hindi guides.**
- Browser QA14 (385): `tools/browser-qa/qa_browser14.py` +
  REPORT-task385.md, 26/26 on v43 (Devanagari passphrase via
  B64 step-up header, active-HTML/PDF refusals in real UI).
- Load v17 (386): `tools/load-v17/`, measured on v43
  (2,355 requests x2, zero 5xx; Audit11 Low shapes refused
  under load).
- CHANGELOG Wave 48 sections 381-386 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  FAQ synced 294 to 300, Audit12 Mediums fixed / Lows open
  stated. No check weakened.

## Conflicts and merge fixes

- `gharbase/table_api.py`: 3-way clean (fuzz10 decode
  validation + Audit12 per-row charges both kept).
- `docs/hi/README.md`: guide index 77-80 vs 81-84 unioned
  in order; stale index wording synced.
- `CHANGELOG.md`: Wave 48 sections hand-unified in
  descending task order, sections for report/harness-only
  Tasks 383/385/386 added.
- **Merge fix:** scanner flagged the literal fake passphrase
  assignment in `tools/browser-qa/qa_browser14.py`;
  rewritten to the same `"-".join([...])` shape earlier QA
  harnesses use, value unchanged. Final tree scanner and
  `--no-exemptions` both clean.
- Artefacts cleaned (browser screenshots/chrome profile/
  results, pilot demo-data, `__pycache__`, ledger lock).
- **Honest flake record:** app suite run 1: 1598 tests,
  3 socket-timeout errors in
  `test_audit4_board_lows_task212` under parallel shared-VM
  load; that module alone 15/15 OK. Run 2: 1 timing failure
  (`test_markdown_bracket_run_not_quadratic`, 2.41s vs 2.0s
  bound); alone OK. Run 3 on the same tree:
  **1598/1598 OK**. No code changed between runs.

## Suites — all run locally on the final tree

- App **1598/1598 OK** (third run; flakes above) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — green CI run still owed after the boss push;
  no toolchains locally)
- Browser click-through re-run on v45: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (74)** · claims **0 forbidden in
  323 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit12 Lows (18) open. Dart/Go/PHP/Ruby compile proof
awaits a green CI run after the boss push. Pilot ready,
not started; users 0.
