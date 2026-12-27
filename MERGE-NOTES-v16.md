# Merge v16 notes — Task 153 (Wave 20, 2026-12-27, UNCOUNTED)

Canonical v16 built from canonical v15
(`wave19/task145-merge-v15/repo`, board 133/10,000, Blocked: 1),
merging Wave 19 branches 147 load v3 (script/report/results into
`tools/load-v3/`), 148 restrict M10, 149 webhook UI, 150 reports
UI, 151 Dart SDK, 152 coaching/salon templates (148–152 based on
v14; 3-way merge vs that base). 273 files. Routine merge,
**uncounted** under the Task 120 padding-audit rule. Nothing
published, pushed, or spent by this task. Users 0, revenue ₹0,
cost ₹0. v2–v15 notes kept alongside.

## Board (generated, not typed)

**139 / 10,000 tasks passed (1.39%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1** — ledger 255 entries, head
`93479cc120d8`. Wave 19 Tasks 147–152 appended as ASSIGNED+PASS
via `ledger.append_entry` from the boss verdicts in
`WAVE19-REPORT.md`. Tasks 145 (merge v15) and 146 (clean-clone
v14) are uncounted and have no PASS entries; this merge
(Task 153) likewise. Board counts PASS only; Task 100 stays
BLOCKED. BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly #1/
HEAD-ANCHORS regenerated.

## Merge decisions

- Restrict M10 (148): `gharbase/app.py` + `table_api.py` 3-way
  clean against v15's fd-pool/indexed-search changes.
- Webhook UI (149) + reports UI (150): both touched dashboard
  `app.js`/`index.html` and `tests/qa_dashboard_http.py`.
  index.html and QA merged clean; app.js had 3 conflicts, all
  additive i18n string blocks inserted at the same point —
  resolved as union (webhook strings + report strings, all
  three languages; static key-set check green). No check
  weakened.
- Dart SDK (151) and templates (152): new files taken as-is;
  template test enumerations updated by the branch kept.
- Load v3 (147): script, report and result JSONs kept under
  `tools/load-v3/`; its "merged-tree re-run owed" line stays
  true until Wave 20 Task 155.
- CHANGELOG: five branch Wave 19 sections unified into one,
  with load v3 and clean-clone entries added.
- README/LAUNCH-GATE/VERSIONING/release draft/FAQ synced to
  v16/139; README QA count corrected 206 → 224.

## Suites (all run locally on the final tree, no red suite)

- App tests **724/724 OK** · dashboard static **415 PASS** ·
  live QA **224/224**
- Tools **134/134** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed) + `pilot/rehearse_demo.py` all PASS
- Python SDK **32/32** · JS SDK **42/42** · conformance
  **Python 83/83, JS 82/82**, keep-alive FIXED, `message_hi`
  present · Dart conformance **102/102** (compile NOT proven —
  no Dart on this machine)
- Templates **ALL VALID (8)** · claims **0 forbidden in 98 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · decisions 10 OK · open-books ₹0/₹0/0
- Scanner clean incl. `--no-exemptions`

## Remaining blockers

Launch gate NOT PASSED: IP India trademark check, dedicated
contact email, boss clean-clone of v16 (Task 154), merged-tree
load re-run (Task 155), first Actions run on this tree,
phone/screen-reader tests, launch decision. Task 100 BLOCKED
10/24. Dart compile owed on a Dart machine.
