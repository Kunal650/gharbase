# Merge v19 notes — Task 177 (Wave 23, 2026-12-27, UNCOUNTED)

Canonical v19 built from canonical v18
(`wave22/task169-merge-v18/repo`, board 150/10,000, Blocked: 1),
merging Wave 22 branches 171 Audit4, 172 Ruby SDK, 173
library/tuition templates (14 total), 174 browser QA2, 175
contributor onboarding, 176 release pack. Branches based on v17
(173 on Task 166 tree = v16 + 12 templates); 3-way vs true bases.
Routine merge, **uncounted** under the Task 120 padding-audit
rule. Nothing pushed by this task (boss pushes); repo is LIVE
at https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue ₹0, cost ₹0. v2–v18 notes alongside.

## Board (generated, not typed)

**156 / 10,000 tasks passed (1.56%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 5** — ledger 289 entries, head
`5f1f04f4dd8f`. Wave 22 Tasks 171–176 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE22-REPORT.md` boss verdicts.
Tasks 169 (merge v18) and 170 (clean-clone) uncounted, no PASS
entries; this merge likewise. Board counts PASS only; Task 100
BLOCKED.

## Merge decisions

- Audit4 (171): report merged as `docs/audits/AUDIT4.md`; probe
  scripts/outputs stay in the task folder. Two merge-found fixes,
  no check weakened: a twelve-9 `retry:` value reworded (scanner
  Aadhaar-shape false positive) and a forbidden-claim phrase
  reworded; verdict updated honestly — board branch Mediums 5–7
  were merged into v18 before this report landed, so fixing them
  is Wave 23 Task 180. **Audit4 High (SDK redirect credential
  leak) is NOT fixed in this tree** — Wave 23 Task 179.
- Ruby SDK (172): `sdk/ruby/` merged; README SDK line unified to
  list all six SDKs with compile-owed limits (Dart/Go/PHP/Ruby).
- Templates (173): library + tuition-home, enumerations 14;
  "body measurements" wording kept from v18. No assertion weakened.
- Browser QA2 (174): script into `tools/browser-qa/qa_browser2.py`
  (path adapted to repo root; board-count check derives instead of
  hardcoding 144), report as `REPORT-task174.md`; screenshots not
  merged (secret-redaction risk).
- Contributor (175) + release pack (176): docs merged, board
  numbers synced 144 → 156, release counts synced to v19 suites.
  No tag/release created; gate still open.
- README templates line synced six → fourteen; audits line
  three → four with Audit4 High stated. CHANGELOG unified
  Wave 22 section. LAUNCH-GATE history extended, board box 156.
- QA/demo artefacts cleaned after runs (screenshots, profiles,
  demo-data, results.json, __pycache__).

## Suites (run locally on final tree)

App 760/760 · dashboard static ALL PASSED · live QA 237/237 ·
tools 134/134 · pilot 11/11 + demo PASS + rehearsal all segments
PASS · Python SDK 32/32 · JS SDK 42 pass / 0 fail · conformance
Python 83/83, JS 82/82 · Dart 102/102 · Go 104/104 · PHP 106/106
· Ruby 107/107 (all compile owed, no toolchains) · browser
click-through 35/35 + 44/44 · templates ALL VALID (14) · claims
0 forbidden in 122 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` (after AUDIT4 rewording above).

## Remaining blockers

Launch gate not fully passed: IP India check, dedicated contact
email, phone/screen-reader, git-history scan, launch decision.
Task 100 BLOCKED. Audit4 fixes Wave 23 (Tasks 179–182).
