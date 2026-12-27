# Merge v22 notes — Task 201 (Wave 26, 2026-12-27, UNCOUNTED)

Canonical v22 built from canonical v21
(`wave25/task193-merge-v21/repo`, board 168/10,000, Blocked: 1),
merging Wave 25 branches 195 Audit5, 196 board ledger
pagination, 197 mobile-recharge/courier templates (20 total),
198 Hindi guides 25-28, 199 browser QA3, 200 gate re-check.
Branches 195/198/199 based on v20, 196 on the Task 192 tree,
197 on the Task 191 tree (18 templates); 3-way vs true bases.
Routine merge, **uncounted** under the Task 120 padding-audit
rule. Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue Rs0, cost Rs0. v2-v21 notes alongside.

## Board (generated, not typed)

**174 / 10,000 tasks passed (1.74%) - 0 users - Revenue Rs0 -
Cost Rs0 - Blocked: 1 - Rejected: 5** — ledger 325 entries, head
`cbd0b2408a0a`. Wave 25 Tasks 195-200 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE25-REPORT.md` boss verdicts.
Tasks 193 (merge v21) and 194 (clean-clone) uncounted, no PASS
entries; this merge likewise. Board counts PASS only; Task 100
BLOCKED.

## Merge decisions

- Audit5 (195): merged as `docs/audits/AUDIT5.md`
  (0 Critical / 0 High / 16 Medium / 22 Low on v20; Audit4 High
  verified closed canonical). Probe scripts stay in the task
  folder. Fixes are Wave 26 Tasks 203-205 — not claimed fixed
  in README, CHANGELOG, SECURITY, LAUNCH-GATE or release notes.
- Pagination (196): `#/ledger/<doc>/<page>`, 50 units/page,
  header repeated, page remembered per document, out-of-range
  clamps. Dashboard app.js 3-way merged clean against v21
  (Audit4 Lows dashboard changes kept); fetch/parse caps and
  the Task 192 DOM-safety contract unchanged.
- Templates (197): mobile-recharge-shop + courier-safe,
  enumerations 20. Neither holds customer records by design
  (no customer mobile/OTP/PIN/bank record; no sender/receiver
  name, phone, address, contents, value or COD record).
- Hindi guides 25-28 (198) merged; index synced. Guide set is
  now 01-28 in README.
- Browser QA3 (199): script merged into `tools/browser-qa/`
  with its report as `REPORT-task199.md`; screenshots not
  merged. Merge adaptation: repo path now two levels up (like
  qa_browser/qa_browser2), board count derived from generated
  `public/BOARD.md` instead of hardcoded 162, and row
  expectations made pagination-aware (1..50 rows on a page +
  pager visible) instead of >100 rows — the first v22 run
  failed 25/33 on the pre-pagination expectations, then passed
  34/34. No check weakened.
- Gate re-check (200): merged as
  `docs/audits/GATE-RECHECK-task200.md` — 16 PASS / 8 OPEN,
  launch still BLOCKED, no fake pass; git-history scan 9/9
  clean recorded there. The stale SECURITY audit count it
  flagged (three audits) is fixed in this tree: five audits,
  Audit4/Audit5 status stated honestly.
- CHANGELOG unified Wave 25 sections (195-200);
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  docs synced 168 to 174, templates 18 to 20, guides 24 to 28,
  audits four to five. No tag/release created.
- QA/demo artefacts cleaned after runs (screenshots, chrome
  profile, data-qa, results.json, demo-data, __pycache__,
  ledger lock).

## Suites (run locally on final tree)

App 825 tests exit 0 - dashboard static ALL PASSED - live QA
239/239 - tools 134/134 - pilot 11/11 + demo PASS + rehearsal
all segments PASS - Python SDK 52/52 - JS SDK 66 pass / 0 fail -
conformance Python 83/83, JS 82/82 - Dart 126/126 - Go 127/127 -
PHP 129/129 - Ruby 120/120 (all compile owed, no toolchains) -
browser click-through 35/35 + 44/44 + 34/34 - templates
ALL VALID (20) - claims 0 forbidden in 140 docs -
generate/build verify+check OK - decisions 10 OK -
open-books Rs0/Rs0/0 - scanner clean incl. `--no-exemptions` -
node --check OK.

## Remaining blockers

Launch gate not fully passed: official IP India name check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 16/24). Audit5 Mediums/Lows open
(Wave 26 fixes); Audit4 board/public-docs Lows open. No income
promised; users/revenue/cost are zero.
