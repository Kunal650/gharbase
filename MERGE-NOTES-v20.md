# Merge v20 notes — Task 185 (Wave 24, 2026-12-27, UNCOUNTED)

Canonical v20 built from canonical v19
(`wave23/task177-merge-v19/repo`, board 156/10,000, Blocked: 1),
merging Wave 23 branches 179 Audit4 H1 fix, 180 board/public-docs
Mediums, 181 webhook Mediums, 182 SDK Mediums, 183 re-audit,
184 pharmacy-safe/bakery templates (16 total). Branches 179–182
based on v18, 184 on the Task 173 tree (14 templates); 3-way vs
true bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2–v19 notes alongside.

## Board (generated, not typed)

**162 / 10,000 tasks passed (1.62%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 5** — ledger 301 entries, head
`f04e2d083468`. Wave 23 Tasks 179–184 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE23-REPORT.md` boss verdicts.
Tasks 177 (merge v19) and 178 (clean-clone) uncounted, no PASS
entries; this merge likewise. Board counts PASS only; Task 100
BLOCKED.

## Merge decisions

- Audit4 H1 (179) + SDK Mediums (182) touched the same SDK files
  from the same v18 base: 3-way merged, conflicts resolved keeping
  BOTH behaviours — no redirect following / typed
  `redirect_refused` / 3xx cookies never stored, plus API-key
  clearing, strict cookie jar, bare-origin base URL, SSE retry
  clamp, timeout-bounds-body, 16 MiB/1 MiB caps. No test weakened.
  Ruby carries the H1 fix; Ruby Mediums parity is Wave 24 Task 190.
  Dart/Go/PHP/Ruby compile/run still owed (no runtimes locally).
- Board/docs (180) + webhooks (181): `gharbase/app.py` 3-way clean.
  Generated public docs were not copied from branches; they were
  regenerated from the appended ledger (180's verified-docs route
  serves them only against the live fold).
- Re-audit (183): merged as `docs/audits/AUDIT4-REAUDIT.md`; probe
  scripts/outputs stay in the task folder. It is a snapshot: the
  fixes it lists as branch-proven are canonical in this tree.
  Audit4 Lows (29) remain open — Wave 24 Tasks 187–188.
- Templates (184): pharmacy-safe + bakery, enumerations 16;
  pharmacy-safe holds no customer/prescription/medical data.
- Percent test fix included: `tests/test_board_task43.py` derives
  the generator percent format (`:g`, so 162 → 1.62% and a
  trailing-zero board renders 1.5% not 1.50%); count assertion
  unchanged. This was the boss fix from the Task 178 clean-clone.
- CHANGELOG unified Wave 23 section; README/LAUNCH-GATE/VERSIONING/
  release/contributing docs synced 156 → 162 and Audit4 status
  (High + Mediums fixed here, Lows open). No tag/release created.
- QA/demo artefacts cleaned after runs (screenshots, profiles,
  demo-data, results.json, __pycache__, ledger lock).

## Suites (run locally on final tree)

App 784/784 · dashboard static ALL PASSED · live QA 237/237 ·
tools 134/134 · pilot 11/11 + demo PASS + rehearsal all segments
PASS · Python SDK 45/45 · JS SDK 56 pass / 0 fail · conformance
Python 83/83, JS 82/82 · Dart 117/117 · Go 118/118 · PHP 119/119
· Ruby 108/108 (all compile owed, no toolchains) · browser
click-through 35/35 + 44/44 · templates ALL VALID (16) · claims
0 forbidden in 126 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions`.

## Remaining blockers

Launch gate not fully passed: official IP India name check,
dedicated contact/conduct emails, real phone/screen-reader tests,
git-history scan, launch decision. Task 100 BLOCKED. Audit4 Lows
open (Wave 24). No income promised; users/revenue/cost are zero.
