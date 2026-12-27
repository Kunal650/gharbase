# Merge v21 notes — Task 193 (Wave 25, 2026-12-27, UNCOUNTED)

Canonical v21 built from canonical v20
(`wave24/task185-merge-v20/repo`, board 162/10,000, Blocked: 1),
merging Wave 24 branches 187 Audit4 Lows batch 1 (server),
188 Audit4 Lows batch 2 (SDK), 189 final re-audit, 190 Ruby
Mediums parity, 191 jewellery-safe/hardware templates (18 total),
192 board rendered ledger view. Branches 187/188/190/192 based on
v19, 191 on the Task 184 tree (16 templates); 3-way vs true
bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2–v20 notes alongside.

## Board (generated, not typed)

**168 / 10,000 tasks passed (1.68%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 5** — ledger 313 entries, head
`cd54cc1729da`. Wave 24 Tasks 187–192 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE24-REPORT.md` boss verdicts.
Tasks 185 (merge v20) and 186 (clean-clone) uncounted, no PASS
entries; this merge likewise. Board counts PASS only; Task 100
BLOCKED.

## Merge decisions

- SDK Lows (188) touched the same SDK files as the v20
  H1+Mediums merge: conflicts resolved keeping BOTH behaviours —
  no redirect following / typed `redirect_refused`, API-key
  clearing, strict cookie jar, bare-origin base URL, SSE retry
  clamp, timeout-bounds-body, 16 MiB/1 MiB caps, plus L1–L12
  (filter grammar, explicit API-key route allowlist JS/Python,
  MFA challenge redaction, `setup()` clears stale auth, JS
  per-call opts allowlist incl. per-request `maxResponseBytes`,
  repeating-cursor errors, export filename sanitisation, Go
  order-independent options, Dart/PHP SSE 200+event-stream,
  PHP CRLF rejection, strict types). No test weakened.
  Dart/Go/PHP/Ruby compile/run still owed (no runtimes locally).
- Ruby parity (190) + H1: Mediums M1–M6 merged with the typed
  redirect refusal kept in both `subscribe` and `perform`
  (3xx cookie never stored; jar stores only from 2xx).
- Server Lows (187): webhook/reports/force L1–L9 merged clean
  against v20. Audit4 board/public-docs Lows remain open —
  neither 187 nor 188 covered that slice; stated in README,
  CHANGELOG and release notes, not claimed fixed.
- Final re-audit (189): merged as
  `docs/audits/AUDIT4-FINAL-REAUDIT.md`; probe scripts stay in
  the task folder and were re-run against this tree (below).
  It is a snapshot: High+Mediums it lists as branch-proven are
  canonical since v20, Lows since this tree (board slice open).
- Templates (191): jewellery-safe + hardware-store,
  enumerations 18; jewellery-safe holds no customer table and
  no customer gold custody/repair/old-gold/pawn record.
- Board render (192): `#/ledger` rendered view merged with
  187's dashboard changes; raw markdown links remain.
- Merge-found fixes: Python Lows tests moved into their own
  `Audit4LowsTest` class (union had landed them inside
  `RedirectRefusedTest`, 7 errors); JS `pickRequestOpts` now
  passes per-request `maxResponseBytes` (M6 override test);
  PHP constructor foreach brace restored (conformance brace
  check caught it). JS/Python README test counts synced
  (66 / 52). CHANGELOG unified Wave 24 sections;
  README/LAUNCH-GATE/VERSIONING/release/contributing docs
  synced 162 → 168. No tag/release created.
- QA/demo artefacts cleaned after runs (screenshots, chrome
  profile, data-qa, demo-data, __pycache__, ledger lock).

## Suites (run locally on final tree)

App 813/813 · dashboard static ALL PASSED · live QA 238/238 ·
tools 134/134 · pilot 11/11 + demo PASS + rehearsal all segments
PASS · Python SDK 52/52 · JS SDK 66 pass / 0 fail · conformance
Python 83/83, JS 82/82 · Dart 126/126 · Go 127/127 ·
PHP 129/129 · Ruby 120/120 (all compile owed, no toolchains) ·
browser click-through 35/35 + 44/44 · templates ALL VALID (18) ·
claims 0 forbidden in 130 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · scanner clean incl.
`--no-exemptions` · node --check OK · H1 probe re-run on this
tree: JS+Python 307/302/307-login all `redirect_refused`,
attacker origin B-hit NONE.

## Remaining blockers

Launch gate not fully passed: official IP India name check,
dedicated contact/conduct emails, real phone/screen-reader tests,
git-history scan, launch decision. Task 100 BLOCKED. Audit4
board/public-docs Lows open. No income promised; users/revenue/
cost are zero.
