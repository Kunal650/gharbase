# Merge v25 notes — Task 225 (Wave 29, 2026-12-28, UNCOUNTED)

Canonical v25 built from canonical v24
(`wave28/task217-merge-v24/repo`, board 186/10,000, Blocked: 1),
merging Wave 28 branches 219 Audit6, 220 pet-shop-safe/florist
templates (26 total), 221 ever-counts dashboard, 222 Hindi guides
29-32, 223 fuzzing round 2, 224 padding audit 2 with 4
boss-accepted de-count corrections (128, 130, 147, 183). Branches
219/221/222/223 based on v23, 220 on the Task 214 tree
(24 templates); 3-way vs true bases. Routine merge, **uncounted**
under the Task 120 padding-audit rule. Nothing pushed by this task
(boss pushes); repo is LIVE at https://github.com/Kunal650/gharbase,
CI green. Users 0, revenue Rs0, cost Rs0. v2-v24 notes alongside.

## Board (generated, not typed)

**188 / 10,000 tasks passed (1.88%) - 0 users - Revenue Rs0 -
Cost Rs0 - Blocked: 1 - Rejected: 9** — ledger 365 entries, head
`73a3094ae441`. Wave 28 Tasks 219-224 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE28-REPORT.md` boss verdicts
(date 2026-12-28 IST), then 4 CORRECTION de-count entries
(128, 130, 147, 183 -> REJECT) per Task 224 padding audit 2,
accepted by boss: 186 + 6 - 4 = 188, count moved down honestly,
original entries unchanged. Tasks 217 (merge v24) and 218
(clean-clone) uncounted, no PASS entries; this merge likewise.
Board counts PASS only; Task 100 BLOCKED.

## Merge decisions

- Audit6 (219): merged as `docs/audits/AUDIT6.md` (0 Critical /
  0 High / 9 Medium / 37 Low on v23; Audit5 Mediums verified
  fixed, not re-reported). Probes stay in the task folder.
  Fixes are Wave 29 work, explicitly not claimed fixed.
- Templates (220): pet-shop-safe + florist, enumerations 26.
  Neither has a customer table by design (stock/job-code only,
  no live-animal, customer name/phone/address or card-message
  records).
- Ever-counts dashboard (221): Hindi-first ever-rejected /
  ever-blocked cards beside the current-state cards, dash when
  the API lacks them. The branch's `board.py` ever-counts API
  duplicated what Task 212 already merged into v24, so the v24
  `board.py` was kept whole; only the dashboard surfacing
  (i18n x3, dash list, renderBoard setText) was unioned into
  the v24 refresh/freshness renderBoard.
- Hindi guides (222): 29 ledger pagination, 30 weekly report,
  31 load limits, 32 pilot readiness; index synced (01-32).
- Fuzzing round 2 (223): nine new seeded targets, 27,000 runs
  0 crashes after fixes; `verify_signature` compares as bytes
  (non-ASCII v1 no longer raises TypeError — unioned with the
  Audit5 L3 strict shape validation already in v24) and the
  dashboard markdown parser quadratic shapes fixed (cached
  delimiter positions + 2000-char label cap; longer labels now
  render as literal text, documented).
- Padding audit 2 (224): merged as
  `docs/audits/PADDING-AUDIT-2-task224.md`; 4 de-counts applied
  as CORRECTION entries above. Snapshot re-audits are uncounted
  from now on; next padding audit at Task 300.
- Conflicts: `board.py` (kept v24, see above), `app.js` i18n
  lines (kept v24 `board_fetched_at` plus 221 ever keys) and
  loadBoard/renderBoard (kept v24 refactor, added ever setText),
  `webhooks.py` signature compare (bytes compare under the v24
  strict regex). CHANGELOG unified Wave 28 sections (219-224).
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  docs synced 186 to 188, templates 24 to 26, guides 28 to 32,
  audits five to six. No check weakened. No tag/release created.
- QA/demo artefacts cleaned after runs.

## Suites (run locally on final tree)

App 985 tests exit 0 - dashboard static ALL PASSED - live QA
239/239 - tools 134/134 - pilot 11/11 + demo PASS + rehearsal
all segments PASS - Python SDK 52/52 - JS SDK 66 pass / 0 fail -
conformance Python+JS rc=0 (JS 82/82) - Dart 126/126 -
Go 127/127 - PHP 129/129 - Ruby 120/120 (all compile owed, no
toolchains) - browser click-through 35/35 + 44/44 + 34/34 -
templates ALL VALID (26) - claims 0 forbidden in 158 docs -
generate/build verify+check OK - decisions 10 OK -
open-books Rs0/Rs0/0 - scanner clean incl. `--no-exemptions` -
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 16/24). Audit6 Mediums/Lows open (Wave 29 Tasks 227-229).
Dart/Go/PHP/Ruby compile still owed.
