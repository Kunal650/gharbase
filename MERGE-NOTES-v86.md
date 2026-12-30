# Merge v86 notes — Task 561 (Wave 90, 2026-12-30, UNCOUNTED)

Canonical v86 built from canonical v85
(`wave89/task557-merge-v85/repo`, board 378/10,000, Blocked: 1,
Rejected: 24), merging Wave 89 counted branches Task 559
(Security Audit25) and Task 560 (users overview milestone).
Both branches were based on canonical v84, so they were merged
3-way against that base. CHANGELOG Wave 89 sections (560,
then 559) inserted above Wave 88. Tasks 557 (merge v85) and
558 (clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v85 notes alongside. Artefacts cleaned
(pilot demo-data, browser-QA profiles/screenshots/results,
`__pycache__` removed).

## Board (generated, not typed)

**380 / 10,000 tasks passed (3.8%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 796 entries,
head `3958b87975a5`. Tasks 559 and 560 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE89-REPORT.md` boss verdicts
(378 + 2 = 380). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Security Audit25 (559): report-only, branch diff-identical
  to v84; `docs/audits/AUDIT25.md` recorded — 0 Critical /
  0 High / 6 Medium / 15 Low, findings **open** (Mediums fix
  Wave 90 Task 563); Audit24 is fully fixed canonical. No
  code changed by the audit itself.
- Users overview (560): Hindi `#/users` admin-only counts-only
  page over the existing admin users list (total/active/
  inactive, admins/members, new in 30 days, newest date,
  plain-language warnings); emails never rendered, non-admin
  no fetch, cleared on logout, sequence guard. Zero backend
  changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 378→380 (twenty-five audits,
  Audit24 fully fixed, Audit25 open, users overview in tree;
  stale Audit24-Lows-open README line corrected);
  `qa_browser6.py` board expectation synced 378→380. No check
  weakened.

## Conflicts / merge fixes (real)

- CHANGELOG ordering only (560, then 559, above Wave 88);
  dashboard `app.js`/`index.html` merged clean 3-way.
- Fuzz seed 561 found 1 crash, reproduced identically on the
  v85 tree (pre-existing, seed-dependent): `session_policy`
  case 35. Root cause was a stale harness invariant, not the
  product: it flagged any future-dated created/seen, while
  `SessionPolicy` deliberately tolerates bounded clock skew
  (merge v43, at most `min(86400, absolute_seconds)`, clamped
  to now). Invariant aligned to that documented bound (beyond
  it still fails closed), pinned by new
  `tests/test_merge_v86_regressions_task561.py`. No product
  check weakened, no bound raised.
- Recorded honestly: a runtime restart killed the first app
  suite and fuzz runs mid-flight (logs lost); both re-run in
  full below. Browser QA2 first failed on a click-visibility
  timeout under shared-VM load; isolated re-run 44/44.

## Suites — everything run on the final tree

- App **3129/3129 OK** (full re-run; +4 users tests vs v85)
  · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart/Go/PHP/Ruby SDK trees unchanged from v85 (diff clean;
  compile/run not proven locally, no toolchains — CI runs
  them; compile CI-proven since v48)
- Browser click-through **35/35 + 44/44 + 34/34** (board 380;
  QA2 first run load flake, isolated re-run green)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  398 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 561 ×200 all targets: **47,200 runs, 0 crashes**
  (after the harness-invariant fix above; first run 1 crash)
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
Audit25 findings open; pilot startable, not started; users 0,
revenue ₹0, cost ₹0. **Nothing pushed by this task.**
