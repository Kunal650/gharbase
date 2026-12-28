# Merge v38 notes — Task 329 (Wave 42, 2026-12-28, UNCOUNTED)

Canonical v38 built from canonical v37
(`wave41/task321-merge-v37/repo`, board 251/10,000, Blocked: 1,
Rejected: 17), merging Wave 41 branches 323 Audit10, 324 browser
QA9 accessibility surface, 325 Hindi guides 53-56, 326 FIFO
timing-flake fix, 327 load v11, 328 release pack refresh. All
branch trees were based on canonical v36; 323, 324 and 327 repo
copies were unmodified v36 (reports/harnesses outside). Changed
files 3-way merged vs the true v36 base. Routine merge,
**uncounted** under the padding-audit rule. Nothing pushed by
this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v37 notes alongside.

## Board (generated, not typed)

**257 / 10,000 tasks passed (2.57%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 527 entries,
head `beb171bd3e66`. Wave 41 Tasks 323-328 appended
ASSIGNED+PASS via `ledger.append_entry` from `WAVE41-REPORT.md`
boss verdicts (251 + 6 = 257). Tasks 321 (merge v37) and 322
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit10 (323): merged as `docs/audits/AUDIT10.md`
  (0 Critical / 0 High / 7 Medium / 14 Low on canonical v36;
  probes stay in the task folder). Findings are **open** in
  canonical v38; fixes are Wave 42 Tasks 331-332. Audits 1-9
  are fully fixed in canonical and were not re-reported.
- Browser QA9 (324): merged as `tools/browser-qa/qa_browser9.py`
  + `REPORT-task324.md` (Phase A pristine v36 baseline 40/40,
  Phase B merge preview with Task 319 accessibility fixes
  42/42 in real Chromium). The a11y fixes themselves are
  canonical since v37. Real phone/screen-reader still owed;
  no WCAG claim.
- Hindi guides 53-56 (325): Audit9 closure, accessibility
  fixes, SDK compile CI, pilot next steps; merge-pending
  wording synced at merge (accessibility fixes and CI jobs
  canonical since v37, compile still CI-pending until the
  first green CI run after boss push, pilot not started,
  users 0).
- FIFO timing-flake fix (326): `verified_public_doc` reads the
  doc file (lstat symlink/FIFO/oversize refusal) before
  regenerating, so refusal latency no longer grows with ledger
  size; served bytes must still be byte-identical to a fresh
  regeneration. The Audit4 M3 test now proves regeneration is
  never reached for a refused doc. No check weakened.
- Load v11 (327): merged as `tools/load-v11/` (measured on
  v36: 1,690 phased requests x2, 0 errors, zero 5xx;
  aggregate scan budget, extended step-up and shared lockout
  shapes exact). Shared-VM absolutes are not quotable.
- Release pack refresh (328): v0.3.0 release notes, tag
  checklist, release-pack README and VERSIONING synced to
  current truth at merge (board 257, ten audits with Audit10
  open, 58 templates, 56 Hindi guides, gate 17/24 BLOCKED).
  **No tag, no release, nothing published.**
- CHANGELOG Wave 41 sections 323-328 unified; README/
  LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/FAQ
  synced 251→257, ten audits/Audit10-open stated honestly
  (stale Audit9-open wording in README corrected). No check
  weakened.

## Conflicts and merge fixes

- `docs/hi/README.md` (1 hunk): guide index rows 49-52 (v37)
  vs 53-56 (Task 325, based on v36) — unioned in order.
- `gharbase/board.py`, `tests/test_board_audit4_task180.py`,
  `VERSIONING.md`, release-pack files: 3-way clean.
- CHANGELOG: three Wave 41 prepends (325/326/328)
  hand-unified with new 323/324/327 sections; stale
  branch/merge-pending wording synced.
- Artefacts cleaned (browser chrome profile/screenshots/
  results, demo-data, `__pycache__`).

## Suites — all run locally on the final tree, no red suite

- App **1393/1393 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **69 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** ·
  Ruby **120/120** (conformance harnesses; compile CI-pending,
  no toolchains locally)
- Browser click-through re-run on v38: **35/35 + 44/44 +
  34/34** (qa_browser/2/3; qa_browser9 Phase B was a merge
  preview of fixes canonical since v37, not re-run)
- Templates **ALL VALID (58)** · claims **0 forbidden in
  256 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit10 Mediums/Lows open (Wave 42 Tasks
331-332). Dart/Go/PHP/Ruby compile proof awaits the first
green CI run of the SDK jobs after boss push.
