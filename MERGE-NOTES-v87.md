# Merge v87 notes — Task 565 (Wave 91, 2026-12-30, UNCOUNTED)

Canonical v87 built from canonical v86
(`wave90/task561-merge-v86/repo`, board 380/10,000, Blocked: 1,
Rejected: 24), merging Wave 90 counted branches Task 563
(Audit25 Mediums fix) and Task 564 (tables overview
milestone). Both branches were based on canonical v85, so
they were merged 3-way against that base. Tasks 561 (merge
v86) and 562 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v86 notes alongside. Artefacts cleaned (pilot
demo-data, browser-QA profiles/screenshots/data,
`__pycache__` removed).

## Board (generated, not typed)

**382 / 10,000 tasks passed (3.82%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 800 entries,
head `5c3be17ffd70`. Tasks 563 and 564 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE90-REPORT.md` boss verdicts (380 + 2 = 382).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit25 Mediums 6/6 fixed (563): epoch guard for
  secret-revealing/downloading mutation handlers after
  logout; linear-time PDF `/Next` and short-line txt
  formula paths; Task 552 prefilter weakening restored in
  board+scanner; next leak shapes closed across audit log,
  scanner, board and jobs; JS SDK IDNA collapse-character
  refusal. Audit25 Lows (15) remain open, fix Wave 91
  Task 567.
- Tables overview (564): Hindi `#/tables-overview`
  admin-only counts-only page over the existing table list,
  per-table describe (schema counts, rules) and latest
  report totals; no row data fetched or rendered, non-admin
  no fetch. Zero backend changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 380→382 (Audit25 Mediums
  fixed, Lows open, tables overview in tree);
  `qa_browser6.py` board expectation synced 380→382. No
  check weakened.

## Conflicts / merge fixes (real)

- CHANGELOG conflict: Wave 90 sections ordered 564, then
  563, above Wave 89. Dashboard `index.html` (2 hunks) and
  `app.js` (11 hunks) conflicted because both branches added
  an overview page at the same anchor (users in v86, tables
  in 564); i18n keys merged into the single-line hi/
  hinglish/en dictionaries, no duplicate keys.
- First full app run: **3176 tests, FAILED (2 failures,
  2 errors)** — unioning `app.js` hunks interleaved the
  users/tables functions (`clearTablesOv is not defined`,
  `"users"` dropped from `VIEWS`), and the scanner/board
  generic key arm flagged the clean control `partition_key`
  (branch-introduced in 563; v85 clean). Fixes: `app.js`
  rebuilt from v86 + 563 (clean) + 564 with the users and
  tables blocks placed sequentially and one `VIEWS` holding
  both views (Task 563 epoch guards kept, `node --check`
  OK); generic key arm narrowed in both mirrors
  (`tools/scanner.py`, `gharbase/board.py`) to exclude
  non-credential partition/primary/sort/foreign key names
  while generic key names still flag. Pinned by new
  `tests/test_merge_v87_regressions_task565.py`
  (credential-shaped literals split-concatenated so the
  scanner stays clean; `audit_log.redact` still
  over-redacts `partition_key`, left as safe).
- Browser click-through then failed deterministically
  (`#webhook-name`, `#mfa-enrol-password` not visible;
  v86 tree passed 35/35): the `index.html` union had left
  the users section unclosed, nesting tables/webhooks/
  account inside it. Users and tables sections rebuilt
  sequentially from their source trees (21 view sections,
  21 closes), pinned by a section-balance regression test
  in the same new test file. Re-runs green below.
- Recorded honestly: a context compaction interrupted the
  first verify run; its logs were kept and every command
  re-run or confirmed on the final tree below. A pilot
  demo-data directory at repo root briefly tripped the
  scanner (fake demo secrets); removed, re-scan clean.

## Suites — everything run on the final tree

- App **3195/3195 OK** (final full re-run after the fixes
  above; first run 3176 with 2 failures + 2 errors) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS +
  rehearsal PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart/Go/PHP/Ruby SDK trees unchanged from v86 (diff
  clean; compile/run not proven locally, no toolchains —
  CI runs them; compile CI-proven since v48)
- Browser click-through **35/35 + 44/44 + 34/34** (board
  382; after the section fix above)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  399 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 565 ×200 all targets: **47,200 runs,
  0 crashes**
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
Audit25 Lows 15 open (fix Wave 91 Task 567); pilot
startable, not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
