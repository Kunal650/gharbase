# Merge v84 notes — Task 553 (Wave 88, 2026-12-30, UNCOUNTED)

Canonical v84 built from canonical v83
(`wave87/task549-merge-v83/repo`, board 374/10,000, Blocked: 1,
Rejected: 24), merging Wave 87 counted branches Task 551
(Audit24 Mediums fix) and Task 552 (board perf + settings
overview). Both branches were based on canonical v82, so they
were merged 3-way against that base. CHANGELOG Wave 87
sections (552, then 551) inserted above Wave 86. Tasks 549
(merge v83) and 550 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v83 notes alongside. Artefacts cleaned
(browser-QA chrome profiles/screenshots/results removed).

## Board (generated, not typed)

**376 / 10,000 tasks passed (3.76%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 788 entries,
head `30d0a838c433`. Tasks 551 and 552 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE87-REPORT.md` boss verdicts
(374 + 2 = 376). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit24 Mediums fix (551): search-everywhere per-user clear
  + generation guard for stale per-user fetch responses;
  distinct-numeric-entity and dense-attribute-tag upload
  validation linear; redaction/scanner/board/jobs next shapes
  (CLI flags, Hinglish/Devanagari prose, curl -u, OAuth code,
  homoglyph/encoded assignments, new providers/names);
  scanner linear; JS/Python SDK + webhook IDNA ignored-char
  refusal. **Audit24 Mediums fixed canonical; Lows 12 open**
  (fix Wave 88 Task 555).
- Board perf + settings overview (552): credential-shape
  prefilters tightened, extra necessary-condition guards,
  bounded verdict caches (cold-fold CPU ~-34% measured by the
  branch); Hindi settings overview (`#/settings`, admin,
  read-only) over existing aggregates, honest unknown,
  cleared on logout/non-admin, sequence-guarded.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release-notes/
  tag-checklist/Hindi FAQ synced 374→376 (Audit24 Mediums
  fixed, Lows open; audit count corrected to twenty-four);
  `qa_browser6.py` board expectation synced 374→376. No check
  weakened.

## Conflicts / merge fixes (real)

- `gharbase/board.py`: 551 widened the credential shapes
  (new core names, CLI/Hinglish/plain name+space+value arms)
  while 552 tightened their prefilters and added guards.
  Unioned by hand: 551 shapes kept, prefilters tightened to
  core-name substrings plus every Audit24 trigger, shape 26/36
  guards kept, shape 35 guard widened to
  whitespace/separator/quote/< (its Audit24 arms match plain
  name+space+value, so 552's separator-only guard would have
  skipped real matches — detection would have weakened).
  Caches/memo from 552 applied over 551's second-level plains.
  First union dropped recovery/magic/license/licence/
  encryption/signing triggers; the Task 552 core-name test
  caught it (9 failures), triggers restored, re-run green.
- Dashboard `app.js`: i18n single-line dictionaries, state,
  clear path (`clearHealth` + `clearGlobalSearch` +
  `clearSettings`), health + settings blocks, VIEWS/headings/
  routing unioned. The English activity i18n line duplicated
  in the first union; `test_activity_task540` trilingual count
  caught it in the full run, duplicate removed, isolated
  re-run green. `index.html`/`app.css`: settings nav/section/
  styles inserted alongside health.
- CHANGELOG ordering only otherwise.

## Merge environment (recorded honestly)

First full app run was killed by a runtime restart (log in
/tmp lost); re-run on the final tree: **3087 tests, 3
failures** under heavy shared-VM parallel load — the duplicate
i18n line above (real, fixed) plus two load/deadline flakes
(scanner-linear timing 3.10s vs 3.0s bound; fuzz harness
deadline cut 9093 != 9200 runs, no crash). All three isolated
re-runs OK. No bound raised, no check weakened. First fuzz
seed-553 run timed out fetching `/api/v1/board` under load;
isolated re-run clean (below).

## Suites — everything run on the final tree

- App **3087 tests, 3 failures as above** (1 real merge bug
  fixed + 2 load flakes; isolated re-runs OK) · dashboard
  static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart/Go/PHP/Ruby SDK trees unchanged from v83 (diff clean;
  compile not proven locally, no toolchains — CI runs them)
- Browser click-through **35/35 + 44/44 + 34/34** (board 376)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  395 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 553 ×200 all targets: **46,000 runs, 0 crashes**
  (isolated re-run after load timeout above)
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
Audit24 Lows 12 open; pilot startable, not started; users 0,
revenue ₹0, cost ₹0. **Nothing pushed by this task.**
