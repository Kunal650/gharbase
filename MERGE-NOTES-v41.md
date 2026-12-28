# Merge v41 notes — Task 354 (Wave 45, 2026-12-28, UNCOUNTED)

Canonical v41 built from canonical v40
(`wave44/task346-merge-v40/repo`, board 269/10,000, Blocked: 1,
Rejected: 17), merging Wave 44 branches 348 Audit11
(report-only), 349 Hindi guides 65-68, 350 board cold-cache
single-flight, 351 load v13 (harness/report, repo copy
unmodified), 352 fuzzing round 8, 353 templates batch 13.
All branches were based on canonical v39; changed files
3-way merged vs that true base. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v40 notes alongside.

## Board (generated, not typed)

**275 / 10,000 tasks passed (2.75%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 563 entries,
head `7b3bac50f02b`. Wave 44 Tasks 348-353 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE44-REPORT.md` boss verdicts (269 + 6 = 275). Tasks 346
(merge v40) and 347 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit11 (348): `docs/audits/AUDIT11.md`, 0 Critical /
  0 High / 7 Medium / 16 Low, live-probed on v39. Findings
  are **open** in this tree; fixes are Wave 45 Tasks
  356-357. Gate unchanged: Task 100 BLOCKED (17/24).
- Hindi guides 65-68 (349): Audit10 fix status, SDK compile
  CI red run and fixes, board single-flight, pilot status;
  merge-pending wording synced at merge (Audit10 fully
  fixed since v40, SDK fixes canonical since v40 with the
  green CI run still owed, single-flight canonical here,
  pilot not started, users 0). **68 Hindi guides.**
- Board cold-cache single-flight (350): verified public docs
  single-flight per (dir, doc) — one regeneration, waiters
  re-verify against the content-key cache, one regeneration
  caches all three sibling docs; `build_board` content-key
  cached + single-flight with deep-copy returns, unavailable
  boards never cached. Byte-identical guarantee unchanged.
- Load v13 (351): `tools/load-v13/`, measured on v39
  (2,050 requests x2, zero 5xx; Audit10 data fixes measured
  under load).
- Fuzzing round 8 (352): six new seeded targets (cookie
  header, recovery codes, CSV mapping, webhook config, auth
  session, backup schedule); harness registry unioned with
  round 7; session-cookie header/attribute injection,
  unbounded recovery-code generation and typed-error leaks
  fixed; harness late-binding closure bug fixed.
- Templates batch 13 (353): bangle-shop, agarbatti-shop,
  plastic-goods-shop, umbrella-shop-safe — **66 templates**,
  no customer tables/records by design.
- CHANGELOG Wave 44 sections 348-353 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  synced 269 to 275, Audit11 findings stated open honestly.
  No check weakened.

## Conflicts and merge fixes

- `CHANGELOG.md`: four Wave 44 prepends hand-unified in
  descending task order, sections for report-only Tasks
  348/351 added, stale branch wording synced.
- `tools/fuzz_harness.py`: round 7 and round 8 registries
  unioned (docstring + target builders); SEEDS unioned
  clean by 3-way merge.
- `docs/hi/README.md`: guide index 61-64 vs 65-68 unioned
  and reordered in numeric order.
- `gharbase/board.py` (350), `gharbase/app.py` /
  `gharbase/webhooks.py` (352): 3-way clean vs v39 base.
- Merge fix: Hindi FAQ board count 269 to 275 (claims
  checker caught it; the first full-suite run, started
  before the fix, failed only that one FAQ test out of
  1501 — fixed, single test re-run OK, full suite re-run
  on the final tree below).
- Artefacts cleaned (browser chrome profile/screenshots/
  results, demo-data, `__pycache__`).

## Suites — all run locally on the final tree, no red suite

- App **1501/1501 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — SDK compile fixes canonical since v40, green CI
  run still owed after the boss push; no toolchains locally)
- Browser click-through re-run on v41: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (66)** · claims **0 forbidden in
  284 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss
clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 17/24). Audit11 Mediums/Lows open.
Dart/Go/PHP/Ruby compile proof awaits a green CI run of
the SDK jobs after the boss push of this tree.
