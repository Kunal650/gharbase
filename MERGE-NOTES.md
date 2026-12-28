# Merge v39 notes — Task 337 (Wave 43, 2026-12-28, UNCOUNTED)

Canonical v39 built from canonical v38
(`wave42/task329-merge-v38/repo`, board 257/10,000, Blocked: 1,
Rejected: 17), merging Wave 42 branches 331 Audit10 data
Mediums fix, 332 Audit10 platform Mediums fix, 334 templates
batch of four, 335 Hindi guides 57-60, 336 fuzzing round 6.
Branches 331, 332, 335 and 336 were based on canonical v37;
334 was based on the Task 303 tree (58 templates). Changed
files 3-way merged vs each branch's true base. Task 333 was a
snapshot re-audit, uncounted under the padding-audit rule, and
is not merged. Routine merge, **uncounted**. Nothing pushed by
this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v38 notes alongside.

## Board (generated, not typed)

**262 / 10,000 tasks passed (2.62%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 537 entries,
head `b97aafdb5d7e`. Wave 42 Tasks 331, 332, 334, 335, 336
appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE42-REPORT.md` boss verdicts (257 + 5 = 262). Tasks 329
(merge v38), 330 (clean-clone) and 333 (snapshot re-audit)
uncounted, no PASS entries. BOARD/LEDGER/OPEN-BOOKS/DECISIONS/
Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit10 data Mediums (331): `id eq` filters now push the
  equality inside the search_hi fallback/shadow subqueries the
  budgets credited as narrowed (FTS MATCH branch skipped when
  id equality is present); `_suppress_safe_quoted` rewritten
  linear (32 KB quote-dense line ~6 s to 0.009 s, equivalence
  verified on 20,000 random lines in the branch); PDF `#XX`
  name hex-escapes normalised and OOXML `.rels` decoded with
  its declared UTF-16/32 encoding + XML entity decoding, so
  encoded active content is refused direct and inner-zip.
- Audit10 platform Mediums (332): restore credential
  revocation is schema-variant safe on every path (app
  upload/by-name, CLI, encrypted) via one shared
  existence-checked revocation; revocation failure refuses
  cleanly and removes/empties the destination. Standalone
  `tools/task_ledger.py` folds through the strict ledger
  rules. Wrapped/grouped base64 key shapes are caught by the
  scanner and the board shape scan. Webhook SSRF refuses
  Teredo `2001::/32` and ISATAP-embedded addresses whole.
  **Audit10 Mediums (7/7) are now fixed in canonical; the
  14 Lows are still open.**
- Templates (334): dry-fruit-shop, namkeen-shop,
  icecream-shop-safe and key-making-shop-safe, 6 tables each,
  restrict relations, integer-paise money, fake-labelled
  seed, Hindi guides, no customer table in any of them;
  supplier phone only in admin-only supplier tables.
  **62 templates total.**
- Hindi guides 57-60 (335): Audit10 transparency, SDK
  compile CI, FIFO timing-flake fix, pilot next steps;
  merge-pending wording synced at merge (Audit10 Mediums
  canonical here, timing fix canonical since v38, first SDK
  CI run failed on Ruby/Dart/Go compile errors with fixes in
  Wave 43, pilot not started, users 0). **60 Hindi guides.**
- Fuzzing round 6 (336): six new seeded targets (backup
  copy, report IO, table schema, decisions chain, OTP
  verify, template validation); typed-error leaks fixed and
  a lone-surrogate OTP verify no longer poisons the service
  connection; refused report writes leave no partial pair.
- CHANGELOG Wave 42 sections 331, 332, 334, 335, 336
  unified; README/LAUNCH-GATE/VERSIONING/SECURITY/release/
  contributing/FAQ synced 257 to 262, Audit10 Mediums-fixed /
  Lows-open stated honestly. No check weakened.

## Conflicts and merge fixes

- `CHANGELOG.md`: five Wave 42 prepends hand-unified in
  descending task order on the v38 file; stale
  branch/merge-pending wording synced.
- `docs/hi/README.md` (1 hunk): guide index rows 53-56 (v38)
  vs 57-60 (Task 335, based on v37) — unioned in order.
- `gharbase/table_api.py` (Tasks 331 + 336) and
  `gharbase/board.py` (Task 332 vs v38 timing fix): 3-way
  clean. Template count tests (Task 334 vs v38): 3-way
  clean, counts now 62.
- Artefacts cleaned (browser chrome profile/screenshots/
  results, demo-data, `__pycache__`).

## Suites — all run locally on the final tree, no red suite

- App **1427/1427 OK** (exit 0; count from test discovery)
  · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **69 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** ·
  Ruby **120/120** (conformance harnesses; compile not
  proven — first CI run of the SDK jobs failed on
  Ruby/Dart/Go compile errors, fixes in Wave 43; no
  toolchains locally)
- Browser click-through re-run on v39: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (62)** · claims **0 forbidden in
  265 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit10 Lows (14) open. Dart/Go/PHP/Ruby
compile proof awaits a green CI run of the SDK jobs after
the Wave 43 compile fixes and boss push.
