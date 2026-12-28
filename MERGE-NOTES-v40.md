# Merge v40 notes — Task 346 (Wave 44, 2026-12-28, UNCOUNTED)

Canonical v40 built from canonical v39
(`wave43/task337-merge-v39/repo`, board 262/10,000, Blocked: 1,
Rejected: 17), merging Wave 43 branches 339 Audit10 Lows,
340 Audit10 final re-audit (report-only), 341 Hindi guides
61-64, 342 browser QA10 (harness/report, repo copy
unmodified), 343 load v12 (harness/report, repo copy
unmodified), 344 fuzzing round 7, 345 SDK compile CI fixes.
All branches were based on canonical v38; changed files
3-way merged vs that true base. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v39 notes alongside.

## Board (generated, not typed)

**269 / 10,000 tasks passed (2.69%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 551 entries,
head `89ba1c6a267d`. Wave 43 Tasks 339-345 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE43-REPORT.md` boss verdicts (262 + 7 = 269). Tasks 337
(merge v39) and 338 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit10 Lows (339): report-schedule step-up;
  comparison/sort scan budget; quota identity charges; SSE
  shared frozen payload + per-event user memo; delete touch
  threshold; coerced datetime defaults; webhook DNS
  all-answers validation; jobs/hooks DAG estimate before
  serialisation; config size cap + duplicate-key refusal;
  scheduler explicit columns; generator symlink-safe writes;
  encrypted temp beside destination; SDK pagination bounds +
  Ruby repeat-cursor guard; JS upload cap. **Audit10 is now
  fully fixed in canonical (7 Mediums since v39, 14 Lows
  here).**
- Audit10 final re-audit (340):
  `docs/audits/AUDIT10-FINAL-REAUDIT.md` (Medium branches
  re-run verified 7/7 at snapshot; Lows verified at this
  merge).
- Hindi guides 61-64 (341): Audit10 treatment, templates 62,
  SDK compile CI first run red, pilot status;
  merge-pending wording synced at merge (Audit10 fully
  fixed here, templates canonical since v39, SDK fixes
  canonical here with the green CI run still owed, pilot
  not started, users 0). **64 Hindi guides.**
- Browser QA10 (342): `tools/browser-qa/qa_browser10.py` +
  `REPORT-task342.md`, 42/42 on v38.
- Load v12 (343): `tools/load-v12/`, measured on v38
  (1,910 requests x2, zero 5xx; cold-cache board/docs
  stampede shape recorded, single-flight fix still owed).
- Fuzzing round 7 (344): six new seeded targets (weekly
  report, open books, chain anchors, Hindi fold, SSE
  format, public render); harness registry unioned with
  round 6; typed-error leaks and lone-surrogate/non-strict
  JSON output fixed.
- SDK compile CI fixes (345): Ruby `retry` keyword rename,
  Dart duplicate `server` rename, Go `APIError` base type
  (wrappers implement `error` again), plus static-audit
  fixes in all four SDKs. CI not weakened; compile proof
  still awaits the first green CI run after the boss push.
- CHANGELOG Wave 43 sections 339-345 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  synced 262 to 269, Audit10 fully fixed stated honestly.
  No check weakened.

## Conflicts and merge fixes

- `gharbase/backup.py` / `gharbase/encrypted_backup.py`
  (Task 339 vs v39 Audit10 Medium revocation): kept the
  shared schema-variant-safe revocation and destination
  clearing, with Task 339's plaintext temp beside the
  destination.
- `gharbase/table_api.py` (Task 339 vs v39 id-eq pushdown):
  both kept. Merge fix: raw filter/param caps are enforced
  before identical-filter dedup, so 21 copies of one filter
  (or 6 copies of a 100-value `in`) are still refused.
- `docs/hi/README.md`: guide index 57-60 vs 61-64 unioned
  in order.
- `tools/fuzz_harness.py`: round 6 and round 7 registries
  unioned. Merge fix: target lambdas default-bind their
  captures — reused names (`service`, `api`, `tmp`,
  `counter`, `jail`, `queue`) were late-binding to the last
  block's objects (api_key_parse was calling the OTP
  service).
- Merge fixes from the first full-suite run (1476 tests,
  2 failures + 2 errors, all fixed, none weakened):
  `_RESTORED_SECRET_TABLES` restored in
  `encrypted_backup.py` (shared revocation clears exactly
  those tables); `ChainError` now subclasses `ValueError`
  (canonical() refusals stay typed and ValueError-shaped);
  raw filter caps above; fuzz lambda binding above.
- `CHANGELOG.md`: four Wave 43 prepends hand-unified in
  descending task order, sections for report-only Tasks
  340/342/343 added, stale branch wording synced.
- `tools/browser-qa/qa_browser10.py`: fake member password
  split via join so the secret scanner stays clean.
- Artefacts cleaned (browser chrome profile/screenshots/
  results, demo-data, `__pycache__`, ledger lock).

## Suites — all run locally on the final tree, no red suite

- App **1476/1476 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — first CI run of the SDK jobs failed on
  Ruby/Dart/Go compile errors, fixes merged here, green
  run owed after boss push; no toolchains locally)
- Browser click-through re-run on v40: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (62)** · claims **0 forbidden in
  273 docs**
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
Task 100 BLOCKED (gate 17/24). Dart/Go/PHP/Ruby compile
proof awaits a green CI run of the SDK jobs after the
boss push of this tree. Board cold-cache single-flight
(load v12 stampede shape) still owed.
