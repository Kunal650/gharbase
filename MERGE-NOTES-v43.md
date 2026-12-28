# Merge v43 notes — Task 371 (Wave 47, 2026-12-28, UNCOUNTED)

Canonical v43 built from canonical v42
(`wave46/task362-merge-v42/repo`, board 281/10,000, Blocked: 1,
Rejected: 17), merging Wave 46 branches 364 Audit11 Lows,
365 Hindi guides 73-76, 366 browser QA12 (harness/report, repo
copy unmodified), 367 load v15 (harness/report, repo copy
unmodified), 368 fuzzing round 9, 369 4-template batch to 70
templates, 370 Ruby IPv6 loopback CI fix. All branches were
based on canonical v41; changed files 3-way merged vs that true
base. Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v42 notes alongside.

## Board (generated, not typed)

**288 / 10,000 tasks passed (2.88%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 589 entries,
head `d6050c7fc84e`. Wave 46 Tasks 364-370 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE46-REPORT.md` boss verdicts (281 + 7 = 288). Tasks 362
(merge v42) and 363 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit11 Lows (364): 16/16 fixed — defensive eviction bucket
  split, jobs-route backup judgements mirror schedule route,
  base64url header step-up for Devanagari passwords, atomic
  last-admin guard, duplicate step-up headers refused, scrypt
  cap consistent; zip inner macro/exec formats, PDF auto-action
  keys, OOXML part contents and text active-HTML refused,
  datetime overflow typed, delete counts visible children only;
  lone surrogates typed/sanitised, webhook DAG budget,
  dead-letter bounded, backup verify refuses unlisted/symlink
  directory entries. **Audit11 now fully fixed canonical
  (Mediums since v42, Lows here).**
- Hindi guides 73-76 (365): Audit11 fixes (Mediums canonical
  since v42, Lows canonical here), SDK compile CI Ruby IPv6
  loopback failure and fix canonical here (compile still not
  proven, first green run is the proof), board single-flight
  canonical since v41, pilot status (not started, users 0);
  merge-pending wording synced at merge (guides 69/73/74 too).
  **76 Hindi guides.**
- Browser QA12 (366): `tools/browser-qa/qa_browser12.py` +
  REPORT-task366.md, 22/22 on v41 (board single-flight /
  rendered ledger in the real UI).
- Load v15 (367): `tools/load-v15/`, measured on v41 (2,275
  requests x2, zero 5xx; cold stampede shape gone).
- Fuzzing round 9 (368): 6 new targets (TOTP URI/HOTP, SMTP
  config, session policy, scope parsing, audit query, CSV
  render); typed refusals / fail-closed bounds throughout,
  rounds 1-8 regression 11,200/0 in the branch.
- Templates batch 14 (369): masala-shop, candle-shop-safe,
  yarn-shop, earthen-pot-shop — **70 templates**, no customer
  tables/data by design.
- Ruby IPv6 loopback fix (370): `URI#hostname`/bracket-strip
  normalisation in base-URL parsing, loopback check and
  Net::HTTP address; non-loopback IPv6 http still refused;
  other SDKs checked, Ruby was the only broken one. CI not
  weakened; compile proof still awaits the first green CI run
  after the boss push.
- CHANGELOG Wave 46 sections 364-370 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  synced 281 to 288, Audit11 fully fixed stated.
  No check weakened.

## Conflicts and merge fixes

- `gharbase/realtime.py` (2 hunks): Task 364's lone-surrogate
  encode-inside-try and Task 356's RecursionError typed refusal
  both kept (encode inside the try, both exception classes
  caught, freeze RecursionError still typed); the duplicated
  payload-size check from the v42 side dropped because Task 364
  already checks `encoded_bytes` before the snapshot.
- `docs/hi/README.md`: guide index 69-72 vs 73-76 unioned in
  order; stale index wording synced (Audit11 Medium+Low
  canonical, templates 70).
- `gharbase/rate_limit.py` touched by both 364 and 368: 3-way
  clean vs v41 base, applied sequentially.
- `CHANGELOG.md`: five Wave 46 prepends hand-unified in
  descending task order, sections for harness-only Tasks
  366/367 added, stale branch wording synced (guides 73/74,
  Audit11 Lows section).
- Artefacts cleaned (browser chrome profile/screenshots/results,
  load smoke results, pilot demo-data, `__pycache__`, ledger
  lock). The first scanner runs flagged only the pilot
  demo-data artefact; after cleaning, scanner and
  `--no-exemptions` both clean on the final tree.
- **Merge fix (session clock skew):** the first full-suite run
  (1556 tests) failed `test_session_clock_back_and_forward`
  (Task 56: a session must survive the machine clock moving
  back a day) because fuzz round 9 (368) made any
  future-dated session row fail closed, plus 4 board HTTP
  timeouts under parallel load (board tests and live QA passed
  on re-run alone: 16/16 and 239/239). Reconciled in
  `SessionPolicy.evaluate`: bounded skew tolerance of at most
  one day and never more than the policy's absolute lifetime,
  with created/last-seen clamped down to now for deadline
  maths so skew cannot extend a session and the stored row is
  not rewritten backwards; absurd future-dated rows still fail
  closed (fuzz9 test unchanged). Full suite re-run green.

## Suites — all run locally on the final tree

- App **1556/1556 OK** (re-run after the clock-skew merge
  fix; first run 1 failure + 4 load timeouts, recorded above) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — Ruby fix canonical here, green CI run still owed
  after the boss push; no toolchains locally)
- Browser click-through re-run on v43: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (70)** · claims **0 forbidden in
  303 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML parses, jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Dart/Go/PHP/Ruby compile proof awaits a green CI run after
the boss push. Pilot ready, not started; users 0.
