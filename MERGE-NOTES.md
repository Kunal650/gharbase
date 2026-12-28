# Merge v56 notes — Task 441 (Wave 60, 2026-12-29, UNCOUNTED)

Canonical v56 built from canonical v55
(`wave59/task437-merge-v55/repo`, board 321/10,000, Blocked: 1,
Rejected: 22), merging Wave 59 counted Tasks 439 (Audit15 Lows
fix) and 440 (fuzzing round 20). Branches were based on
canonical v54; 3-way merged against that base. Tasks 437 (merge
v55) and 438 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v55 notes alongside.

## Board (generated, not typed)

**323 / 10,000 tasks passed (3.23%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 676 entries,
head `675d1a80fcb5`. Wave 59 Tasks 439, 440 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE59-REPORT.md` boss verdicts (321 + 2 = 323).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit15 Lows (439): 14/14 fixed — auth L1 huge user-id 404
  (valid-id judged before SQLite bind; API-key mint owner_id
  same shape), data L1-L6 (IMAGE/STOCKHISTORY/TRANSLATE
  formulas, PDF FileAttachment/EF, zip .shtml/.htaccess,
  preview real 32-hex id, CSV JSON duplicate keys, `<a ping>`
  beacon), platform L1-L7 (aux DB credential scrub,
  scanner+board YAML/Basic/Airtable/Square shapes with
  prefilter parity, ledger wave regression refused, hook
  zombie `skipped_busy`, JS+Python SDK base-URL shapes,
  webhook empty-userinfo/IPvFuture + proxy double-dot Host,
  backup_copy pattern-name landing). **Audit15 is now fully
  fixed canonical (Mediums v55, Lows here).**
- Fuzzing round 20 (440): 6 new targets
  (scheduler_stored_names, hooks_materialise_payload,
  rate_decision_client_ip, jobs_backoff_enqueue_names,
  table_coerce_decode_helpers, identity_canonical_ip);
  typed-error leaks and nonsense acceptance refuse typed or
  fail closed; harness registry unioned with rounds 12-19.
- CHANGELOG Wave 59 sections 440-439 placed above Wave 58
  (439's "(Mediums are Task 435, parallel branch)" wording
  synced); README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 321 to 323, Audit15 fully
  fixed stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 59 sections (440, then 439 auth/data/
  platform) above Wave 58.
- `tools/fuzz_harness.py`: round 19 (v55) and round 20 (440)
  docstring/seeds/target functions/registry unioned, both kept.
- `gharbase/hooks.py` (439 zombie + 440 materialise): 3-way
  clean. All other branch files 3-way clean vs v54 base.
- Artefacts cleaned (browser screenshots/data, pilot
  demo-data, `__pycache__`, ledger lock).

## Merge fix (real bug, recorded not hidden)

First full app run: **2050 tests, 1 error** —
`test_naive_is_utc_and_matches_aware`: fuzz20's datetime
input check required a `T`, breaking the documented
date-only (`2026-12-28`) and space-separator input forms.
Input coercion accepts those forms again (regex bounds the
shape, `fromisoformat` rejects impossible dates);
stored-form `_decode` stays strict (poisoned `9999-99-99`
and date-only stored values still refused). Pin added to
the round-20 suite; the failing module re-ran green with it
(32/32). No check weakened, no timeout raised. The first
app run was also interrupted once by a runtime restart
before completing; the completed run above is the re-run.

## Suites — all run locally on the final tree

- App 2050 tests, 1 error (merge fix above; new suites
  439 (38) + round20 (10) in app count; fixed module +
  round20 suite 32/32 on re-run)
- Dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance rc=0 (python_rc=0, js_rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v56: **35/35 + 44/44 +
  34/34**
- Templates **ALL VALID (78)** · claims **0 forbidden in
  354 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 20+19 re-run seed 440 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit15 fully fixed canonical. Ruby compile proof awaits a
green CI run after the boss push (Dart/Go/PHP already green
in CI per Task 406; Ruby gemspec authors fix is in tree
since v48). Pilot ready, not started; users 0.
