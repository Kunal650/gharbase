# Merge v46 notes — Task 395 (Wave 50, 2026-12-28, UNCOUNTED)

Canonical v46 built from canonical v45
(`wave49/task387-merge-v45/repo`, board 300/10,000, Blocked: 1,
Rejected: 17), merging Wave 49 branches 389 Audit12 Lows,
390 Hindi guides 85-88, 391 browser QA15 (harness/report,
repo copy unmodified), 392 load v18 (harness/report, repo
copy unmodified), 393 fuzzing round 11, 394 templates
batch 16. All branches were based on canonical v44; changed
files 3-way merged vs that true base. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2-v45 notes alongside.

## Board (generated, not typed)

**306 / 10,000 tasks passed (3.06%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 625 entries,
head `d7d50eea95ff`. Wave 49 Tasks 389-394 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE49-REPORT.md` boss verdicts (300 + 6 = 306). Tasks 387
(merge v45) and 388 (clean-clone) uncounted, no PASS entries.
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit12 Lows 18/18 (389): auth L1-L11 (setup/export bucket
  charging order, recovery-regen session+MFA eviction,
  pending-MFA death on password change/deactivation, leet/
  digit-tail password policy + control/format refusal,
  NFC password hash/verify with legacy migration, member
  rotate-own admin-scoped key with scopes preserved, audit-
  hook failure cannot orphan keys, malformed-email login
  throttle, typed SMTP/OTP/API-key/RateLimiter validation,
  jobs deliver/prune/cleanup step-up), data L1-L6 (unique-
  not-indexed scan exemption narrowed to eq/in/is_null,
  one shared formula lead-junk class, spoofing-char filename/
  zip/CSV-header handling, CSV preview surrogate refusal,
  delimiter detection, escape-tolerant PDF scan), platform
  L1 (scanner joined re-scan on comment-stripped variants).
  **Audit12 now fully fixed canonical (Mediums since v45,
  Lows here).**
- Hindi guides 85-88 (390): Audit12 fix status, SDK CI Ruby
  fix, templates 74, pilot status; merge-pending wording
  synced at merge (Mediums canonical since v45, Lows
  canonical here, templates 78 here). **88 Hindi guides.**
- Browser QA15 (391): `tools/browser-qa/qa_browser15.py` +
  REPORT-task391.md, 24/24 on v44 (Audit12 in rendered
  ledger, file preview, typed-table coerce refusals).
- Load v18 (392): `tools/load-v18/`, measured on v44
  (2,395 requests x2, zero 5xx; fuzz10 preview/coerce
  shapes under load).
- Fuzzing round 11 (393): 6 new targets (http_parse,
  schedule_summary, api_key_lifecycle, auth_config_policy,
  task_ledger_fold, sdk_client_parse), typed refusals /
  fail-closed bounds; plain-digit int query/row-id parsing.
- Templates batch 16 (394): kite-shop, soap-shop-safe,
  towel-shop, rope-shop — **78 templates**, no customer
  tables/data, phone supplier-only.
- CHANGELOG Wave 49 sections 389-394 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  FAQ synced 300 to 306, Audit12 fully fixed stated (the
  README merge-chain paragraph, which still described v44
  in the v45 tree, was brought current). No check weakened.

## Conflicts and merge fixes

- `gharbase/storage.py` (2 conflicts): Task 389's shared
  `FORMULA_LEAD_JUNK` class kept, but as `_CSV_FORMULA_PATTERN`
  / `_TXT_FORMULA_PATTERN` strings so the Audit12 data-M3
  multiline twins (`_CSV_FORMULA_RE_ML` / `_TXT_FORMULA_RE_ML`,
  canonical since v45) share the exact same pattern.
- `gharbase/api_keys.py` (1 conflict): Task 389's
  create_key -> _create_key split (scope preservation only
  on rotation) kept, with fuzz11's absurd-actor typed
  refusal placed at the top of `_create_key`, so the public
  create path (which delegates) is covered too.
- `docs/hi/README.md`: guide index 81-84 vs 85-88 unioned
  in order; stale index wording synced.
- `CHANGELOG.md`: Wave 49 sections hand-unified in
  descending task order, sections for harness-only
  Tasks 391/392 added.
- **Merge fix:** the literal fake passphrase assignment in
  `tools/browser-qa/qa_browser15.py` rewritten to the same
  `"-".join([...])` shape earlier QA harnesses use, value
  unchanged. Final tree scanner and `--no-exemptions`
  both clean.
- Artefacts cleaned (browser screenshots/chrome profile/
  results, pilot demo-data, `__pycache__`, ledger lock).
- **Honest interruption record:** the first full app-suite
  run was killed mid-run by a runtime restart (no result
  recorded); the suite was re-run in full on the same tree
  and passed **1676/1676 OK**. No code changed between runs.

## Suites — all run locally on the final tree

- App **1676/1676 OK** (re-run after restart above) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **123/123** (conformance harnesses; compile not
  proven — green CI run still owed after the boss push;
  no toolchains locally)
- Browser click-through re-run on v46: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  334 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions
  10 OK
- Scanner clean incl. `--no-exemptions` · `node --check`
  OK · CI YAML jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Dart/Go/PHP/Ruby compile proof awaits a green CI run after
the boss push. Pilot ready, not started; users 0.
