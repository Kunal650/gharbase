# Merge v48 notes — Task 409 (Wave 52, 2026-12-28, UNCOUNTED)

Canonical v48 built from canonical v47
(`wave51/task402-merge-v47/repo`, board 303/10,000, Blocked: 1,
Rejected: 22), merging Wave 51 counted Tasks 404 (Audit13
auth+data Mediums), 405 (Audit13 platform Mediums), 407
(fuzzing round 12) and 408 (Ruby gemspec authors fix).
Branches were based on canonical v46. Tasks 402 (merge v47),
403 (clean-clone) and 406 (gate check) uncounted, no PASS
entries. Routine merge, **uncounted**. Nothing pushed by this
task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v47 notes alongside.

## Board (generated, not typed)

**307 / 10,000 tasks passed (3.07%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 644 entries,
head `c9cbae455bf3`. Wave 51 Tasks 404, 405, 407, 408 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE51-REPORT.md` boss verdicts (303 + 4 = 307). Task 405
was sent back once, so its history is recorded honestly:
ASSIGNED, REWORK (one scanner finding in its own new test
file), ASSIGNED attempt 2, PASS — the first REWORK entry in
the ledger; first-attempt pass rate is now 99.7%, no longer a
seeding artefact alone. BOARD/LEDGER/OPEN-BOOKS/DECISIONS/
Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit13 auth+data Mediums (404): scope-aware API-key
  aggregate ceiling; real .docx/.xlsx accepted again (root
  `_rels/.rels` dotfile), OOXML active scan over every
  `*.xml` part, linear bracket scan, needle-length scan
  charge, reference columns always indexed.
- Audit13 platform Mediums (405): case-variant credential
  tables in backup scrub/restore revocation; scanner+board
  env-style prefixed credential assignments (ALL-CAPS/
  no-spaces arm, tradeoff documented); board normalisation
  at scanner parity. **Audit13 Mediums 9/9 now fixed
  canonical; 27 Lows still open.**
- Fuzzing round 12 (407): 6 new targets (email template,
  proxy host, rate-limit keys, CSV cell coercion, config
  bind, board rendering); absurd shapes refuse typed/fail
  closed.
- Ruby gemspec authors fix (408): `spec.authors = ["Kunal650"]`
  plus conformance static check; Ruby conformance 124/124.
  Compile/run proof still awaits the first green CI run after
  the boss push (Dart/Go/PHP already green in CI per Task 406;
  Ruby was failing only the gem-build step).
- CHANGELOG Wave 51 sections 404-408 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  FAQ synced 303 to 307, Audit13 Mediums fixed / Lows open
  stated. No check weakened.

## Conflicts and merge fixes

- `gharbase/board.py` (405 + 407) 3-way clean; CHANGELOG
  hand-unified (405's malformed credential-example lines
  rewritten without values; 404's "slice only, not merged"
  wording synced). All other branch files copied clean
  against the v46 base.
- **Merge fix 1 (real bug):** first full app run failed 11
  tests. Fuzz12's rate-limit surface validation refused the
  shipped caller's colon surface `denied_audit:<action>`, and
  the denied-audit cap swallowed the exception — denied-audit
  appends silently stopped. Renamed the caller surface to
  `denied_audit.<action>` (validation kept, audit trail and
  cap restored); recorded in CHANGELOG.
- **Merge fix 2 (stale test):** shipped-board ever-counts test
  still expected 17 ever-rejected; synced to 22 (the 5 Task 401
  de-counts), assertion strength unchanged.
- Honest flake/interruption record: the first app run above
  (1735 tests, 11 failures, all from the two merge fixes) is
  recorded, not hidden; a re-run was killed by a runtime
  restart mid-suite (no result); the final re-run on the fixed
  tree is green. Artefacts cleaned (pilot demo-data,
  `__pycache__`, ledger lock); scanner flagged only the
  demo-data artefact before cleaning.

## Suites — all run locally on the final tree

- App **1735/1735 OK** (final re-run) · dashboard static ALL
  PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v48: **35/35 + 44/44 +
  34/34** (qa_browser/2/3)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  344 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI YAML jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit13 Lows (27) open. Ruby compile proof awaits a green CI
run after the boss push. Pilot ready, not started; users 0.
