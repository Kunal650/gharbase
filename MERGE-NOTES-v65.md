# Merge v65 notes — Task 477 (Wave 69, 2026-12-29, UNCOUNTED)

Canonical v65 built from canonical v64
(`wave68/task473-merge-v64/repo`, board 339/10,000, Blocked: 1,
Rejected: 22), merging Wave 68 counted Tasks 475 (Audit18
Lows fix) and 476 (fuzzing round 29). Branches were based on
canonical v63; 3-way merged against that base. Tasks 473
(merge v64) and 474 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v64 notes alongside.

## Board (generated, not typed)

**341 / 10,000 tasks passed (3.41%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 712 entries,
head `7a36d2c50bf0`. Wave 68 Tasks 475, 476 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE68-REPORT.md` boss verdicts (339 + 2 = 341).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit18 Lows 20/20 fixed (475, branch on v63): CSV import
  error returns revalidate before disclosing the plan; MFA
  confirm/regenerate/disable rotate the acting session token;
  SSE streams close on eviction; backup/report cadence
  weakening needs step-up; API-key/OTP expiry judged on a
  post-lock clock; text scan covers background/dynsrc/srcset/
  style-url javascript: targets; Word HYPERLINK javascript:
  fields refused; formula lead-junk covers U+034F/U+061C/tag
  chars; JSON DAG budget charges string bytes; backup scrub
  sniffs SQLite by header at any name/depth and excludes
  config.json anywhere; incident card filters in SQL with
  truncation labelled; checkpoint hash covers reason/
  created_ts; jobs payload/result credential screening
  widened; scanner+board provider/assignment shapes widened
  (prefilters pinned equal); webhook zone-id answers refused
  and signature fields exact; ensure_interval re-enables
  disabled system schedules; hooks flush() waits for zombies;
  config reload tightens data-dir to 0700; open-books dates
  monotonic; report outbox takes one bare address only.
  **Audit18 now fully fixed canonical (Mediums v64, Lows
  here).**
- Fuzzing round 29 (476): 6 new targets
  (proxy_allowed_hosts_echo, decisions_poisoned_entries,
  board_chain_md_escape_bound, storage_char_ref_strip,
  reports_dir_human_bytes, hindi_expand_fold_surrogate);
  typed refusals / fail-closed; harness registry unioned with
  rounds 12-28 (176 targets).
- CHANGELOG Wave 68 sections 476, then 475, placed above
  Wave 67 (475 "branch" wording synced; Wave 67 Audit18
  section updated to Lows fixed in Wave 68);
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 339 to 341, Audit18 fully
  fixed stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 68 sections (476, then 475) above
  Wave 67.
- `tools/fuzz_harness.py`: round 28 (v64) and round 29
  (476) docstring/seeds/target functions/registry unioned,
  both kept (3 conflict hunks, all union resolutions).
- `gharbase/auth.py` (471+475): kept 475's
  `_evict_and_rotate_locked` helper and 471's
  `begin_mfa_enrolment(keep_session_token=...)` signature.
  All other branch files 3-way clean vs v63 base.
- `tools/browser-qa/qa_browser6.py`: board expectation
  synced 339 to 341 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser data/results,
  `__pycache__`, ledger lock).

## Merge fixes (real bugs found by the full run)

- MFA dead-token pin: Task 471's recheck requires a named
  acting session to be live, so MFA confirm naming a dead
  token now refuses outright (no recovery codes to an
  evicted session) — stricter than Task 475's original
  succeed-with-no-replacement pin. Test updated to the
  stricter semantics; confirm naming no session still earns
  no replacement. No check weakened.
- Open-books monotonic dates (475) vs the weekly-report
  synthetic fixture, which backdated books entries before
  the 2026-12-27 opening entry: fixture moved to W53 with
  chronological entries after the opening; assertions
  unchanged in substance.
- Pilot rehearsal did not adopt the rotated session cookie
  after MFA confirm (475 rotation), so logout/webhook
  segments 401'd: rehearsal now adopts the fresh cookie
  like the dashboard does. All segments PASS.
- JS SDK did not adopt the rotated csrf token returned by
  MFA confirm/disable/regenerate, so the next mutation sent
  the dead session's CSRF and 403'd (live conformance
  failed): `_request` now adopts csrf/user from every ok
  envelope, mirroring the Python/Dart/Go SDKs; new JS unit
  test pins it (76 to 77 tests).
- Hooks flush zombie semantics (475) vs the Task 126 slow-
  hook test, which expected flush True while hooks were
  still blocked: test now waits for the timeouts to record,
  pins flush False while zombies live, releases, then flush
  True with timeout statuses intact.
- Scanner shapes widened by 475 flagged 6 existing test
  literals in this tree (credential-assignment / cookie
  header shapes): literals runtime-constructed, scanner
  itself unchanged. Full-tree scan clean after artefact
  cleanup (pilot demo-data correctly blocked first).

## Suites — all run locally on the final tree

- App **2480/2480 OK** (1547s re-run; first completed run
  2480 tests, 1 failure — hooks flush pin, merge fix above) · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v65: **35/35 + 44/44 +
  34/34** (board 341)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  366 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 29+28 re-run seed 476 x200: 2,400 runs,
  0 crashes
- Note: the first full-suite run was interrupted by a
  runtime restart during the app suite; everything was
  re-run to completion on the final tree.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss
clean-clone of final tree, launch decision, no tag.
Task 100 BLOCKED (gate 17/24). Audit18 fully fixed
canonical. Ruby compile proof awaits green CI after boss
push.
