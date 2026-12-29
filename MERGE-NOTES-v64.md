# Merge v64 notes — Task 473 (Wave 68, 2026-12-29, UNCOUNTED)

Canonical v64 built from canonical v63
(`wave67/task469-merge-v63/repo`, board 337/10,000, Blocked: 1,
Rejected: 22), merging Wave 67 counted Tasks 471 (Audit18
Mediums fix) and 472 (fuzzing round 28). Branches were based on
canonical v62; 3-way merged against that base. Tasks 469
(merge v63) and 470 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v63 notes alongside.

## Board (generated, not typed)

**339 / 10,000 tasks passed (3.39%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 708 entries,
head `ea9b99b2b0cc`. Wave 67 Tasks 471, 472 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE67-REPORT.md` boss verdicts (337 + 2 = 339).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit18 Mediums 5/5 fixed (471, branch on v62): table
  export and file download/preview revalidate session/API
  key during the read, so logout-all eviction or key
  revocation mid-read aborts instead of completing;
  change-password, user-create and MFA acts recheck the
  acting session/admin/password hash inside the act
  transaction (cross-instance eviction cannot be raced);
  API-key rotation claim+mint is one transaction, revoke-all
  serialises wholly before or after, old key never
  resurrected by an un-claim; audit-log redaction covers the
  next shape set (csrf/xsrf/2fa_code/seed/private/jwt/
  refresh/magic_link/backup_phrase/invite_code/one_time_code
  keys; session_id=/Cookie:/Digest/Negotiate/private_key:/
  aws_secret_access_key=/PEM free text); claimed webhook
  deliveries re-read the endpoint immediately before
  transport — disable, delete, URL change or secret
  rotation during DNS drops the delivery typed instead of
  sending to the old host with the old secret. Audit18
  Lows 20 remain open.
- Fuzzing round 28 (472): 6 new targets
  (csv_export_hidden_columns, ledger_books_counts_totals,
  build_public_board_line_path, jobs_db_identity_path,
  backup_fold_backslash_path, chain_md_escape_bound); typed
  refusals / fail-closed; harness registry unioned with
  rounds 12-27 (170 targets).
- CHANGELOG Wave 67 sections 472, then 471, placed above
  Wave 66 (471 "branch-fixed" wording synced; Wave 66
  Audit18 section updated to Mediums fixed / Lows open);
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 337 to 339, Audit18
  Mediums fixed / Lows open stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 67 sections (472, then 471) above
  Wave 66.
- `tools/fuzz_harness.py`: round 27 (v63) and round 28
  (472) docstring/seeds/target functions/registry unioned,
  both kept (4 conflict hunks, all union resolutions).
- `tools/build_public.py` `default_books_path` (468+472):
  both refused absurd ledger paths typed; kept the round-27
  shape, which also accepts a `pathlib.Path` (empty,
  surrogate, overlong and non-text/non-Path still refuse),
  subsuming the round-28 empty-path/cwd guard. All other
  branch files 3-way clean vs v62 base.
- `tools/browser-qa/qa_browser6.py`: board expectation
  synced 337 to 339 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser data/results,
  `__pycache__`, ledger lock).

## Suites — all run locally on the final tree

- App **2422 tests, 1 timing failure** under shared-VM load
  (deep-path validation 7.09s vs 5.0s bound; isolated
  re-run OK in 1.0s, no bound raised) · dashboard static
  ALL PASSED · live QA first run hit a board socket timeout
  under load, isolated re-run **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v64: **35/35 + 44/44 +
  34/34** (board 339)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  365 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree) ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 28+27 re-run seed 472 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit17 fully fixed canonical; Audit18 Mediums
fixed here, Lows 20 open. Ruby compile proof awaits green CI
after boss push.
