# Merge v63 notes — Task 469 (Wave 67, 2026-12-29, UNCOUNTED)

Canonical v63 built from canonical v62
(`wave66/task465-merge-v62/repo`, board 335/10,000, Blocked: 1,
Rejected: 22), merging Wave 66 counted Tasks 467 (Audit18) and
468 (fuzzing round 27). Branches were based on canonical v61;
3-way merged against that base. Tasks 465 (merge v62) and 466
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes); repo
is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v62 notes alongside.

## Board (generated, not typed)

**337 / 10,000 tasks passed (3.37%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 704 entries,
head `282247d3d912`. Wave 66 Tasks 467, 468 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE66-REPORT.md` boss verdicts (335 + 2 = 337).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit18 (467, report-only, branch repo diff-identical to
  v61; `docs/audits/AUDIT18.md` recorded — 0 Critical / 0 High /
  5 Medium / 20 Low, findings **open**, Mediums fix is Wave 67
  Task 471; Audit17 fully fixed canonical). Mediums: read-side
  eviction residual (table export and file download complete
  after logout-all); cross-instance stale proof
  (change-password, user-create, MFA confirm after eviction on
  another instance); cross-instance `rotate_key` non-atomicity;
  audit-log redaction residual, next shape set; claimed webhook
  delivery sends after disable/rotate/delete/URL-change while
  in DNS.
- Fuzzing round 27 (468): 6 new targets
  (zipbound_evil_stream, email_template_outbox,
  webhook_iso_verify_clock, public_relpath_books_path,
  realtime_sse_format_cap, board_format_inr_error); typed
  refusals / fail-closed; harness registry unioned with
  rounds 12-26 (164 targets).
- CHANGELOG Wave 66 sections 468, then 467, placed above
  Wave 65 (468 parallel-branch note dropped);
  README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 335 to 337, Audit18 open
  stated (README audit count Seventeen to Eighteen; stale
  Audit17-Lows-open line corrected to fully fixed). No check
  weakened.

## Conflicts

- `CHANGELOG.md`: Wave 66 sections (468, then 467) above
  Wave 65.
- `tools/fuzz_harness.py`: round 26 (v62) and round 27 (468)
  docstring/seeds/target functions/registry unioned, both
  kept (3 conflict hunks, all union resolutions).
- `gharbase/webhooks.py` (463+468): both bounded
  `verify_signature` now/tolerance before `isfinite`; kept the
  stricter round-27 bounds (tolerance 0..10^9, now within
  1970..2100), which subsume the Audit17 L5 guard.
  `board.py`/`email_otp.py`/`realtime.py` (463+468) 3-way
  clean. All other branch files clean vs v61 base.
- `tools/browser-qa/qa_browser6.py`: board expectation synced
  335 to 337 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser chrome
  profile/screenshots/data/results, `__pycache__`, ledger
  lock).

## Suites — all run locally on the final tree

- App **2376/2376 OK** · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v63: **35/35 + 44/44 +
  34/34** (board 337)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  364 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree) ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 27+26 re-run seed 468 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit17 fully fixed canonical; Audit18 findings
open. Ruby compile proof awaits green CI after boss push.
