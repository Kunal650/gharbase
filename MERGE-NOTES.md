# Merge v76 notes — Task 521 (Wave 80, 2026-12-30, UNCOUNTED)

Canonical v76 built from canonical v75
(`wave79/task517-merge-v75/repo`, board 358/10,000, Blocked: 1,
Rejected: 24), merging Wave 79 counted branches Task 519
(Audit21 Lows fix) and Task 520 (fuzzing round 36). Both
branches were based on canonical v74, so they were merged
3-way against that base. CHANGELOG Wave 79 sections (520, then
519 auth/data/platform) inserted above Wave 78. Tasks 517
(merge v75) and 518 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v75 notes alongside. 962 files, artefacts cleaned.

## Board (generated, not typed)

**360 / 10,000 tasks passed (3.6%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 756 entries,
head `e7945a5ee7a7`. Tasks 519 and 520 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE79-REPORT.md` boss verdicts
(358 + 2 = 360). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit21 Lows fix (519): Lows 16/16 — MFA disable revokes API
  keys in-transaction, logout-all deletes a pending MFA
  enrolment, NFD login no longer rotates `password_hash`,
  poisoned throttle/MFA/expiry rows fail closed typed, CSV
  preview = import controls, fractional-second datetimes,
  `search_hi` nukta fold, zip inner-extension next set,
  backup editor-backup/generic secret-file exclusion,
  scanner/board provider shapes mirrored, jobs credential-key
  refusal, `canonical_ip` ISATAP/NAT64-local fold.
  **Audit21 is now fully fixed canonical** (Mediums v75
  Task 515, Lows here).
- Fuzzing round 36 (520): reachable-surface only, registry
  218 targets; backup-manifest error echoes capped
  (`_short_repr`), oversize job payload refused before
  credential-scrub CPU.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 358→360 (stale v2–v74 merge-notes line
  corrected); `qa_browser6.py` board expectation synced
  358→360. No check weakened.

## Conflicts

None textual: every branch file merged clean 3-way against
the v74 base (`app.py`/`auth.py`/`storage.py`/`app.js`
515+519 unions, `backup.py`/`jobs.py` 519+520 unions).
CHANGELOG ordering as above; one stale 519 section line
("Mediums remain open under Task 515's parallel branch")
corrected to fully-fixed. Artefacts cleaned (browser
chrome-profile/screenshots/data-qa/results, pilot demo-data,
`__pycache__`, ledger lock).

## Merge fixes (real, found by the full run)

First full app run: 2839 tests, **12 failures** — neither
branch had run the full suite. Root causes, all fixed
without weakening any check; the 12 then passed isolated
(30/30 with their classes) and the full re-run is green:

1. Task 519's `_verify` called `_verify_password_match`
   directly, bypassing the module-level `verify_password`
   seam that login-stall/scrypt-semaphore/wiring tests wrap
   to pause or count scrypt (8 failures). `_verify` again
   goes through `verify_password`, which now accepts
   `_match_out` for the NFD/legacy match kind. The one
   `_verify` wrapper in the throttle test now forwards
   `**kwargs`.
2. Task 519's logout-all pending-enrolment deletion
   (Audit21 auth L2, stronger) broke two Audit18 pins that
   expected the pending enrolment to survive eviction.
   Pins updated: pending is gone, legit flow re-enrols
   then confirms (library + HTTP).
3. Task 519's create-side secret exclusion silently
   excluded non-UTF-8 filenames instead of recording them
   in `skipped_unsafe_paths` (Audit13 platform L2).
   `_is_excluded` now leaves non-UTF-8 names to the walk's
   skip record.
4. Task 515's PDF escaped-marker gate missed a digit-led
   value name (`/Subtype/3#44` = `/Subtype/3D`, Audit17
   data L6). Gate name segments now allow digits.

## Suites — all run locally on the final tree

- App **2839/2839 OK** (re-run after the fixes above; first
  run 12 failures, recorded) · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  all segments PASS + restore proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python/JS rc=0 (gaps_fixed=True)
- Dart/Go/PHP/Ruby SDK trees unchanged from v75 (diff clean;
  compile CI-proven since v48 per Task 504; no local
  toolchains)
- Browser click-through re-run on v76: **35/35 + 44/44 +
  34/34** (board 360)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  384 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK · fuzz rounds 36+35 seed 520×200:
  2,400 runs, 0 crashes · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader tests, boss clean-clone of the final
tree, launch decision, no tag. Audit21 fully fixed
canonical. Pilot startable, not started. Users 0,
revenue ₹0, cost ₹0.
