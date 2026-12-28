# Merge v51 notes — Task 421 (Wave 55, 2026-12-28, UNCOUNTED)

Canonical v51 built from canonical v50
(`wave54/task417-merge-v50/repo`, board 311/10,000, Blocked: 1,
Rejected: 22), merging Wave 54 counted Tasks 419 (Audit14
Mediums fix) and 420 (fuzzing round 15). Branches were based on
canonical v49. Tasks 417 (merge v50) and 418 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v50 notes alongside.

## Board (generated, not typed)

**313 / 10,000 tasks passed (3.13%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 656 entries,
head `e39de27ea3bb`. Wave 54 Tasks 419, 420 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE54-REPORT.md` boss verdicts (311 + 2 = 313).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit14 Mediums 6/6 (419): step-up credential
  mint/rotate/user-create serialised under `_write_lock` with
  session revalidation; descending-sort scan charge
  direction-aware; OOXML active-element vocabulary +
  external-formula shapes fail-closed; credential-table
  triggers/views refused in backup scrub/restore with
  zero-live-rows verification; auxiliary SQLite DBs
  snapshotted via backup API (WAL no longer silently lost);
  scanner/board quoted-key/XML/`:=` credential assignments
  caught. Audit14 Lows 12 still open.
- Fuzzing round 15 (420): 6 new targets
  (hindi_search_helpers, proxy_forwarded, preview_image_dims,
  webhook_json_safe, email_address_validate,
  backup_copy_names); absurd shapes refuse typed/fail closed;
  harness registry unioned with rounds 12-14.
- CHANGELOG Wave 54 sections 419-420 unified;
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/tag-checklist/
  FAQ synced 311 to 313, Audit14 Mediums fixed / Lows open
  stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 54 sections placed above Wave 53;
  419's "fixed in branch / board unchanged" wording synced to
  canonical.
- `tools/fuzz_harness.py`: round 14 (v50) and round 15 (420)
  docstring/seeds/functions/registry unioned, both kept.
- `gharbase/storage.py`, `gharbase/table_api.py`,
  `tools/scanner.py` touched by both sides, 3-way merged
  clean. All other branch files fast-forwarded against the
  v49 base. Artefacts cleaned (browser chrome
  profile/screenshots/results, demo-data, `__pycache__`,
  ledger lock).
- **Honest incident record:** during this merge's suite runs,
  `public/ledger.jsonl` disappeared from both the v51 tree
  and the v50 source tree (cause not identified; board
  correctly reported unavailable rather than inventing
  numbers). The ledger was restored deterministically:
  v49 ledger (648 entries) + the exact 415/416/419/420
  ASSIGNED+PASS fields re-appended via `ledger.append_entry`,
  reproducing the identical head `e39de27ea3bb`; the v50
  tree's first 652 lines were restored likewise (head
  `25c34ebca982` verified). No entry was altered.
- **Honest flake/perf record:** full app run 1857 tests with
  2 board-module socket-timeout errors
  (`test_audit4_board_lows_task212`, `test_board_task43`);
  isolated module re-runs still timed out (1-3 errors). Root
  cause measured: cold board fold takes ~26s on canonical
  v50 and ~27s on the 419 branch on this shared VM, above
  the tests' 10s client timeout — pre-existing and growing
  with ledger size, not introduced by this merge. Browser
  board check failed once for the same reason, then passed
  35/35 on re-run. A board-fold performance fix is owed as
  its own counted task; no timeout was raised and no check
  weakened here.

## Suites — all run locally on the final tree

- App **1857 tests, 2 board timing-timeout errors** (see
  above; new 419+420 suites 61/61 with round 14) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance rc=0 (JS 82/82)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v51: **35/35 + 44/44 +
  34/34** (qa_browser/2/3; qa_browser first run 33/35, board
  cold-fold timeout, re-run green)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  348 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK ·
  CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate not fully passed: IP India registry check,
dedicated contact/conduct emails, real phone/screen-reader
tests, boss clean-clone of the final tree, launch decision
entry; no tag. Task 100 BLOCKED (gate 17/24 at Task 295).
Audit14 Lows 12 open. Board cold-fold performance fix owed
(see above). Ruby compile proof awaits a green CI run after
the boss push (Dart/Go/PHP already green in CI per Task 406;
Ruby gemspec authors fix is in tree since v48). Pilot ready,
not started; users 0.
