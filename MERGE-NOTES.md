# Merge v62 notes — Task 465 (Wave 66, 2026-12-29, UNCOUNTED)

Canonical v62 built from canonical v61
(`wave65/task461-merge-v61/repo`, board 333/10,000, Blocked: 1,
Rejected: 22), merging Wave 65 counted Tasks 463 (Audit17
Lows fix) and 464 (fuzzing round 26). Branches were based on
canonical v60; 3-way merged against that base. Tasks 461 (merge
v61) and 462 (clean-clone) uncounted, no PASS entries. Routine
merge, **uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2-v61 notes alongside.

## Board (generated, not typed)

**335 / 10,000 tasks passed (3.35%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 700 entries,
head `8a8affe83ea2`. Wave 65 Tasks 463, 464 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE65-REPORT.md` boss verdicts (333 + 2 = 335).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit17 Lows (463) 27/27 addressed — 26 fixed, 1
  already-fixed pinned: MFA confirm and recovery-code
  regeneration revoke API keys inside the write lock (dashboard
  warning in 3 languages + Hindi MFA guide); `create_key`
  replacing-id honoured only for the owner's own revoked key;
  deactivated correct-password login burns no throttle; email
  OTP commit-order guard; text-scan window padding fail-closed,
  OOXML SVG handlers/external links and XXE/XInclude/DTD
  refused, Word DATABASE/MACROBUTTON/PRINT and UNC/data:
  fields refused, PDF Collection/3D/OpenAction-Named refused,
  CR-only CSV, NFC duplicate headers, preview sample JSON key
  cap and metadata spoofing, realtime close race, poisoned
  registry fail-closed, absurd-input bundle typed; board
  fixture exemptions shape-scoped, double-base64 second decode
  pass mirrored board+scanner, board per-entry scan budget,
  scheduler stop+start single loop, webhooks absurd clock
  typed, report prune future-dated plant, copy_backup CWD dest
  refusal, config empty/symlink/FIFO shapes refused.
  **Audit17 now fully fixed canonical (Mediums v61, Lows
  here).**
- Fuzzing round 26 (464): 6 new targets
  (table_json_control_walk, auth_b64_segment_helpers,
  csv_formula_cell_render, weekly_report_entry_helpers,
  board_pct_render, books_redact_counterparty); typed
  refusals / fail-closed; harness registry unioned with
  rounds 12-25 (158 targets).
- CHANGELOG Wave 65 sections 464, then 463 (auth/data/platform
  slices), placed above Wave 64 (463 "parallel branch" wording
  synced; Wave 64 Audit17 Mediums section now notes Lows fixed
  here); README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 333 to 335, Audit17 fully
  fixed stated. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 65 sections (464, then 463) above
  Wave 64.
- `tools/fuzz_harness.py`: round 25 (v61) and round 26 (464)
  docstring/seeds/target functions/registry unioned, both
  kept (4 conflict hunks, all union resolutions).
- `gharbase/csv_import.py` (463+464): both fixed
  `formula_safe_cell` huge-int handling; kept the stricter
  round-26 bound (abs <= 10**100 exports, wider exports
  empty), which subsumes the Audit17 L14 bit-length guard.
  `auth.py` (463+464) and `app.py`/`storage.py`/`preview.py`/
  `api_keys.py`/`reports.py`/`tools/scanner.py` (459+463)
  3-way clean. All other branch files clean vs v60 base.
- `tools/browser-qa/qa_browser6.py`: board expectation synced
  333 to 335 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser chrome
  profile/screenshots/data/results, `__pycache__`, ledger
  lock).

## Suites — all run locally on the final tree

- App **2360 tests, 2 timing failures** under shared-VM load
  (formula scan 0.51s vs 0.5s bound; deep-path validation
  6.10s vs 5.0s bound; both re-ran green isolated, 2/2 OK,
  no bound raised) · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **76 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** · Ruby
  **124/124** (conformance harnesses; compile not proven
  locally — green CI run still owed after the boss push; no
  toolchains locally)
- Browser click-through re-run on v62: **35/35 + 44/44 +
  34/34** (board 335)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  362 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree) ·
  `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 26+25 re-run seed 464 x200: 2,400 runs,
  0 crashes

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit17 fully fixed canonical. Ruby compile
proof awaits green CI after boss push.
