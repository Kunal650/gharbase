# Merge v36 notes — Task 313 (Wave 40, 2026-12-28, UNCOUNTED)

Canonical v36 built from canonical v35
(`wave39/task305-merge-v35/repo`, board 239/10,000, Blocked: 1,
Rejected: 17), merging Wave 39 branches 307 Audit9 Lows batch 1
(auth+data), 308 Audit9 Lows batch 2 (platform), 309 Audit9 final
re-audit, 310 pilot readiness milestone, 311 Hindi guides 45-48,
312 load v9. Branch trees 307/308/310/311 were based on canonical
v34; 312's repo copy was unmodified v34 (harness outside); 309 was
a report only. Changed files 3-way merged vs the true v34 base.
Routine merge, **uncounted** under the padding-audit rule.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v35 notes alongside.

## Board (generated, not typed)

**245 / 10,000 tasks passed (2.45%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 503 entries,
head `c21bb202152a`. Wave 39 Tasks 307-312 appended
ASSIGNED+PASS via `ledger.append_entry` from `WAVE39-REPORT.md`
boss verdicts (239 + 6 = 245). Tasks 305 (merge v35) and 306
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit9 Lows batch 1 (307): auth L4-L8 (MFA completion mints
  the session atomically with challenge consumption; enrolment
  refuses future-window TOTP; step-up extended to any-user
  deactivate/activate, webhook delete/rotate-secret/test and
  audit export, dashboard masked prompts + all six SDK webhook
  surfaces; login-failure audit actor anonymous with capped
  appends; API-key verify checks owner exists/active) and data
  L1-L5 (owner-scoped contains/search skip the global FTS probe,
  aggregate filter scan budget 128 MiB with dedupe, inner-zip
  image/PDF/text content validation under the scanned cap,
  deep-path zip trie, startup orphan-file reconciliation).
- Audit9 Lows batch 2 (308): platform L1-L8 (scanner + board
  hex-of-key decode; backup hardlink-alias exclusion recorded
  in the manifest, unsafe/colliding directories skipped and
  recorded instead of failing the backup, corrupt DB is a clean
  BackupError; offset-based SSE splitters; upload-from-path
  10 MiB cap in Dart/Go/PHP/Ruby; JS timeoutMs overflow refused).
  **Audit9 is now fully fixed in canonical (12 Mediums at v35,
  18 Lows at v36).**
- Audit9 final re-audit (309): merged as
  `docs/audits/AUDIT9-FINAL-REAUDIT.md`, canonical v34 snapshot
  kept historical (Mediums 12/12 branch-verified then; Lows
  fixed in this tree).
- Pilot readiness milestone (310): pilot pack synced from v15
  wording to current truth, end-to-end rehearsal re-run
  (doctor/demo/rehearsal PASS, pilot tests 11/11). Pilot still
  not started; no outreach; users 0.
- Hindi guides 45-48 (311): pilot status, step-up lockout,
  quota NULL charges, Audit9 transparency; merge-pending
  wording synced at merge (lockout/NULL canonical since v35,
  Audit9 fully fixed, templates 58).
- Load v9 (312): merged as `tools/load-v9/` (measured on v34:
  1,535 phased requests x2, 0 errors, zero 5xx; pre-fix
  step-up bucket shape recorded, superseded by Task 299).
- CHANGELOG Wave 39 sections 307-312 unified; README/
  LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/FAQ
  synced 239→245, Audit9 fully fixed stated honestly. No
  check weakened.

## Conflicts and merge fixes

- `gharbase/storage.py` (3 hunks): Task 300 (v35, zip inner
  PDF/DOCX/XLSX scanned-cap charging) vs Task 307 (inner-zip
  content validation charging every scanned entry before
  decompression). Kept the 307 structure, which charges the
  same cap for PDF/DOCX/XLSX/text/extensionless entries and
  the magic head for images — the M5 bound survives inside
  the L3 validation. Comment updated to M5/L3.
- `docs/hi/41-step-up-vistar.md`: union of v35 schedule/API-key
  step-up text and 307's extension text (merge-pending wording
  dropped; canonical in this tree).
- `CHANGELOG.md`: three Wave 39 prepends (307/308/310)
  hand-unified with Wave 38 sections, 309/311/312 sections
  added, stale branch/merge-pending wording synced.
- Merge fix (no check weakened): `tests/test_audit9_data_task300.py`
  zip-cap tests — the fake inner PDFs now carry a valid `%%EOF`
  tail so Task 307's inner validation passes and the scanned
  cap is what refuses, and the message assertion follows the
  307 wording ("too much content"). The cap refusal itself is
  unchanged and still asserted.
- Artefacts cleaned (browser chrome profile/data/results/
  screenshots, demo-data, `__pycache__`, ledger lock).

## Suites — all run locally on the final tree

- App **1366/1366 OK** · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **69 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** ·
  Ruby **120/120** (all compile owed, no toolchains)
- Browser click-through re-run on v36: **35/35 + 44/44 + 34/34**
  (`qa_browser.py`, `qa_browser2.py`, `qa_browser3.py`;
  `qa_browser6.py` still hardcodes the v30 board and was not
  re-run — its step-up sites are covered by QA7/Task 296)
- Templates **ALL VALID (58)** · claims **0 forbidden in 241 docs**
- `generate_public --verify/--check` OK ·
  `build_public --verify/--check` OK · open-books ₹0/₹0/0 ·
  decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24).
