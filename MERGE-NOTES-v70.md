# Merge v70 notes — Task 497 (Wave 74, 2026-12-29, UNCOUNTED)

Canonical v70 built from canonical v69
(`wave73/task493-merge-v69/repo`, board 349/10,000, Blocked: 1,
Rejected: 22), merging Wave 73 counted Tasks 495 (Audit20
High+Mediums fix) and 496 (fuzzing round 34). Branches were
based on canonical v68; 3-way merged against that base. Tasks
493 (merge v69) and 494 (clean-clone) uncounted, no PASS
entries. Routine merge, **uncounted**. Nothing pushed by this
task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v69 notes alongside.

## Board (generated, not typed)

**351 / 10,000 tasks passed (3.51%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 22** — ledger 732 entries,
head `1b1ff739b45b`. Wave 73 Tasks 495, 496 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE73-REPORT.md` boss verdicts (349 + 2 = 351).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated.

## Merged

- Audit20 High+Mediums fix (495): bounded actual zip
  decompression (own stored/deflate/bzip2/lzma decompressors,
  hard cap declared+1 byte, CRC/stream-end/header agreement,
  LZMA dict ≤64 MiB) so a lying zip refuses typed instead of
  expanding; linear CSS comment-strip; PDF OpenAction
  dict-span work budget; exact-FTS one-trigram probe;
  `search_hi` small partitions verify on their own shadow
  rows; long disclosures chunked 64 KiB with per-chunk fresh
  cross-instance revalidation and no guard/write lock held;
  API-key revocation inside the act transaction (reactivation
  kills surviving keys); IDNA deviation/non-punycode labels
  refused typed in webhooks + proxy; audit-log redaction next
  shape set. **Audit20 High and Mediums are fixed canonical;
  the 17 Lows remain open** (fix wave follows). Audit19 fully
  fixed canonical.
- Fuzzing round 34 (496): 6 new targets
  (scheduler_reports_stamp_evil, webhook_retry_secret_evil,
  csv_export_evil_iterable, totp_preview_evil_text,
  hindi_search_evil_text, email_auth_evil_text); hostile
  str/list/dict/int subclasses fail closed typed instead of
  leaking raw RuntimeError or matching/rendering verbatim;
  harness registry unioned with rounds 12-33 (206 targets).
- CHANGELOG Wave 73 sections 496, then 495 (data/auth/
  platform), placed above Wave 72; the Wave 72 Audit20
  section now states High+Mediums fixed canonical v70, Lows
  open. README/SECURITY/LAUNCH-GATE/VERSIONING/release/
  tag-checklist/Hindi FAQ synced 349 to 351, Audit20
  High+Mediums fixed / Lows open stated. Stale lines fixed:
  README ledger-through Task 484/Wave 70 and merge-notes
  v2-v68; LAUNCH-GATE Task 489 paragraph board 349 corrected
  to 347 and the missing Task 493 (v69) paragraph added
  before the Task 497 (v70) one. No check weakened.

## Conflicts

- `CHANGELOG.md`: Wave 73 sections (496, then 495) above
  Wave 72; branch "boss verification owed / no ledger count"
  wording synced to canonical.
- `tools/fuzz_harness.py`: round 33 (v69) and round 34
  (496) docstring/seeds/target functions/registry unioned,
  both kept (3 conflict hunks, all union resolutions;
  206 targets).
- `gharbase/auth.py` and `gharbase/webhooks.py` (495 + 496)
  and `gharbase/api_keys.py` / `gharbase/app.py` (495 vs
  v69 fuzz33): 3-way clean against v68. All other branch
  files clean or branch-only.
- `tools/browser-qa/qa_browser6.py`: board expectation
  synced 349 to 351 so the click-through runs on this tree.
- Artefacts cleaned (pilot demo-data, browser
  profile/screenshots/data/results, `__pycache__`, ledger
  lock, browser-qa repo symlink).

## Merge fix (found by full run, recorded not hidden)

First full app run: 2713 tests, 1 failure —
`test_legit_export_completes_and_audits` (Task 495) found no
`data.export` success audit event yet: the event is appended
after the chunked send returns, so the client can hold the
full body a moment before it lands (race under load; the
test passed isolated and in the 79-test new-suites run).
The test now polls briefly (50 × 0.1 s) for the event; the
assertion is unchanged. No check weakened.

## Suites — all run locally on the final tree

- App **2713/2713 OK** (re-run after the merge fix; first
  run 2713 with the 1 race failure above) · dashboard static
  ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS +
  rehearsal all segments PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance Python **83/83**, JS **82/82** (rc=0)
- Dart **128/128** · Go **129/129** · PHP **131/131** ·
  Ruby **124/124** (conformance harnesses; compile not
  proven locally, no toolchains — green CI still owed after
  the boss push)
- Browser click-through re-run on v70: **35/35 + 44/44 +
  34/34** (board 351). Honest flake record: qa_browser6
  first crashed at a dialog cancel and then ran 33/34 (the
  server-up/setup-token timing check) under load before the
  isolated 34/34; no bound was raised.
- Templates **ALL VALID (78)** · claims **0 forbidden in
  373 docs**
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (full tree, after
  artefact cleanup) · `node --check` OK · CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`
- Fuzz rounds 34+33 seed 496x200: **2,400 runs, 0 crashes**;
  new suites 495+496+492: **79/79 OK**

## Remaining blockers

Launch gate not fully passed (17/24, Task 100 BLOCKED):
IP India check, dedicated contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag. Audit20 Lows 17 open. Ruby compile proof
awaits green CI after boss push.
