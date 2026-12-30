# Merge v81 notes — Task 541 (Wave 85, 2026-12-30, UNCOUNTED)

Canonical v81 built from canonical v80
(`wave84/task537-merge-v80/repo`, board 368/10,000, Blocked: 1,
Rejected: 24), merging Wave 84 counted branches Task 539
(Audit23 Mediums fix) and Task 540 (activity feed milestone).
Both branches were based on canonical v79, so they were merged
3-way against that base. CHANGELOG Wave 84 sections (540, then
539) inserted above Wave 83. Tasks 537 (merge v80) and 538
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v80 notes alongside. Artefacts
cleaned.

## Board (generated, not typed)

**370 / 10,000 tasks passed (3.7%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 776 entries,
head `47d48e031997`. Tasks 539 and 540 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE84-REPORT.md` boss verdicts
(368 + 2 = 370). BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/
HEAD-ANCHORS regenerated.

## Merged

- Audit23 Mediums fix (539): 9/9 fixed — restore-staging
  fence refuses credential acts / session mint mid-staging,
  backup-download audit replay, backup verify metadata
  sha256/size + readable-metadata refusal, dashboard
  per-user state clear on logout, inner-text/GIF validation
  linear, redaction/scanner/board/jobs next shapes, scanner
  comment-strip linear, JS SDK ideographic-dot IDNA refusal.
  **Lows 10 open** (fix Wave 85 Task 543); Audit22 is fully
  fixed canonical.
- Activity feed milestone (540): Hindi "हाल की गतिविधि"
  (`#/activity`, admin-only) over the existing audit query +
  report aggregates, plain-language labels, filters, event
  details never rendered; dashboard-only, zero backend
  changes.
- README/SECURITY/LAUNCH-GATE/VERSIONING/release/tag-checklist/
  Hindi FAQ synced 368→370 (Audit23 Mediums fixed, Lows open);
  `qa_browser6.py` board expectation synced 368→370. No check
  weakened.

## Conflicts

Both branches and the v80 merge had independently fixed the
same clean-clone v78 regressions, so `audit_log.py` redact
idempotence and the two stale pins (Task 515 MFA lock, Task
307 zip charge) conflicted: unioned (539 hold-aside marker
kept; 515 assertions unioned — attempts stay 5, TOTP refused,
recovery clears; 307 comment kept). Dashboard `app.js`
state/routing conflicted (search vs activity): unioned, both
views registered, and `clearActivity()` wired into 539's
`clearPerUserState()` so the feed clears on every
logout/session-death path (Audit23 M4). `app.css` search +
activity blocks unioned. CHANGELOG ordering only.

## Merge fixes (real — first full run 2999 tests, 3F+1E)

1. Scanner/board parity: 539's widened credential-assignment
   arm flagged the Audit14 recorded trade-off
   `{"password": secret\_b32}` (quoted key + bare identifier =
   code reference, stays clean). Arm narrowed identically in
   `tools/scanner.py` and `gharbase/board.py`: bare-identifier
   values after a quoted key stay clean; `!!str` bare values
   and non-identifier tokens still flag.
2. WAL aux fixture: `test_wal_aux_dbs_snapshotted_and_restored`
   used a foreign `files(body)` metadata schema, which
   Audit23 M3 now refuses at backup self-verification by
   design. Fixture updated to the real metadata schema with
   matching file bytes (id/extension/size/sha256); WAL-only
   rows still proven restored.
3. Scanner vs Dart fixtures: the new `==` separator arm
   flagged fake comparisons (`apiKey == 'fake-key'` etc.) in
   `sdk/dart/test/gharbase_test.dart`; values split-concatenated
   like neighbouring fixtures. Dart conformance harness still
   129/129 (compile not proven locally).
4. Two timing failures under heavy shared-VM load (formula
   linear 0.62s vs 0.5s bound; fuzz small-run deadline
   truncated 6902/8960 runs) passed isolated; no bound raised.
   A live-QA timeout in the same loaded run passed on re-run
   (239/239). Full app re-run on the final tree green below.

## Suites — everything run on the final tree

- App **2999/2999 OK** (re-run after fixes, 671.9s) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **19/19** + demo PASS + rehearsal
  PASS + restore-proof PASS
- Python SDK **52/52** · JS SDK **77 pass / 0 fail** ·
  conformance rc=0 (JS **82/82**)
- Dart **129** · Go **130** · PHP **132** · Ruby **125**
  (conformance harnesses; compile not proven locally, no
  toolchains — CI runs them; Dart test fixture split above,
  other SDK trees unchanged from v79)
- Browser click-through **35/35 + 44/44 + 34/34** (board 370)
- Templates **ALL VALID (78)** · claims **0 forbidden in
  391 docs**
- generate_public verify/check OK · build_public
  verify/check OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` full tree ·
  `node --check` OK
- Fuzz seed 541 ×200 all targets: **44,800 runs, 0 crashes**
- CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php,
  sdk-ruby]`

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India check, contact/conduct
emails, real phone/screen-reader test, boss clean-clone of
final tree, launch decision, no tag); Task 100 BLOCKED;
Audit23 Lows 10 open (fix Wave 85 Task 543); pilot startable,
not started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed by this task.**
