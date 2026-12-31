# Merge v103 notes — Task 629 (Wave 107, 2026-12-31, UNCOUNTED)

Canonical v103 built from canonical v102
(`wave106/task625-merge-v102/repo`, board 412/10,000, Blocked: 1,
Rejected: 24), merging Wave 106 counted branches Task 627
(Audit30 Lows fix) and Task 628 (fuzz round 45). Both
branches were based on canonical v101, so both were merged
3-way against that base. Tasks 625 (merge v102) and 626
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v102 notes alongside.

## Board (generated, not typed)

**414 / 10,000 tasks passed (4.14%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 864 entries,
head `8a599303782a`. Tasks 627 and 628 appended
ASSIGNED+PASS via `ledger.append_entry` from
`WAVE106-REPORT.md` boss verdicts (412 + 2 = 414).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
Audit30 now fully fixed canonical.

## Merged

- **627 Audit30 Lows 7/7** (dashboard session-death 401
  handling, PDF hex C0-split URI, backup secret set,
  webhook/SDK suffix refusal, pilot verdict, report
  validation, jobs/scanner CPU gates).
- **628 fuzz45** (reachable-only; semantic request
  headers refused typed: Content-Encoding, method-
  override/rewrite-URL, conditional headers on writes;
  registry 272 targets).
- Docs synced 412→414 (README/SECURITY/LAUNCH-GATE/
  VERSIONING/release-notes/tag-checklist/Hindi FAQ,
  `qa_browser6.py` board expectation; README/SECURITY
  Audit30 status corrected to fully fixed). Boss
  scanner-comment fix in v94 `tools/scanner.py` kept.
  No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only (628, then 627, above Wave 105).
  Dashboard/jobs/storage/scanner/test_audit23 clean 3-way.
- Real interaction: the Audit30 L5 scanner CPU gates
  (627) missed shapes the Audit24–27 differential/surface
  suites pin — dotted/hyphen decimals, backtick/quoted
  values, colon variants (incl. normalized dot-runs),
  bracketed separators, provider dot tokens, CLI flag
  values, word passphrases. Gate arms widened in
  `tools/scanner.py`, correctness over CPU (merge v100
  precedent), pinned by
  `tests/test_merge_v103_regressions_task629.py`; the
  Audit24/25/26/27 platform modules re-run green.
- Stale pin: Audit30 L4 disabled-schedule semantics
  (age/size cleared while schedule disabled) supersede
  the Audit6 report pin; pin updated to enabled schedule.
  Stale board pins 412→414.
- App suite in 4 parallel chunks: **3713 tests** — 946
  with 3 failures, 916 with 9 + 1 error, 934 with 2,
  917 with 9. Apart from the gate interaction and the
  L4 pin above (fixed, affected modules re-run green),
  the rest are timing bounds (PDF/OOXML/xlsx/formula
  shapes) under shared-VM parallel load and the fuzz
  small-run board warm-up timeout — v95–v102 same, not
  a merge regression. Isolated re-runs of the timing
  failures green. No bound raised.

## Suites

New 627/628 + regressions + related 40/40 · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot 19/19
+ restore-proof PASS · Python SDK 52/52 · JS 78 pass ·
conformance rc=0 · Dart/Go/PHP/Ruby changed by 627
parity (no local toolchains, CI runs them) · browser
35/35+44/44+34/34 (board 414) · templates 78 ALL VALID ·
claims 0/420 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · **scanner clean
incl. `--no-exemptions` full tree, exit code 0 checked
(4-worker parallel, both modes)** · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 629 did not complete: board
cold-fold exceeds the 10s client/warm-up timeout on this
VM (isolated retry also timed out; v95–v102 same, not a
merge regression); no bound raised.

## Remaining blockers

Launch gate BLOCKED 17/24 (IP India, contact/conduct
emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag); Task 100
BLOCKED; Audit30 fully fixed canonical; pilot startable, not
started; users 0, revenue ₹0, cost ₹0.
**Nothing pushed — boss syncs/pushes v103 and
verifies CI.**
