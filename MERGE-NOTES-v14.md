# Merge v14 notes — Task 137 (Wave 18, 2026-12-27, UNCOUNTED)

Canonical v14 built from canonical v13
(`wave17/task129-merge-v13/repo`, board 121/10,000, Blocked: 1),
merging Wave 17 branches 132 SDK, 133 templates v2, 134 Hindi docs,
135 fuzzing (all based on v12; 3-way merge vs that base). Routine
merge, **uncounted** under the Task 120 padding-audit rule. Nothing
published, pushed, or spent; no GitHub repo exists. Users 0,
revenue ₹0, cost ₹0. v2–v13 notes kept alongside.

## Board (generated, not typed)

**127 / 10,000 tasks passed (1.27%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1** — ledger 231 entries, head `0e9de70084bd`.
Wave 17 Tasks 130, 132–136 appended as ASSIGNED+PASS via
`ledger.append_entry` from the boss verdicts in `WAVE17-REPORT.md`.
Tasks 129 (merge v13) and 131 (clean-clone v12) are uncounted and
have no PASS entries; this merge (Task 137) likewise. Board counts
PASS only; Task 100 stays BLOCKED. BOARD/LEDGER/OPEN-BOOKS/
DECISIONS/Weekly #1/HEAD-ANCHORS regenerated.

## Merge decisions

- SDK (132): 3-way clean; conformance now covers reference
  options, `search_hi`, CSV, webhook admin.
- Templates v2 (133): taken whole (v13 untouched there); pilot
  loader + validator relations/sensitive-column rules in.
- Hindi docs (134): guide 19 conflict resolved for v13 — the H1
  warning 134 added against v12 is **removed** because the Task
  122 fix is in this tree (`backup.py` shared excludes contain
  `email.db`/`outbox`, restore ignores them); guide 19 now states
  OTP state never enters any backup. FAQ board number synced
  114 → 127.
- Fuzzing (135): RecursionError refusal merged clean into app/
  backup/csv_import/encrypted_backup/table_api; board/config/
  reports/tools chain+ledger taken (v13 had not touched them).
- CHANGELOG: unified Wave 17 section (Tasks 129–136) above Wave 16.
- README/LAUNCH-GATE/VERSIONING/release draft synced to v14/127;
  Audit3 closure re-audit is Task 138, launch stays gated.

## Suites

Full README verify block re-run on this tree; exact counts in the
Task 137 handoff to the boss. No check weakened.

## Remaining blockers

Launch gate NOT PASSED: Kunal650 identity, repo/author/copyright,
IP India check, contact activation, Audit3 closure re-audit
(Task 138), boss clean-clone of v14, first Actions run,
git-history scan, launch decision. Task 100 BLOCKED 10/24;
phone/screen-reader owed. Load-v2 findings (fd leak, search_hi
collapse, Nagle, webhook retry audit) assigned Wave 18.
