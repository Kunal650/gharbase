# Audit11 Final Re-audit — Task 358

Date: 2026-12-28 · Boss verification owed; not self-PASSed.
No push/spend/external calls.

## Counts

- Audit11 (Task 348, target canonical v39): **Critical 0 ·
  High 0 · Medium 7 · Low 16 = 23**
  (auth 0/0/1/6, data 0/0/4/6, platform 0/0/2/4).
- Canonical v40 (board **269/10,000 · 0 users · Revenue ₹0 ·
  Cost ₹0 · Blocked 1 · Rejected 17**, ledger 551 entries)
  OPEN: **0C · 0H · 7M · 16L — FIXED 0 in canonical.**
  v40 merged Wave 43 (Audit10 fully fixed, SDK compile
  fixes); Audit11 itself is not yet recorded in canonical
  (merge v41 pending), and no Audit11 fix is merged.
- Fix branches verified by re-running their new suites here:
  **Mediums 7/7 branch-verified** (auth M1 + data M1–M4
  Task 356, platform M1–M2 Task 357). **Lows 0/16** —
  no Lows batch assigned yet, not verified here.

## Evidence (re-run in this task)

- Task 356 branch (`wave45/task356-fix1/repo/`):
  `python3 -m unittest tests.test_audit11_auth_data_task356`
  → **11/11 OK** (auth M1 permission-spam cannot re-widen
  after narrowing; data M1 prefixed `<r:Relationship>`
  external template refused, hyperlink allowed; M2 contains
  4x charge + picker byte budget; M3 batch validates each
  reference target once, missing/other-owner refused,
  self-reference after flush; M4 JSON depth cap at write +
  CSV preview mirror + publish typed refusal).
  Scanner `--no-exemptions` clean (re-run here).
  Worker also reported related 109/109 + 78/78, claims
  0/273 docs; full discover not run (merge will).
- Task 357 branch (`wave45/task357-fix2/repo/`):
  `python3 -m unittest tests.test_audit11_platform_task357
  tests.test_audit10_platform_task332` → **20/20 OK**
  (M1 every encoded variant caught by scanner + board,
  prose/hash clean; M2 repeated-chunk linear + few
  candidates, oversized file fail-closed; Audit10 platform
  suite still green). Scanner `--no-exemptions` clean on
  final tree (re-run here; an earlier mid-work snapshot
  flagged the branch's own fake-key test fixture, split
  before the worker report). Worker also reported tools
  134/134, related 35/35 + 18/18, claims 0/273 docs.
- Canonical v40 still open, checked directly: no
  `tests/test_audit11*`, no `docs/audits/AUDIT11.md`;
  `_REL_START_RE` at `gharbase/storage.py:223` matches
  unprefixed `<Relationship` only (data M1 shape);
  `_wrapped_base64_candidates` present in
  `tools/scanner.py:367` + `gharbase/board.py:283`
  (platform M1/M2 pre-fix shape); baseline scanner
  `--no-exemptions` clean, claims **0/273 docs** (re-run
  here).

## Honest limits (from branch reports, unchanged)

- Data M2 scan weights are calibration, not proof: a single
  in-budget contains can still scan ~32 MiB visible bytes.
  M3 memoises repeated targets only; distinct ids still
  probe per cell. M4 depth cap >100 is a behaviour change;
  pre-existing deep rows publish stubs. Prefixed-rels scan
  stays regex-based.
- Platform M1 separator set is a recognised list; quotes/
  brackets/mixed exotic separators break runs (contiguous/
  per-line passes still apply); one encoding level only.
  Files >16 MiB now fail closed in the scanner by design.
- Branch-verified ≠ canonical: Mediums close only after
  merge v41/v42 + boss push + green CI.

## Gate

Nothing unblocks: Task-100/launch BLOCKED (17/24). 23
findings live in pushed canonical until 356/357 merge;
16 Lows await a Lows batch + merge.
