# Merge v24 notes — Task 217 (Wave 28, 2026-12-28, UNCOUNTED)

Canonical v24 built from canonical v23
(`wave27/task209-merge-v23/repo`, board 180/10,000, Blocked: 1),
merging Wave 27 branches 211 Audit5 Lows batch 1, 212 Audit5
Lows batch 2 + Audit4 board/public-docs Lows, 213 Audit5 final
re-audit, 214 laundry/car-wash templates (24 total), 215 weekly
2026-W52 final prep, 216 load v5. Branches 211/212/215/216
based on v22, 214 on the Task 207 tree (22 templates); 3-way vs
true bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue Rs0, cost Rs0. v2-v23 notes alongside.

## Board (generated, not typed)

**186 / 10,000 tasks passed (1.86%) - 0 users - Revenue Rs0 -
Cost Rs0 - Blocked: 1 - Rejected: 5** — ledger 349 entries, head
`33fd383feaa0`. Wave 27 Tasks 211-216 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE27-REPORT.md` boss verdicts
(date 2026-12-28 IST). Tasks 209 (merge v23) and 210
(clean-clone) uncounted, no PASS entries; this merge likewise.
Board counts PASS only; Task 100 BLOCKED.

## Merge decisions

- Audit5 Lows (211-212): all 22 fixed in this tree, plus the
  Audit4 board/public-docs Lows L1-L8 (212). Auth/data batch:
  Unicode-digit TOTP / non-ASCII CSRF, per-user authenticated
  rate buckets, trusted-proxy exclusion documented, IPv6
  allowed-host, login_throttle pruning, API-key owner existence,
  config range checks, self-reset attempt gate, hidden unique
  column naming, contains cap, zip collision refusal. Platform/
  board batch: bounded webhook attempt-thread pool, poisoned-row
  isolation, strict signature validation, hook unregister
  cancels queued, realtime close discards, retention validation,
  board unavailable on corrupt input, encrypted-backup caps,
  CRC wrapped as TamperedBackupError, backup_copy keep exact,
  jobs symlink lock, attempt monotonicity + ever-rejected/
  ever-blocked API counts, separate public rate buckets,
  ETag/304, probe budget, encoded doc shapes refused,
  Content-Disposition attachment, board refresh/freshness.
  Ever-counts are API-only; dashboard surfacing is a follow-up.
- Audit5 final re-audit (213): merged as
  `docs/audits/AUDIT5-FINAL-REAUDIT.md` (snapshot before the Low
  fixes landed; canonical v22 still carried 16 Medium / 22 Low
  open). Probe output stays in the task folder.
- Templates (214): laundry + car-wash, enumerations 24. Neither
  has a customer table by design (jobs by code only, no customer
  name, phone, address or vehicle number).
- Weekly (215): prep verified byte-identical on v22 and refused
  to hand-type Wave 26 verdicts; at this merge the generated
  `public/reports/2026-W52.md` was regenerated from the v24
  ledger, folding Wave 26 Tasks 203-208 with their real
  2026-12-27 dates (+185 PASS that week, zeros unchanged).
  Wave 27 verdicts dated 2026-12-28 belong to 2026-W53, due
  Monday 2027-01-04. `public/reports/README.md` status synced.
- Load v5 (216): merged as `tools/load-v5/` (script, report,
  result JSONs). Measured on v22 (4,078/4,078 ok, zero 5xx,
  shared VM absolutes not quotable); Audit5 fixes were branches
  at measurement time, merged-tree re-measurement still owed if
  they touch load paths.
- Conflicts (4): `auth.py` self-reset gate kept the v23
  BEGIN IMMEDIATE + commit=False form (211's gate call without
  the transaction context would have broken the Audit5 M3 race
  fix); `totp.py` kept 211's Audit5 L1 comment over the already
  merged isascii check; `board.py` unioned Audit5 M2 per-task
  detail fields with Audit4 L1 attempt/ever-count fields and
  both import lines; `webhooks.py` kept the Audit5 M5
  stale-sending comment with 212's stored-config lines
  (poisoned-row isolation). No check weakened.
- Merge-found fixes: Task 212 CRC fixture manifest gained
  `"kind": "file"` (Task 205 made kind required; fixture predated
  it — assertion unchanged); `tools/browser-qa/qa_browser3.py`
  raw-doc check adapted to Task 212's Content-Disposition
  attachment (fetch asserts status, exact disposition and
  markdown body; click then return-to-rendered still checked —
  first v24 run failed 33/34 on the pre-212 inline expectation,
  then 34/34). CHANGELOG unified Wave 27 sections (211-216).
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing
  docs synced 180 to 186, templates 22 to 24, Audit5 Mediums
  and Lows fixed. No tag/release created.
- QA/demo artefacts cleaned after runs (screenshots, results,
  data-qa, demo-data, __pycache__, ledger lock).

## Suites (run locally on final tree)

App 973 tests exit 0 - dashboard static ALL PASSED - live QA
239/239 - tools 134/134 - pilot 11/11 + demo PASS + rehearsal
all segments PASS - Python SDK 52/52 - JS SDK 66 pass / 0 fail -
conformance Python+JS rc=0 (JS 82/82) - Dart 126/126 -
Go 127/127 - PHP 129/129 - Ruby 120/120 (all compile owed, no
toolchains) - browser click-through 35/35 + 44/44 + 34/34 -
templates ALL VALID (24) - claims 0 forbidden in 149 docs -
generate/build verify+check OK - decisions 10 OK -
open-books Rs0/Rs0/0 - scanner clean incl. `--no-exemptions` -
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 16/24).
