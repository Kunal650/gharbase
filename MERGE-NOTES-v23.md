# Merge v23 notes — Task 209 (Wave 27, 2026-12-28, UNCOUNTED)

Canonical v23 built from canonical v22
(`wave26/task201-merge-v22/repo`, board 174/10,000, Blocked: 1),
merging Wave 26 branches 203 Audit5 auth Mediums, 204 Audit5
data Mediums, 205 Audit5 platform Mediums, 206 Audit5 re-audit,
207 optical-safe/printing-press templates (22 total), 208 CI
flaky reader-pool fix. Branches 203/204/205/208 based on v21,
207 on the Task 197 tree (20 templates); 3-way vs true bases.
Routine merge, **uncounted** under the Task 120 padding-audit
rule. Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue Rs0, cost Rs0. v2-v22 notes alongside.

## Board (generated, not typed)

**180 / 10,000 tasks passed (1.8%) - 0 users - Revenue Rs0 -
Cost Rs0 - Blocked: 1 - Rejected: 5** — ledger 337 entries, head
`89e942d38ea9`. Wave 26 Tasks 203-208 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE26-REPORT.md` boss verdicts.
Tasks 201 (merge v22) and 202 (clean-clone) uncounted, no PASS
entries; this merge likewise. Board counts PASS only; Task 100
BLOCKED.

## Merge decisions

- Audit5 Mediums (203-205): all 16 fixed in this tree — auth
  (NaN ttl never-expire, per-account MFA guess cap, MFA/OTP
  multi-instance races), data (search_hi owner partition, CSV
  import streaming caps, storage CSV streaming, shared formula
  predicate, API-key import reference scope), platform
  (restore_path bypass, public docs byte-compared to
  regeneration, jobs revalidation, webhook trickle deadline,
  stale sending drop, NAT64 local-use refusal, backup
  restore_path match, create_backup guards). `app.py` touched
  by all three branches; 3-way merged clean, no check weakened.
  Audit5 Lows (22) remain open — Wave 27 Tasks 211-212; not
  claimed fixed in README, CHANGELOG, SECURITY, LAUNCH-GATE or
  release notes.
- Audit5 re-audit (206): merged as
  `docs/audits/AUDIT5-REAUDIT.md` (snapshot before fixes landed;
  canonical v21 still carried 16 Medium / 22 Low open). Probe
  output stays in the task folder.
- Templates (207): optical-safe + printing-press, enumerations
  22. Neither holds customer records by design (no customer
  table or eye prescription/medical record; printing jobs by
  code only, no customer name, phone or print content record).
- Flaky fix (208): test-only reader-pool hardening; holders
  provably inside snapshots before close, exact refusal message
  asserted. No product code changed.
- CHANGELOG unified Wave 26 sections (203-208); the only merge
  conflict in the whole merge. README/LAUNCH-GATE/VERSIONING/
  SECURITY/release/contributing docs synced 174 to 180,
  templates 20 to 22, Audit5 Mediums fixed / Lows open. No
  tag/release created.
- QA/demo artefacts cleaned after runs (screenshots, chrome
  profile, results.json, demo-data, __pycache__, ledger lock).

## Suites (run locally on final tree)

App 893/893 OK - dashboard static ALL PASSED - live QA
239/239 - tools 134/134 - pilot 11/11 + demo PASS + rehearsal
all segments PASS - Python SDK 52/52 - JS SDK 66 pass / 0 fail -
conformance Python 83/83, JS 82/82 - Dart 126/126 - Go 127/127 -
PHP 129/129 - Ruby 120/120 (all compile owed, no toolchains) -
browser click-through 35/35 + 44/44 + 34/34 - templates
ALL VALID (22) - claims 0 forbidden in 144 docs -
generate/build verify+check OK - decisions 10 OK -
open-books Rs0/Rs0/0 - scanner clean incl. `--no-exemptions` -
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 16/24). Audit5 Lows (22) open, Wave 27 Tasks 211-212;
Audit4 board/public-docs Lows open.
