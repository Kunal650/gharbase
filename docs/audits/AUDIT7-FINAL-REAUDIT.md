# Audit7 Final Re-audit — Task 261

Date: 2026-12-28 · Boss: Muse · No push/spend. Worker does not self-PASS;
boss verification owed.

## Counts

- Audit7 (Task 243, canonical v26): **0 Critical · 0 High · 14 Medium ·
  28 Low = 42** (auth 0/0/2/7, data 0/0/6/7, platform 0/0/6/14)
- Canonical v28 (pushed, board **206/10,000 · 0 users · Revenue ₹0 ·
  Cost ₹0 · Blocked 1 · Rejected 9**) OPEN: **0C · 0H · 14M · 28L —
  FIXED 0 in canonical**
- Fix branches: Medium **14/14 fixed in branches** (Tasks 251/252/253,
  boss-PASS in boss ledger); Lows **28/28 not yet verified** — Wave 33
  Tasks 259/260 in flight at snapshot (repo copies present, no REPORT,
  no `tests/test_audit7*`, no boss verdict).

## Evidence (this task, re-run personally)

- 251 (auth) `tests.test_audit7_auth_task251` **8/8 OK** — shared
  `_require_step_up` (any-role user creation, cross-owner/admin-scoped/
  never-expiring key mint+rotate, cross-owner revoke, other-admin
  deactivate/activate), `denied_audit` cap 5/10min per IP+action.
- 252 data: `tests.test_audit7_data_task252` **14/14 OK** — CSV
  skip_errors quota partial landing published/audited, quota factors
  16x/12x/4x, 8 MiB page byte budget, per-row contributor ledger
  `gb_charge`, SSE oversize stub, zip inner-CSV single-pass + scan cap.
- 253 platform: `tests.test_audit7_platform_task253` **10/10 OK** —
  schema-variant restore revocation, audit-log control-char flatten,
  webhook hidden-field string fail-closed, scanner cross-line scan in
  default scan, board secret shapes mirror scanner, `backup_manage`
  10/hr + `job_manage` 30/min rate limits.
- Canonical v28 does not contain the fixes: no `tests/test_audit7*`;
  markers absent (`_require_step_up`, `denied_audit`, `gb_charge`,
  `backup_manage`, `job_manage` all 0 hits in `gharbase/`);
  `SEARCHABLE_BYTE_FACTOR = 4` still (`table_api.py:199`); scanner
  cross-line re-scan still gated `not allow_exemptions`
  (`tools/scanner.py:360`); `admin_password` step-up only at
  admin-user creation (`app.py:3468`). v28 merged Wave 31, not Wave 32
  fixes. Merge v29 (Task 257, uncounted) is in flight and already
  carries the three `test_audit7*` files in its tree, but it is not
  boss-verified or pushed, so it is not canonical evidence.
- Baseline re-run on v28 by this task: scanner `--no-exemptions`
  clean; claims **0 forbidden in 180 docs**.

## Limits that stand (from fix branches)

Step-up password via `window.prompt` (masked field is an Audit7 Low);
denials past the cap are not audited (aggregate cap by design);
user-create API callers must now send `admin_password` (breaking,
CHANGELOG-noted); quota factors are upper-bound charges; page byte
budget approximate, offset clients advance by rows returned; zip scan
can refuse formula-shape at line start inside quoted multiline
(stricter); variant `mfa_totp` emptied on restore (re-enrol); board
secret shapes are a copy of scanner shapes, update owed when scanner
gains patterns; backup download not rate-limited (outside finding);
quota UI/guide "searchable 4x" wording must sync to 16x/12x/4x at
merge or docs will be wrong.

## Gate

Nothing unblocked. 42 findings live in pushed v28 until merge v29
(Task 257) folds Tasks 251–253 (+259/260 if they pass) and boss
pushes. Task-100/launch remains BLOCKED (15/24 at Task 240; IP India,
dedicated contact/conduct emails, phone/screen-reader owed). No tag.
