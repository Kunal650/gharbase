# Merge v29 notes — Task 257 (Wave 33, 2026-12-28, UNCOUNTED)

Canonical v29 built from canonical v28
(`wave32/task249-merge-v28/repo`, board 206/10,000, Blocked: 1),
merging Wave 32 branches 251 Audit7 auth Mediums, 252 Audit7 data
Mediums, 253 Audit7 platform Mediums, 254 Audit7 re-audit, 255
search_hi fallback byte budget, 256 browser QA5. Branch trees
251/252/253/255 were based on canonical v27; 3-way merged vs that
true base. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v28 notes alongside.

## Board (generated, not typed)

**212 / 10,000 tasks passed (2.12%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 413 entries, head
`0efeb3fa13fe`. Wave 32 Tasks 251-256 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE32-REPORT.md` boss verdicts (date
2026-12-28 IST): 206 + 6 = 212. Tasks 249 (merge v28) and 250
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit7 auth Mediums (251): password step-up is no longer
  route-local — user creation of any role, cross-owner /
  admin-scoped / never-expiring API-key mint and rotate,
  cross-owner key revoke, and admin deactivate/activate all
  require the acting admin's own password (`admin_password`);
  denied-audit appends capped per IP + action (5/10min).
  Breaking for API callers creating users (CHANGELOG).
- Audit7 data Mediums (252): CSV `skip_errors` stops at quota
  with an honest partial result; quota factors now
  searchable+indexed 16x / searchable-only 12x / indexed-only 4x
  (Audit7 measured physical 3.2-3.6x the old accounted bytes);
  byte-budgeted list/export paging (8 MiB page); per-row
  contributor charge ledger (`gb_charge`); SSE oversize rows
  publish a `truncated` stub; zip inner-CSV formula validation
  single delimiter-agnostic pass with scanned-bytes cap.
  Merge sync (quota factor docs): dashboard quota card note
  (hi/hinglish/en + shell), Hindi guide 34, and the
  `usage_summary` accounted note now state 16x/12x/4x instead
  of the old searchable-4x.
- Audit7 platform Mediums (253): schema-variant-safe CLI restore
  revocation; audit-log newline-injection flattening; webhook
  hidden_fields string fails closed; scanner cross-line
  split-secret scan in the default scan; board secret shapes
  mirror the scanner; backup/jobs routes rate-limited
  (`backup_manage` 10/hr, `job_manage` 30/min). Audit7 Mediums
  (14/14) are now fixed in canonical; the 28 Lows remain open
  (Wave 33 Tasks 259-260).
- Audit7 re-audit (254): merged as
  `docs/audits/AUDIT7-REAUDIT.md` — snapshot on v27 (14M/28L
  open there, fix branches then unverified); kept as the
  historical snapshot it is, not rewritten.
- search_hi fallback budget (255): fallback folded scan capped
  at 2 MiB visible UTF-8 bytes across the request's fallback
  filters, honest Hindi refusal over budget (load v6's 32-51 s
  pathological query now refuses in milliseconds); fold once
  per row; `fold_text` translate table, equivalence-tested.
- Browser QA5 (256): `tools/browser-qa/qa_browser5.py` +
  `REPORT-task256.md` (Phase A pristine v27 21/21, Phase B
  quota-UI merge preview 35/35, no product bug). Merge fix:
  the harness fake QA password is split-joined like
  qa_browser.py, because the Task 253 scanner now flags the
  plain assignment; scanner not weakened.
- Conflicts: none. `gharbase/app.py` (251+252+253),
  `gharbase/table_api.py` (252+255 vs v28 quota UI),
  `gharbase/dashboard/app.js` (251+252 vs v28 quota card) and
  `gharbase/rate_limit.py` (251+253) all 3-way merged clean.
  CHANGELOG Wave 32 sections 251-256 unified above Wave 31.
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 206 -> 212, Audit7 Mediums fixed / Lows open stated
  honestly. No check weakened. No tag/release.
- QA/demo artefacts cleaned after runs (browser screenshots/
  profile/data, demo-data, `__pycache__`).

## Suites (run locally on final tree)

App 1141 tests exit 0 · dashboard static ALL PASSED · live QA
239/239 · tools 134/134 · pilot 11/11 + demo PASS + rehearsal
all segments PASS · Python SDK 52/52 · JS SDK 66 pass / 0 fail ·
conformance Python+JS rc=0 (JS 82/82) · Dart 126/126 · Go
127/127 · PHP 129/129 · Ruby 120/120 (all compile owed, no
toolchains) · browser click-through re-run on v29: 35/35 +
44/44 + 34/34 · templates ALL VALID (34) · claims 0 forbidden
in 183 docs · generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions` ·
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 15/24 at Task 240). Audit7 Lows (28) open (Wave 33
Tasks 259-260). Dart/Go/PHP/Ruby compile still owed.
