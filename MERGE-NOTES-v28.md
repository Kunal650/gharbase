# Merge v28 notes — Task 249 (Wave 32, 2026-12-28, UNCOUNTED)

Canonical v28 built from canonical v27
(`wave31/task241-merge-v27/repo`, board 200/10,000, Blocked: 1),
merging Wave 31 branches 243 Audit7, 244 templates batch of
four, 245 Hindi guides 33-36, 246 git history scan, 247 load
v6, 248 quota UI. Branch trees 245/248 were based on canonical
v26 and 244 on the Task 238 tree; 3-way merged vs those true
bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v27 notes alongside.

## Board (generated, not typed)

**206 / 10,000 tasks passed (2.06%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 401 entries, head
`77d275f3fa0a`. Wave 31 Tasks 243-248 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE31-REPORT.md` boss verdicts (date
2026-12-28 IST): 200 + 6 = 206. Tasks 241 (merge v27) and 242
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit7 (243): merged as `docs/audits/AUDIT7.md` — 0 Critical /
  0 High / 14 Medium / 28 Low on canonical v26 (probes stay in
  the task folder). Audit6 Mediums verified fixed in v26, not
  re-reported. Audit7 findings are **open** in this tree; fixes
  are Wave 32 Tasks 251-253.
- Templates batch (244): clothing-store, sports-shop, gift-shop,
  electronics-safe — 34 templates total, no customer table in
  any, validator ALL VALID.
- Hindi guides 33-36 (245): board search, data quota,
  ever-counts, Audit6 transparency; guide 29 stale search line
  corrected. Merge sync: guide 36 now records the Audit6 Lows
  merged at v27 and Audit7 open, instead of the branch-time
  "Lows still open until merge".
- Git history scan (246): merged as
  `docs/audits/HISTORY-SCAN-task246.md` + harness in
  `tools/history-scan/` — 18/18 published commit trees clean
  under the current scanner `--no-exemptions`, messages clean,
  single Kunal650 author identity. Raw JSON results stay in the
  task folder and the noreply address is redacted in the merged
  report, because the scanner flags email shapes; the scanner
  was not weakened. Commits pushed after `9fa6ba2` are not
  covered by that scan.
- Load v6 (247): harness + report + canonical/repeat results in
  `tools/load-v6/`, measured on v26 — quota race exact, export
  caps exact, search totals exact, zero 5xx; honest finding
  kept: `search_hi` fallback on large non-searchable text is
  pathological (32.5-50.9 s single query), byte-budget follow-up
  is Wave 32 Task 255. Shared-VM absolutes not quotable.
- Quota UI (248): Hindi-first "जगह की सीमा (Quota)" dashboard
  card + session-only `GET /api/v1/quota`
  (`TableAPI.usage_summary`); members see only their own counts
  and readable tables, admins additionally per-table totals
  (counts only). Caps still not operator-configurable.
- Conflicts: none. `gharbase/app.py` and `gharbase/table_api.py`
  3-way merged clean (quota UI vs Audit6-Lows changes);
  dashboard files taken from the 248 branch (unchanged in v27);
  CHANGELOG Wave 31 sections 243-248 unified above Wave 30.
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 200 -> 206, templates 30 -> 34, Hindi guides to 36,
  seven audits with Audit7 open stated honestly (README's stale
  v25/Audit6-Lows-open/gate-16-8 paragraph corrected to v28,
  Audit6 fully fixed, gate 15/9). No check weakened. No
  tag/release.
- QA/demo artefacts cleaned after runs (browser screenshots/
  profile/results, demo-data, `__pycache__`).

## Suites (run locally on final tree)

App 1100 tests exit 0 · dashboard static ALL PASSED · live QA
239/239 · tools 134/134 · pilot 11/11 + demo PASS + rehearsal
all segments PASS · Python SDK 52/52 · JS SDK 66 pass / 0 fail ·
conformance Python+JS rc=0 · Dart 126/126 · Go 127/127 · PHP
129/129 · Ruby 120/120 (all compile owed, no toolchains) ·
browser click-through re-run on v28: 35/35 + 44/44 + 34/34 ·
templates ALL VALID (34) · claims 0 forbidden in 180 docs ·
generate/build verify+check OK · decisions 10 OK · open-books
₹0/₹0/0 · scanner clean incl. `--no-exemptions` · node --check
OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 15/24 at Task 240). Audit7 Mediums/Lows open (Wave 32
Tasks 251-253). Dart/Go/PHP/Ruby compile still owed.
