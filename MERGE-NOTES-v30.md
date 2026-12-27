# Merge v30 notes — Task 265 (Wave 34, 2026-12-28, UNCOUNTED)

Canonical v30 built from canonical v29
(`wave33/task257-merge-v29/repo`, board 212/10,000, Blocked: 1),
merging Wave 33 branches 259 Audit7 Lows batch 1, 260 Audit7
platform Lows batch 2, 261 Audit7 final re-audit, 262 templates
batch of four, 263 fuzzing round 3 (attempt 2 tree
`task263-fuzz3b`), 264 gate re-check 3. Branch trees
259/260/262/263 were based on canonical v28; 3-way merged vs
that true base. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v29 notes alongside.

## Board (generated, not typed)

**218 / 10,000 tasks passed (2.18%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 425 entries, head
`ec443d0be34c`. Wave 33 Tasks 259-264 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE33-REPORT.md` boss verdicts (date
2026-12-28 IST): 212 + 6 = 218. Tasks 257 (merge v29) and 258
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit7 Lows batch 1 (259): auth L1-L7 (admin MFA reset revokes
  target API keys; Gmail dot/googlemail OTP bucket folding;
  masked step-up dialog + clearAllSecrets on logout paths;
  revoked-key prune + list pagination; future-window TOTP
  refused, not burned; pre-lock throttle cleared at account
  creation; audit actor/target flattening) and data L1-L7
  (per-table quota errors carry no all-owner totals; unsupported
  zip compression / overlong paths refused; huge CSV cell
  message pinned; stale tmp/ orphans swept; SSE filter describes
  once per event+role; set_null quota handling; PDF preview
  head+tail window + `file_preview` rate preset).
- Audit7 platform Lows batch 2 (260): L1-L14 (audit redaction
  scrubs dict keys + numeric PII; NaN/inf/type traps refused;
  config limits/weak-secret/temp-name hardening; report cadence
  cannot traverse; scanner reads previously skipped dirs, skips
  FIFOs with warning, normalises fullwidth/percent forms; board
  deep-nesting refusal; true-end regex anchors; retention by
  name timestamp, future-dated left alone; board/docs
  size-gated before hashing + verified-doc cache; backup
  download single no-follow open + hash-chained audit entry;
  encrypted-backup password refusals + recovery-code scrub;
  webhook NaN payloads become JSON null). **Audit7 is now fully
  fixed in canonical (14 Mediums + 28 Lows).**
- Audit7 final re-audit (261): merged as
  `docs/audits/AUDIT7-FINAL-REAUDIT.md` — snapshot on v28
  (14M/28L open there, Medium branches re-run 8/8 + 14/14 +
  10/10, Lows then in flight); kept historical, not rewritten.
- Templates batch of four (262): cycle-shop, book-shop,
  utensils-shop, paint-shop — 38 templates total, no customer
  table in any of them (orders by code only), Hindi guides.
- Fuzzing round 3 (263 attempt 2): board-search terms
  deduplicated + 64 unique-term cap + raw query length cap
  (guide 33 states the limit); rate `Rule` limit/window
  range-capped at construction; six new seeded harness targets.
- Gate re-check 3 (264): merged as
  `docs/audits/GATE-RECHECK3-task264.md` — Task 100 criteria
  17 PASS / 7 OPEN (best yet; HEAD CI green, 21/21 commit
  history scanned clean). Still BLOCKED, no tag.
- Conflicts: `gharbase/audit_log.py` (259 flattening vs Task 253
  `_flatten_controls` + fullmatch — kept 253 helper/fullmatch,
  kept 259 empty-actor refusal) and `gharbase/rate_limit.py`
  (kept both `denied_audit` and `file_preview` presets).
  Everything else 3-way clean.
- Merge fixes (no check weakened): (1) Task 259's set_null
  16 B/child quota credit removed — Task 252 data-M2 removed
  the reference scalar charge, so the credit would drift usage
  below physical (259's own report flagged this overlap; its
  test still passes on the parent-row freeing). (2) SDK
  conformance harnesses (Python/JS + Dart/Go/PHP/Ruby) used a
  future-window TOTP code after enrol-confirm; Audit7 L5 now
  refuses future codes, so they wait for the next period and
  use its code in its own window. (3) Task 251's five new
  step-up sites used `window.prompt`; converted to Task 259's
  masked `askSecret` dialog (handlers now async), and Task
  259's tests adapted to Task 251 step-up (`admin_password` on
  user creation) and Task 252 quota factors (16x sizing) —
  assertions unchanged.
- CHANGELOG Wave 33 sections 259-264 unified above Wave 32.
  README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 212 -> 218, templates 34 -> 38, Audit7 fully fixed
  and gate 17/24 stated honestly. No tag/release.
- QA/demo artefacts cleaned after runs (browser screenshots/
  profile/results, demo-data, `__pycache__`).

## Suites (run locally on final tree)

App 1185 tests exit 0 · dashboard static ALL PASSED · live QA
239/239 · tools 134/134 · pilot 11/11 + demo PASS + rehearsal
all segments PASS · Python SDK 52/52 · JS SDK 66 pass / 0 fail ·
conformance Python 83/83, JS 82/82 · Dart 126/126 · Go 127/127 ·
PHP 129/129 · Ruby 120/120 (all compile owed, no toolchains) ·
browser click-through re-run on v30: 35/35 + 44/44 + 34/34 ·
templates ALL VALID (38) · claims 0 forbidden in 190 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions` ·
node --check OK.

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24 at Task 264). Dart/Go/PHP/Ruby compile still owed.
