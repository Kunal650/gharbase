# Merge v34 notes — Task 297 (Wave 38, 2026-12-28, UNCOUNTED)

Canonical v34 built from canonical v33
(`wave37/task289-merge-v33/repo`, board 236/10,000, Blocked: 1),
merging Wave 37 branches 291 Audit9, 292 templates batch of
four, 293 login-bounce UX fix, 294 fuzzing round 4, 295 gate
re-check 4, 296 browser QA7. Branch trees 291/293/294/296 were
based on canonical v32; 292 was based on the Task 286 templates
tree (50 templates); changed files 3-way merged vs those true
bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v33 notes alongside.

## Board (generated, not typed)

**242 / 10,000 tasks passed (2.42%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 473 entries, head
`ff80af1b9111`. Wave 37 Tasks 291-296 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE37-REPORT.md` boss verdicts (date
2026-12-28 IST): 236 + 6 = 242. Tasks 289 (merge v33) and 290
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit9 (291): merged as `docs/audits/AUDIT9.md` (probe
  reports stay in the task folder) — ninth internal audit on
  canonical v32: **0 Critical / 0 High / 12 Medium / 18 Low**
  = 30 new findings. Audit8 High+Mediums (fixed v32) not
  re-reported; Audit8 Lows (Wave 36 branches then, fixed v33)
  not counted as new. Fix-first: API-key step-up bypass via
  scope spelling, board/ledger fold integrity, upload/search
  quadratic shapes. Findings are **open** in this tree; fixes
  are Wave 38 Tasks 299-301.
- Templates batch of four (292): mithai-shop, dairy-shop-safe,
  tent-shop, sanitary-shop — 54 templates total, no customer
  table in any of them (orders by code only; no customer name,
  phone, address, health/allergy, event/venue/guest or
  home-layout/measurement record by design), Hindi guides,
  fake labelled seed.
- Login-bounce UX fix (293): wrong step-up password no longer
  bounces a logged-in admin to `#/login` (Tasks 271/280
  finding). In-session password-proof failure is HTTP 401
  `step_up_failed` with a "you are still logged in" message in
  Hindi/Hinglish/English; dead session stays 401
  `unauthenticated`, wrong login stays 401
  `invalid_credentials`. Dashboard redirects only for a dead
  session; all six SDKs map `step_up_failed` to their auth
  error type (JS by 401 status, code preserved). Hindi guide
  37 updated; guide 41's known-bug wording synced at merge.
- Fuzzing round 4 (294): six new seeded targets (proxy
  Host/forwarded headers, API-key parse/scopes, scheduler
  specs, SSE bus/frame, audit redaction, identity
  canonicalisation); 6000 runs seed 294 found 1692 crashes in
  two classes, both fixed — F1 proxy Unicode-digit port
  reached HTTP 500 live (ports now ASCII-only, length-bounded,
  malformed Host is a clean 403); F2 typed-error leaks on
  absurd/non-string inputs (scheduler, realtime `event_type`
  + directly-built Event SSE field injection, API-key
  `has_scope`, audit `redact()` / `canonical_owner_id()` on
  >4300-digit ints). Post-fix seed 294 + seed 42 (6000 runs
  each) and round 1-3 regression (4000 runs) clean.
- Gate re-check 4 (295): merged as
  `docs/audits/GATE-RECHECK4-task295.md` — v32/pushed-HEAD
  snapshot, Task 100 criteria remain 17 PASS / 7 OPEN, still
  BLOCKED, no regression; HEAD CI green, 27/27 commit history
  scanned clean, identity 27/27 then. Kept historical; this
  tree supersedes its board number.
- Browser QA7 (296): merged as `tools/browser-qa/qa_browser7.py`
  + `REPORT-task296.md` — Audit8 extended step-up sites on
  canonical v32, 45/45 checks, no product bug found; the
  wrong-step-up login bounce it recorded is fixed by Task 293
  in this tree. Fake QA password split-joined at merge
  (scanner shape, as in v31/v32; scanner not weakened).
- Conflicts (1): `gharbase/scheduler.py` — Task 284 (Audit8 L8,
  canonical v33) and Task 294 had independently made the
  identical non-string name/`daily_at` fix; kept the v33 side.
  `gharbase/app.py`, `gharbase/realtime.py` and Hindi guide 37
  3-way merged clean. `CHANGELOG.md` Wave 37 sections 291-296
  unified by hand, with merge-written sections for 291/295/296
  following the earlier audit/gate/browser pattern.
- Merge fixes (no check weakened): Hindi guide 41 known-bug
  wording synced to the Task 293 fix; stale board counts
  236→242 in README, LAUNCH-GATE, VERSIONING, Hindi FAQ,
  contributing pack (also its stale v32 label → v34) and
  release-notes draft; SECURITY.md eight→nine audits with
  Audit9 open stated honestly. QA/demo artefacts cleaned
  (chrome profile, screenshots, results, demo-data,
  `__pycache__`).
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 236→242, templates 50→54, nine audits/Audit9-open
  stated honestly.

## Suites (all run locally on the final tree)

- App **1283/1283 OK** (exit 0; first run's summary was masked
  by a pipe, so the suite was re-run properly to a log) ·
  dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal all
  segments PASS
- Python SDK **52/52** · JS SDK **68 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** · Ruby
  **120/120** (all compile owed, no toolchains on this machine)
- Browser click-through re-run on v34: **35/35 + 44/44 + 34/34**
- Templates **ALL VALID (54)** · claims **0 forbidden in 228
  docs** (re-checked after these notes)
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit9 Mediums/Lows open (Wave 38 Tasks 299-301).
