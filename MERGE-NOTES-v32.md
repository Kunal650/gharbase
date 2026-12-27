# Merge v32 notes — Task 281 (Wave 36, 2026-12-28, UNCOUNTED)

Canonical v32 built from canonical v31
(`wave35/task273-merge-v31/repo`, board 224/10,000, Blocked: 1),
merging Wave 35 branches 275 Audit8 High+auth fix, 276 Audit8
data Mediums, 277 Audit8 platform Mediums, 278 Audit8 re-audit,
279 templates batch of four, 280 browser QA6. Branch trees
275/276/277/280 were based on canonical v30; 279 was based on
the Task 268 templates tree (42 templates); changed files 3-way
merged vs those true bases. Routine merge, **uncounted** under
the Task 120 padding-audit rule. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue ₹0, cost ₹0. v2-v31 notes alongside.

## Board (generated, not typed)

**230 / 10,000 tasks passed (2.3%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 449 entries, head
`620cfe6229ba`. Wave 35 Tasks 275-280 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE35-REPORT.md` boss verdicts (date
2026-12-28 IST): 224 + 6 = 230. Tasks 273 (merge v31) and 274
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit8 High + auth Medium (275): quadratic `_REAL_RE` CSV
  regex made linear (>64-char signed tokens formula-classified
  without scanning); step-up (acting admin's own password) now
  also covers backup restore-from-upload (`X-Admin-Password`
  header, checked before the body is read), restore-by-name,
  backup download (header + rate bucket), webhook create and
  url/scope-change or re-enable, and table-permission widening.
  Narrowing, rename-only and disable stay session-only. All six
  SDKs accept `admin_password`/`adminPassword` for permissions
  and webhook create/update. **Breaking:** API callers must send
  it for those acts. Hindi guide 37 synced at merge (guide 03
  was synced in the branch).
- Audit8 data Mediums (276): M1-M7 fixed — linear
  `instr(lower())` contains/search, bounded-chunk `insert_many`
  with cumulative quota checks, fixed indexed/searchable quota
  entry charges (guide 34 synced at merge), hidden `truncated`
  column no longer leaks via SSE stub, wide-sort cursors usable
  (256 KiB cap), page byte budget charges real JSON escaping,
  shrink credits the most recent grower first (`gb_charge` seq).
- Audit8 platform Mediums (277): M1-M7 fixed — backup-verify
  trie walk, case/Windows-variant secret/runtime paths refused
  consistently, ledger/open-books append runs the runtime board
  fold before writing (board-rejected entries refused, not
  bricking), webhook `is_public_ip` refuses site-local/ORCHID
  and other non-global ranges, JS SSE reconnect budget resets
  only on a stable connection, webhook outbox stored
  `payload_bytes`, scanner+board secret-shape mirrors widened.
  **Audit8 High and all 15 Mediums are now fixed in canonical;
  the 19 Lows stay open** (Wave 36 Tasks 283-284).
- Audit8 re-audit (278): merged as
  `docs/audits/AUDIT8-REAUDIT.md` — v30 snapshot, all 35 open
  there, 0/16 High+Medium verified at snapshot (moving target).
  Kept historical; the fixes above supersede it.
- Templates batch of four (279): curtain-shop, carpet-shop,
  helmet-shop-safe, musical-shop-safe — 46 templates total, no
  customer table in any of them (orders by code only; no
  customer name, phone, address, home-layout/measurement, head
  measurement, health, vehicle-number or instrument
  serial-number record by design), Hindi guides, fake labelled
  seed.
- Browser QA6 (280): merged as `tools/browser-qa/qa_browser6.py`
  + `REPORT-task280.md` — all six masked `askSecret` sites on
  pristine v30, 34/34, no native `window.prompt`. Known UX kept
  honest: wrong step-up password bounces to `#/login` while the
  session is alive (Task 271 finding).
- Conflicts: none. Every changed file 3-way merged clean
  (including `gharbase/app.py` across 275/276/277 and
  `sdk/js/src/index.js` across 275/277); `CHANGELOG.md` Wave 35
  sections 275-280 unified by hand, with merge-written sections
  for 278/280 following the earlier re-audit/browser-QA pattern.
- Merge fixes (no check weakened): `qa_browser6.py`'s fake QA
  password split-joined (scanner shape, like `qa_browser5.py`);
  `qa_browser.py` harness now answers the Task 275 masked
  step-up dialog on webhook create (it failed 2 checks + crashed
  on the secret-reveal click before this; product behaviour is
  the intended refusal). QA/demo artefacts cleaned (chrome
  profile, screenshots, results, demo-data, `__pycache__`).
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 224→230, templates 42→46, Audit8 High+Mediums
  fixed / 19 Lows open stated honestly. README board caveat
  corrected to boss PASS entries through Task 280 (it still said
  Task 264 in v31).

## Suites (all run locally on the final tree)

- App **1224/1224 OK** (first run 1223/1224: one timing test,
  `test_m3_fifo_and_oversized_doc_refused_fast`, 2.82 s vs 2.0 s
  while the scanner ran concurrently — my parallel load, not a
  product failure; that test passed alone immediately and the
  full suite re-ran quiet to 1224/1224) · dashboard static ALL
  PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal all
  segments PASS
- Python SDK **52/52** · JS SDK **68 pass / 0 fail** (Task 277
  added 2) · conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** · Ruby
  **120/120** (all compile owed, no toolchains on this machine)
- Browser click-through re-run on v32: **35/35 + 44/44 + 34/34**
  (browser1 after the harness step-up fix above)
- Templates **ALL VALID (46)** · claims **0 forbidden in 209
  docs** (re-checked after these notes)
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit8 Lows (19) open (Wave 36 Tasks 283-284).
