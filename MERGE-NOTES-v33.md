# Merge v33 notes — Task 289 (Wave 37, 2026-12-28, UNCOUNTED)

Canonical v33 built from canonical v32
(`wave36/task281-merge-v32/repo`, board 230/10,000, Blocked: 1),
merging Wave 36 branches 283 Audit8 Lows batch 1, 284 Audit8
platform Lows, 285 Audit8 final re-audit, 286 templates batch
of four, 287 Hindi guides 41-44, 288 load v8. Branch trees
283/284/287/288 were based on canonical v31; 286 was based on
the Task 279 templates tree (46 templates); changed files
3-way merged vs those true bases. Routine merge, **uncounted**
under the Task 120 padding-audit rule. Nothing pushed by this
task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue ₹0, cost ₹0. v2-v32 notes alongside.

## Board (generated, not typed)

**236 / 10,000 tasks passed (2.36%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 461 entries, head
`b266d2dd8b4d`. Wave 36 Tasks 283-288 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE36-REPORT.md` boss verdicts (date
2026-12-28 IST): 230 + 6 = 236. Tasks 281 (merge v32) and 282
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit8 Lows batch 1 (283): data L1-L6 fixed — quote-aware CSV
  formula scan (benign `"a,=b"` allowed, cross-delimiter formula
  shapes still refused), `search_hi` identical-filter dedupe +
  id-equality budget narrowing, bounded SSE topic sequence ids,
  `AUTOINCREMENT` row ids on new tables (existing tables keep
  plain INTEGER PRIMARY KEY until recreated), sparse CSV preview
  plan rows, `.md` uploads (direct and inside zip) get the
  `.txt` formula scan. Auth L1/L2 were already fixed in Task 275
  (canonical v32), not duplicated.
- Audit8 platform Lows (284): L1-L11 fixed — scanner exemption
  tracking by exact value, nested symlinked dirs scanned
  (cycles reported), `tests/../` exemption path normalised,
  hex-padding mobile exemption narrowed to hash lengths;
  RecursionError contained in scheduler, hooks and the Python
  SDK JSON boundaries; jobs/hooks/webhook shape validation
  typed; backup-copy never-overwrite placement + 0600
  tightening; board cache singleflight; retention ignores
  future-dated plants; Python SDK upload cap + `iter_rows`
  page bound; decisions migrate via unpredictable temp,
  symlinked path refused. **Audit8 is now fully fixed in
  canonical (1 High + 15 Mediums at v32, 19 Lows at v33).**
- Audit8 final re-audit (285): merged as
  `docs/audits/AUDIT8-FINAL-REAUDIT.md` — v31 snapshot, all 35
  open there, High+Medium branches verified 16/16, Lows
  batches still parallel then. Kept historical; v32/v33
  supersede it.
- Templates batch of four (286): tile-shop, plywood-shop,
  glass-shop-safe, crockery-shop — 50 templates total, no
  customer table in any of them (orders by code only; no
  customer name, phone, address, home-layout/measurement or
  event/guest record by design), Hindi guides, fake labelled
  seed.
- Hindi guides 41-44 (287): step-up extension, spreadsheet-
  formula safety, templates, Audit8 transparency; guides
  41/42/43/44 merge-pending wording synced at merge (step-up
  extension and formula fix canonical since v32, templates
  50, Audit8 fully fixed), guide 37 points to guide 41.
- Load v8 (288): merged as `tools/load-v8/` (harness, report,
  results) — measured on canonical v31: 1,498 phased requests
  per run, 0 connection errors, zero 5xx, CSV/search/quota
  shapes exact; the Audit8 High was still live in v31 then
  (bounded probe), fixed in v32. Shared-VM absolutes not
  quotable.
- Conflicts (2): `tools/scanner.py` — kept Task 277's Audit8
  M7 joined-variant + base64 cross-line scan, with Task 284's
  exact-value suppression (`seen_exact`, hashed) instead of
  redaction-keyed suppression, and both import sets
  (base64/binascii/hashlib); `docs/hi/37-step-up-password.md`
  — union of the v32 Audit8-extension line and guide-41
  pointer. `CHANGELOG.md` Wave 36 sections 283-288 unified by
  hand, with merge-written sections for 285/288 following the
  earlier re-audit/load pattern.
- Merge fix (no check weakened): stale board counts in
  `docs/hi/15-faq.md` and `docs/contributing/README.md`
  230→236 (app suite caught the FAQ one:
  `test_l17_faq_matches_board`); QA/demo artefacts cleaned
  (chrome profile, screenshots, results, demo-data,
  `__pycache__`).
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 230→236, templates 46→50, guides to 44, Audit8
  fully fixed stated honestly.

## Suites (all run locally on the final tree)

- App **1267 tests: 1 failure on first full run**
  (`test_l17_faq_matches_board`, stale 230 in FAQ — merge fix
  above; that test re-ran green immediately; the other 1266
  passed in the same run) · dashboard static ALL PASSED ·
  live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal all
  segments PASS
- Python SDK **52/52** · JS SDK **68 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** · Ruby
  **120/120** (all compile owed, no toolchains on this machine)
- Browser click-through re-run on v33: **35/35 + 44/44 + 34/34**
- Templates **ALL VALID (50)** · claims **0 forbidden in 220
  docs** (re-checked after these notes)
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24).
