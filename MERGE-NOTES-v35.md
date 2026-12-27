# Merge v35 notes — Task 305 (Wave 39, 2026-12-28, UNCOUNTED)

Canonical v35 built from canonical v34
(`wave38/task297-merge-v34/repo`, board 242/10,000, Blocked: 1),
merging Wave 38 branches 299 Audit9 auth Mediums, 300 Audit9
data Mediums, 301 Audit9 platform Mediums, 303 templates batch
of four, 304 Padding Audit 3. Task 302 (snapshot re-audit) was
uncounted and not merged. Branch trees 299/300/301 were based
on canonical v33; 303 was based on the Task 292 templates tree
(54 templates); changed files 3-way merged vs those true
bases. Routine merge, **uncounted** under the padding-audit
rule. Nothing pushed by this task (boss pushes); repo is LIVE
at https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2-v34 notes alongside.

## Board (generated, not typed)

**239 / 10,000 tasks passed (2.39%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 17** — ledger 491 entries,
head `d78c257473c1`. Wave 38 Tasks 299, 300, 301, 303, 304
appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE38-REPORT.md` boss verdicts (date 2026-12-28 IST), plus
8 CORRECTION de-count entries (Tasks 206, 215, 230, 231, 254,
272, 278, 295) per Padding Audit 3: 242 + 5 − 8 = 239.
Tasks 297 (merge v34), 298 (clean-clone) and 302 (snapshot
re-audit) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit9 auth Mediums (299): API-key step-up now judges
  canonical scopes (`admin` / `ADMIN:*` / padded spellings
  cannot bypass) and finite TTL over 365 days needs step-up
  like never-expiring, on create and rotate; every in-session
  password proof shares one per-account failure budget
  (login threshold/window/backoff, in-flight reservation,
  locked = 429 even with the right password); disabling a
  backup schedule or lowering retention needs step-up
  (dashboard masked dialog). Hindi guide 41 updated.
- Audit9 data Mediums (300): `search_hi` verify is linear
  (`instr` + word-boundary UDF, no quadratic LIKE/GLOB);
  quota charges NULL/reference/unique columns and an 8-byte
  per-column minimum (measured-shape estimates, guide 34
  synced); per-insert full scans removed (indexes + per-chunk
  quota check); OOXML rels bounded quote-aware walk; zip
  inner scan counted against caps before scanning.
- Audit9 platform Mediums (301): jobs claim selects ids only
  with registered-name filter (unregistered due jobs never
  fetched); board fold semantics unified across runtime and
  tools (superseded-correction and correction-created PASS
  handled identically); JSONL append writes a missing
  trailing newline first; JS SDK SSE reconnect budget resets
  only on a stable connection.
  **Audit9 Mediums (12/12) are now fixed in canonical;
  18 Lows remain open.**
- Templates batch of four (303): chai-stall, juice-shop-safe,
  photo-studio-safe, computer-shop-safe — 58 templates total,
  no customer table in any of them (orders by code only; no
  customer name, phone, address, health/allergy, photo/face/
  identity or serial-number/password/data record by design),
  Hindi guides, fake labelled seed.
- Padding Audit 3 (304): merged as
  `docs/audits/PADDING-AUDIT-3-task304.md` — Tasks 187–296:
  work real, merge/clean-clone discipline held, but audit
  cycle 42.9% of counted tasks and the Task 224 snapshot
  rule broken four times. 8 de-counts accepted by the boss
  and recorded above as CORRECTION entries; snapshot
  re-audits, weekly drafts, correction-applying and
  no-change gate re-checks are uncounted from now on.
- Conflicts (3): `gharbase/auth.py` — Task 293 (v34,
  `StepUpFailed`) vs Task 299 (step-up lockout): kept 299's
  budget/reservation logic, wrong/empty/inactive proof raises
  `StepUpFailed` so the login-bounce fix survives.
  `docs/hi/41-step-up-vistar.md` — union of 299 lockout text
  and 293 bounce-fixed text (stale known-bug wording dropped).
  `CHANGELOG.md` Wave 38 sections 299–304 unified by hand.
  `gharbase/app.py` and dashboard `app.js` 3-way merged clean.
- Merge fixes (no check weakened): stale ever-rejected count
  in `tests/test_board_evercounts_task221.py` 9→17 (app suite
  caught it; that module re-ran green, full suite not re-run
  after the one-line test fix); stale board counts 242→239
  and templates 54→58 in README, LAUNCH-GATE, VERSIONING,
  SECURITY, Hindi FAQ, contributing pack and release-notes
  draft; Audit9 Mediums-fixed/Lows-open stated honestly.
  QA artefacts cleaned (chrome profile, screenshots,
  data-qa, `__pycache__`).

## Suites (all run locally on the final tree)

- App **1322 tests, 1 failure first full run**
  (`test_shipped_board_ever_counts`, stale 9 vs 17 after the
  de-counts; fixed, module re-ran 2/2 OK, other 1321 passed
  same run; full suite not re-run after the one-line test
  fix) · dashboard static ALL PASSED · live QA **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal
  all segments PASS
- Python SDK **52/52** · JS SDK **69 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** · Ruby
  **120/120** (all compile owed, no toolchains on this machine)
- Browser click-through re-run on v35: **35/35 + 44/44 + 34/34**
- Templates **ALL VALID (58)** · claims **0 forbidden in 234
  docs** (re-checked after these notes)
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` · `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone
of final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit9 Lows (18) open.
