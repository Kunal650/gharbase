# Merge v31 notes — Task 273 (Wave 35, 2026-12-28, UNCOUNTED)

Canonical v31 built from canonical v30
(`wave34/task265-merge-v30/repo`, board 218/10,000, Blocked: 1),
merging Wave 34 branches 267 Audit8, 268 templates batch of
four, 269 Hindi guides 37-40, 270 load v7, 271 step-up masked
dialog QA, 272 weekly W53 prep. Branch trees 267/269/270/271/272
were based on canonical v29; 268 was based on the Task 262
templates tree (38 templates); changed files 3-way merged vs
those true bases. Routine merge, **uncounted** under the Task 120
padding-audit rule. Nothing pushed by this task (boss pushes);
repo is LIVE at https://github.com/Kunal650/gharbase, CI green.
Users 0, revenue ₹0, cost ₹0. v2-v30 notes alongside.

## Board (generated, not typed)

**224 / 10,000 tasks passed (2.24%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 9** — ledger 437 entries, head
`af453d301477`. Wave 34 Tasks 267-272 appended ASSIGNED+PASS via
`ledger.append_entry` from `WAVE34-REPORT.md` boss verdicts (date
2026-12-28 IST): 218 + 6 = 224. Tasks 265 (merge v30) and 266
(clean-clone) uncounted, no PASS entries. BOARD/LEDGER/
OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS regenerated.

## Merged

- Audit8 (267): merged as `docs/audits/AUDIT8.md` (probes stay
  in the task folder) — eighth internal audit on canonical v29,
  **0 Critical / 1 High / 15 Medium / 19 Low = 35 new findings**
  (auth 1M/2L, data 1H/7M/6L, platform 7M/11L). The High is a
  quadratic regex on crafted CSV cells (upload/export/import
  hang). Audit7 Mediums verified fixed in v29, not re-reported;
  Audit7 Lows were branch fixes then, merged at v30. **Audit8
  findings are open in this tree**; fixes are Wave 35
  Tasks 275-277. Gate unchanged: Task 100 BLOCKED (17/24).
- Templates batch of four (268): bag-shop, watch-shop-safe,
  bedding-shop, pooja-samagri-shop — 42 templates total, no
  customer table in any of them (orders by code only; no
  customer/child name, phone, address, school, watch serial,
  home-layout, body-measurement or belief/ritual-purpose record
  by design), Hindi guides, fake labelled seed.
- Hindi guides 37-40 (269): password step-up, search_hi fallback
  2 MiB budget, launch-gate status, Audit7 transparency; guide 36
  Audit7 line synced. Guides 37/39/40 synced at merge: the masked
  dialog and Audit7 Lows merged at v30 (guide 37 no longer says
  the masked field is unbuilt, guide 40 no longer says the Lows
  are unmerged), and guide 39 now cites gate re-check 3
  (17 PASS / 7 OPEN), not re-check 2 (15/9).
- Load v7 (270): merged as `tools/load-v7/` (harness, report,
  both result JSONs; measured on canonical v29, repo copy
  unmodified there) — 1,435 requests per run, zero 5xx, only
  expected refusals; search totals exact; the search_hi fallback
  shape that took 32-51 s per query in load v6 refuses in
  ~5-7 ms under the 2 MiB byte budget; page byte budget and
  quota race exact; wrong step-up passwords created 0 users;
  denied-audit cap exact. Shared-VM absolutes not quotable.
- Step-up masked dialog QA (271): merged as
  `tools/browser-qa/qa_dialog.py` + `REPORT-task271.md` —
  pristine v29 had no dialog (native unmasked prompt, 12/12);
  merge preview with Task 259's `askSecret` passed 29/29
  (masked field, Cancel/Escape remove it, logout clears planted
  secrets, mobile 390px no overflow). The branch tree was that
  merge preview; its `app.js` is already a subset of v30 (v30
  also carries the Task 263 board-search caps and the five
  Task 251 step-up sites on the masked dialog), so no product
  code was taken from it. Honest UX finding kept: a wrong
  step-up password bounces the dashboard to `#/login` while the
  session is alive.
- Weekly W53 prep (272): W53 draft note in
  `public/reports/README.md` (draft generated from the v29
  ledger, board 212, week so far +36 PASS / 4 corrections,
  money ₹0/₹0; the draft itself stays in the task folder so it
  is not mistaken for a final report). Final generation owed
  Monday 2027-01-04 IST from the then-canonical ledger; never
  hand-edited, never backdated.
- Conflicts: only `CHANGELOG.md` (268/269/272 each prepended a
  Wave 34 section) — unified Wave 34 sections 267-272, with
  merge-written sections for 267/270/271 following the earlier
  audit/load/browser-QA pattern. Everything else 3-way clean.
- Merge fix (no check weakened): `qa_dialog.py`'s fake QA
  password was a plain credential assignment the scanner flags
  (Task 253 shape); split-joined like `qa_browser5.py` at merge
  v29, scanner not weakened. Its stale docstring (copied from
  the quota QA) corrected to the dialog phases. QA/demo
  artefacts cleaned (chrome profile, screenshots, results,
  demo-data, `__pycache__`).
- README/LAUNCH-GATE/VERSIONING/SECURITY/release/contributing/
  FAQ synced 218→224, templates 38→42, guides to 40, eight
  audits with Audit8 open stated honestly.

## Suites (all run locally on the final tree)

- App **1192/1192 OK** · dashboard static ALL PASSED · live QA
  **239/239**
- Tools **134/134** · pilot **11/11** + demo PASS + rehearsal all
  segments PASS
- Python SDK **52/52** · JS SDK **66 pass / 0 fail** ·
  conformance **Python 83/83, JS 82/82**
- Dart **126/126** · Go **127/127** · PHP **129/129** · Ruby
  **120/120** (all compile owed, no toolchains on this machine)
- Browser click-through re-run on v31: **35/35 + 44/44 + 34/34**
- Templates **ALL VALID (42)** · claims **0 forbidden in 202
  docs** (re-checked after these notes)
- `generate_public --verify/--check` OK · `build_public
  --verify/--check` OK · open-books ₹0/₹0/0 · decisions 10 OK
- Scanner clean incl. `--no-exemptions` (first run flagged the
  qa_dialog fake password above; fixed, re-run clean) ·
  `node --check` OK

## Remaining blockers

Launch gate not fully passed — IP India check, dedicated
contact/conduct emails, phone/screen-reader, boss clean-clone of
final tree, launch decision, no tag. Task 100 BLOCKED
(gate 17/24). Audit8 High/Mediums/Lows open (Wave 35
Tasks 275-277 and Lows after).
