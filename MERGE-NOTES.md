# Merge v117 notes — Task 685 (Wave 121, 2027-01-01, UNCOUNTED)

Canonical v117 built from canonical v116
(`wave120/task681-merge-v116/repo`, board 440/10,000, Blocked: 1,
Rejected: 24), merging Wave 120 counted branches Task 683
(Audit35 Mediums fix) and Task 684 (settings-health overview).
Both branches were based on canonical v115, so both were merged
3-way against that base. Tasks 681 (merge v116) and 682
(clean-clone) uncounted, no PASS entries. Routine merge,
**uncounted**. Nothing pushed by this task (boss pushes); repo
is LIVE at https://github.com/Kunal650/gharbase. Users 0,
revenue ₹0, cost ₹0. v2–v116 notes alongside.

## Board (generated, not typed)

**442 / 10,000 tasks passed (4.42%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 920 entries,
head `adc301d187fd`; open-books head `52bae3bb7347`. Tasks 683
and 684 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE120-REPORT.md` boss verdicts (440 + 2 = 442; seq 917–920).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit35 Mediums fixed canonical, Lows open.**

## Merged

- **683 Audit35 Mediums 2/2** (md/txt svg image-embed scan CPU
  64,000 embeds 45.2s → 0.4s; next leak shapes across the
  shared scrub table in all four mirrors, live jobs refusing
  next payloads at enqueue; Audit35 Lows 11 still open).
- **684 settings-health overview** (Hindi
  `#/settings-health-overview`, admin-only, counts/rates/
  posture only, names/emails/addresses/row data never stored
  or rendered, zero backend changes).
- Docs synced 440→442 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit35 status now
  Mediums fixed, Lows open). Boss scanner-comment fix in v94
  `tools/scanner.py` kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 684, then 683, above Wave 119.
  Dashboard `app.js`/`index.html` naive 3-way conflicted at
  shared anchors (i18n lines, state/nav/clearers, function
  bodies), so the settings-health section was rebuilt
  sequentially on v116: i18n segments inserted after the
  machine-health segments in all three locales, state/nav/
  route/clearers after their machine-health counterparts
  (`clearShhOv` in `clearPerUserState` alongside clearMhOv/
  clearAhOv/clearShOv), 41/41 sections, `node --check` OK, no
  conflict markers, pinned by
  `tests/test_merge_v117_regressions_task685.py`.
- Stale board pins 440→442 (20 merge-regression files);
  dashboard section pin 40→41.
- One superseded pin updated to stronger behaviour (found by
  full suite, fixed + re-run green): `passkey_id` is now a
  credential payload key under the Audit35 widening, so
  `test_audit19_platform_lows_task487` pins it refused
  instead of innocent.
- App suite in 4 parallel chunks: **4,116 tests** —
  1045/14 failures, 1058/6, 1007/15+1 error, 1006/4+1 error,
  under extreme shared-VM parallel load (load average ~10).
  Apart from the superseded pin above, all failures are
  timing bounds (PDF/OOXML/scanner fast shapes), a CLI
  subprocess timeout, or fuzz board warm-up timeouts, v95–v116
  same class, not a merge regression. Isolated re-run of the
  35 failed methods: 34/35 green; fuzz small-run board
  timeout remained; no bound raised.

## Suites

New 683/684 + regressions + related 43/43 · static ALL PASSED ·
`node --check` OK · tools 134/134 · pilot 19/19 ·
Python SDK 52/52 · JS 78 pass · conformance rc=0 (JS 82/82) ·
Dart/Go/PHP/Ruby unchanged from v116 (no local toolchains, CI
runs them) · templates 78 ALL VALID · claims 0/439 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · **scanner clean incl.
`--no-exemptions` full tree (1,158 files), exit code 0
checked directly (4-worker parallel, both modes, all
chunks rc=0; first scan attempt was interrupted by a
runtime restart and the affected chunks re-run in full)** · CI jobs
exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 685 timed out on board cold-fold
(`GET /api/v1/board`), same known class; board cold-fold
perf still needs a real fix, no bound raised.

## Remaining blockers (unchanged)

Launch gate 17/24 (IP India, contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag), Task 100 BLOCKED, Audit35 Lows open,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers passed,
gate unchanged).

**Nothing pushed — boss syncs v117 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.**
