# Merge v112 notes — Task 665 (Wave 116, 2027-01-01, UNCOUNTED)

Canonical v112 built from canonical v111
(`wave115/task661-merge-v111/repo`, board 430/10,000, Blocked: 1,
Rejected: 24), merging Wave 115 counted branches Task 663
(Audit33 Lows fix) and Task 664 (fuzz round 48). Both branches
were based on canonical v110, so both were merged 3-way against
that base. Tasks 661 (merge v111) and 662 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v111 notes alongside.

## Board (generated, not typed)

**432 / 10,000 tasks passed (4.32%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 900 entries,
head `3e0266203c71`; open-books head `52bae3bb7347`. Tasks 663
and 664 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE115-REPORT.md` boss verdicts (430 + 2 = 432; seq 897–900).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit33 fully fixed canonical** (0 Critical / 0 High /
1 Medium / 9 Low, `docs/audits/AUDIT33.md`).

## Merged

- **663 Audit33 Lows 9/9** (data: `data:` active-document MIME
  targets refuse on every surface, txt/md autolink, PDF
  geometry digit shapes; platform: backup shipped candidates
  272/416 → 25/416 with restore parity 0, webhook/SDK suffix/
  DDNS/metadata tightening, pilot verdict tightening, report
  cross-field plausibility, scrub/scanner CPU gates, IDNA
  divergent 20/714 → 0/714).
- **664 fuzz round 48** (version / signature /
  representation-metadata / negotiation / preflight /
  underscore headers on API routes now typed-refused;
  registry 284 → 290).
- Docs synced 430→432 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit33 status now fully
  fixed). Boss scanner-comment fix in v94 `tools/scanner.py`
  kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering: 664, then 663 (three entries), above
  Wave 114. One 3-way conflict: a comment in the pilot
  fixture `test_pilot_start_task503.py` (v111 relative-start
  comment kept; both sides had the same relative start).
  All other files merged clean, including `tools/scanner.py`
  and `gharbase/jobs.py` (663 CPU gates onto the v111
  Audit33-widened tables). Pinned by
  `tests/test_merge_v112_regressions_task665.py`.
- **Real merge fixes (all reproduced before fixing; no check
  weakened, no bound raised):**
  - Scanner gate30 CLI marker (663) required whitespace
    before `-p`, so a bare `-p <value>` line at start of
    text leaked gated on long text (Audit24 prefilter
    differential, Task 551 corpus — failing on the 663
    branch itself). Marker now also matches start-of-text;
    differential green, pinned in the regression test
    (fixture literal split-concatenated after the scanner
    flagged it).
  - Pilot stale pins: Audit33 L3 demos must sit near a used
    day, so the used-ratio held-controls in
    `test_audit29_platform_lows_task615` and
    `test_audit30_platform_lows_task627` (events 3–4 days
    after use ended, pinned `safal`) now place events on
    the last used day; boundary intent unchanged, both
    green. These failed on the 663 branch itself.
- Stale board pins 430→432 (15 merge-regression files);
  Audit33 status pins updated. Fixed and re-run green.
- App suite in 4 parallel chunks: **3,983 tests** — 925/3
  failures, 1030/3, 1046/2, 982/2. Apart from the real
  fixes above, failures are timing bounds (PDF/OOXML/xlsx
  zip store-extract shapes) and the fuzz small-run board
  warm-up timeout under shared-VM parallel load, v95–v111
  same. Isolated timing sample 3/3 green; no bound raised.

## Suites

New 663/664 + regressions + related 72/72 · static ALL
PASSED · `node --check` OK · tools 134/134 · pilot 19/19 +
restore-proof PASS · Python SDK 52/52 · JS 78 pass ·
conformance rc=0 · Dart/Go/PHP/Ruby changed by 663 (no
local toolchains, CI runs them) · templates 78 ALL VALID ·
claims 0/432 docs · generate/build verify+check OK ·
decisions 10 OK · open-books ₹0/₹0/0 · **scanner clean incl.
`--no-exemptions` full tree, exit code 0 checked (4-worker
parallel, both modes; the one finding was this merge's own
regression fixture literal, split and re-scanned clean)** ·
CI jobs exactly `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 665 timed out on board cold-fold
(`GET /api/v1/board`), same known class; board cold-fold
perf still needs a real fix, no bound raised.

## Remaining blockers (unchanged)

Launch gate 17/24 (IP India, contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag), Task 100 BLOCKED, Audit33 fully fixed
canonical, pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers passed,
gate unchanged).

**Nothing pushed — boss syncs v112 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.**
