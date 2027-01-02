# Merge v126 notes — Task 721 (Wave 130, 2027-01-02, UNCOUNTED)

Canonical v126 built from canonical v125
(`wave129/task717-merge-v125/repo`, board 458/10,000, Blocked: 1,
Rejected: 24), merging Wave 129 counted branches Task 719
(Audit38 Platform Medium fix) and Task 720 (webhook
delivery-reach overview). Both branches were based on canonical
v124, so both were merged 3-way against that base. Tasks 717
(merge v125) and 718 (clean-clone) uncounted, no PASS entries.
Routine merge, **uncounted**. Nothing pushed by this task
(boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase.
Users 0, revenue ₹0, cost ₹0. v2–v125 notes alongside.

## Board (generated, not typed)

**460 / 10,000 tasks passed (4.6%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 956 entries,
head `62c1e5f53133`; open-books head `52bae3bb7347`. Tasks 719
and 720 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE129-REPORT.md` boss verdicts (458 + 2 = 460; seq 953–956).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit38 Medium fixed canonical** (Task 719; Lows 11 open).
Audit36 and Audit37 fully fixed canonical.

## Merged

- **719 Audit38 Platform Medium M1 fix** (shared shape table
  extended identically in audit_log/scanner/board/jobs mirrors;
  counted probe sections to 0, providers 52: 15 imperfect /
  14 all-leak → 3/3 deliberate generic/public site-key
  remainder; live jobs 91/92 refused at enqueue).
- **720 Webhook delivery-reach overview** (Hindi
  `#/webhook-delivery-overview`, admin-only, counts/rates/
  times-only over webhook aggregate, table list, latest-50
  audit webhook events and admin health disk state; webhook
  names, addresses, hosts, table/field names and secrets
  never stored or rendered; zero backend changes).
- Docs synced 458→460 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit38 status now
  Medium fixed Task 719, Lows open). Boss scanner-comment fix
  in v94 `tools/scanner.py` kept. No check weakened.
  Stray `verify2.log` artefact from the v125 tree removed.

## Conflicts / merge fixes

- CHANGELOG ordering: 720, then 719, above Wave 128.
  Dashboard union rebuilt sequentially (v125 + 720 additions
  at anchors, i18n merged by key 63/language, 47/47 sections,
  `clearWhdOv` in `clearPerUserState` alongside `clearBrOv`),
  `node --check` OK, no conflict markers, pinned by
  `tests/test_merge_v126_regressions_task721.py`.
  audit_log/board/jobs/scanner 3-way merges clean.
- Stale board pins 458→460 and dashboard section pin 46→47
  (open and close counts), re-run green. Superseded pin
  updated to stronger behaviour: Audit16 scanner negatives
  (the Resend prefix shape is now flagged, Task 719).
- App suite in 4 parallel chunks: **4,296 tests** —
  1115/8+7, 1057/4, 1042/7, 1082/1 failures+errors under
  shared-VM parallel load. Apart from the superseded pin
  above, failures are timing bounds (PDF/OOXML/scanner fast
  shapes), board-route timeouts and the fuzz small-run board
  warm-up timeout, v95–v125 same class, not a merge
  regression. Isolated re-run of 18 non-board/fuzz failed
  methods: 15/18 green, 3 timing methods still marginal
  under continuing shared load; no bound raised.

## Verification

- New 719/720 + regressions + related 35/35 · static ALL
  PASSED · `node --check` OK · tools 134/134 · pilot 19/19
  · Python SDK 52/52 · JS 78 pass · conformance rc=0
  (JS 82/82) · Dart/Go/PHP/Ruby unchanged from v125 (no local
  toolchains, CI runs them) · templates 78 ALL VALID
  · claims 0/451 docs · generate/build verify+check OK ·
  decisions 10 OK · open-books ₹0/₹0/0 · scanner clean
  incl. `--no-exemptions` full tree, exit code 0 checked
  directly (4-worker parallel, both modes, all chunks
  rc=0; MERGE-NOTES.md included in the scanned tree) ·
  CI jobs exactly
  `[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
- Honest limits: live QA and fuzz seed 721 timed out on
  board cold-fold (`GET /api/v1/board`); board cold-fold
  perf still needs a real fix, no bound raised.

## Remaining blockers

Launch gate 17/24, Task 100 BLOCKED, Audit38 Lows 11 open,
pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers
passed, gate unchanged).
