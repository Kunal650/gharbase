# Merge v118 notes — Task 689 (Wave 122, 2027-01-01, UNCOUNTED)

Canonical v118 built from canonical v117
(`wave121/task685-merge-v117/repo`, board 442/10,000, Blocked: 1,
Rejected: 24), merging Wave 121 counted branches Task 687
(Audit35 Lows fix) and Task 688 (fuzz round 50). Both branches
were based on canonical v116, so both were merged 3-way against
that base. Tasks 685 (merge v117) and 686 (clean-clone)
uncounted, no PASS entries. Routine merge, **uncounted**.
Nothing pushed by this task (boss pushes); repo is LIVE at
https://github.com/Kunal650/gharbase. Users 0, revenue ₹0,
cost ₹0. v2–v117 notes alongside.

## Board (generated, not typed)

**444 / 10,000 tasks passed (4.44%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1 · Rejected: 24** — ledger 924 entries,
head `e82441c0dfa8`; open-books head `52bae3bb7347`. Tasks 687
and 688 appended ASSIGNED+PASS via `ledger.append_entry` from
`WAVE121-REPORT.md` boss verdicts (442 + 2 = 444; seq 921–924).
BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly/HEAD-ANCHORS
regenerated; generate_public --check/--verify OK.
**Audit35 fully fixed canonical** (Mediums v117, Lows v118).

## Merged

- **687 Audit35 Lows 11/11** (fuzz48/49 header refusal hoisted
  above static/health/public dispatch; PDF FlateDecode bounded
  decompression; zip-inner execution-by-position refusals;
  page-box digit-run evasion fail-closed; CSV delimiter-embedded
  formula quote-marking; XLSX macro refusal; backup next secret
  excludes + restore parity 3,114/3,635 → 1/3,635; webhook/SDK
  next suffix/DDNS/metadata refusals across all six SDKs;
  pilot/report combined-next tightening; jobs/scanner
  passkey-dense CPU gates).
- **688 fuzz round 50** (async-schedule / retention-TTL /
  privacy-encrypt / callback-notify / concurrency-lock /
  audit-reason / force-bypass headers typed-refused; registry
  296 → 303).
- Docs synced 442→444 (README/SECURITY/LAUNCH-GATE/VERSIONING/
  release-notes/tag-checklist/Hindi FAQ, `qa_browser6.py`
  board expectation; README/SECURITY Audit35 status now fully
  fixed). Boss scanner-comment fix in v94 `tools/scanner.py`
  kept. No check weakened.

## Conflicts / merge fixes

- CHANGELOG ordering only: 688, then 687, above Wave 120.
- `gharbase/app.py` union (pinned by
  `tests/test_merge_v118_regressions_task689.py`): Task 688's
  fuzz50 header set landed in Task 687's hoisted refusal block,
  so those headers are 400 on every route (health, static
  shell, unknown paths), not only `/api/v1` — live-probed at
  merge (health plain 200, health + X-Async 400, shell +
  X-TTL 400, unknown + X-Force 400, unknown plain 404).
- Jobs/scanner provider CPU gate union: Task 683's new
  distinct provider prefixes (dp.sa./hvb./pul-/sqa_/squ_/
  ico-) are arm-initial in the provider regex, so Task 687's
  boundary gate stays an exact necessary condition; the
  non-initial trigger tuple is unchanged.
- Superseded pin updated to stronger behaviour (found by full
  suite, fixed + re-run green): `outline` is now a refused
  suffix under Audit35 L2, so
  `test_audit33_platform_a_lows_task663` pins it refused
  instead of legal; stale board pins 442→444 (21 files).
- One union regression fixed, not pinned away: Task 687's
  webhook invalid-`xn--` refusal also refused `xn--fa-hia`
  (sharp-s), which Python's IDNA2003 codec rejects on
  round-trip but which is the correct distinct domain
  (Audit20 pin). The check now accepts an exact punycode
  round-trip to a non-ASCII label with no control/space/dot
  characters; `xn--2`/`xn--b`/`xn--n3h2` still refuse.
- App suite in 4 parallel chunks: **4,157 tests** —
  1069/7 failures+9 errors, 962/4, 1070/1+1, 1056/1, under
  shared-VM parallel load. Apart from the superseded pin and
  the `xn--` union fix above, all failures are timing bounds
  (PDF/OOXML/scanner fast shapes) or board cold-fold timeouts,
  v95–v117 same class, not a merge regression. Isolated
  re-run of the 12 timing/fuzz methods: 11/12 green, fuzz
  small-run board timeout remained; Audit4 board module
  isolated 14/15, one board timeout; no bound raised.

## Suites

New 687/688 + regressions + related 70/70 · Audit33/Audit20/
Audit35-platform re-run 36/36 · static ALL PASSED ·
`node --check` OK · tools 134/134 · pilot 19/19 ·
Python SDK 52/52 · JS 78 pass · conformance rc=0 (JS 82/82) ·
Dart/Go/PHP/Ruby changed by Task 687 (no local toolchains, CI
runs them) · templates 78 ALL VALID · claims 0/440 docs ·
generate/build verify+check OK · decisions 10 OK ·
open-books ₹0/₹0/0 · scanner clean incl. `--no-exemptions`
full tree, exit code 0 checked directly · CI jobs exactly
`[test, sdk-dart, sdk-go, sdk-php, sdk-ruby]`.
Live QA and fuzz seed 689 timed out on board cold-fold
(`GET /api/v1/board`), same known class; board cold-fold
perf still needs a real fix, no bound raised.

## Remaining blockers (unchanged)

Launch gate 17/24 (IP India, contact/conduct emails,
phone/screen-reader, boss clean-clone of final tree, launch
decision, no tag), Task 100 BLOCKED, Audit35 fully fixed
canonical, pilot startable not started, users 0, ₹0/₹0.
Flag: Padding Audit 6 overdue (Task 550/600 triggers passed,
gate unchanged).

**Nothing pushed — boss syncs v118 to the push tree, scans by
exit code directly, commits, pushes, and verifies CI.**
