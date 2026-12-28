# Task 361 — Load v14 milestone on canonical v40

Board **269/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave44/task346-merge-v40/repo` clean; pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v14.py`; results `results-canonical-v40.json`,
`results-canonical-v40-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg at full-run starts ~7.0 / ~6.5, parallel
Wave 45 agents running): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs/upload` rates raised
in-process so step-up 429s isolate the per-account lockout and
board-doc/upload shapes are not bucket-capped; owner row cap
lowered in-process for race phase only; background jobs not
started; fake data, throwaway DB deleted. Webhook test act NOT
run (it would call an external URL).

v14 = v13 shapes re-run on v40 as regression (Audit10 fully
fixed canonical: Mediums since v39, Lows 14/14 Task 339 in v40;
guides 64, fuzz7, SDK compile fixes Task 345) plus new phases
proving Audit10 Low fixes under load: Auth L1 report-schedule
step-up, Data L1 comparison filter + unindexed sort concurrent.

## Results (full + repeat, both)

- **2,250 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 100×400 scan-budget
  refusal ×25, 20×400 encoded-PDF, 200×413 quota race,
  15×401 step-up (5 extended + 10 burst), 40×429 lockout.
  (Probe requests outside phased count: identical-50 now 400,
  distinct-50 400, schedule-disable-no-password 401.)
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single + ×25 (100/100).
- **Aggregate scan budget:** 50 identical contains now **refused
  400** both runs (~2–3 ms shape) — v40 merge fix enforces raw
  filter caps before identical-filter dedup (v39 shape was
  200 total 400); 10 distinct → 200 total 0; 50 distinct →
  refused 400 `validation` ~2 ms shape; ×25 100/100 refused.
- **Quota exact:** writers ×25 500/500; lowered-cap race exactly
  **50×201 + 200×413** both runs; `GET /quota` ×25 100/100;
  final writes rows 650 both runs.
- **Extended step-up under load:** webhook create ×10 10/10,
  rotate ×10 10/10, audit export ×10 10/10,
  deactivate+activate 200/200. Five wrong extended proofs → all
  401 `step_up_failed`, no webhook deleted; correct proof clears
  shared budget; delete ×5 5/5, 5 remain.
- **Step-up lockout:** correct ×10 concurrent 20/20; wrong burst
  50 → exactly **10×401 + 40×429** both runs; correct while
  locked → 429 `rate_limited`, Retry-After 61; session alive;
  login unaffected. Users total 21.
- **Public board/docs:** `GET /api/v1/board` ×25 100/100 both
  runs (board probe: tasks_passed 269, users 0). Verified-doc
  cold single: BOARD.md ~1.0/~1.3 s shape, LEDGER.md
  ~1.0/~1.4 s shape under parallel-agent load. Warm concurrent:
  BOARD.md ×25 100/100, LEDGER.md ×10 20/20, zero 5xx.
  Cold-cache single-flight is Wave 44 Task 350, not in v40;
  stampede shape from v12 smoke stands until that merges.
- **Mixed** search/write/quota ×25: 300/300 both runs.
- Scanner `--no-exemptions` clean; claims **0/273 docs**.

## Retained v13 phases (Audit10 data Mediums)

- **M1 id-eq pushdown:** `id eq 1` + `search_hi kitab` on
  big_notes → **200, total 1, ~6/~12 ms shape** both runs;
  concurrent ×25 (100 requests) 100/100 200 both runs.
- **M3 encoded active content:** hex-escaped PDF upload ×10
  concurrent (20 requests): **20/20 refused 400** both runs.
- **M2 quote-dense CSV:** upload ×10 concurrent (20 requests):
  **20/20 accepted 201** both runs, wall ~0.6 s shape.

## New v14 phases (Audit10 Lows under load)

- **Auth L1 report-schedule step-up:** enable session-only →
  200; disable without password → **401 `step_up_failed`**,
  still enabled; disable with admin password → 200,
  `enabled: false`. Both runs identical. (Placed after the
  extended correct-clears proof, before the wrong burst, so the
  shared per-account budget shape is unchanged: burst still
  exactly 10×401 + 40×429. Smoke run first placed it after the
  burst and correctly got 429 while locked — harness moved,
  product untouched.)
- **Data L1 comparison + sort:** `price gt 5000` probe → 200,
  **total 999 exact** both runs; concurrent ×25 100/100 200.
  Unindexed sort `-price` probe → 200, total 6,000 exact;
  concurrent ×25 100/100 200, zero 5xx both runs. Weighted
  scan-budget charging itself is unit-proven in Task 339;
  this proves the shapes hold concurrent exact totals.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised, shipped-bucket interplay not measured;
webhook test act not load-run (external call); lock expiry not
waited out; step-up p50 includes test scrypt, production slower;
LAN/phone/TLS not measured; cold-doc timings are shared-VM
shape only; cold-cache stampede still open in v40 (single-flight
Task 350 merges later); SDK compile proof is the green GitHub CI
run after boss push, not this task; Audit11 findings (Wave 44
Task 348) open in v40, not load-probed here.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave45/task361-load14
python3 load_v14.py --repo ./repo --label canonical-v40 --rows 6000 --big-rows 400 --out results-canonical-v40.json
```
