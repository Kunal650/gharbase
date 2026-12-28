# Task 367 — Load v15 milestone on canonical v41

Board **275/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave45/task354-merge-v41/repo` clean; pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v15.py`; results `results-canonical-v41.json`,
`results-canonical-v41-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg at full-run starts ~4.2 / ~1.6, parallel
Wave 46 agents running): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs/upload` rates raised
in-process; owner row cap lowered in-process for race phase only;
background jobs not started; fake data, throwaway DB deleted.
Webhook test act NOT run (it would call an external URL).

v15 = v14 shapes re-run on v41 as regression (Wave 44 merged:
Audit11 recorded open 0C/0H/7M/16L, single-flight Task 350,
templates 66, fuzz8, guides 68) plus new phase proving the
single-flight cold-cache stampede fix under load.

## Results (full + repeat, both)

- **2,275 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 100×400 scan-budget
  refusal ×25, 20×400 encoded-PDF, 200×413 quota race,
  15×401 step-up (5 extended + 10 burst), 40×429 lockout.
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single + ×25 (100/100).
- **Aggregate scan budget:** 50 identical contains refused 400
  both runs; 10 distinct → 200 total 0; 50 distinct → refused
  400 `validation` ~8/~3 ms shape; ×25 100/100 refused.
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
- **Mixed** search/write/quota ×25: 300/300 both runs.
- Scanner `--no-exemptions` clean; claims **0/284 docs**.

## New v15 phase (single-flight, Task 350 canonical v41)

- **Cold stampede:** 25 simultaneous cold `GET /public/BOARD.md`
  (first doc requests of the process) → **25/25 200, zero 5xx,
  wall ~4.6/~3.3 s shape** both runs. v12 smoke shape was
  ~108 s wall (25 misses each regenerating). One leader
  regenerates, waiters re-verify — stampede shape gone.
- **Board API cold concurrent:** `GET /api/v1/board` ×25
  (100 requests, first board calls) 100/100 both runs,
  tasks_passed 275, users 0; p95 ~4.9/~4.3 s shape is the single
  cold fold waiters queue behind, then warm p50 ~70/~94 ms shape.
- **Sibling cache:** LEDGER.md single after BOARD regen
  ~6/~64 ms shape (sibling-cached by same regeneration, honestly
  not a cold measurement); warm BOARD ×25 100/100,
  LEDGER ×10 20/20, zero 5xx both runs.

## Retained phases

- **Audit10 M1 id-eq:** 200 total 1, ~89/~8 ms shape; ×25 100/100.
- **M3 encoded PDF:** 20/20 refused 400 both runs.
- **M2 quote-dense CSV:** 20/20 accepted 201 both runs.
- **Auth L1 report-schedule step-up:** enable session-only 200;
  disable without password 401 `step_up_failed`; with password
  200 `enabled: false`. Both runs identical.
- **Data L1 comparison/sort:** `price gt 5000` total **999 exact**,
  ×25 100/100; unindexed sort `-price` total 6,000 exact,
  ×25 100/100, zero 5xx both runs.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised, shipped-bucket interplay not measured;
webhook test act not load-run (external call); lock expiry not
waited out; step-up p50 includes test scrypt, production slower;
LAN/phone/TLS not measured; cold timings are shared-VM shape
only; single-flight is single-process (multi-instance stampede
per instance remains); Audit11 findings open in v41, not
load-probed here; SDK compile proof owed from green CI, not
this task.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave46/task367-load15
python3 load_v15.py --repo ./repo --label canonical-v41 --rows 6000 --big-rows 400 --out results-canonical-v41.json
```
