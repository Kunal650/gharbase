# Task 343 — Load v12 milestone on canonical v38

Board **257/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave42/task329-merge-v38/repo` clean; copy pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v12.py`; results `results-canonical-v38.json`,
`results-canonical-v38-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg at full-run starts ~12.3 / ~5.0, parallel
Wave 43 agents running): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs` rates raised
in-process so step-up 429s isolate the per-account lockout and
board-doc reads are not capped at shipped 60/min; owner row cap
lowered in-process for race phase only; background jobs not
started; fake data, throwaway DB deleted. Webhook test act NOT
run (it would call an external URL).

v12 = v11 shapes re-run on v38 as regression (Audit10 recorded
open, FIFO timing fix Task 326, guides 53–56, release pack
merged since v36) plus two new phases: public board/docs
concurrent reads, and a single bounded Audit10 data M1
open-shape probe.

## Results (full + repeat, both)

- **1,910 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 100×400 scan-budget,
  200×413 quota race, 15×401 step-up (5 extended + 10 burst),
  40×429 lockout.
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single (p50 ~17–80 ms shape) + ×25.
- **Aggregate scan budget:** 50 identical contains deduped →
  200 total 400; 10 distinct → 200 total 0; 50 distinct →
  refused 400 `validation` ~7 ms shape; ×25 100/100 refused.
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
- Scanner `--no-exemptions` clean; claims **0/256 docs**.

## New v12 phases

- **Public board/docs (Task 326 path):** `GET /api/v1/board`
  ×25 100/100 both runs (board probe: tasks_passed 257, users
  0). Verified-doc cold single (cache-miss regeneration):
  BOARD.md ~4.3 s / ~3.8 s shape, LEDGER.md ~2.9 s / ~2.1 s
  shape under parallel-agent load. Warm concurrent: BOARD.md
  ×25 100/100, LEDGER.md ×10 20/20, zero 5xx.
  **Cold-cache stampede shape (smoke run, recorded honestly):**
  when the first doc requests arrived 25-concurrent on a cold
  cache, every miss regenerated — BOARD.md phase wall ~108 s,
  LEDGER.md ~43 s, all eventually 200, zero 5xx. Warm cache is
  fast; there is no single-flight guard on cold regeneration.
  Shipped `public_board_docs` bucket (60/min) bounds anonymous
  rate but not concurrent cold misses. Candidate fix for a
  later task; not fixed here (load task, repo unmodified).
- **Audit10 data M1 open shape (single bounded probe):**
  `id eq 1` + `search_hi kitab` on big_notes → **200, total 1,
  ~10.2 s / ~8.4 s shape** both runs, vs the same fallback
  without id-eq refused 400 in ~17–80 ms p50 shape. Confirms
  the finding is live in v38 exactly as Audit10 recorded; fix
  is Wave 42 Task 331 branch, not merged into v38. Measured,
  not hidden.

## Harness note

First two full attempts died at search-totals with
`RemoteDisconnected`: seed `insert_many` under load outlived the
keep-alive connection, harness reused the dead socket. Fixed in
harness (`c.reset()` after seed); product code untouched. Smoke
(600/40) ran before the fix and is retained for the stampede
shape; its fallback-over phase is under-budget by seed size, as
expected.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised, shipped-bucket interplay not measured;
webhook test act not load-run (external call); lock expiry not
waited out; step-up p50 includes test scrypt, production slower;
LAN/phone/TLS not measured; cold-doc timings are shared-VM
shape only; Audit10 Mediums/Lows open in v38 (M1 measured
above, others not load-probed); SDK compile CI proof still
owed via GitHub run, not this task.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave43/task343-load12
python3 load_v12.py --repo ./repo --label canonical-v38 --rows 6000 --big-rows 400 --out results-canonical-v38.json
```
