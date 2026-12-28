# Task 351 — Load v13 milestone on canonical v39

Board **262/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave43/task337-merge-v39/repo` clean; copy pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v13.py`; results `results-canonical-v39.json`,
`results-canonical-v39-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg at full-run starts ~1.95 / ~0.74, parallel
Wave 44 agents running): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs/upload` rates raised
in-process so step-up 429s isolate the per-account lockout and
board-doc/upload shapes are not bucket-capped; owner row cap
lowered in-process for race phase only; background jobs not
started; fake data, throwaway DB deleted. Webhook test act NOT
run (it would call an external URL).

v13 = v12 shapes re-run on v39 as regression (Audit10 Mediums
7/7 fixed canonical, templates 62, guides 57–60, fuzz6 merged
since v38; 14 Lows still open) plus three new phases proving the
Audit10 data fixes under load: M1 id-eq pushdown concurrent,
M2 quote-dense CSV upload, M3 encoded-PDF refusal.

## Results (full + repeat, both)

- **2,050 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 100×400 scan-budget,
  20×400 encoded-PDF (new), 200×413 quota race, 15×401 step-up
  (5 extended + 10 burst), 40×429 lockout.
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single (p50 ~35/~12 ms shape) + ×25.
- **Aggregate scan budget:** 50 identical contains deduped →
  200 total 400; 10 distinct → 200 total 0; 50 distinct →
  refused 400 `validation` ~7/~2 ms shape; ×25 100/100 refused.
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
  runs (board probe: tasks_passed 262, users 0). Verified-doc
  cold single: BOARD.md ~4.8/~4.9 s shape, LEDGER.md
  ~5.9/~3.7 s shape under parallel-agent load. Warm concurrent:
  BOARD.md ×25 100/100, LEDGER.md ×10 20/20, zero 5xx.
  Cold-cache single-flight is Wave 44 Task 350, not in v39;
  stampede shape from v12 smoke stands until that merges.
- **Mixed** search/write/quota ×25: 300/300 both runs.
- Scanner `--no-exemptions` clean; claims **0/265 docs**.

## New v13 phases (Audit10 data fixes under load)

- **M1 id-eq pushdown FIXED shape:** `id eq 1` + `search_hi
  kitab` on big_notes → **200, total 1, ~19/~12 ms shape**
  both runs (v38 open shape was ~10.2/~8.4 s). Concurrent
  ×25 (100 requests): 100/100 200 both runs, wall ~3.0/~3.5 s
  shape. The budget bypass is closed under load, not just in
  unit tests.
- **M3 encoded active content:** hex-escaped PDF
  (`/Java#53cript`) upload ×10 concurrent (20 requests):
  **20/20 refused 400** both runs, zero 5xx.
- **M2 quote-dense CSV:** 20 KB quote-dense CSV upload ×10
  concurrent (20 requests): **20/20 accepted 201** both runs,
  wall ~2.9 s shape each (shared-VM + storage write shape;
  the quadratic scan itself is unit-proven linear in Task 331,
  32 KB line ~6 s → 0.009 s there). No refusal, no 5xx.
  Harness note: smoke run first hit the shipped `upload`
  bucket (429×20); bucket raised in-process for full runs,
  disclosed above — shipped-bucket interplay not measured.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised, shipped-bucket interplay not measured;
webhook test act not load-run (external call); lock expiry not
waited out; step-up p50 includes test scrypt, production slower;
LAN/phone/TLS not measured; cold-doc timings are shared-VM
shape only; Audit10 Lows (14) open in v39, not load-probed;
SDK compile CI proof still owed via GitHub run, not this task.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave44/task351-load13
python3 load_v13.py --repo ./repo --label canonical-v39 --rows 6000 --big-rows 400 --out results-canonical-v39.json
```
