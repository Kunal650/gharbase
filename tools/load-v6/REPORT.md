# Load Test v6 — Task 247 (GharBase)

Date: 2026-12-28 · Nothing published/pushed/spent. Fake data, localhost
only. Main khud ko PASS nahi karta; boss verification owed hai.

## Tree measured (state exactly)

- **Canonical v26** (`wave30/task233-merge-v26/repo`, board
  194/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 9), copied to
  `repo/` here, unmodified.
- New shapes vs load v5 (v22): Audit6 data Mediums merged in v26 —
  **table-data quota** accounting/race, **export row+byte caps**
  (JSON byte budget is new), search at **12,000 rows** (v5: 5,000),
  `gb_usage` recompute-on-open. Seed: `items` 12,000 Hindi rows +
  `big_notes` 2,000 rows × 8,100-char non-searchable note
  (DB 112.06 MB; accounted quota bytes items 3,340,800 +
  big_notes 33,368,000).

## Machine honesty

Shared VM, 4 visible CPUs, ~8 GB RAM, MemAvailable ~308 MB at first
full-run start, loadavg **19.59/10.67/7.17** at start (parallel
agents), 3.60/7.64/6.63 at end; repeat run start 2.58/7.15/6.48.
Generator and server share one process/box. Test scrypt;
`api_user`/`api_anon`/`search_hi`/`csv_export` rates raised for
measurement (shipped search_hi 30/min, csv_export 30/hr per user+IP);
seed via `TableAPI.insert_many`; background jobs not started.
Quota race caps lowered in-process only (shipped per-owner
200,000 rows / 256 MiB accounted, per-table 500,000 / 1 GiB — not
filled here). **Absolute numbers are not quotable — only shape.**

## Full run + repeat (12,000 + 2,000 rows)

First run **1,529 requests: 738×200, 590×201, 200×413 (expected
quota refusals), 1 connection error, zero 5xx.** Repeat
**1,528 requests, same status shape, 0 errors, zero 5xx.**
The 1 first-run error was the harness reusing a keep-alive
connection the server had closed during the long seed
("Remote end closed"); repeat resets that connection and is clean.
Smoke run (1,200 + 200 rows) also all-shaped as expected.

- **Quota exact under race (both runs):** writers ×25 500/500 with
  accounting on every insert. Lowered row cap = current+50, then
  250 concurrent inserts → **exactly 50×201 + 200×413
  `quota_exceeded`**, no overshoot, no 5xx. Byte cap lowered to
  accounted+2,000 → 8,100-char note insert **413**. Delete 10 →
  exactly 10 refills succeed, 11th **413**. `gb_usage` totals match
  row counts at every checkpoint; reopen recompute 0.58 s / 0.49 s
  (repeat) over 14,590 rows incl. big notes, totals identical.
- **Search totals exact:** search_hi kitab **2,400** (किताब+पुस्तक),
  shop **1,200**, exact FTS kitab **1,200**, contains **1,200**.
  Singles repeat: FTS p50 4.16 ms, search_hi kitab 12.19 ms,
  shop 11.88 ms, contains 3.68 ms (first run search_hi ~70–89 ms
  under loadavg ~19 — contention, repeat is the cleaner shape).
  ×25 queueing shape, zero errors: search_hi 100/100 p50
  487–595 ms, FTS 200/200 p50 266–282 ms, contains 100/100 p50
  222–271 ms.
- **⚠️ search_hi fallback on large text is pathological:** on the
  non-searchable 8,100-char `note` column, one query took
  **43.3 s / 50.9 s** (first run) and **32.5 s** (repeat) over
  2,000 rows; smoke at 200 rows was already p50 5.28 s — linear
  folded scan, no byte budget (visible-row cap is 10,000 rows,
  which at this row size would be minutes). Shipped 30/min rate
  does not stop one slow query holding a pooled reader; a few
  concurrent fallback queries could saturate the 16-reader pool.
  Indexed/searchable columns do not have this shape. Suggested
  follow-up (not done here): byte budget or refusal/warning for
  search_hi fallback over large-text columns.
- **Export caps exact (both runs, 3/3 each):** JSON items
  exported **10,000/12,000 truncated**, body 2,063,894 B;
  CSV items **10,000/12,000 truncated** (headers), 1,143,842 B;
  JSON big_notes **1,006/2,000 truncated**, body 16,768,019 B
  (≤16 MiB + envelope); CSV big_notes **1,011/2,000 truncated**,
  16,771,432 B. Single-export p50 ~0.3–1.1 s shape. RSS around
  sequential exports 78.5→81.4 MB / 85.0→86.4 MB (repeat) — no
  materialise-everything spike shape; final RSS ~160–167 MB
  includes the in-process client holding export bodies.
- **Concurrent exports contend but do not break reads:** ×5 mixed
  JSON/CSV exports 10/10, p50 2.38–2.93 s; reads during exports
  20/20 p50 92–100 ms, search_hi during exports 5/5 p50
  175–179 ms, zero errors. Export is CPU work on the same box —
  a busy dukaan exporting while staff search will feel it.
- **Mixed + after-load:** mixed 10 search_hi + 10 read + 5 write
  ×25 200/200 both runs; health after load p50 0.96–1.46 ms,
  search_hi after load p50 13.9–20.4 ms — no post-load
  degradation shape beyond neighbour noise (max spikes ~60–90 ms
  on singles throughout are shared-VM noise).

## Honest limits

- Shared VM with parallel agents; first run started at loadavg
  ~19.6, so its latencies are contention-inflated. Shapes (exact
  quota/cap/total counts, queueing-not-errors, fallback linearity)
  repeated across smoke, full, and repeat runs; absolutes not
  quotable.
- Shipped quota caps (200k rows/256 MiB) were **not** filled;
  race behaviour was measured at a lowered cap. Shipped
  search_hi/csv_export rate caps remain real per-user limits;
  raised here only to measure the paths.
- In-process harness; no LAN/phone/TLS, background jobs/scheduler
  not running, one admin owner only (multi-owner quota/search
  partition not load-measured), 12,000 rows only.
- Fallback probe was 1–2 queries by design (each ~30–50 s);
  concurrent fallback saturation is inferred from pool size, not
  measured.

## Files / boss re-run

- `load_v6.py`, `results-canonical-v26.json`,
  `results-canonical-v26-repeat.json`, `results-smoke.json`,
  `repo/` (v26 copy, unmodified)

```bash
cd ~/workspace/10000-agents-ek-cloud/wave31/task247-load6
python3 load_v6.py --repo ./repo --label canonical-v26 --rows 12000 \
  --big-rows 2000 --out results-canonical-v26.json
```
