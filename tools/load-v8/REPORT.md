# Task 288 — Load v8 on canonical v31

Board **224/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 9**.
Repo copy unmodified (diff-verified vs `wave35/task273-merge-v31/repo`,
re-verified after runs, `__pycache__` removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v8.py`; results `results-canonical-v31.json`,
`results-canonical-v31-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char non-searchable,
CSV 5,000 Hindi rows via real upload jail + import API, DB 25.94 MB.
Shared VM (loadavg 15.0/6.6 at run starts, parallel agents):
absolutes not quotable, shape only. Disclosed non-production settings:
test scrypt; `api/search_hi/csv_import/csv_export/upload` rates raised
(shipped csv 30/hr, upload 20/hr, search_hi 30/min); seed via
`insert_many`; owner row cap lowered in-process for race + CSV-partial
phases only; background jobs not started; fake data, throwaway DB deleted.

## Results (full + repeat, both)

- **1,498 phased requests each, 0 connection errors, zero 5xx.**
  Expected refusals only: 113×400 (110 search_hi fallback budget +
  3 long-needle contains), 200×413 quota race.
- **CSV import exact:** upload 191,906 B; preview 5,000 total /
  5,000 valid / 0 errors (112–212 ms shape); preview ×10 concurrent
  20/20; `all_or_nothing` import **5,000/5,000 landed**,
  9.3–11.7 s shape (~430–540 rows/s under shared-VM load);
  `skip_errors` 500 rows with 50 bad → **450 landed, 50 errors**;
  formula cell refused at upload (400); 10,001-row file preview
  refused typed `csv_too_many_rows` (400).
- **CSV/JSON export exact:** `export.csv` items = 6,001 lines,
  685,441 B, headers exported 6000 / total 6000 / truncated false
  (~0.5 s shape); JSON export 6,000/6,000 not truncated;
  concurrent export of csv_target (5,450 rows) ×10 20/20, zero errors
  (p50 ~3.3–3.5 s shape — exports serialise/queue under load).
- **Search totals exact:** search_hi kitab 1,200 (synonym fold incl.
  पुस्तक), small-table fallback 100, contains किताब 600,
  search_hi on CSV-imported table 1,000. Indexed search_hi and
  contains singles p50 single-digit–~24 ms shape; ×25 zero errors.
  Fallback over-budget (400 × 8,100 chars) refused 400 `validation`
  with Hindi message, single + ×25 100/100 refused, zero 5xx;
  under-budget fallback still answers (total 100).
  2,000-char contains needle refused 400 fast (filter cap), no hang.
- **Quota exact:** writers ×25 500/500; lowered-cap race 250 inserts
  → exactly **50×201 + 200×413**, no overshoot; `GET /quota` ×25
  100/100; **CSV `skip_errors` import at cap+30 of 100 valid rows →
  exactly 30 imported, `quota_exceeded: true`, `not_attempted: 70`**
  both runs (partial landing honest, Audit7 data-M1 shape holds).
  gb_usage reopen recompute 0.31–0.92 s, totals identical both runs.
- **Mixed** search/read/write ×25 200/200, zero errors; health and
  search_hi singles after load back to baseline shape.
  RSS ~139 MB final, fds 60–64.

## Known-open finding re-confirmed in v31 (not new)

- **Audit8 High still live in canonical v31** (fix is Wave 35 Task 275
  branch, not merged into v31): bounded direct probe
  `cell_is_formula('+' + '1'*n + 'z')` took **0.57–0.59 s at n=2,000,
  1.59–1.72 s at n=4,000, 8.4–8.9 s at n=8,000** — superlinear shape
  consistent with the quadratic `_REAL_RE`. Larger shapes deliberately
  not run (Audit8 measured 65 s storage scan at 50k digits on v29).
  Merge of Task 275 + re-measure owed; v31 must not be described as
  Audit8-fixed.

## Limits

- One admin owner; member/shared-table contributor charge not
  load-measured here. Shipped quota caps (200k rows/256 MiB) not
  filled; race/partial at lowered cap.
- CSV import measured at 5,000 rows (cap 10,000/5 MiB not filled);
  export at 6,000 rows (10,000-row/16 MiB caps not hit).
- No LAN/phone/TLS; generator+server one process on shared VM;
  concurrent-export latency is queueing shape, not a capacity claim.

## Supporting checks

- Scanner `--no-exemptions` clean on repo copy; claims
  **0 forbidden / 202 docs**.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave36/task288-load8
python3 load_v8.py --repo ./repo --label canonical-v31 --rows 6000 --big-rows 400 --csv-rows 5000 --out results-canonical-v31.json
```
