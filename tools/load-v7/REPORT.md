# Task 270 — Load v7 on canonical v29

Board **212/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 9**.
Repo copy unmodified (diff-verified vs `wave33/task257-merge-v29/repo`).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v7.py`; results `results-canonical-v29.json`,
`results-canonical-v29-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × ~8,100-char
non-searchable notes, `small_notes` 100 × 1,800-char non-searchable,
`wide_notes` 90 rows × 12 cols × 9,000 chars, DB 48.98 MB.
Shared VM (loadavg ~15.0 / 13.6 at run starts, parallel agents):
absolutes not quotable, shape only. Disclosed non-production settings:
test scrypt; `api/search_hi/credential_change/api_key_manage` rates
raised (shipped `credential_change` 10/hr would stop step-up phase);
`denied_audit` kept at shipped 5/10min; seed via `insert_many`;
quota row cap lowered in-process for race phase only; background jobs
not started; fake data only, throwaway DB deleted.

## Results (full + repeat, both)

- **1,435 requests each, 0 connection errors, zero 5xx.** Expected
  refusals only: 200×413 quota race, 110×400 search_hi fallback
  budget, 20×401 step-up wrong, 50×401 denied flood.
- **Search totals exact:** search_hi kitab 1,200, small-table fallback
  100, contains 600. Indexed search_hi single p50 ~4.3–4.6 ms shape;
  ×25 queueing p50 ~202–282 ms, zero errors.
- **Fallback byte budget (Task 255) works:** over-budget shape
  (400 × 8,100 chars, v6 measured 32–51 s/query on v26) now refused
  400 `validation` with Hindi message, single p50 ~4.9–7.3 ms;
  ×25 concurrent refusal 100/100 refused, zero 5xx. Under-budget
  fallback still answers (total 100, p50 ~4.3 ms).
- **Page byte budget (Audit7 data-M3) exact:** wide page 1 = 82 rows,
  8,383,598 page_bytes, `byte_truncated: true`, cursor continues;
  page 2 = remaining 8 rows. Walk total 90/90, no skip/dup.
- **Quota exact:** writers ×25 500/500; lowered-cap race 250 inserts
  → exactly 50×201 + 200×413, no overshoot; `GET /api/v1/quota` ×25
  100/100; gb_usage reopen recompute 0.29–0.53 s, totals identical.
- **Step-up (Audit7 auth-M1):** correct-password user-create ×10
  concurrent 20/20 created (201); wrong-password ×10 20/20 refused
  401, **0 users created**. Latency shape: correct p50 ~429–610 ms
  (verify + new-user hash, test scrypt — production slower), wrong
  p50 ~203–217 ms (verify only). Shipped `credential_change` 10/hr
  caps this in production; harness raised it, disclosed above.
- **Denied-audit cap (Audit7 auth-M2) exact:** 50 unauthenticated
  denied requests → audit log grew by **exactly 5 rows** both runs
  (shipped cap), refusals unchanged (401).
- **Mixed** search/read/write ×25 200/200, zero errors; health and
  search_hi singles after load back to baseline shape.

## Limits

- One admin owner; member/shared-table contributor charge (`gb_charge`
  split) not load-measured here — unit tests cover it.
- Shipped quota caps (200k rows/256 MiB) not filled; race at lowered
  cap. Step-up absolutes understated (test scrypt).
- No LAN/phone/TLS; generator+server one process on shared VM.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave34/task270-load7
python3 load_v7.py --repo ./repo --label canonical-v29 --rows 6000 --big-rows 400 --out results-canonical-v29.json
```
