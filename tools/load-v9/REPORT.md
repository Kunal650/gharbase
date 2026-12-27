# Task 312 — Load v9 milestone on canonical v34

Board **242/10,000 pre-decount · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 9**. Repo copy unmodified (diff vs
`wave38/task297-merge-v34/repo` clean except source-side
`tools/__pycache__`; copy pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v9.py`; results `results-canonical-v34.json`,
`results-canonical-v34-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.85 MB.
Shared VM (loadavg ~5.2 at run starts): absolutes not quotable,
shape only. Disclosed: test scrypt; `api/search_hi` rates raised;
**step-up phase 1 used shipped `credential_change` 10/hr rule**,
then raised in-process for correct/wrong concurrency phases;
owner row cap lowered in-process for race phase only;
background jobs not started; fake data, throwaway DB deleted.

## Results (full + repeat, both)

- **1,535 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 200×413 quota race,
  30×401 step-up wrong.
- **Search totals exact:** search_hi kitab 1,200, small fallback 100,
  contains किताब 600. Singles p50 ~3–7 ms shape; ×25 indexed and
  contains 100/100 each zero errors; fallback over-budget refused
  400 `validation` single + ×25 100/100, zero 5xx.
- **Quota exact:** writers ×25 500/500; lowered-cap race exactly
  **50×201 + 200×413** both runs; `GET /quota` ×25 100/100;
  final writes rows 650 both runs.
- **Step-up shipped rule (v34 canonical, no per-account lockout —
  Audit9 M2 fix is Wave 38 Task 299 branch, not in v34):**
  10 concurrent wrong guesses → 10×401 `step_up_failed`, 0 users
  created; 11th wrong → **429 `rate_limited`** (credential_change
  10/hr bucket exhausted, ~1.3–1.5 ms); correct password right
  after burst → also **429** (same bucket — legitimate admin is
  locked out of credential acts for the window; session itself
  alive, `/auth/me` 200). This is the pre-fix shape Task 299
  replaces with per-account failure budget + backoff.
- **Step-up raised rule:** correct ×10 concurrent 20/20 created
  (201), users total 21; wrong ×10 concurrent 20/20 refused 401,
  0 created — no lockout engages at this rate in v34 once the
  bucket is raised, confirming guessing bound is the bucket only.
- **Mixed** search/write/quota ×25: 300/300 (200×200 + 100×201).
- Scanner `--no-exemptions` clean; claims **0/228 docs**.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
step-up correct-phase p50 includes test scrypt + user creation,
production scrypt slower; LAN/phone/TLS not measured;
Audit9 Mediums open in v34 (fixes Wave 38 branches).

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave39/task312-load9
python3 load_v9.py --repo ./repo --label canonical-v34 --rows 6000 --big-rows 400 --out results-canonical-v34.json
```
