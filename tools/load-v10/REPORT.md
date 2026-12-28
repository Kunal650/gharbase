# Task 320 — Load v10 milestone on canonical v35

Board **239/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave39/task305-merge-v35/repo` clean; copy pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v10.py`; results `results-canonical-v35.json`,
`results-canonical-v35-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg ~3.4 / ~2.1 at run starts): absolutes not
quotable, shape only. Disclosed: test scrypt;
`api/search_hi/credential_change` rates raised in-process so
step-up 429s isolate the per-account lockout (Audit9 M2, canonical
in v35), not the route bucket; owner row cap lowered in-process
for race phase only; background jobs not started; fake data,
throwaway DB deleted.

## Results (full + repeat, both)

- **1,555 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 200×413 quota race,
  10×401 + 40×429 step-up burst.
- **Search totals exact:** search_hi kitab 1,200, small fallback 100,
  contains किताब 600. ×25 indexed and contains 100/100 each zero
  errors; fallback over-budget refused 400 `validation` single +
  ×25 100/100, zero 5xx.
- **Quota exact:** writers ×25 500/500; lowered-cap race exactly
  **50×201 + 200×413** both runs; `GET /quota` ×25 100/100;
  final writes rows 650 both runs.
- **Step-up lockout milestone (vs Load v9 pre-fix shape):**
  correct ×10 concurrent 20/20 created (201, success clears
  budget); then wrong burst 25×2=50 concurrent → exactly
  **10×401 `step_up_failed` + 40×429** both runs — admission
  reservation holds, parallel guesses cannot burst past the
  10-failure threshold. Correct password while locked → **429
  `rate_limited`, Retry-After 61**, refused in ~5 ms shape
  (no scrypt spent); wrong while locked → same 429. Session
  alive (`/auth/me` 200); **login unaffected** (fresh login 200 —
  stepup budget is separate from login budget). Users total 21,
  0 created by wrong guesses.
- **Mixed** search/write/quota ×25: 300/300 (200×200 + 100×201).
- Scanner `--no-exemptions` clean; claims **0/234 docs**.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route bucket raised, so shipped-bucket interplay not measured
here (Load v9 measured it pre-fix); lock expiry/probe-after-expiry
not waited out (60 s backoff not slept through); step-up correct
p50 includes test scrypt + user creation, production scrypt
slower; LAN/phone/TLS not measured; Audit9 Lows open in v35
(fixes Wave 39 branches).

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave40/task320-load10
python3 load_v10.py --repo ./repo --label canonical-v35 --rows 6000 --big-rows 400 --out results-canonical-v35.json
```
