# Task 327 — Load v11 milestone on canonical v36

Board **245/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave40/task313-merge-v36/repo` clean; copy pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v11.py`; results `results-canonical-v36.json`,
`results-canonical-v36-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.93 MB.
Shared VM (loadavg ~15.3 / ~17.1 at run starts): absolutes not
quotable, shape only. Disclosed: test scrypt;
`api/search_hi/credential_change/webhook_manage/csv_export` rates
raised in-process so step-up 429s isolate the per-account lockout,
not route buckets; owner row cap lowered in-process for race phase
only; background jobs not started; fake data, throwaway DB deleted.
Webhook test act NOT run (it would call an external URL).

## Results (full + repeat, both)

- **1,690 phased requests each, 0 errors, zero 5xx.** Expected
  refusals only: 110×400 fallback budget, 100×400 scan-budget,
  200×413 quota race, 15×401 step-up (5 extended + 10 burst),
  40×429 lockout.
- **Search totals exact:** search_hi kitab 1,200, small fallback 100,
  contains किताब 600. ×25 indexed and contains 100/100 each zero
  errors; fallback over-budget refused 400 single + ×25 100/100.
- **Aggregate scan budget (Audit9 data L2, canonical v36):**
  50 identical contains filters on big_notes deduped → 200,
  total 400, ~97–104 ms shape; 10 distinct → 200 total 0;
  50 distinct → refused 400 `validation` in ~2 ms shape
  (budget checked before scanning); ×25 concurrent over-budget
  100/100 refused 400, zero 5xx.
- **Quota exact:** writers ×25 500/500; lowered-cap race exactly
  **50×201 + 200×413** both runs; `GET /quota` ×25 100/100;
  final writes rows 650 both runs.
- **Extended step-up (Audit9 L6, canonical v36) under load:**
  webhook create ×10 concurrent 10/10 (201, disabled endpoints),
  rotate-secret ×10 10/10, audit export ×10 10/10 (header proof),
  member deactivate+activate correct proof 200/200. Five wrong
  extended proofs (3 audit export + 2 webhook delete) → all
  401 `step_up_failed`, no webhook deleted (10 remain); correct
  rotate then clears the shared budget; webhook delete ×5
  concurrent 5/5, 5 remain.
- **Step-up lockout (shared budget proof):** correct ×10
  concurrent 20/20 created; wrong burst 25×2=50 → exactly
  **10×401 + 40×429** both runs, even after the extended-act
  wrong proofs earlier in the same run (correct proof cleared
  them). Correct password while locked → 429 `rate_limited`,
  Retry-After 61, ~3–5 ms shape; session alive; login unaffected.
  Users total 21, 0 created by wrong guesses.
- **Mixed** search/write/quota ×25: 300/300 (200×200 + 100×201).
- Scanner `--no-exemptions` clean; claims **0/241 docs**.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised, so shipped-bucket interplay not measured
here; webhook test act not load-run (external call); lock
expiry/probe-after-expiry not waited out; step-up p50 includes
test scrypt, production slower; LAN/phone/TLS not measured;
scan-budget charge is estimate-based (shape verified, not exact
bytes); Audit10 not yet run on v36.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave41/task327-load11
python3 load_v11.py --repo ./repo --label canonical-v36 --rows 6000 --big-rows 400 --out results-canonical-v36.json
```
