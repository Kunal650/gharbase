# Task 376 — Load v16 milestone on canonical v42

Board **281/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave46/task362-merge-v42/repo` clean; pycache removed).
Nothing pushed/spent. Worker does not PASS itself; boss verification owed.

Harness `load_v16.py`; results `results-canonical-v42.json`,
`results-canonical-v42-repeat.json`, `results-smoke.json`.
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.94 MB.
Shared VM (loadavg at full-run starts ~2.0 / ~10.6, parallel
Wave 47 agents running): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs/upload` rates raised
in-process; owner row cap lowered in-process for race phase only;
background jobs not started; fake data, throwaway DB deleted.
Webhook test act NOT run (it would call an external URL).

v16 = v15 shapes re-run on v42 as regression (Wave 45 merged:
Audit11 Mediums 7/7 fixed canonical, guides 72, browser QA11,
load v14) plus new phases proving Audit11 data fixes under load.

## Results (full + repeat, both)

- **2,315 phased requests each, 0 errors, zero 5xx.** Status
  totals identical both runs: 1095×200, 700×201, 270×400,
  200×413, 40×429, 10×401 — expected refusals only.
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single + ×25 (100/100).
- **Aggregate scan budget shape changed (Audit11 M2, 4x contains
  charge):** 50 identical contains refused 400; **10 distinct
  now also refused 400 both runs** (v41 shape was 200 total 0 —
  the 4x substring weight makes 10 distinct big_notes contains
  exceed the 128 MiB aggregate budget; honest tightening, not a
  regression); 50 distinct refused 400; ×25 100/100 refused.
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
- **Board/docs:** board ×25 100/100 (tasks_passed 281, users 0);
  cold BOARD stampede ×25 25/25 200, wall ~7.8/~7.7 s shape
  (single-flight retained; shared-VM absolute not quotable);
  warm BOARD/LEDGER zero 5xx both runs.
- **Mixed** search/write/quota ×25: 300/300 both runs.
- Scanner `--no-exemptions` clean; claims **0/292 docs**.

## New v16 phases (Audit11 data Mediums, canonical v42)

- **M4 JSON depth cap:** depth-50 payload accepted 201 both
  runs; depth-500 payload ×10 concurrent → **20/20 refused 400**
  both runs, zero 5xx (write-time refusal, no publish poison).
- **M1 prefixed OOXML rels:** docx with namespace-prefixed
  `<r:Relationship>` external attachedTemplate ×10 concurrent →
  **20/20 refused 400** both runs, zero 5xx.

## Retained phases

- **Audit10 M1 id-eq:** 200 total 1; ×25 100/100 both runs.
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
only; single-flight is single-process; Audit11 Lows (16) open in
v42, not load-probed here; SDK compile proof owed from green CI,
not this task.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave47/task376-load16
python3 load_v16.py --repo ./repo --label canonical-v42 --rows 6000 --big-rows 400 --out results-canonical-v42.json
```
