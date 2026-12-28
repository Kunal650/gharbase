# Task 392 — Load v18 milestone on canonical v44

Board **294/10,000 · 0 users · Revenue ₹0 · Cost ₹0 ·
Blocked 1 · Rejected 17**. Repo copy unmodified (diff vs
`wave48/task379-merge-v44/repo` clean apart from `__pycache__`,
removed). Nothing pushed/spent. Worker does not PASS itself;
boss verification owed.

Harness `load_v18.py`; results `results-canonical-v44.json`,
`results-canonical-v44-repeat.json`, `results-smoke.json`
(smoke 600 rows verified new phases first).
Seed: `items` 6,000 Hindi rows, `big_notes` 400 × 8,100-char
non-searchable, `small_notes` 100 × 1,800-char, DB 25.94 MB.
Shared VM (loadavg at full-run starts ~8.0 / ~13.5, parallel
Wave 49 agents): absolutes not quotable, shape only.
Disclosed: test scrypt; `api/search_hi/credential_change/
webhook_manage/csv_export/public_board_docs/upload/file_preview`
rates raised in-process; owner row cap lowered in-process for
race phase only; background jobs not started; fake data,
throwaway DB deleted. Webhook test act NOT run (external URL).

v18 = v17 shapes re-run on v44 as regression (Wave 47 merged:
Audit12 recorded open 0C/0H/6M/18L, guides 80, browser QA13,
load v16, fuzz10, templates 74) plus new phases proving fuzz10
surfaces under load.

## Results (full + repeat, both)

- **2,395 phased requests each, 0 errors, zero 5xx.** Status
  totals identical both runs: 1115×200, 700×201, 330×400,
  200×413, 40×429, 10×401 — expected refusals only.
- **Search totals exact:** search_hi kitab 1,200, small fallback
  100, contains किताब 600. Fallback over-budget refused 400
  single + ×25 (100/100).
- **Scan budget:** identical-50, distinct-10 and distinct-50
  contains all refused 400 both runs; ×25 100/100 refused.
- **Quota exact:** writers ×25 500/500; lowered-cap race exactly
  **50×201 + 200×413** both runs; `GET /quota` ×25 100/100.
- **Extended step-up under load:** webhook create/rotate and
  audit export ×10 each 10/10, deactivate+activate 200/200,
  five wrong proofs all 401 `step_up_failed`, correct proof
  clears budget, delete ×5 5/5.
- **Step-up lockout:** correct ×10 concurrent 20/20; wrong burst
  50 → exactly **10×401 + 40×429** both runs; correct while
  locked → 429 `rate_limited`, Retry-After 61; session alive;
  login unaffected. Users total 21.
- **Board/docs:** board ×25 100/100 (tasks_passed 294, users 0);
  cold BOARD stampede ×25 25/25 200 (single-flight retained;
  wall ~16.8/~14.6 s shape only, shared VM); warm BOARD/LEDGER
  zero 5xx.
- **Mixed** search/write/quota ×25: 300/300 both runs.
- Scanner `--no-exemptions` clean; claims **0/315 docs**.

## New v18 phases (fuzz10 Task 377, canonical v44)

- **Preview metadata:** legit `.txt` upload 201, then
  `GET /files/{id}/preview` ×10 concurrent → **20/20 200**
  both runs, zero 5xx.
- **Table-coerce refusal:** absurd-type row writes (dict/list/
  bool price, int name, non-numeric price) ×10 concurrent →
  **20/20 refused 400** both runs, zero 5xx, no row landed
  shape (refusals only).

## Retained phases

- **Audit11 L2 PDF `/AA`:** 20/20 refused 400. **L4 text
  active HTML:** 20/20 refused 400.
- **Audit11 M4 JSON depth:** depth-50 accepted 201; depth-500
  ×10 concurrent 20/20 refused 400 both runs.
- **Audit11 M1 prefixed rels:** 20/20 refused 400 both runs.
- **Audit10 M1 id-eq:** 200 total 1; ×25 100/100 both runs.
- **M3 encoded PDF:** 20/20 refused 400. **M2 quote CSV:**
  20/20 accepted 201.
- **Auth L1 report-schedule step-up:** enable session-only 200;
  disable without password 401; with password 200 disabled.
- **Data L1 comparison/sort:** `price gt 5000` total **999
  exact**, sort `-price` total 6,000 exact, ×25 zero 5xx.

## Limits

One admin owner; shipped quota caps not filled (race lowered);
route buckets raised as disclosed; webhook test act not
load-run; lock expiry not waited; no LAN/phone/TLS;
single-flight single-process only; Audit12 findings open in
v44 (Medium fixes Wave 48 branch, not canonical), not
load-probed here; SDK compile proof still owed from green CI,
not this task.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave49/task392-load18
python3 load_v18.py --repo ./repo --label canonical-v44 --rows 6000 --big-rows 400 --out results-canonical-v44.json
```
