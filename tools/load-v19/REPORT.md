# Task 400 — Load v19 milestone on canonical v45

Kuch push/spend nahi hua, repo copy unmodified (diff vs v45 clean). Main khud ko PASS nahi karta; boss verification owed hai.

Tree: `wave50/task400-load19/repo/` (v45 copy, board **300/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 17**) · harness `load_v19.py` · results `results-canonical-v45.json` + `-repeat.json` + `results-smoke.json`

Setup: items 6,000 Hindi rows + big_notes 400×8,100-char + small_notes 100×1,800, DB 25.94 MB. Shared VM loadavg full ~9.6/8.4, repeat ~3.5/6.8 — absolutes quotable nahi, shape only. Test scrypt; api/search_hi/credential_change/webhook_manage/csv_export/public_board_docs/upload/file_preview rates raised disclosed; quota cap sirf race phase mein lowered. Webhook test act nahi chalaya (external URL call hota).

## Results (full + repeat dono identical status totals)
- **2,455 phased requests each, 0 errors, zero 5xx** — 1115×200, 700×201, 370×400, 30×401, 200×413, 40×429, sirf expected refusals.
- Search totals exact: search_hi kitab 1,200, fallback-under 100, contains 600; fallback over-budget refused single + ×25.
- Scan budget: identical-50 / distinct-10 / distinct-50 sab refused 400; ×25 100/100 refused.
- Quota exact: writers 500/500, race exactly **50×201 + 200×413**, `/quota` ×25 100/100.
- Extended step-up: webhook create/rotate/audit-export ×10 sab 10/10, deactivate+activate 200/200, 5 wrong proofs 401, correct clears, delete ×5 5/5.
- Lockout: correct ×10 20/20; wrong burst 50 → exactly **10×401 + 40×429** dono runs; locked par correct → 429 Retry-After 61; session zinda, login unaffected; users 21.
- Board/docs: board ×25 100/100 (tasks_passed 300), cold stampede ×25 25/25 200 (wall ~6.9/~5.1s shape), warm zero 5xx.
- Mixed ×25: 300/300. Scanner `--no-exemptions` clean, claims **0/323 docs**.

## Naye v19 phases (Audit12 Mediums canonical v45)
- **Auth M1 high-rate API key:** mint 10,000/min bina password ×10 concurrent → **20/20 refused 401** dono runs; sahi step-up se mint 201 rate 10000; rotate bina password 401; rotate step-up se 201 rate 10000.
- **Data M1 NCName rels:** U+00B7-prefix external attachedTemplate docx ×10 → **20/20 refused 400** dono runs.
- **Data M1 UTF-16 rels:** prolog-less UTF-16LE rels docx ×10 → **20/20 refused 400** dono runs.

Retained: preview 20/20 200, coerce 20/20 refused, PDF `/AA` 20/20, text HTML 20/20, JSON depth-500 20/20, prefixed rels 20/20, id-eq 200/total 1 + ×25, encoded PDF 20/20, quote CSV 20/20 accepted, report-schedule step-up identical, gt total 999 exact + sort 6,000 exact.

Seema: ek admin owner; shipped quota caps bhare nahi; route buckets raised; webhook test act load-run nahi; lock expiry wait nahi; LAN/phone/TLS nahi; single-flight single-process only; Audit12 Lows 18 v45 mein open (Wave 49 branch), load-probe nahi; SDK compile proof green CI se owed.

Boss re-run:
```bash
cd ~/workspace/10000-agents-ek-cloud/wave50/task400-load19
python3 load_v19.py --repo ./repo --label canonical-v45 --rows 6000 --big-rows 400 --out results-canonical-v45.json
```
