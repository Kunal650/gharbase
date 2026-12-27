# Load Test v5 — Task 216 (GharBase)

Date: 2026-12-28 · Nothing published/pushed/spent. Fake data, localhost
only, fake webhook transport/resolver (no external call, no DNS).
Main khud ko PASS nahi karta; boss verification owed hai.

## Tree measured (state exactly)

- **Canonical v22** (`wave26/task201-merge-v22/repo`, board
  174/10,000 · 0 users · ₹0/₹0 · Blocked 1), copied to `repo/` here.
  Merged since load v4 (v15): Audit4 High+Mediums+Lows (SDK redirect,
  board/public-docs, webhook deadline/outbox-cap, picker label cap),
  board rendered ledger + pagination, 20 templates, Hindi guides 28.
- **Not measured:** Audit5 Medium fixes (Tasks 203–205) are branches,
  not in v22 — search_hi owner partition, webhook trickle watchdog
  etc. need a re-run after merge v23 if they touch load paths.
- New phases vs v4: `board` (board API + verified public docs under
  concurrency) and `picker` (reference-options over 5,000-row target).

## Machine honesty

Shared VM, 4 visible CPUs, ~8 GB RAM, ~1.28 GB available at full-run
start, loadavg 2.71/2.73/4.40 at start, 6.52/3.70/4.68 at end
(parallel agents). Generator and server share one process/box.
Seed 5,000 fake Hindi rows (DB 3.20 MB). Test scrypt;
`api_user`/`api_anon`/`search_hi`/`reference_options` rates raised for
measurement (shipped caps 300/min, 30/min, 120/min per user+IP);
seed via `TableAPI.insert_many`; background jobs not started.
**Absolute numbers are not quotable — only shape on this box.**

## Full run (5,000 rows)

**4,078 requests, 4,078 ok, 0 errors, zero 5xx, zero 429** (rates
raised, see above). Repeat run (interact+board+picker) also all-ok.

- **Core plateau same honest shape:** health keep-alive p50 1.06 ms
  (Nagle floor still gone), page p50 1.10 ms, FTS kitab p50 2.20 ms.
  Readers ×25 500/500 241.7/s p50 95.6 ms; writers ×25 500/500
  227.8/s; mixed 500/500 160.8/s. Failure mode is queueing latency,
  not errors — small dukaan/school/NGO scale, handful of staff, not
  hundreds of simultaneous users.
- **search_hi still indexed shape:** single kitab p50 5.20 ms, shop
  5.45 ms; totals kitab 1,000 / shop 500 / exact FTS 500 (matches
  real). ×25 100/100 p50 197.6 ms, zero timeouts. Pool saturation
  ×32 (cap 16) 128/128 p50 219.6 ms (repeat 294.9 ms), pooled
  readers retained 13 ≤ cap both runs.
- **fd leak still gone:** fresh-connection probe 200/200, fd delta 0,
  retained readers 13. Fresh churn ×25 concurrent with search_hi
  200/200, fd delta −6 (repeat all-ok).
- **Board/public docs (new):** board API single p50 1.43 ms (content-
  hash cache working; board status ok), public LEDGER.md p50
  1.09 ms. Concurrent ×25 mixed board+3 docs 200/200 257.4/s p50
  74.5 ms (repeat 200/200 p50 86.6 ms). Verified-docs route is not a
  load bottleneck at this scale.
- **Picker (new):** single p50 3.95 ms over 5,000-row target;
  ×25 200/200 p50 205.1 ms (repeat 191.1 ms). Label search is a
  visible-set scan — queueing shape like search_hi, no errors.
  Shipped 120/min cap remains the real per-user limit.
- **Hooks/webhooks:** fast hook 250/250 events, queue drained.
  Slow 50 ms hook: writes 50/50, reads during p50 1.94 ms, backlog
  queue 29 at snapshot (per-hook FIFO serial drain ~20/s by design;
  writes never wait). Webhook enqueue ×25 250/250, outbox 55,500
  bytes of 32 MiB budget (Audit4 cap visible in counts), fake-
  transport drain 250/250 delivered in 1.01 s, no retry/dead.
- **Singles after load:** health p50 0.62 ms, search_hi kitab
  4.05 ms, FTS 2.47 ms — no post-load degradation shape.
- RSS 36.8 MB after seed → 97.3 MB final (threads/fd transient).

## Honest limits

- Shared VM with parallel agents; p95/max spikes (~50–900 ms) are
  neighbour noise. Shapes repeated across smoke (500 rows), full
  run, and repeat run; absolutes not quotable.
- In-process harness; no LAN/phone/TLS, no real webhook
  receiver/DNS, background jobs/scheduler not running.
- Shipped rate caps remain real limits for a busy shared-NAT dukaan;
  raised here only to measure the paths themselves.
- Picker/search_hi concurrent p50 ~200 ms at ×25 on this box is
  queueing, not headroom proof for bigger data; 5,000 rows only.
- Audit5 branch fixes not in v22 were not load-measured (above).
- Board check reads `status: ok`; the `passed` field name differs in
  the API payload, so the harness recorded it as null — board number
  itself is from generated BOARD.md (174), not this probe.

## Files / boss re-run

- `load_v5.py`, `results-canonical-v22-merged.json`,
  `results-canonical-v22-repeat.json`, `results-smoke.json`, `repo/`
  (v22 copy)

```bash
cd ~/workspace/10000-agents-ek-cloud/wave27/task216-load5
python3 load_v5.py --repo ./repo --label canonical-v22-merged --rows 5000 \
  --phases core,search_hi,fresh,interact,hooks,webhooks,board,picker \
  --out results-canonical-v22-merged.json
```
