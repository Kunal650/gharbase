# Load Test v4 — Task 155 (GharBase)

Date: 2026-12-27 · Nothing published/pushed/spent. Fake data, localhost
only, fake webhook transport/resolver (no external call, no DNS).

## Tree measured (state exactly)

- **Newest canonical available at run: v15**
  (`wave19/task145-merge-v15/repo`, board 133/10,000). This is the first
  load run on a tree where the Wave 18 fixes are **merged together**:
  Task 139 bounded reader pool (cap 16), Task 140 indexed `search_hi`,
  Task 141 Nagle fix, Task 142 webhook retry audit. Wave 20 merge v16
  (Task 153) had not landed when this ran, so Wave 19 branches
  (restrict force-delete, webhook/reports UI, Dart SDK, new templates)
  are not in this tree and were not load-measured.
- This closes the load-v3 owed item: "merged-tree re-run after v15",
  including fix interactions v3 could not test.

## Machine honesty

Shared VM, 4 visible CPUs, ~8 GB RAM with only ~0.6 GB available at
full-run start, loadavg 19.7/12.9/10.8 at start and 12.5/12.6/10.8 at
end (many parallel agents; far busier than load v3). Load generator and
server share one process/box. Seed 5,000 fake Hindi rows (DB 3.16 MB
with the search_hi shadow index, same as load v3's indexed branch).
Test scrypt; `api_user`/`api_anon`/`search_hi` rates raised for
measurement (shipped caps 300/min and 30/min per user+IP); seed via
`TableAPI.insert_many`; background jobs not started. **Absolute numbers
are not quotable — only shape and before/after contrast on this box.**
Latencies below are inflated by neighbour load; error/fd/pool shapes
are the result.

## Merged-tree shape (5,000 rows, full run)

3,608 requests, 3,606 ok, 2 client errors (below), zero server 5xx.

- **Nagle floor gone in merged tree:** `/health` keep-alive p50
  0.62 ms (v14: 96.9 ms), page p50 2.49 ms, FTS search p50 5.99 ms.
  Singles are now neighbour-noise bound (p95 ~64–70 ms spikes), not
  socket bound.
- **search_hi collapse gone in merged tree:** single kitab p50
  9.62 ms, shop 81 ms (v14: ~1.44–1.50 s / ~1.07–1.62 s); totals
  identical to v14 (kitab 1,000 / shop 500, exact FTS kitab 500), so
  matches are real. ×10 40/40 ok p50 198 ms; ×25 100/100 ok p50
  391 ms, zero timeouts (v14 cap-raised ×25: p50 19.1 s, 73/100
  client timeouts).
- **fd leak gone in merged tree:** 200 fresh reads 200/200 ok,
  fd delta −7, pooled readers retained exactly 16 = cap (v14: +397
  fds, 259 readers retained). RSS 76 MB flat across the probe.
- **Ordinary plateau unchanged in shape:** readers ×25 500/500
  134.7/s, writers ×25 500/500 102.1/s, mixed 500/500 84.9/s, zero
  errors. Failure mode is queueing latency under neighbour load,
  not errors — same honest scale as before: small dukaan/school/NGO,
  handful of staff, not hundreds of simultaneous users.

## Interaction phases (new in v4, run twice)

- **Reader-pool saturation:** 32 concurrent `search_hi` (2× pool cap
  16), 128/128 ok both runs, zero errors/timeouts, p50 ~403/478 ms.
  Excess readers queue on pool checkout; pooled readers retained
  16 (full run) and 10 (repeat, pool grows on demand) — never above
  cap. fd delta +9/+24 during the phase is transient sockets/threads,
  not retained readers.
- **Mixed search + read + write:** 10 `search_hi` + 10 readers +
  5 writers, 300/300 ok both runs, p50 ~300/293 ms. Search holding
  pooled readers does not starve plain reads or block writers into
  errors at this scale.
- **Fresh-connection churn concurrent with search_hi:** 25 workers ×
  8 fresh connections alternating plain read / `search_hi`, 200/200
  ok both runs, fd delta −4/−4 across the phase, pooled readers
  16/11. Client churn + Hindi search together do not reopen the fd
  leak.
- **Singles after load:** health p50 5.75/2.30 ms, `search_hi` kitab
  p50 87/78 ms, FTS kitab p50 22/8.6 ms — Nagle fix and indexed
  search together, no post-load degradation shape beyond neighbour
  noise.
- **Hooks/webhooks in merged tree:** fast-hook writers ×25 250/250
  writes ok, 246/250 events started at snapshot (245 completed,
  queue depth 4 still draining), 0 skipped_busy/error/timeout. Slow 50 ms hook: writes
  50/50 ok and reads during it p50 8.66 ms, but only 18/50 slow
  events had started at snapshot (queue 31, cumulative stats) — the v15 per-hook FIFO
  order fix serialises a slow hook, so its backlog drains at
  ~20 events/s by design; writes never wait for it. Webhook enqueue
  writers ×25 250/250, fake-transport drain 250/250 delivered in
  1.87 s, no retry/dead.

## Honest limits

- Two isolated client errors (`Remote end closed connection without
  response`) on the harness's reused keep-alive connection, in
  single-repeat phases after concurrent phases; harness does not
  retry. Same shape load v3 noted; not a server 5xx, noted, not
  explained away. A real client should retry idempotent GETs.
- Machine was heavily loaded by parallel agents (loadavg ~10–20);
  p50/p95 absolutes are inflated and not quotable. Shapes (zero
  errors, fd/pool caps, floor gone) repeated across a 500-row smoke,
  the full run, and an interaction repeat.
- In-process harness; no LAN/phone/TLS, no real webhook receiver/DNS,
  background jobs/scheduler not running.
- Shipped rate caps (300/min api, 30/min search_hi per user+IP)
  remain their own real limits for a busy shared-NAT dukaan; they
  were raised here only to measure the paths themselves.
- Slow-hook backlog: best-effort hooks with per-hook FIFO order mean
  a slow operator hook drains serially; queue cap and audited
  `skipped_busy` remain the overload behaviour (not triggered here).
- Wave 19/20 surfaces not in v15 were not measured; re-run owed only
  if a later merge changes table/read/search paths.

## Files / boss re-run

- `load_v4.py`, `results-canonical-v15-merged.json`,
  `results-canonical-v15-interact-repeat.json`

```bash
cd ~/workspace/10000-agents-ek-cloud/wave20/task155-load-v4
python3 load_v4.py --repo ~/workspace/10000-agents-ek-cloud/wave19/task145-merge-v15/repo \
  --label canonical-v15-merged --rows 5000 \
  --phases core,search_hi,fresh,interact,hooks,webhooks \
  --out results-canonical-v15-merged.json
```
