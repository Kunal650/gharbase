# Load Test v3 — Task 147 (GharBase)

Date: 2026-12-27 · Nothing published/pushed/spent. Fake data, localhost
only, fake webhook transport/resolver (no external call, no DNS).

## Trees measured (state exactly)

- **Newest canonical available at run: v14**
  (`wave18/task137-merge-v14/repo`, board 127/10,000). Wave 18 fixes
  (Tasks 139–142) are **not merged into v14** — merge v15 (Task 145) had
  not landed. So v14 still shows the fd leak, search_hi collapse and
  Nagle floor; each fix was measured on its own branch tree (based on
  canonical v13) in a separate process. A merged-tree re-run is still
  owed after v15.
- Fix branches: `wave18/task139-fd-leak/repo`,
  `wave18/task140-search-hi-perf/repo`, `wave18/task141-nagle/repo`,
  `wave18/task142-webhook-audit/repo`.

## Machine honesty

Shared VM, 4 visible CPUs, ~8 GB RAM with only ~105–300 MB available
during runs, loadavg at run starts between 0.97 and 19.27 (other agents
working in parallel). Load generator and server share one process/box.
Seed 5,000 fake Hindi rows for canonical/search runs (2.73 MB DB; 3.16 MB
with the search_hi shadow index), 500–1,000 rows for fd/Nagle/webhook
branch runs. Test scrypt; `api_user`/`api_anon` rate raised for
measurement (shipped cap 300/min/user+IP); seed via
`TableAPI.insert_many`; background jobs not started. **Absolute numbers
are not quotable — only shape and before/after contrast on this box.**

## Canonical v14 shape (5,000 rows)

- Ordinary read/write/mixed: zero errors to ×25. Readers ×10 89.5/s
  p50 98 ms, ×25 106.3/s p50 184 ms; writers ×10 83.8/s, ×25 128.6/s;
  mixed 25 workers 99.9/s, all 500/500 ok. Same plateau/queueing shape
  as load v2; failure mode is latency, not errors.
- **Keep-alive floor still present in v14:** `/health` p50 96.9 ms,
  page/search singles ~97–100 ms p50 (Nagle, fix in Task 141 branch).
- **Fresh-connection fd leak still present in v14:** 200 fresh reads,
  all 200 ok, fds 151 → 548 (**+397**), 259 reader connections retained,
  RSS 82 → 124 MB. Client churn still walks toward fd exhaustion.
- **search_hi collapse still present in v14:** single kitab p50
  ~1.44–1.50 s, shop ~1.07–1.62 s (totals kitab 1,000 / shop 500, so
  matches are real). With the shipped 30/min cap, concurrent phases are
  mostly honest 429s (×10: 9 ok/31×429; ×25: 100×429). With the cap
  raised only for measurement: ×10 p50 9.9 s (40/40 ok, 0.8/s),
  ×25 p50 19.1 s with **73/100 client timeouts** (27 ok).
- Hooks: fast hook writers ×25 57.0/s, 250/250 events ran, 0
  skipped_busy this run; slow 50 ms hook writers ×10 56.5/s, 50/50 ran;
  writes never failed. (Load v2 saw skipped_busy under burst; this run
  did not — queue behaviour is load-dependent, best-effort stands.)
- Webhooks: enqueue writers ×25 65.8/s, 250 pending, fake-transport
  drain 250/250 delivered in 1.50 s.
- Two isolated client errors (`Remote end closed connection without
  response`) on a reused keep-alive connection after long pauses
  (search_hi single, read-during-slow-hook); harness does not retry.
  Not reproduced as a server 5xx; noted, not explained away.

## Fix-branch shapes (v13-based branches, same harness)

- **Task 139 fd pool:** 200 fresh reads, fds 33 → 33 (**delta 0**),
  1 pooled reader retained, RSS flat. Leak shape gone.
- **Task 140 search_hi index:** single kitab p50 105 ms, shop 103 ms
  (that remainder is the Nagle floor — this branch has no Task 141 fix);
  ×10 40/40 ok p50 213 ms, ×25 100/100 ok p50 527 ms, 31.4/s, zero
  timeouts. Totals identical to v14 (1,000/500). Collapse shape gone.
  DB 3.16 MB vs 2.73 MB at 5,000 rows (+16% this seed).
- **Task 141 Nagle:** `/health` keep-alive p50 4.1 ms (vs 96.9 ms v14),
  FTS search single p50 1.2 ms, page p50 8.4 ms. Floor gone; concurrent
  plateau unchanged in shape (readers ×25 113.3/s, writers ×25 118.9/s,
  mixed 80.9/s, zero errors) — queueing is now the limit, as expected.
- **Task 142 webhook audit branch:** hooks 250/250 + 50/50 ran, webhook
  enqueue 83.5/s, drain 250/250 in 2.00 s. No load regression shape.

## Honest limits

- No merged v15 tree measured; fix interactions (e.g. fd pool queueing
  under slow search_hi, Nagle + indexed search_hi singles) are unproven
  until the v15 re-run.
- Shared, heavily loaded box; p95/max spikes include neighbour noise.
- In-process harness; no LAN/phone/TLS, no real webhook receiver/DNS,
  background jobs/scheduler not running.
- Rows 5,000 (load v2 used 10,000); shapes compared, absolutes not.
- Shipped rate caps (300/min api, 30/min search_hi per user+IP) remain
  their own real limits for a busy shared-NAT dukaan.

## Files / boss re-run

- `load_v3.py`, `results-canonical-v14.json`,
  `results-canonical-v14-searchhi.json`, `results-fix139-fd.json`,
  `results-fix140-search-hi.json`, `results-fix141-nagle.json`,
  `results-fix142-webhook.json`

```bash
cd ~/workspace/10000-agents-ek-cloud/wave19/task147-load-v3
python3 load_v3.py --repo ~/workspace/10000-agents-ek-cloud/wave18/task137-merge-v14/repo \
  --label canonical-v14 --rows 5000 --phases core,search_hi,fresh,hooks,webhooks \
  --out results-canonical-v14.json
```
