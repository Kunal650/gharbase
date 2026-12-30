#!/usr/bin/env python3
"""GharBase load test v5 (Task 216). Stdlib only, localhost, fake data.

Adapted from load_v5.py (Task 155). Measures canonical v22 (board 174:
Audit4 High+Mediums+Lows, board render+pagination, templates 20 merged)
with v4 phases plus new board/public-docs and reference-picker phases
(merged-fix surfaces v4 could not measure). Audit5 Medium fixes
(Tasks 203-205) are branches, NOT in v22, not measured here.

In-process harness (hooks are operator-code-only). Real loopback HTTP.
Webhook transport/resolver are fakes: no external call, no DNS.
Background jobs not started; webhook drain is explicit.
Non-production settings disclosed: test scrypt, api_user/api_anon rate
raised (shipped cap 300/min/user+IP), seed via TableAPI.insert_many.

Usage: python3 load_v5.py --repo PATH --label NAME --rows 5000 \
           --phases core,search_hi,fresh,hooks,webhooks --out results-NAME.json
"""
from __future__ import annotations
import argparse, hashlib, http.client, json, os, platform, re, statistics
import sys, tempfile, threading, time, urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--repo", required=True)
ap.add_argument("--label", required=True)
ap.add_argument("--rows", type=int, default=5000)
ap.add_argument("--phases", default="core,search_hi,fresh,interact,hooks,webhooks,board,picker")
ap.add_argument("--out", required=True)
args = ap.parse_args()
PHASES = set(args.phases.split(","))
sys.path.insert(0, str(Path(args.repo).resolve()))

from gharbase.app import GharBaseApp          # noqa: E402
from gharbase.auth import AuthConfig          # noqa: E402
from gharbase.rate_limit import Rule          # noqa: E402
from gharbase.table_api import Actor          # noqa: E402
from gharbase.webhooks import WebhookResponse  # noqa: E402

ADMIN_EMAIL = "load-admin@example.com"
ADMIN_PASSWORD = "Load-" + "V5-Fake-2026!x"  # fake, temp local instance only
PUBLIC_IP = "93.184.216.34"  # resolver answer only; never connected to


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q / 100 * len(s))) - 1))
    return round(s[idx] * 1000, 2)


def stats(lat, wall, statuses, errors):
    return {"requests": len(lat) + len(errors),
            "ok": sum(1 for s in statuses if 200 <= s < 300),
            "statuses": {str(k): v for k, v in Counter(statuses).items()},
            "error_count": len(errors), "errors": errors[:5],
            "wall_s": round(wall, 3),
            "rps": round(len(lat) / wall, 1) if wall else None,
            "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95),
            "max_ms": round(max(lat) * 1000, 2) if lat else None}


def proc_snapshot():
    pid = os.getpid()
    try:
        status = Path(f"/proc/{pid}/status").read_text()
        rss = int(re.search(r"VmRSS:\s+(\d+)", status).group(1))
        threads = int(re.search(r"Threads:\s+(\d+)", status).group(1))
        return {"rss_mb": round(rss / 1024, 1), "threads": threads,
                "open_fds": len(os.listdir(f"/proc/{pid}/fd"))}
    except Exception as exc:
        return {"error": str(exc)}


def machine_context():
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines()[:3]:
        k, v = line.split(":"); mem[k] = v.strip()
    t0 = time.perf_counter()
    hashlib.scrypt(b"load-v5", salt=b"0123456789abcdef", n=32768, r=8, p=1,
                   dklen=32, maxmem=64 * 1024 * 1024)
    return {"platform": platform.platform(), "python": sys.version.split()[0],
            "cpus_visible": os.cpu_count(), "meminfo_head": mem,
            "loadavg_at_start": [round(x, 2) for x in os.getloadavg()],
            "scrypt_n32768_single_ms": round((time.perf_counter() - t0) * 1000, 1),
            "note": "shared VM, generator+server one process; absolutes not quotable"}


class FakeTransport:
    def __init__(self):
        self.requests = []; self.lock = threading.Lock()
    def __call__(self, request):
        with self.lock:
            self.requests.append(request)
        return WebhookResponse(200, {})


class Client:
    def __init__(self, app):
        self.app = app; self.cookie = None; self.csrf = None
        self._local = threading.local()
    def _conn(self, timeout):
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                              timeout=timeout)
            self._local.conn = conn
        return conn
    def request(self, method, path, body=None, auth=True, timeout=30):
        conn = self._conn(timeout); headers = {}; data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if auth and self.cookie:
            headers["Cookie"] = self.cookie
            if method not in ("GET", "HEAD") and self.csrf:
                headers["X-CSRF-Token"] = self.csrf
        t0 = time.perf_counter()
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse(); payload = resp.read()
            elapsed = time.perf_counter() - t0
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            if hdrs.get("connection", "").lower() == "close":
                conn.close(); self._local.conn = None
            return resp.status, hdrs, payload, elapsed
        except Exception:
            try: conn.close()
            except Exception: pass
            self._local.conn = None; raise
    def json_req(self, method, path, body=None, auth=True):
        st, hdrs, payload, el = self.request(method, path, body, auth)
        try: parsed = json.loads(payload or b"{}")
        except ValueError: parsed = {"_raw": payload[:200].decode("utf-8", "replace")}
        return st, hdrs, parsed, el
    def adopt(self, headers, parsed):
        if headers.get("set-cookie"):
            self.cookie = headers["set-cookie"].split(";")[0]
        self.csrf = parsed.get("data", {}).get("csrf_token", self.csrf)


def run_concurrent(workers, per_worker, fn, label):
    lat, statuses, errors = [], [], []; lock = threading.Lock()
    barrier = threading.Barrier(workers)
    def worker(w):
        barrier.wait(timeout=60)
        for i in range(per_worker):
            try:
                st, el = fn(w, i)
                with lock: lat.append(el); statuses.append(st)
            except Exception as exc:
                with lock: errors.append(f"{type(exc).__name__}: {exc}")
    print(f"[load-v5:{args.label}] {label}: x{workers} ({per_worker}/worker)",
          file=sys.stderr, flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    return stats(lat, time.perf_counter() - t0, statuses, errors)


def main():
    rows_n = args.rows
    results = {"task": 216, "label": args.label, "repo": args.repo,
               "machine": machine_context(), "seed_rows": rows_n,
               "phases_requested": sorted(PHASES),
               "settings": {"scrypt": "test params (setup only)",
                            "api_rate": "raised; shipped caps 300/min/user+IP, search_hi 30/min/user+IP",
                            "seed": "TableAPI.insert_many direct",
                            "background_jobs": "not started",
                            "webhook": "fake transport/resolver, no external call"},
               "phases": {}}
    phases = results["phases"]
    transport = FakeTransport()
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-load-v5-")
    app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0,
                      auth_config=AuthConfig(scrypt_n=2 ** 12,
                                             allow_test_scrypt_params=True),
                      rate_rules={"api_user": Rule(limit=1_000_000, window_seconds=60),
                                  "api_anon": Rule(limit=1_000_000, window_seconds=60),
                                  # shipped search_hi cap is 30/min/user+IP;
                                  # raised here only to measure the search
                                  # path itself (cap behaviour measured in
                                  # the canonical-v14 run, mostly 429s)
                                  "search_hi": Rule(limit=1_000_000, window_seconds=60),
                                  "reference_options": Rule(limit=1_000_000, window_seconds=60)},
                      webhook_transport=transport,
                      webhook_resolver=lambda host: [PUBLIC_IP],
                      heartbeat_seconds=0.3)
    app.start(); c = Client(app)
    try:
        st, hdrs, parsed, el = c.json_req("POST", "/api/v1/setup", {
            "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
            "setup_token": app.issue_setup_token_if_needed()}, auth=False)
        assert st == 201, (st, parsed); c.adopt(hdrs, parsed)
        phases["proc_after_setup"] = proc_snapshot()
        for table, cols in (
                ("items", [{"name": "name", "type": "text", "required": True},
                           {"name": "category", "type": "text"},
                           {"name": "price", "type": "int"}]),
                ("writes", [{"name": "name", "type": "text", "required": True},
                            {"name": "n", "type": "int"}]),
                ("orders", [{"name": "item_id", "type": "reference",
                             "references": "items", "required": True},
                            {"name": "qty", "type": "int"}])):
            st, _, parsed, _ = c.json_req("POST", "/api/v1/tables",
                                          {"name": table, "columns": cols})
            assert st == 201, (table, st, parsed)
        words = ["किताब", "पुस्तक", "दुकान", "उधार", "क़िला", "गाँव",
                 "चाय", "आटा", "चीनी", "दाल"]
        admin = Actor(user_id="1", role="admin"); t0 = time.perf_counter()
        chunk = []
        for idx in range(rows_n):
            chunk.append({"name": f"{words[idx % len(words)]} fake-item-{idx:05d}",
                          "category": f"cat-{idx % 10}", "price": idx % 10000})
            if len(chunk) == 1000:
                app.tables.insert_many("items", chunk, admin); chunk = []
        if chunk:
            app.tables.insert_many("items", chunk, admin)
        phases["seed_insert_many"] = {"rows": rows_n,
                                      "wall_s": round(time.perf_counter() - t0, 3)}
        st, _, parsed, _ = c.json_req("GET", "/api/v1/tables/items/rows?limit=1")
        phases["seed_total_check"] = parsed.get("data", {}).get("total")
        db = Path(tmp.name) / "data" / "gharbase.db"
        phases["db_size_mb"] = round(db.stat().st_size / 1e6, 2)
        phases["proc_after_seed"] = proc_snapshot()

        def repeat(path, n=30):
            lat, sts, errs = [], [], []; t0 = time.perf_counter()
            for _ in range(n):
                try:
                    st, _, _, el = c.json_req("GET", path); lat.append(el); sts.append(st)
                except Exception as exc: errs.append(str(exc))
            return stats(lat, time.perf_counter() - t0, sts, errs)

        def filt(col, op, value):
            f = f"{col}:{op}:{json.dumps(value, ensure_ascii=False)}"
            return ("/api/v1/tables/items/rows?limit=50&filter="
                    + urllib.parse.quote(f))

        counter = [0]; clock = threading.Lock()
        def write_fn(w, i):
            with clock:
                counter[0] += 1; n = counter[0]
            st, _, _, el = c.json_req("POST", "/api/v1/tables/writes/rows",
                                      {"name": f"fake-write-{n}", "n": n})
            return st, el
        offsets = [0, rows_n // 4, rows_n // 2, max(0, rows_n - 50)]
        def read_fn(w, i):
            off = offsets[(w + i) % len(offsets)]
            st, _, _, el = c.json_req(
                "GET", f"/api/v1/tables/items/rows?limit=50&offset={off}")
            return st, el

        if "core" in PHASES:
            phases["health_keepalive_single"] = repeat("/health", n=50)
            phases["page_offset_mid"] = repeat(
                f"/api/v1/tables/items/rows?limit=50&offset={rows_n // 2}")
            phases["search_fts_kitab"] = repeat(filt("name", "search", "किताब"))
            for workers in (10, 25):
                phases[f"readers_{workers}"] = run_concurrent(
                    workers, 20, read_fn, f"readers x{workers}")
            for workers in (10, 25):
                phases[f"writers_{workers}"] = run_concurrent(
                    workers, 20, write_fn, f"writers x{workers}")
            phases["mixed_13r_12w"] = run_concurrent(
                25, 20, lambda w, i: read_fn(w, i) if w % 2 == 0 else write_fn(w, i),
                "mixed 13r+12w")
            phases["proc_after_core"] = proc_snapshot()

        if "search_hi" in PHASES:
            # search_hi has its own 30/min preset; single repeats stay under it
            # only briefly, so keep counts small and record statuses honestly.
            phases["search_hi_kitab_single"] = repeat(filt("name", "search_hi", "kitab"), n=10)
            phases["search_hi_shop_single"] = repeat(filt("name", "search_hi", "shop"), n=10)
            totals = {}
            for label, path in (("search_hi_kitab", filt("name", "search_hi", "kitab")),
                                ("search_hi_shop", filt("name", "search_hi", "shop")),
                                ("search_kitab", filt("name", "search", "किताब"))):
                st, _, parsed, _ = c.json_req("GET", path)
                totals[label] = {"status": st, "total": parsed.get("data", {}).get("total")}
            phases["search_totals"] = totals
            def search_hi_fn(w, i):
                term = ["kitab", "shop", "udhaar", "किला"][w % 4]
                st, _, _, el = c.json_req("GET", filt("name", "search_hi", term))
                return st, el
            for workers in (10, 25):
                phases[f"search_hi_{workers}"] = run_concurrent(
                    workers, 4, search_hi_fn, f"search_hi x{workers}")

        if "fresh" in PHASES:
            before = proc_snapshot(); lat, sts, errs = [], [], []
            t0 = time.perf_counter()
            for _ in range(200):
                conn = http.client.HTTPConnection(app.host, app.port, timeout=30)
                t1 = time.perf_counter()
                try:
                    conn.request("GET", "/api/v1/tables/items/rows?limit=5",
                                 headers={"Cookie": c.cookie, "Connection": "close"})
                    resp = conn.getresponse(); resp.read()
                    lat.append(time.perf_counter() - t1); sts.append(resp.status)
                except Exception as exc:
                    errs.append(f"{type(exc).__name__}: {exc}")
                finally:
                    conn.close()
            time.sleep(1.0)
            after = proc_snapshot()
            readers = getattr(app.tables, "_readers", None)
            phases["fresh_connection_probe_200"] = {
                **stats(lat, time.perf_counter() - t0, sts, errs),
                "proc_before": before, "proc_after": after,
                "fd_delta": after.get("open_fds", 0) - before.get("open_fds", 0),
                "table_reader_conns_retained": (len(readers) if readers is not None else None)}

        if "interact" in PHASES:
            # Interaction 1: reader-pool saturation. Pool cap is 16
            # (MAX_READER_CONNECTIONS); 32 concurrent search_hi must queue
            # on checkout, not error, hang or open unbounded connections.
            def search_hi_fn2(w, i):
                term = ["kitab", "shop", "udhaar", "किला"][w % 4]
                st, _, _, el = c.json_req("GET", filt("name", "search_hi", term))
                return st, el
            before = proc_snapshot()
            phases["interact_search_hi_32_pool_saturation"] = run_concurrent(
                32, 4, search_hi_fn2, "search_hi x32 (pool cap 16)")
            after = proc_snapshot()
            readers = getattr(app.tables, "_readers", None)
            phases["interact_pool_after_saturation"] = {
                "proc_before": before, "proc_after": after,
                "fd_delta": after.get("open_fds", 0) - before.get("open_fds", 0),
                "pooled_readers_retained": (len(readers) if readers is not None else None),
                "pool_cap": 16}
            # Interaction 2: mixed search_hi + plain reads + writes, 25
            # workers. Search holds pooled readers; writers take the
            # writer lock; plain reads queue behind both.
            def mixed_fn(w, i):
                if w % 5 in (0, 1):
                    return search_hi_fn2(w, i)
                if w % 5 in (2, 3):
                    return read_fn(w, i)
                return write_fn(w, i)
            phases["interact_mixed_10search_10read_5write"] = run_concurrent(
                25, 12, mixed_fn, "mixed 10 search_hi + 10 read + 5 write")
            # Interaction 3: fresh-connection churn CONCURRENT with
            # search_hi (v3 fresh probe was sequential and alone).
            # 25 workers x 8 fresh connections, alternating plain read
            # and search_hi; fd delta measured across the whole phase.
            before = proc_snapshot()
            def fresh_fn(w, i):
                if i % 2 == 0:
                    path = "/api/v1/tables/items/rows?limit=5"
                else:
                    path = filt("name", "search_hi", "kitab")
                conn = http.client.HTTPConnection(app.host, app.port, timeout=30)
                t1 = time.perf_counter()
                try:
                    conn.request("GET", path, headers={
                        "Cookie": c.cookie, "Connection": "close"})
                    resp = conn.getresponse(); resp.read()
                    return resp.status, time.perf_counter() - t1
                finally:
                    conn.close()
            phases["interact_fresh_churn_25x8_with_search_hi"] = run_concurrent(
                25, 8, fresh_fn, "fresh churn x25 with search_hi")
            time.sleep(1.0)
            after = proc_snapshot()
            readers = getattr(app.tables, "_readers", None)
            phases["interact_fresh_churn_proc"] = {
                "proc_before": before, "proc_after": after,
                "fd_delta": after.get("open_fds", 0) - before.get("open_fds", 0),
                "pooled_readers_retained": (len(readers) if readers is not None else None)}
            # Interaction 4: combined singles after all load - Nagle fix
            # + indexed search_hi together (v3 could only see one each).
            phases["interact_singles_after_load_health"] = repeat("/health", n=30)
            phases["interact_singles_after_load_search_hi_kitab"] = repeat(
                filt("name", "search_hi", "kitab"), n=10)
            phases["interact_singles_after_load_fts_kitab"] = repeat(
                filt("name", "search", "किताब"), n=10)


        if "hooks" in PHASES:
            seen = [0]; hlock = threading.Lock()
            def fast_hook(event):
                with hlock: seen[0] += 1
            app.hooks.register("load_fast", fast_hook, tables=["writes"])
            phases["writers_25_fast_hook"] = run_concurrent(25, 10, write_fn, "writers x25 + fast hook")
            time.sleep(0.5)
            phases["fast_hook_events"] = seen[0]
            phases["fast_hook_stats"] = app.hooks.stats()
            app.hooks.unregister("load_fast")
            slow_seen = [0]
            def slow_hook(event):
                time.sleep(0.05)
                with hlock: slow_seen[0] += 1
            app.hooks.register("load_slow", slow_hook, tables=["writes"], timeout=5)
            phases["writers_10_slow_hook_50ms"] = run_concurrent(10, 5, write_fn, "writers x10 + slow hook")
            phases["read_during_slow_hook"] = repeat("/api/v1/tables/items/rows?limit=50", n=10)
            time.sleep(1.0)
            phases["slow_hook_events"] = slow_seen[0]
            phases["slow_hook_stats"] = app.hooks.stats()
            app.hooks.unregister("load_slow")

        if "webhooks" in PHASES:
            st, _, parsed, _ = c.json_req("POST", "/api/v1/webhooks", {
                "name": "load-hook", "url": "https://hooks.example.com/gb",
                "fields": ["name", "n"],
                "admin_password": ADMIN_PASSWORD})
            assert st == 201, (st, parsed)
            phases["webhook_counts_before"] = app.webhooks.counts()
            phases["writers_25_webhook_enqueue"] = run_concurrent(25, 10, write_fn, "writers x25 + webhook enqueue")
            phases["webhook_counts_after_enqueue"] = app.webhooks.counts()
            t0 = time.perf_counter()
            summary = {"attempted": 0, "delivered": 0, "retry": 0, "dead": 0}
            for _ in range(20):
                batch = app.webhooks.deliver_due(limit=100)
                for k in summary: summary[k] += batch.get(k, 0)
                if not batch.get("attempted"): break
            phases["webhook_drain"] = {"summary": summary,
                                       "wall_s": round(time.perf_counter() - t0, 3),
                                       "transport_requests": len(transport.requests)}
            phases["webhook_counts_after_drain"] = app.webhooks.counts()


        if "board" in PHASES:
            # Merged-fix surface: board API (content-hash cache, Audit4
            # M4/M6) + verified public docs route (Task 167/180) under
            # concurrency. Public, no auth.
            phases["board_api_single"] = repeat("/api/v1/board", n=30)
            phases["public_ledger_single"] = repeat("/public/LEDGER.md", n=20)
            def board_fn(w, i):
                path = ["/api/v1/board", "/public/LEDGER.md",
                        "/public/BOARD.md", "/public/OPEN-BOOKS.md"][w % 4]
                st, _, _, el = c.json_req("GET", path, auth=False)
                return st, el
            phases["board_docs_25"] = run_concurrent(
                25, 8, board_fn, "board+public docs x25")
            st, _, parsed, _ = c.json_req("GET", "/api/v1/board", auth=False)
            phases["board_api_check"] = {"status": st,
                "passed": parsed.get("data", {}).get("passed"),
                "board_status": parsed.get("data", {}).get("status")}

        if "picker" in PHASES:
            # Merged-fix surface: reference picker (Task 116 label cap
            # Audit4 L6) searching 5,000-row target table.
            phases["picker_single"] = repeat(
                "/api/v1/tables/orders/reference-options/item_id?q=fake-item-049&limit=100", n=20)
            def picker_fn(w, i):
                q = ["fake-item-001", "किताब", "fake-item-049", "nahi-milega"][w % 4]
                st, _, _, el = c.json_req(
                    "GET", "/api/v1/tables/orders/reference-options/item_id?limit=100&q="
                    + urllib.parse.quote(q))
                return st, el
            phases["picker_25"] = run_concurrent(25, 8, picker_fn, "picker x25")

        phases["proc_final"] = proc_snapshot()
        phases["loadavg_at_end"] = [round(x, 2) for x in os.getloadavg()]
    finally:
        try:
            app.stop(); app.close()
        except Exception:
            pass
        tmp.cleanup()
    Path(args.out).write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"Wrote {args.out}", file=sys.stderr)
    for name, ph in phases.items():
        if isinstance(ph, dict) and "rps" in ph:
            print(f"{name:36s} ok={ph['ok']}/{ph['requests']} rps={ph['rps']} "
                  f"p50={ph['p50_ms']}ms p95={ph['p95_ms']}ms max={ph['max_ms']}ms "
                  f"errors={ph['error_count']} statuses={ph['statuses']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
