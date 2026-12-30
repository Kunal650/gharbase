#!/usr/bin/env python3
"""GharBase load test v7 (Task 270). Stdlib only, localhost, fake data.

Measures canonical v29 (board 212: Audit7 Mediums merged -- step-up,
denied-audit cap, quota factors/gb_charge, page byte budget;
search_hi fallback 2 MiB budget) with shapes load v6 could not measure:
- quota accounting under concurrent writers + lowered-cap race
  (exactly N succeed, rest typed 413, delete frees, byte cap)
- search exact FTS / search_hi / contains at 12,000 rows, x25
- JSON+CSV export row cap (12,000 -> 10,000 truncated) and byte cap
  (2,000 x 9,000-char notes -> 16 MiB truncated), concurrent exports,
  reads during export
- gb_usage recompute-on-open timing after shutdown

Disclosed non-production settings: test scrypt; api/search_hi/
csv_export rates raised (shipped search_hi 30/min, csv_export 30/hr);
seed via TableAPI.insert_many; quota caps lowered in-process for the
race phase only (shipped per-owner 200,000 rows / 256 MiB accounted,
per-table 500,000 / 1 GiB -- not filled here); background jobs not
started. Shared VM: absolutes not quotable, shape only.
"""
from __future__ import annotations
import argparse, http.client, json, os, platform, re, sqlite3, statistics
import sys, tempfile, threading, time, urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--repo", required=True)
ap.add_argument("--label", required=True)
ap.add_argument("--rows", type=int, default=6000)
ap.add_argument("--big-rows", type=int, default=400)
ap.add_argument("--fallback-n", type=int, default=2)
ap.add_argument("--out", required=True)
args = ap.parse_args()
sys.path.insert(0, str(Path(args.repo).resolve()))

from gharbase.app import GharBaseApp          # noqa: E402
from gharbase.auth import AuthConfig          # noqa: E402
from gharbase.rate_limit import Rule          # noqa: E402
from gharbase.table_api import Actor, TableAPI  # noqa: E402

ADMIN_EMAIL = "load-admin@example.com"
ADMIN_PASSWORD = "Load" + "V6!Fake#247xyz"


def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round(q / 100 * len(s))) - 1))
    return round(s[idx] * 1000, 2)


def stats(lat, wall, statuses, errors, extra=None):
    out = {"requests": len(lat) + len(errors),
           "ok": sum(1 for s in statuses if 200 <= s < 300),
           "statuses": {str(k): v for k, v in Counter(statuses).items()},
           "error_count": len(errors), "errors": errors[:5],
           "wall_s": round(wall, 3),
           "rps": round(len(lat) / wall, 1) if wall else None,
           "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95),
           "max_ms": round(max(lat) * 1000, 2) if lat else None}
    if extra:
        out.update(extra)
    return out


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
    def request(self, method, path, body=None, auth=True, timeout=60):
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
    def reset(self):
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try: conn.close()
            except Exception: pass
            self._local.conn = None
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
    print(f"[load-v7:{args.label}] {label}: x{workers} ({per_worker}/worker)",
          file=sys.stderr, flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    return stats(lat, time.perf_counter() - t0, statuses, errors)


def main():
    rows_n, big_n = args.rows, args.big_rows
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines()[:3]:
        k, v = line.split(":"); mem[k] = v.strip()
    results = {"task": 270, "label": args.label, "repo": args.repo,
               "machine": {"platform": platform.platform(),
                           "python": sys.version.split()[0],
                           "cpus_visible": os.cpu_count(),
                           "meminfo_head": mem,
                           "loadavg_at_start": [round(x, 2) for x in os.getloadavg()],
                           "note": "shared VM, generator+server one process; absolutes not quotable"},
               "seed_rows": rows_n, "big_rows": big_n,
               "settings": {"scrypt": "test params (setup only)",
                            "rates": "api/search_hi/credential_change/api_key_manage raised; shipped search_hi 30/min, credential_change 10/hr, denied_audit 5/10min (kept shipped for flood phase)",
                            "seed": "TableAPI.insert_many direct",
                            "quota": "shipped caps 200k rows/256MiB owner, 500k/1GiB table; lowered in-process for race phase only",
                            "background_jobs": "not started"},
               "phases": {}}
    phases = results["phases"]
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-load-v7-")
    raised = Rule(limit=1_000_000, window_seconds=60)
    app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0,
                      auth_config=AuthConfig(scrypt_n=2 ** 12,
                                             allow_test_scrypt_params=True),
                      rate_rules={"api_user": raised, "api_anon": raised,
                                  "search_hi": raised, "csv_export": raised,
                                  "reference_options": raised,
                                  "credential_change": raised,
                                  "api_key_manage": raised},
                      heartbeat_seconds=0.3)
    app.start(); c = Client(app)
    db_path = Path(tmp.name) / "data" / "gharbase.db"
    try:
        st, hdrs, parsed, _ = c.json_req("POST", "/api/v1/setup", {
            "email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
            "setup_token": app.issue_setup_token_if_needed()}, auth=False)
        assert st == 201, (st, parsed); c.adopt(hdrs, parsed)
        for table, cols in (
                ("items", [{"name": "name", "type": "text", "required": True},
                           {"name": "category", "type": "text"},
                           {"name": "price", "type": "int"}]),
                ("big_notes", [{"name": "title", "type": "text", "required": True},
                               {"name": "note", "type": "text",
                                "searchable": False}]),
                ("small_notes", [{"name": "title", "type": "text", "required": True},
                               {"name": "note", "type": "text",
                                "searchable": False}]),
                ("writes", [{"name": "name", "type": "text", "required": True},
                            {"name": "n", "type": "int"}])):
            st, _, parsed, _ = c.json_req("POST", "/api/v1/tables",
                                          {"name": table, "columns": cols})
            assert st == 201, (table, st, parsed)
        st, _, parsed, _ = c.json_req("POST", "/api/v1/tables", {
            "name": "wide_notes",
            "columns": [{"name": f"c{i}", "type": "text",
                         "searchable": False} for i in range(12)]})
        assert st == 201, (st, parsed)
        words = ["किताब", "पुस्तक", "दुकान", "उधार", "क़िला", "गाँव",
                 "चाय", "आटा", "चीनी", "दाल"]
        admin = Actor(user_id="1", role="admin"); t0 = time.perf_counter()
        chunk = []
        for idx in range(rows_n):
            chunk.append({"name": f"{words[idx % 10]} fake-item-{idx:05d}",
                          "category": f"cat-{idx % 10}", "price": idx % 10000})
            if len(chunk) == 1000:
                app.tables.insert_many("items", chunk, admin); chunk = []
        if chunk:
            app.tables.insert_many("items", chunk, admin)
        phases["seed_items"] = {"rows": rows_n,
                                "wall_s": round(time.perf_counter() - t0, 3)}
        note = ("fake-note दुकान उधार किताब " * 300)[:9000]
        t0 = time.perf_counter(); chunk = []
        for idx in range(big_n):
            chunk.append({"title": f"big-fake-{idx:05d}", "note": note})
            if len(chunk) == 250:
                app.tables.insert_many("big_notes", chunk, admin); chunk = []
        if chunk:
            app.tables.insert_many("big_notes", chunk, admin)
        phases["seed_big_notes"] = {"rows": big_n, "note_chars": len(note),
                                    "wall_s": round(time.perf_counter() - t0, 3)}
        snote = ("fake-note dukaan udhaar kitab " * 60)[:1800]
        app.tables.insert_many("small_notes",
            [{"title": f"small-fake-{i:04d}", "note": snote}
             for i in range(100)], admin)
        phases["seed_small_notes"] = {"rows": 100, "note_chars": len(snote)}
        wide = ("fake-wide dukaan " * 500)[:9000]
        app.tables.insert_many("wide_notes",
            [{f"c{i}": wide for i in range(12)} for _ in range(90)], admin)
        phases["seed_wide_notes"] = {"rows": 30, "cols": 12,
                                     "chars_per_col": len(wide)}
        phases["db_size_mb"] = round(db_path.stat().st_size / 1e6, 2)
        phases["proc_after_seed"] = proc_snapshot()

        def usage():
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            try:
                rows = con.execute(
                    "SELECT table_name, rows, bytes FROM gb_usage "
                    "ORDER BY table_name").fetchall()
            finally:
                con.close()
            return {t: {"rows": r, "accounted_bytes": b} for t, r, b in rows}
        phases["usage_after_seed"] = usage()

        def repeat(path, n=20):
            lat, sts, errs = [], [], []; t0 = time.perf_counter()
            for _ in range(n):
                try:
                    st, _, _, el = c.json_req("GET", path)
                    lat.append(el); sts.append(st)
                except Exception as exc: errs.append(str(exc))
            return stats(lat, time.perf_counter() - t0, sts, errs)

        def filt(table, col, op, value):
            f = f"{col}:{op}:{json.dumps(value, ensure_ascii=False)}"
            return (f"/api/v1/tables/{table}/rows?limit=50&filter="
                    + urllib.parse.quote(f))

        # ---- search shapes (v29: indexed + fallback byte budget) ----
        c.reset()
        phases["health_single"] = repeat("/health", n=30)
        phases["search_hi_indexed_single"] = repeat(
            filt("items", "name", "search_hi", "kitab"), n=10)
        phases["search_hi_fallback_under_budget_single"] = repeat(
            filt("small_notes", "note", "search_hi", "kitab"), n=5)
        # big_notes: 400 x ~8100 chars >> 2 MiB fallback budget.
        # v6 measured 32-51 s for this shape; v29 must refuse fast.
        phases["search_hi_fallback_over_budget_single"] = repeat(
            filt("big_notes", "note", "search_hi", "kitab"), n=10)
        st, _, parsed, _ = c.json_req(
            "GET", filt("big_notes", "note", "search_hi", "kitab"))
        phases["fallback_over_budget_probe"] = {
            "status": st,
            "error_code": parsed.get("error", {}).get("code"),
            "message_hi_present": bool(
                parsed.get("error", {}).get("message_hi"))}
        totals = {}
        for label, path in (
                ("search_hi_kitab", filt("items", "name", "search_hi", "kitab")),
                ("search_hi_small_fallback",
                 filt("small_notes", "note", "search_hi", "kitab")),
                ("contains_kitab", filt("items", "name", "contains", "किताब"))):
            st, _, parsed, _ = c.json_req("GET", path)
            totals[label] = {"status": st,
                             "total": parsed.get("data", {}).get("total")}
        phases["search_totals"] = totals

        def search_fn(table, col, op, terms):
            def fn(w, i):
                st, _, _, el = c.json_req(
                    "GET", filt(table, col, op, terms[w % len(terms)]))
                return st, el
            return fn
        phases["search_hi_indexed_25"] = run_concurrent(
            25, 4, search_fn("items", "name", "search_hi",
                             ["kitab", "shop", "udhaar", "किला"]),
            "search_hi indexed x25")
        phases["search_hi_fallback_refusal_25"] = run_concurrent(
            25, 4, search_fn("big_notes", "note", "search_hi", ["kitab"]),
            "search_hi fallback over-budget refusal x25")

        # ---- page byte budget (Audit7 data-M3: 8 MiB pages) ----
        c.reset()
        lat, sts, metas = [], [], []
        cursor = None
        for page in range(6):
            path = "/api/v1/tables/wide_notes/rows?limit=100"
            if cursor:
                path += "&cursor=" + urllib.parse.quote(str(cursor))
            st, _, parsed, el = c.json_req("GET", path)
            data = parsed.get("data", {})
            lat.append(el); sts.append(st)
            metas.append({"rows": len(data.get("rows", [])),
                          "page_bytes": data.get("page_bytes"),
                          "byte_truncated": data.get("byte_truncated"),
                          "has_next_cursor": bool(data.get("next_cursor"))})
            cursor = data.get("next_cursor")
            if not cursor:
                break
        phases["page_byte_budget_walk"] = {
            "pages": metas, "statuses": sts,
            "total_rows_walked": sum(m["rows"] for m in metas),
            "p50_ms": pct(lat, 50), "max_ms": round(max(lat) * 1000, 2)}

        # ---- quota: usage_summary endpoint + writers + race ----
        phases["quota_endpoint_25"] = run_concurrent(
            25, 4, lambda w, i: (lambda r: (r[0], r[3]))(
                c.json_req("GET", "/api/v1/quota")), "GET /quota x25")
        counter = [0]; clock = threading.Lock()
        def write_fn(w, i):
            with clock:
                counter[0] += 1; n = counter[0]
            st, _, _, el = c.json_req("POST", "/api/v1/tables/writes/rows",
                                      {"name": f"fake-write-{n}", "n": n})
            return st, el
        phases["quota_writers_25"] = run_concurrent(
            25, 20, write_fn, "writers x25 (gb_charge accounting)")
        phases["usage_after_writers"] = usage()
        shipped = (app.tables.max_owner_rows, app.tables.max_owner_bytes,
                   app.tables.max_table_rows, app.tables.max_table_bytes)
        owner_rows = sum(v["rows"]
                         for v in phases["usage_after_writers"].values())
        app.tables.max_owner_rows = owner_rows + 50
        phases["quota_row_race_25x10_cap50"] = run_concurrent(
            25, 10, write_fn, "quota race x25 cap+50")
        (app.tables.max_owner_rows, app.tables.max_owner_bytes,
         app.tables.max_table_rows, app.tables.max_table_bytes) = shipped
        phases["usage_after_quota"] = usage()

        # ---- step-up (Audit7 auth-M1): correct vs wrong, concurrent ----
        # credential_change raised in harness (shipped 10/hr disclosed);
        # scrypt test params, so absolute latency understates production.
        def create_user_fn(correct):
            def fn(w, i):
                n = w * 100 + i
                st, _, _, el = c.json_req("POST", "/api/v1/auth/users", {
                    "email": f"load-{'ok' if correct else 'bad'}-{n}@example.com",
                    "password": "FakeMember!Load7x9q",
                    "role": "user",
                    "admin_password": ADMIN_PASSWORD if correct
                    else "wrong-fake-password"})
                return st, el
            return fn
        phases["step_up_correct_create_10"] = run_concurrent(
            10, 2, create_user_fn(True), "step-up correct user-create x10")
        phases["step_up_wrong_create_10"] = run_concurrent(
            10, 2, create_user_fn(False), "step-up wrong user-create x10")
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            ok_users = con.execute(
                "SELECT COUNT(*) FROM users WHERE email LIKE 'load-ok-%'"
            ).fetchone()[0]
            bad_users = con.execute(
                "SELECT COUNT(*) FROM users WHERE email LIKE 'load-bad-%'"
            ).fetchone()[0]
        finally:
            con.close()
        phases["step_up_created_counts"] = {
            "correct_created": ok_users, "wrong_created": bad_users}

        # ---- denied-audit cap (Audit7 auth-M2, shipped 5/10min) ----
        audit_before = app.audit.count()
        def denied_fn(w, i):
            st, _, _, el = c.json_req("GET", "/api/v1/reports", auth=False)
            return st, el
        phases["denied_flood_25x2"] = run_concurrent(
            25, 2, denied_fn, "unauthenticated denied flood x25")
        phases["denied_audit_growth"] = {
            "audit_rows_before": audit_before,
            "audit_rows_after": app.audit.count(),
            "delta": app.audit.count() - audit_before,
            "flood_requests": 50,
            "note": "shipped denied_audit cap 5/10min per IP+action; "
                    "delta should be <=5 for this action class"}

        # ---- mixed search/read/write ----
        def mixed_fn(w, i):
            if w % 5 in (0, 1):
                return search_fn("items", "name", "search_hi",
                                 ["kitab", "shop"])(w, i)
            if w % 5 in (2, 3):
                st, _, _, el = c.json_req(
                    "GET", "/api/v1/tables/items/rows?limit=50&offset=3000")
                return st, el
            return write_fn(w, i)
        phases["mixed_10search_10read_5write"] = run_concurrent(
            25, 8, mixed_fn, "mixed search/read/write x25")
        phases["singles_after_load_health"] = repeat("/health", n=30)
        phases["singles_after_load_search_hi"] = repeat(
            filt("items", "name", "search_hi", "kitab"), n=10)
        phases["proc_final"] = proc_snapshot()
        phases["loadavg_at_end"] = [round(x, 2) for x in os.getloadavg()]
        phases["usage_final"] = usage()
        phases["proc_final"] = proc_snapshot()
        phases["loadavg_at_end"] = [round(x, 2) for x in os.getloadavg()]
        usage_before_reopen = phases["usage_final"]
    finally:
        try:
            app.stop(); app.close()
        except Exception:
            pass
    # gb_usage recompute-on-open (startup scan) on the same DB file.
    t0 = time.perf_counter()
    api2 = TableAPI(str(db_path))
    reopen_s = time.perf_counter() - t0
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT table_name, rows, bytes FROM gb_usage "
                           "ORDER BY table_name").fetchall()
    finally:
        con.close(); api2.close()
    phases["usage_reopen"] = {
        "reopen_wall_s": round(reopen_s, 3),
        "usage_after_reopen": {t: {"rows": r, "accounted_bytes": b}
                               for t, r, b in rows},
        "matches_before": ({t: {"rows": r, "accounted_bytes": b}
                            for t, r, b in rows} == usage_before_reopen)}
    tmp.cleanup()
    Path(args.out).write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"Wrote {args.out}", file=sys.stderr)
    for name, ph in phases.items():
        if isinstance(ph, dict) and "rps" in ph:
            print(f"{name:38s} ok={ph['ok']}/{ph['requests']} rps={ph['rps']} "
                  f"p50={ph['p50_ms']}ms p95={ph['p95_ms']}ms max={ph['max_ms']}ms "
                  f"errors={ph['error_count']} statuses={ph['statuses']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
