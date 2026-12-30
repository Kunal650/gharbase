#!/usr/bin/env python3
"""GharBase load test v8 (Task 288). Stdlib only, localhost, fake data.

Measures canonical v31 (board 224; Audit8 findings OPEN in v31 --
fixes are Wave 35 branch work, not merged here) with CSV/search/quota
shapes:
- CSV upload -> preview (dry-run) -> import 5,000 Hindi rows;
  concurrent previews; skip_errors import with bad rows; formula-cell
  upload refusal; >10,000-row preview refusal; export.csv + JSON
  export of 6,000 rows; concurrent exports mixed with search/writes
- search_hi indexed / contains / fallback under+over 2 MiB budget,
  singles and x25; long-literal contains needle timing
- quota writers x25, lowered-cap race (exactly N succeed, rest 413),
  GET /quota x25, CSV skip_errors import stopping exactly at a
  lowered owner row cap (partial landing, honest not_attempted)
- bounded direct probe of Audit8 High shape (cell_is_formula on
  signed digit runs, n<=8000 only -- never the hours-long shape)
- gb_usage recompute-on-open match

Disclosed non-production settings: test scrypt; api/search_hi/
csv_import/csv_export/upload rates raised (shipped csv 30/hr,
upload 20/hr, search_hi 30/min); seed via TableAPI.insert_many;
quota owner row cap lowered in-process for race/CSV-partial phases
only (shipped 200,000 rows / 256 MiB owner -- not filled);
background jobs not started. Shared VM: absolutes not quotable,
shape only. Fake data only, throwaway DB deleted.
"""
from __future__ import annotations
import argparse, http.client, json, os, platform, re, sqlite3, sys
import tempfile, threading, time, urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--repo", required=True)
ap.add_argument("--label", required=True)
ap.add_argument("--rows", type=int, default=6000)
ap.add_argument("--big-rows", type=int, default=400)
ap.add_argument("--csv-rows", type=int, default=5000)
ap.add_argument("--out", required=True)
args = ap.parse_args()
sys.path.insert(0, str(Path(args.repo).resolve()))

from gharbase.app import GharBaseApp          # noqa: E402
from gharbase.auth import AuthConfig          # noqa: E402
from gharbase.csv_import import cell_is_formula  # noqa: E402
from gharbase.rate_limit import Rule          # noqa: E402
from gharbase.table_api import Actor, TableAPI  # noqa: E402

ADMIN_EMAIL = "load-admin@example.com"
ADMIN_PASSWORD = "Load" + "V8!Fake#288xyz"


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
    def request(self, method, path, body=None, auth=True, timeout=120,
                raw=False):
        conn = self._conn(timeout); headers = {}; data = None
        if body is not None:
            if raw:
                data = body if isinstance(body, bytes) else body.encode()
                headers["Content-Type"] = "application/octet-stream"
            else:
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
    def json_req(self, method, path, body=None, auth=True, raw=False):
        st, hdrs, payload, el = self.request(method, path, body, auth,
                                             raw=raw)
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
    print(f"[load-v8:{args.label}] {label}: x{workers} ({per_worker}/worker)",
          file=sys.stderr, flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    return stats(lat, time.perf_counter() - t0, statuses, errors)


def main():
    rows_n, big_n, csv_n = args.rows, args.big_rows, args.csv_rows
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines()[:3]:
        k, v = line.split(":"); mem[k] = v.strip()
    results = {"task": 288, "label": args.label, "repo": args.repo,
               "machine": {"platform": platform.platform(),
                           "python": sys.version.split()[0],
                           "cpus_visible": os.cpu_count(),
                           "meminfo_head": mem,
                           "loadavg_at_start": [round(x, 2) for x in os.getloadavg()],
                           "note": "shared VM, generator+server one process; absolutes not quotable"},
               "seed_rows": rows_n, "big_rows": big_n, "csv_rows": csv_n,
               "settings": {"scrypt": "test params (setup only)",
                            "rates": "api/search_hi/csv_import/csv_export/upload raised; shipped csv_import/csv_export 30/hr, upload 20/hr, search_hi 30/min",
                            "seed": "TableAPI.insert_many direct; CSV via real upload jail + import API",
                            "quota": "shipped caps 200k rows/256MiB owner, 500k/1GiB table; owner row cap lowered in-process for race + CSV-partial phases only",
                            "background_jobs": "not started"},
               "phases": {}}
    phases = results["phases"]
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-load-v8-")
    raised = Rule(limit=1_000_000, window_seconds=60)
    app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0,
                      auth_config=AuthConfig(scrypt_n=2 ** 12,
                                             allow_test_scrypt_params=True),
                      rate_rules={"api_user": raised, "api_anon": raised,
                                  "search_hi": raised, "csv_export": raised,
                                  "csv_import": raised, "upload": raised,
                                  "reference_options": raised},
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
                            {"name": "n", "type": "int"}]),
                ("csv_target", [{"name": "naam", "type": "text", "required": True},
                                {"name": "rakam", "type": "int"},
                                {"name": "paid", "type": "bool",
                                 "default": False}]),
                ("csv_quota", [{"name": "naam", "type": "text", "required": True},
                               {"name": "rakam", "type": "int"}])):
            st, _, parsed, _ = c.json_req("POST", "/api/v1/tables",
                                          {"name": table, "columns": cols})
            assert st == 201, (table, st, parsed)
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
        note = ("fake-note दुकान उधार किताब " * 300)[:8100]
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

        # ---- CSV: upload -> preview -> import (real jail + API) ----
        c.reset()
        csv_lines = ["Naam,Rakam,Paid"]
        for i in range(csv_n):
            csv_lines.append(f"{words[i % 10]} fake-csv-{i:05d},{i % 10000},"
                             f"{'haan' if i % 2 else 'nahi'}")
        csv_bytes = ("\n".join(csv_lines) + "\n").encode("utf-8")
        st, _, parsed, el = c.json_req(
            "POST", "/api/v1/files?filename=load8.csv", csv_bytes, raw=True)
        assert st == 201, (st, parsed)
        csv_file_id = parsed["data"]["file"]["id"]
        phases["csv_upload_5000"] = {"status": st, "bytes": len(csv_bytes),
                                     "elapsed_ms": round(el * 1000, 2)}
        st, _, parsed, el = c.json_req(
            "POST", "/api/v1/tables/csv_target/import/preview",
            {"file_id": csv_file_id})
        plan = parsed.get("data", {}).get("import", {})
        phases["csv_preview_5000"] = {
            "status": st, "total_rows": plan.get("total_rows"),
            "valid_count": plan.get("valid_count"),
            "error_count": plan.get("error_count"),
            "elapsed_ms": round(el * 1000, 2)}
        def preview_fn(w, i):
            st, _, _, el = c.json_req(
                "POST", "/api/v1/tables/csv_target/import/preview",
                {"file_id": csv_file_id})
            return st, el
        phases["csv_preview_concurrent_10x2"] = run_concurrent(
            10, 2, preview_fn, "CSV preview dry-run x10")
        c.reset()  # main-thread keep-alive may be stale after concurrency
        st, _, parsed, el = c.json_req(
            "POST", "/api/v1/tables/csv_target/import",
            {"file_id": csv_file_id, "mode": "all_or_nothing"})
        imp = parsed.get("data", {}).get("import", {})
        phases["csv_import_5000_all_or_nothing"] = {
            "status": st, "imported": imp.get("imported"),
            "error_count": imp.get("error_count"),
            "elapsed_ms": round(el * 1000, 2),
            "rows_per_s": round(csv_n / el) if el else None}
        # skip_errors: 500 rows, every 10th rakam bad -> 450 land
        bad_lines = ["Naam,Rakam,Paid"]
        for i in range(500):
            rakam = "galat" if i % 10 == 9 else str(i)
            bad_lines.append(f"fake-skip-{i:04d},{rakam},haan")
        st, _, parsed, _ = c.json_req(
            "POST", "/api/v1/files?filename=load8-skip.csv",
            ("\n".join(bad_lines) + "\n").encode("utf-8"), raw=True)
        assert st == 201, (st, parsed)
        skip_id = parsed["data"]["file"]["id"]
        st, _, parsed, el = c.json_req(
            "POST", "/api/v1/tables/csv_target/import",
            {"file_id": skip_id, "mode": "skip_errors"})
        imp = parsed.get("data", {}).get("import", {})
        phases["csv_import_skip_errors_500"] = {
            "status": st, "imported": imp.get("imported"),
            "error_count": imp.get("error_count"),
            "elapsed_ms": round(el * 1000, 2)}
        # formula cell refused at upload jail
        st, _, parsed, el = c.json_req(
            "POST", "/api/v1/files?filename=load8-formula.csv",
            b"Naam,Rakam\n=SUM(A1:A2),5\n", raw=True)
        phases["csv_formula_upload_refusal"] = {
            "status": st, "ok": parsed.get("ok"),
            "elapsed_ms": round(el * 1000, 2)}
        # >10,000 data rows: upload ok (small), preview refuses typed
        many = ("Naam,Rakam\n" + "".join(
            f"fake-many-{i},1\n" for i in range(10001))).encode()
        st, _, parsed, _ = c.json_req(
            "POST", "/api/v1/files?filename=load8-many.csv", many, raw=True)
        many_id = parsed.get("data", {}).get("file", {}).get("id")
        if st == 201 and many_id:
            st2, _, parsed2, el = c.json_req(
                "POST", "/api/v1/tables/csv_target/import/preview",
                {"file_id": many_id})
            phases["csv_over_row_cap_preview"] = {
                "upload_status": st, "preview_status": st2,
                "error_code": parsed2.get("error", {}).get("code"),
                "elapsed_ms": round(el * 1000, 2)}
        else:
            phases["csv_over_row_cap_preview"] = {
                "upload_status": st, "preview_status": None,
                "note": "refused at upload instead"}
        phases["usage_after_csv"] = usage()

        # ---- CSV/JSON export ----
        c.reset()
        st, hdrs, payload, el = c.request(
            "GET", "/api/v1/tables/items/export.csv")
        phases["csv_export_items_6000"] = {
            "status": st, "bytes": len(payload),
            "lines": payload.count(b"\n"),
            "exported_header": hdrs.get("x-gharbase-exported-rows"),
            "total_header": hdrs.get("x-gharbase-total-rows"),
            "truncated_header": hdrs.get("x-gharbase-truncated"),
            "elapsed_ms": round(el * 1000, 2)}
        st, _, parsed, el = c.json_req("GET", "/api/v1/tables/items/export")
        data = parsed.get("data", {})
        phases["json_export_items_6000"] = {
            "status": st, "exported_rows": data.get("exported_rows"),
            "total": data.get("total"), "truncated": data.get("truncated"),
            "elapsed_ms": round(el * 1000, 2)}
        def export_fn(w, i):
            st, _, _, el = c.request(
                "GET", "/api/v1/tables/csv_target/export.csv")
            return st, el
        phases["csv_export_concurrent_10x2"] = run_concurrent(
            10, 2, export_fn, "CSV export csv_target x10")

        # ---- search shapes ----
        c.reset()
        phases["health_single"] = repeat("/health", n=30)
        phases["search_hi_indexed_single"] = repeat(
            filt("items", "name", "search_hi", "kitab"), n=10)
        phases["contains_single"] = repeat(
            filt("items", "name", "contains", "किताब"), n=10)
        phases["contains_long_needle_single"] = repeat(
            filt("items", "name", "contains", "क" * 2000), n=3)
        phases["search_hi_fallback_under_budget_single"] = repeat(
            filt("small_notes", "note", "search_hi", "kitab"), n=5)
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
                ("contains_kitab", filt("items", "name", "contains", "किताब")),
                ("search_hi_csv_target",
                 filt("csv_target", "naam", "search_hi", "kitab"))):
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
        phases["contains_25"] = run_concurrent(
            25, 4, search_fn("items", "name", "contains",
                             ["किताब", "दुकान", "उधार", "चाय"]),
            "contains x25")
        phases["search_hi_fallback_refusal_25"] = run_concurrent(
            25, 4, search_fn("big_notes", "note", "search_hi", ["kitab"]),
            "search_hi fallback over-budget refusal x25")

        # ---- quota: endpoint + writers + race + CSV partial ----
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
        phases["usage_after_quota_race"] = usage()
        # CSV skip_errors import stopping exactly at lowered cap:
        # 100 valid rows, room for 30 -> 30 land, 70 not attempted.
        c.reset()
        quota_lines = ["Naam,Rakam"] + [
            f"fake-csvquota-{i:04d},{i}" for i in range(100)]
        st, _, parsed, _ = c.json_req(
            "POST", "/api/v1/files?filename=load8-quota.csv",
            ("\n".join(quota_lines) + "\n").encode("utf-8"), raw=True)
        assert st == 201, (st, parsed)
        quota_file_id = parsed["data"]["file"]["id"]
        owner_rows = sum(v["rows"]
                         for v in phases["usage_after_quota_race"].values())
        app.tables.max_owner_rows = owner_rows + 30
        try:
            st, _, parsed, el = c.json_req(
                "POST", "/api/v1/tables/csv_quota/import",
                {"file_id": quota_file_id, "mode": "skip_errors"})
        finally:
            (app.tables.max_owner_rows, app.tables.max_owner_bytes,
             app.tables.max_table_rows,
             app.tables.max_table_bytes) = shipped
        imp = parsed.get("data", {}).get("import", {})
        phases["csv_import_quota_partial_cap30_of_100"] = {
            "status": st, "imported": imp.get("imported"),
            "quota_exceeded": imp.get("quota_exceeded"),
            "not_attempted": imp.get("not_attempted"),
            "error_count": imp.get("error_count"),
            "elapsed_ms": round(el * 1000, 2)}
        phases["usage_after_csv_quota"] = usage()

        # ---- mixed export/search/write ----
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
        usage_before_reopen = phases["usage_final"]
    finally:
        try:
            app.stop(); app.close()
        except Exception:
            pass
    # Bounded Audit8-High shape probe (direct function, n<=8000):
    # signed digit run + trailing junk. v31 still has quadratic
    # _REAL_RE (fix is Wave 35 Task 275 branch, not in v31).
    probe = {}
    for n in (2000, 4000, 8000):
        cell = "+" + "1" * n + "z"
        t0 = time.perf_counter()
        result = cell_is_formula(cell)
        probe[f"n_{n}"] = {"seconds": round(time.perf_counter() - t0, 4),
                           "is_formula": result}
    phases["audit8_high_bounded_probe"] = {
        "shape": "cell_is_formula('+' + '1'*n + 'z'), direct call",
        "results": probe,
        "note": "bounded n only; Audit8 measured 65s storage scan at "
                "50k digits on v29 -- not re-run at that size here"}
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
            print(f"{name:42s} ok={ph['ok']}/{ph['requests']} rps={ph['rps']} "
                  f"p50={ph['p50_ms']}ms p95={ph['p95_ms']}ms max={ph['max_ms']}ms "
                  f"errors={ph['error_count']} statuses={ph['statuses']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
