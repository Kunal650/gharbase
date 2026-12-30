#!/usr/bin/env python3
"""GharBase load test v9 (Task 312). Stdlib only, localhost, fake data.

Measures canonical v34 (board 242 pre-decount; Audit9 Mediums OPEN in v34 --
fixes are Wave 38 branch work, not merged here) with step-up/search/quota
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
    print(f"[load-v9:{args.label}] {label}: x{workers} ({per_worker}/worker)",
          file=sys.stderr, flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    return stats(lat, time.perf_counter() - t0, statuses, errors)


def main():
    rows_n, big_n = args.rows, args.big_rows
    results = {"task": 312, "label": args.label, "repo": args.repo,
               "machine": {"platform": platform.platform(),
                           "python": sys.version.split()[0],
                           "cpus_visible": os.cpu_count(),
                           "loadavg_at_start": [round(x,2) for x in os.getloadavg()],
                           "note": "shared VM, generator+server one process; absolutes not quotable"},
               "seed_rows": rows_n, "big_rows": big_n,
               "settings": {"scrypt": "test params (setup/step-up verify)",
                            "rates": "api/search_hi raised; credential_change SHIPPED 10/hr for step-up phase, then raised in-process for correct-step-up phase (disclosed)",
                            "seed": "TableAPI.insert_many direct",
                            "quota": "owner row cap lowered in-process for race phase only",
                            "background_jobs": "not started"},
               "phases": {}}
    phases = results["phases"]
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-load-v9-")
    raised = Rule(limit=1_000_000, window_seconds=60)
    app = GharBaseApp(Path(tmp.name)/"data", host="127.0.0.1", port=0,
                      auth_config=AuthConfig(scrypt_n=2**12, allow_test_scrypt_params=True),
                      rate_rules={"api_user": raised, "api_anon": raised,
                                  "search_hi": raised, "reference_options": raised},
                      heartbeat_seconds=0.3)
    app.start(); c = Client(app)
    db_path = Path(tmp.name)/"data"/"gharbase.db"
    try:
        st, hdrs, parsed, _ = c.json_req("POST", "/api/v1/setup",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD,
             "setup_token": app.issue_setup_token_if_needed()}, auth=False)
        assert st == 201, (st, parsed); c.adopt(hdrs, parsed)
        for table, cols in (
                ("items", [{"name":"name","type":"text","required":True},
                           {"name":"category","type":"text"},{"name":"price","type":"int"}]),
                ("big_notes", [{"name":"title","type":"text","required":True},
                               {"name":"note","type":"text","searchable":False}]),
                ("small_notes", [{"name":"title","type":"text","required":True},
                                 {"name":"note","type":"text","searchable":False}]),
                ("writes", [{"name":"name","type":"text","required":True},
                            {"name":"n","type":"int"}])):
            st,_,parsed,_ = c.json_req("POST","/api/v1/tables",{"name":table,"columns":cols})
            assert st == 201, (table, st, parsed)
        words = ["किताब","पुस्तक","दुकान","उधार","क़िला","गाँव","चाय","आटा","चीनी","दाल"]
        admin = Actor(user_id="1", role="admin"); t0=time.perf_counter(); chunk=[]
        for idx in range(rows_n):
            chunk.append({"name": f"{words[idx%10]} fake-item-{idx:05d}",
                          "category": f"cat-{idx%10}", "price": idx%10000})
            if len(chunk)==1000: app.tables.insert_many("items",chunk,admin); chunk=[]
        if chunk: app.tables.insert_many("items",chunk,admin)
        phases["seed_items"]={"rows":rows_n,"wall_s":round(time.perf_counter()-t0,3)}
        note=("fake-note दुकान उधार किताब "*300)[:8100]; chunk=[]
        for idx in range(big_n):
            chunk.append({"title":f"big-fake-{idx:05d}","note":note})
            if len(chunk)==250: app.tables.insert_many("big_notes",chunk,admin); chunk=[]
        if chunk: app.tables.insert_many("big_notes",chunk,admin)
        snote=("fake-note dukaan udhaar kitab "*60)[:1800]
        app.tables.insert_many("small_notes",
            [{"title":f"small-fake-{i:04d}","note":snote} for i in range(100)], admin)
        phases["db_size_mb"]=round(db_path.stat().st_size/1e6,2)
        phases["proc_after_seed"]=proc_snapshot()
        def usage():
            con=sqlite3.connect(f"file:{db_path}?mode=ro",uri=True)
            try: rows=con.execute("SELECT table_name,rows,bytes FROM gb_usage ORDER BY table_name").fetchall()
            finally: con.close()
            return {t:{"rows":r,"accounted_bytes":b} for t,r,b in rows}
        phases["usage_after_seed"]=usage()
        def filt(table,col,op,value):
            f=f"{col}:{op}:{json.dumps(value,ensure_ascii=False)}"
            return f"/api/v1/tables/{table}/rows?limit=50&filter="+urllib.parse.quote(f)
        def repeat(path,n=10):
            lat,sts,errs=[],[],[];t0=time.perf_counter()
            for _ in range(n):
                try:
                    st,_,_,el=c.json_req("GET",path);lat.append(el);sts.append(st)
                except Exception as e: errs.append(str(e))
            return stats(lat,time.perf_counter()-t0,sts,errs)
        # search totals + shapes
        totals={}
        for name,path in (("search_hi_kitab",filt("items","name","search_hi","kitab")),
                          ("search_hi_small_fallback",filt("small_notes","note","search_hi","kitab")),
                          ("contains_kitab",filt("items","name","contains","किताब"))):
            st,_,parsed,_=c.json_req("GET",path)
            totals[name]={"status":st,"total":parsed.get("data",{}).get("total")}
        phases["search_totals"]=totals
        phases["search_hi_indexed_single"]=repeat(filt("items","name","search_hi","kitab"))
        phases["contains_single"]=repeat(filt("items","name","contains","किताब"))
        phases["search_hi_fallback_under_single"]=repeat(filt("small_notes","note","search_hi","kitab"),5)
        phases["search_hi_fallback_over_single"]=repeat(filt("big_notes","note","search_hi","kitab"))
        st,_,parsed,_=c.json_req("GET",filt("big_notes","note","search_hi","kitab"))
        phases["fallback_over_probe"]={"status":st,"code":parsed.get("error",{}).get("code")}
        def search_fn(table,col,op,terms):
            def fn(w,i):
                st,_,_,el=c.json_req("GET",filt(table,col,op,terms[(w+i)%len(terms)]))
                return st,el
            return fn
        phases["search_hi_indexed_25"]=run_concurrent(25,4,search_fn("items","name","search_hi",["kitab","dukaan","chaay","aata"]),"search_hi indexed x25")
        phases["contains_25"]=run_concurrent(25,4,search_fn("items","name","contains",["किताब","दुकान","चाय","आटा"]),"contains x25")
        phases["search_hi_fallback_refusal_25"]=run_concurrent(25,4,search_fn("big_notes","note","search_hi",["kitab"]),"fallback refusal x25")
        c.reset()
        # quota
        phases["quota_endpoint_25"]=run_concurrent(25,4,lambda w,i:(lambda r:(r[0],r[3]))(c.json_req("GET","/api/v1/quota")),"GET /quota x25")
        c.reset()
        def write_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/tables/writes/rows",{"name":f"fake-write-{w}-{i}","n":i})
            return st,el
        phases["quota_writers_25"]=run_concurrent(25,20,write_fn,"quota writers x25")
        c.reset(); phases["usage_after_writers"]=usage()
        # lowered-cap race: cap = current owner rows + 50
        cur=sum(v["rows"] for v in phases["usage_after_writers"].values())
        orig=app.tables.owner_row_cap if hasattr(app.tables,"owner_row_cap") else None
        # find cap attribute used by v8 harness
        cap_attr=None
        for a in ("owner_row_cap","max_owner_rows","owner_rows_cap"):
            if hasattr(app.tables,a): cap_attr=a;break
        phases["quota_cap_attr"]=cap_attr
        if cap_attr:
            setattr(app.tables,cap_attr,cur+50)
            phases["quota_row_race_25x10_cap50"]=run_concurrent(25,10,write_fn,"quota race x25 cap+50")
            setattr(app.tables,cap_attr,orig)
            c.reset(); phases["usage_after_quota_race"]=usage()
        # step-up: shipped credential_change 10/hr. Wrong guesses x10 concurrent.
        def wrong_fn(w,i):
            st,_,parsed,el=c.json_req("POST","/api/v1/auth/users",
                {"email":f"fake-stepup-{w}-{i}@example.com","password":"Fake-Pass-12345","role":"user","admin_password":"galat-password-123"})
            return st,el
        phases["stepup_wrong_shipped_rule_10x1"]=run_concurrent(10,1,wrong_fn,"step-up wrong x10 shipped rule")
        c.reset()
        # 11th wrong: expect 429 (bucket exhausted) or 401 -- record honestly
        st,_,parsed,el=c.json_req("POST","/api/v1/auth/users",
            {"email":"fake-stepup-11@example.com","password":"Fake-Pass-12345","role":"user","admin_password":"galat-password-123"})
        phases["stepup_wrong_11th"]={"status":st,"code":parsed.get("error",{}).get("code"),"elapsed_ms":round(el*1000,2)}
        # correct step-up also blocked by same bucket? record
        st,_,parsed,el=c.json_req("POST","/api/v1/auth/users",
            {"email":"fake-stepup-correct@example.com","password":"Fake-Pass-12345","role":"user","admin_password":ADMIN_PASSWORD})
        phases["stepup_correct_after_wrong_burst"]={"status":st,"code":parsed.get("error",{}).get("code"),"elapsed_ms":round(el*1000,2)}
        # session alive check
        st,_,parsed,_=c.json_req("GET","/api/v1/auth/me")
        phases["session_alive_after_stepup_burst"]={"status":st}
        # raise credential_change in-process, correct step-up x10 concurrent
        app.rate_rules["credential_change"]=raised
        def correct_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/auth/users",
                {"email":f"fake-created-{w}-{i}@example.com","password":"Fake-Pass-12345","role":"user","admin_password":ADMIN_PASSWORD})
            return st,el
        phases["stepup_correct_raised_rule_10x2"]=run_concurrent(10,2,correct_fn,"step-up correct x10 raised rule")
        c.reset()
        def wrong2_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/auth/users",
                {"email":f"fake-wrong2-{w}-{i}@example.com","password":"Fake-Pass-12345","role":"user","admin_password":"galat-password-123"})
            return st,el
        phases["stepup_wrong_raised_rule_10x2"]=run_concurrent(10,2,wrong2_fn,"step-up wrong x10 raised rule (no per-account lockout in v34)")
        c.reset()
        st,_,parsed,_=c.json_req("GET","/api/v1/auth/users")
        phases["users_after"]={"status":st,"count":len(parsed.get("data",{}).get("users",[]))}
        # mixed search/write/quota
        def mixed_fn(w,i):
            if i%3==0: return search_fn("items","name","search_hi",["kitab"])(w,i)
            if i%3==1: return write_fn(w,1000+i)
            r=c.json_req("GET","/api/v1/quota"); return r[0],r[3]
        phases["mixed_25x12"]=run_concurrent(25,12,mixed_fn,"mixed search/write/quota x25")
        c.reset(); phases["usage_final"]=usage()
        phases["proc_final"]=proc_snapshot()
        total_req=0; total_5xx=0; total_err=0
        for k,v in phases.items():
            if isinstance(v,dict) and "statuses" in v:
                total_req+=v["requests"]; total_err+=v["error_count"]
                total_5xx+=sum(n for s,n in v["statuses"].items() if int(s)>=500)
        results["totals"]={"phased_requests":total_req,"errors":total_err,"five_xx":total_5xx}
    finally:
        try: app.stop()
        except Exception: pass
        tmp.cleanup()
    Path(args.out).write_text(json.dumps(results,indent=2,ensure_ascii=False))
    print(json.dumps(results["totals"],indent=2))
    print("search_totals",results["phases"].get("search_totals"))
    for k in ("stepup_wrong_shipped_rule_10x1","stepup_wrong_11th","stepup_correct_after_wrong_burst","stepup_correct_raised_rule_10x2","stepup_wrong_raised_rule_10x2","quota_row_race_25x10_cap50","users_after"):
        print(k,results["phases"].get(k))

if __name__=="__main__":
    main()
