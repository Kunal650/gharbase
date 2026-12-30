"""GharBase load test v19 milestone (Task 400). Stdlib only, localhost, fake data.

Measures canonical v45 (board 300; Wave 48 merged: Audit12 Mediums 6/6 fixed canonical, guides 84, browser QA14, load v17) re-running v18 shapes as regression, plus new v19 phases: Audit12 auth M1 high-rate API-key mint/rotate step-up, data M1 NCName-prefix + prolog-less UTF-16 OOXML rels refusal under load; retained single-flight:
- Auth L1 report-schedule step-up: enable session-only, disable
  without password refused 401, disable with password 200
- Data L1 comparison filter + unindexed sort concurrent exact totals
- M1 fixed shape: id eq + search_hi fallback on big_notes single +
  x25 concurrent (v38 open shape was ~8-10 s single; pushdown now)
- M2 linear quote scan: quote-dense CSV upload x10 concurrent
  (v38 quadratic ~6 s for 32 KB line)
- M3 encoded active content: hex-escaped PDF upload refusal x10
- public board/docs concurrent reads retained from v12.

Disclosed non-production settings: test scrypt; api/search_hi/
credential_change/webhook_manage/csv_export/public_board_docs/upload rates
raised in-process so 429s isolate per-account step-up lockout and
board-doc reads are not bucket-capped at shipped 60/min; seed via
TableAPI.insert_many; quota owner row cap lowered in-process for
race phase only (shipped caps not filled); background jobs not
started; webhook test act NOT run (external URL). Shared VM:
absolutes not quotable, shape only. Fake data, throwaway DB deleted.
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
ADMIN_PASSWORD = "Load" + "V19!Fake#400xyz"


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
                raw=False, extra_headers=None):
        conn = self._conn(timeout); headers = dict(extra_headers or {}); data = None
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
    def json_req(self, method, path, body=None, auth=True, raw=False,
                 extra_headers=None):
        st, hdrs, payload, el = self.request(method, path, body, auth,
                                             raw=raw,
                                             extra_headers=extra_headers)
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
    print(f"[load-v19:{args.label}] {label}: x{workers} ({per_worker}/worker)",
          file=sys.stderr, flush=True)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(worker, range(workers)))
    return stats(lat, time.perf_counter() - t0, statuses, errors)


def main():
    rows_n, big_n = args.rows, args.big_rows
    results = {"task": 400, "label": args.label, "repo": args.repo,
               "machine": {"platform": platform.platform(),
                           "python": sys.version.split()[0],
                           "cpus_visible": os.cpu_count(),
                           "loadavg_at_start": [round(x,2) for x in os.getloadavg()],
                           "note": "shared VM, generator+server one process; absolutes not quotable"},
               "seed_rows": rows_n, "big_rows": big_n,
               "settings": {"scrypt": "test params (setup/step-up verify)",
                            "rates": "api/search_hi/credential_change raised in-process so 429s isolate per-account step-up lockout, not route bucket (disclosed)",
                            "seed": "TableAPI.insert_many direct",
                            "quota": "owner row cap lowered in-process for race phase only",
                            "background_jobs": "not started"},
               "phases": {}}
    phases = results["phases"]
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-load-v19-")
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
                            {"name":"n","type":"int"}]),
                ("deep_docs", [{"name":"payload","type":"json"}])):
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
        c.reset()  # seed insert can outlive keep-alive; fresh conn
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
        # Audit9 data L2 (canonical v36): aggregate filter scan budget
        # 128 MiB. big_notes visible note bytes ~400 x 8100 chars.
        def multi_filter_path(values):
            parts=[]
            for v in values:
                f=f"note:contains:{json.dumps(v,ensure_ascii=False)}"
                parts.append("filter="+urllib.parse.quote(f))
            return "/api/v1/tables/big_notes/rows?limit=5&"+"&".join(parts)
        ident_path=multi_filter_path(["किताब"]*50)
        st,_,parsed,el=c.json_req("GET",ident_path)
        phases["scan_budget_identical50_probe"]={"status":st,"total":parsed.get("data",{}).get("total"),"elapsed_ms":round(el*1000,2)}
        under_path=multi_filter_path([f"किताब{i}" for i in range(10)])
        st,_,parsed,el=c.json_req("GET",under_path)
        phases["scan_budget_distinct10_probe"]={"status":st,"total":parsed.get("data",{}).get("total"),"elapsed_ms":round(el*1000,2)}
        over_path=multi_filter_path([f"किताब{i}" for i in range(50)])
        st,_,parsed,el=c.json_req("GET",over_path)
        phases["scan_budget_distinct50_probe"]={"status":st,"code":parsed.get("error",{}).get("code"),"elapsed_ms":round(el*1000,2)}
        def over_fn(w,i):
            st,_,_,el=c.json_req("GET",over_path); return st,el
        phases["scan_budget_refusal_25"]=run_concurrent(25,4,over_fn,"scan-budget refusal x25")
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
        # step-up lockout milestone (Audit9 M2 canonical since v35):
        # route bucket raised in-process so 429s are per-account budget.
        app.rate_rules["credential_change"]=raised
        def correct_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/auth/users",
                {"email":f"fake-created-{w}-{i}@example.com","password":"Fake-Pass-12345","role":"user","admin_password":ADMIN_PASSWORD})
            return st,el
        phases["stepup_correct_10x2"]=run_concurrent(10,2,correct_fn,"step-up correct x10 (success clears budget)")
        c.reset()
        # Audit9 L6 (canonical v36): extended step-up acts under load.
        # webhook test act NOT run: it would call an external URL.
        app.rate_rules["webhook_manage"]=raised
        app.rate_rules["csv_export"]=raised
        hook_ids=[]; hook_lock=threading.Lock()
        def hook_create_fn(w,i):
            st,_,parsed,el=c.json_req("POST","/api/v1/webhooks",
                {"name":f"fake-hook-{w}","url":f"https://example.com/hook{w}",
                 "events":["row.created"],"enabled":False,
                 "admin_password":ADMIN_PASSWORD})
            if st==201:
                with hook_lock: hook_ids.append(parsed["data"]["webhook"]["id"])
            return st,el
        phases["ext_webhook_create_10"]=run_concurrent(10,1,hook_create_fn,"webhook create step-up x10")
        c.reset(); hook_ids.sort()
        phases["ext_webhooks_created"]=len(hook_ids)
        def hook_rotate_fn(w,i):
            st,_,_,el=c.json_req("POST",f"/api/v1/webhooks/{hook_ids[w]}/rotate-secret",
                {"admin_password":ADMIN_PASSWORD})
            return st,el
        phases["ext_webhook_rotate_10"]=run_concurrent(10,1,hook_rotate_fn,"webhook rotate step-up x10")
        c.reset()
        def audit_export_fn(w,i):
            st,_,_,el=c.json_req("GET","/api/v1/audit/export",
                extra_headers={"X-Admin-Password":ADMIN_PASSWORD})
            return st,el
        phases["ext_audit_export_10"]=run_concurrent(10,1,audit_export_fn,"audit export step-up x10")
        c.reset()
        st,_,parsed,_=c.json_req("GET","/api/v1/auth/users")
        member_id=[u["id"] for u in parsed["data"]["users"] if u["email"]!="load-admin@example.com"][0]
        st1,_,p1,_=c.json_req("POST",f"/api/v1/auth/users/{member_id}/deactivate",{"admin_password":ADMIN_PASSWORD})
        st2,_,p2,_=c.json_req("POST",f"/api/v1/auth/users/{member_id}/activate",{"admin_password":ADMIN_PASSWORD})
        phases["ext_deactivate_activate"]={"deactivate":st1,"activate":st2}
        # wrong extended proofs share the same per-account budget: 5 wrong
        wrong_codes=[]
        for _ in range(3):
            st,_,parsed,_=c.json_req("GET","/api/v1/audit/export",
                extra_headers={"X-Admin-Password":"galat-password-123"})
            wrong_codes.append((st,parsed.get("error",{}).get("code")))
        for wid in hook_ids[:2]:
            st,_,parsed,_=c.json_req("DELETE",f"/api/v1/webhooks/{wid}",
                {"admin_password":"galat-password-123"})
            wrong_codes.append((st,parsed.get("error",{}).get("code")))
        phases["ext_wrong_proofs_5"]=wrong_codes
        st,_,parsed,_=c.json_req("GET","/api/v1/webhooks")
        phases["ext_webhooks_after_wrong"]=len(parsed.get("data",{}).get("webhooks",[]))
        # correct extended proof clears the shared budget again
        st,_,parsed,el=c.json_req("POST",f"/api/v1/webhooks/{hook_ids[0]}/rotate-secret",
            {"admin_password":ADMIN_PASSWORD})
        phases["ext_correct_clears"]={"status":st}
        def hook_delete_fn(w,i):
            st,_,_,el=c.json_req("DELETE",f"/api/v1/webhooks/{hook_ids[w]}",
                {"admin_password":ADMIN_PASSWORD})
            return st,el
        phases["ext_webhook_delete_5"]=run_concurrent(5,1,hook_delete_fn,"webhook delete step-up x5")
        c.reset()
        st,_,parsed,_=c.json_req("GET","/api/v1/webhooks")
        phases["ext_webhooks_final"]=len(parsed.get("data",{}).get("webhooks",[]))
        # v14 Auth L1: report-schedule step-up (Audit10 Low, canonical v40).
        # Runs after ext correct-clears, before wrong burst.
        sched={"enabled":True,"cadence":"daily","daily_at":"08:00","weekday":0,"retention":5,"deliver_outbox":False}
        st,_,parsed,_=c.json_req("POST","/api/v1/reports/schedule",sched)
        phases["audit10_l1_sched_enable_session"]={"status":st}
        st,_,parsed,_=c.json_req("POST","/api/v1/reports/schedule",{**sched,"enabled":False})
        phases["audit10_l1_sched_disable_no_pw"]={"status":st,"code":parsed.get("error",{}).get("code")}
        st,_,parsed,_=c.json_req("POST","/api/v1/reports/schedule",{**sched,"enabled":False,"admin_password":ADMIN_PASSWORD})
        phases["audit10_l1_sched_disable_stepup"]={"status":st,"enabled":parsed.get("data",{}).get("schedule",{}).get("enabled")}
        # v19 NEW Audit12 auth M1 (canonical v45): high-rate API-key
        # mint/rotate step-up. No-password concurrent refusals first
        # (no proof submitted, budget untouched), then correct mint+rotate.
        hi_payload={"name":"fake-fast","scopes":["write:*"],"ttl_seconds":86400,"rate_limit_per_minute":10000}
        def hi_mint_nopw_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/api-keys",hi_payload)
            return st,el
        phases["audit12_m1_highrate_mint_nopw_10x2"]=run_concurrent(10,2,hi_mint_nopw_fn,"Audit12 high-rate mint no-pw x10")
        c.reset()
        st,_,parsed,el=c.json_req("POST","/api/v1/api-keys",{**hi_payload,"admin_password":ADMIN_PASSWORD})
        hi_key_id=parsed.get("data",{}).get("api_key",{}).get("id")
        phases["audit12_m1_highrate_mint_stepup"]={"status":st,"rate":parsed.get("data",{}).get("api_key",{}).get("rate_limit_per_minute")}
        st,_,parsed,el=c.json_req("POST",f"/api/v1/api-keys/{hi_key_id}/rotate",{})
        phases["audit12_m1_highrate_rotate_nopw"]={"status":st}
        st,_,parsed,el=c.json_req("POST",f"/api/v1/api-keys/{hi_key_id}/rotate",{"admin_password":ADMIN_PASSWORD})
        phases["audit12_m1_highrate_rotate_stepup"]={"status":st,"rate":parsed.get("data",{}).get("api_key",{}).get("rate_limit_per_minute")}
        def wrong_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/auth/users",
                {"email":f"fake-wrong-{w}-{i}@example.com","password":"Fake-Pass-12345","role":"user","admin_password":"galat-password-123"})
            return st,el
        phases["stepup_wrong_burst_25x2"]=run_concurrent(25,2,wrong_fn,"step-up wrong burst 25x2 (expect 10x401 + 40x429)")
        c.reset()
        st,hdrs,parsed,el=c.json_req("POST","/api/v1/auth/users",
            {"email":"fake-locked-correct@example.com","password":"Fake-Pass-12345","role":"user","admin_password":ADMIN_PASSWORD})
        phases["stepup_correct_while_locked"]={"status":st,"code":parsed.get("error",{}).get("code"),"retry_after":hdrs.get("retry-after"),"elapsed_ms":round(el*1000,2)}
        st,hdrs,parsed,el=c.json_req("POST","/api/v1/auth/users",
            {"email":"fake-locked-wrong@example.com","password":"Fake-Pass-12345","role":"user","admin_password":"galat-password-123"})
        phases["stepup_wrong_while_locked"]={"status":st,"code":parsed.get("error",{}).get("code"),"retry_after":hdrs.get("retry-after"),"elapsed_ms":round(el*1000,2)}
        st,_,parsed,_=c.json_req("GET","/api/v1/auth/me")
        phases["session_alive_while_locked"]={"status":st}
        st,_,parsed,_=c.json_req("GET","/api/v1/auth/users")
        phases["users_after"]={"status":st,"count":len(parsed.get("data",{}).get("users",[]))}
        # login unaffected by stepup lock (separate budget): fresh client
        c2=Client(app)
        st,hdrs,parsed,el=c2.json_req("POST","/api/v1/auth/login",
            {"email":ADMIN_EMAIL,"password":ADMIN_PASSWORD},auth=False)
        phases["login_while_stepup_locked"]={"status":st,"code":parsed.get("error",{}).get("code"),"elapsed_ms":round(el*1000,2)}
        # v14 retained: public board (retained) + verified docs concurrent (Task 326 path).
        # public_board_docs bucket raised in-process (shipped 60/min).
        app.rate_rules["public_board_docs"]=raised
        def board_fn(w,i):
            st,_,_,el=c.json_req("GET","/api/v1/board",auth=False); return st,el
        phases["board_api_25"]=run_concurrent(25,4,board_fn,"GET /api/v1/board x25")
        c.reset()
        def doc_fn(path):
            def fn(w,i):
                st,_,_,el=c.request("GET",path,auth=False); return st,el
            return fn
        # v15 NEW: cold-cache stampede concurrent FIRST (single-flight
        # Task 350 canonical v41). v12 smoke: 25 cold misses each
        # regenerated, wall ~108s. Now exactly one leader regenerates;
        # waiters re-verify. Sibling LEDGER cached by same regen, so
        # ledger single below is sibling-warm, labelled honestly.
        phases["public_doc_board_cold_25"]=run_concurrent(25,1,doc_fn("/public/BOARD.md"),"GET /public/BOARD.md COLD stampede x25")
        c.reset()
        phases["public_doc_board_warm_25"]=run_concurrent(25,4,doc_fn("/public/BOARD.md"),"GET /public/BOARD.md warm x25")
        c.reset()
        st,_,_,el=c.request("GET","/public/LEDGER.md",auth=False)
        phases["public_doc_ledger_sibling"]={"status":st,"elapsed_ms":round(el*1000,2),"note":"sibling-cached by BOARD regen (Task 350), not cold"}
        phases["public_doc_ledger_warm_10x2"]=run_concurrent(10,2,doc_fn("/public/LEDGER.md"),"GET /public/LEDGER.md warm x10")
        c.reset()
        st,_,parsed,el=c.json_req("GET","/api/v1/board",auth=False)
        phases["board_probe"]={"status":st,"tasks_passed":parsed.get("data",{}).get("tasks_passed"),
            "users":parsed.get("data",{}).get("users"),"elapsed_ms":round(el*1000,2)}
        # v14 retained: Audit10 data M1 FIXED shape (Task 331 canonical v39).
        # id eq pushdown: single probe + x25 concurrent.
        id_path=("/api/v1/tables/big_notes/rows?limit=5&filter="
            +urllib.parse.quote('id:eq:1')+"&filter="
            +urllib.parse.quote('note:search_hi:'+json.dumps("kitab")))
        st,_,parsed,el=c.json_req("GET",id_path)
        phases["audit10_m1_ideq_probe"]={"status":st,
            "total":parsed.get("data",{}).get("total"),
            "code":parsed.get("error",{}).get("code"),
            "elapsed_ms":round(el*1000,2),
            "note":"FIXED canonical v39 (Task 331), retained v40; v38 open shape ~8-10s"}
        def ideq_fn(w,i):
            st,_,_,el=c.json_req("GET",id_path); return st,el
        phases["audit10_m1_ideq_25"]=run_concurrent(25,4,ideq_fn,"M1 id-eq search_hi x25")
        c.reset()
        app.rate_rules["upload"]=raised  # disclosed: isolate scan shape, not bucket
        # v13-retained M3: encoded active-content PDF refusal under load
        evil_pdf=(b"%PDF-1.7\n1 0 obj<</Type/Catalog/S/Java#53cript"
                  b"/J#53(app.alert())>>endobj\n%%EOF")
        def evil_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=evil-{w}-{i}.pdf",
                                evil_pdf,raw=True); return st,el
        phases["audit10_m3_encoded_pdf_refusal_10x2"]=run_concurrent(10,2,evil_fn,"M3 encoded PDF refusal x10")
        c.reset()
        # v13-retained M2: quote-dense CSV upload (linear scan) under load
        quote_csv=("name\n"+',"x",' * 4000+"\n").encode()
        def quote_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=quotes-{w}-{i}.csv",
                                quote_csv,raw=True); return st,el
        phases["audit10_m2_quote_csv_10x2"]=run_concurrent(10,2,quote_fn,"M2 quote-dense CSV upload x10")
        c.reset()

        # v14 Data L1: comparison filter + unindexed sort concurrent.
        gt_path=filt("items","price","gt",5000)
        st,_,parsed,el=c.json_req("GET",gt_path)
        phases["audit10_l1_gt_probe"]={"status":st,"total":parsed.get("data",{}).get("total"),"elapsed_ms":round(el*1000,2)}
        def gt_fn(w,i):
            st,_,_,el=c.json_req("GET",gt_path); return st,el
        phases["audit10_l1_gt_25"]=run_concurrent(25,4,gt_fn,"comparison gt x25")
        c.reset()
        sort_path="/api/v1/tables/items/rows?limit=50&sort="+urllib.parse.quote("-price")
        st,_,parsed,el=c.json_req("GET",sort_path)
        phases["audit10_l1_sort_probe"]={"status":st,"total":parsed.get("data",{}).get("total"),"elapsed_ms":round(el*1000,2)}
        def sort_fn(w,i):
            st,_,_,el=c.json_req("GET",sort_path); return st,el
        phases["audit10_l1_sort_25"]=run_concurrent(25,4,sort_fn,"unindexed sort x25")
        c.reset()
        # v16 NEW Audit11 data M4: JSON depth cap refusal under load.
        def nested(depth):
            v={"x":1}
            for _ in range(depth): v={"a":v}
            return v
        st,_,parsed,el=c.json_req("POST","/api/v1/tables/deep_docs/rows",{"payload":nested(50)})
        phases["audit11_m4_depth50_probe"]={"status":st,"elapsed_ms":round(el*1000,2)}
        def deep_fn(w,i):
            st,_,_,el=c.json_req("POST","/api/v1/tables/deep_docs/rows",{"payload":nested(500)})
            return st,el
        phases["audit11_m4_depth500_refusal_10x2"]=run_concurrent(10,2,deep_fn,"Audit11 JSON depth500 refusal x10")
        c.reset()
        # v16 NEW Audit11 data M1: namespace-prefixed OOXML rels refusal.
        import io, zipfile
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            z.writestr("[Content_Types].xml","<Types/>")
            z.writestr("word/document.xml","<w:document/>")
            z.writestr("word/_rels/document.xml.rels",
              '<Relationships xmlns:r="urn:x"><r:Relationship Id="rId1" '
              'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
              'Target="https://example.com/evil.dotm" TargetMode="External"/></Relationships>')
        evil_docx=buf.getvalue()
        def docx_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=evil-{w}-{i}.docx",evil_docx,raw=True)
            return st,el
        phases["audit11_m1_prefixed_rels_refusal_10x2"]=run_concurrent(10,2,docx_fn,"Audit11 prefixed rels docx refusal x10")
        c.reset()
        # v17 NEW Audit11 data L2: PDF /AA active content refusal.
        aa_pdf=(b"%PDF-1.7\n1 0 obj<</Type/Catalog/AA<</O<</S/JavaScript/JS(app.alert())>>>>>>endobj\n%%EOF")
        def aa_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=aa-{w}-{i}.pdf",aa_pdf,raw=True)
            return st,el
        phases["audit11_l2_pdf_aa_refusal_10x2"]=run_concurrent(10,2,aa_fn,"Audit11 PDF AA refusal x10")
        c.reset()
        # v17 NEW Audit11 data L4: text active HTML refusal.
        evil_txt=b"<html><body><iframe src=\"https://example.com\"></iframe></body></html>"
        def txt_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=evil-{w}-{i}.txt",evil_txt,raw=True)
            return st,el
        phases["audit11_l4_text_html_refusal_10x2"]=run_concurrent(10,2,txt_fn,"Audit11 text HTML refusal x10")
        c.reset()

        # v18 NEW fuzz10 (Task 377, canonical v44): preview metadata
        # concurrent reads + table-coerce absurd-type refusal.
        app.rate_rules["file_preview"]=raised  # disclosed
        st,_,parsed,el=c.request("POST","/api/v1/files?filename=preview-fake.txt",
                                "fake preview note दुकान".encode(),raw=True)
        fid=None
        try: fid=json.loads(parsed)["data"]["file"]["id"]
        except Exception: pass
        phases["fuzz10_preview_upload_probe"]={"status":st,"file_id":fid}
        def preview_fn(w,i):
            st,_,_,el=c.json_req("GET",f"/api/v1/files/{fid}/preview")
            return st,el
        phases["fuzz10_preview_10x2"]=run_concurrent(10,2,preview_fn,"fuzz10 preview metadata x10")
        c.reset()
        def coerce_fn(w,i):
            bad=[{"name":"fake","price":{"x":1}},{"name":12345,"price":"abc"},
                 {"name":"fake","price":[1,2]},{"name":"fake","price":True}][(w+i)%4]
            st,_,_,el=c.json_req("POST","/api/v1/tables/items/rows",bad)
            return st,el
        phases["fuzz10_coerce_refusal_10x2"]=run_concurrent(10,2,coerce_fn,"fuzz10 table-coerce refusal x10")
        c.reset()
        # v19 NEW Audit12 data M1 (canonical v45): NCName-prefix
        # (U+00B7 in prefix) + prolog-less UTF-16 rels refusal.
        def make_docx(rels_bytes):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                z.writestr("[Content_Types].xml","<Types/>")
                z.writestr("word/document.xml","<w:document/>")
                z.writestr("word/_rels/document.xml.rels",rels_bytes)
            return buf.getvalue()
        rels_tmpl=('<Relationships xmlns:{p}="urn:x"><{p}:Relationship Id="rId1" '
          'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
          'Target="https://example.com/evil.dotm" TargetMode="External"/></Relationships>')
        nc_docx=make_docx(rels_tmpl.format(p="r\u00b7x").encode())
        def nc_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=nc-{w}-{i}.docx",nc_docx,raw=True)
            return st,el
        phases["audit12_m1_ncname_rels_refusal_10x2"]=run_concurrent(10,2,nc_fn,"Audit12 NCName rels refusal x10")
        c.reset()
        utf16_docx=make_docx(rels_tmpl.format(p="r").encode("utf-16-le"))
        def utf16_fn(w,i):
            st,_,_,el=c.request("POST",f"/api/v1/files?filename=u16-{w}-{i}.docx",utf16_docx,raw=True)
            return st,el
        phases["audit12_m1_utf16_rels_refusal_10x2"]=run_concurrent(10,2,utf16_fn,"Audit12 UTF16 rels refusal x10")
        c.reset()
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
    for k in ("scan_budget_identical50_probe","scan_budget_distinct10_probe","scan_budget_distinct50_probe","scan_budget_refusal_25","ext_webhook_create_10","ext_webhooks_created","ext_webhook_rotate_10","ext_audit_export_10","ext_deactivate_activate","ext_wrong_proofs_5","ext_webhooks_after_wrong","ext_correct_clears","ext_webhook_delete_5","ext_webhooks_final","stepup_correct_10x2","stepup_wrong_burst_25x2","stepup_correct_while_locked","stepup_wrong_while_locked","session_alive_while_locked","login_while_stepup_locked","quota_row_race_25x10_cap50","users_after","board_api_25","public_doc_board_cold_25","public_doc_board_warm_25","public_doc_ledger_sibling","public_doc_ledger_warm_10x2","board_probe","audit10_m1_ideq_probe","audit10_m1_ideq_25","audit10_m3_encoded_pdf_refusal_10x2","audit10_m2_quote_csv_10x2","audit10_l1_sched_enable_session","audit10_l1_sched_disable_no_pw","audit10_l1_sched_disable_stepup","audit10_l1_gt_probe","audit10_l1_gt_25","audit10_l1_sort_probe","audit10_l1_sort_25","audit11_m4_depth50_probe","audit11_m4_depth500_refusal_10x2","audit11_m1_prefixed_rels_refusal_10x2","audit11_l2_pdf_aa_refusal_10x2","audit11_l4_text_html_refusal_10x2","fuzz10_preview_upload_probe","fuzz10_preview_10x2","fuzz10_coerce_refusal_10x2","audit12_m1_highrate_mint_nopw_10x2","audit12_m1_highrate_mint_stepup","audit12_m1_highrate_rotate_nopw","audit12_m1_highrate_rotate_stepup","audit12_m1_ncname_rels_refusal_10x2","audit12_m1_utf16_rels_refusal_10x2"):
        print(k,results["phases"].get(k))

if __name__=="__main__":
    main()
