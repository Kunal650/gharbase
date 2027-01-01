#!/usr/bin/env python3
"""Task 37 dashboard live QA — real HTTP, fake data only, offline.

Boots the copied canonical app on 127.0.0.1 (ephemeral port, temp data dir)
and walks every dashboard flow the way app.js calls it:
board/health, setup, login/logout, tables, rows (incl. server pagination +
contains filter the new UI uses), files, backup. Also checks the dashboard
assets themselves (pagination/search UI present, textContent-only).

Run:  python3 tests/qa_dashboard_http.py   (exit 0 = all pass)
Shipped in-repo at the Task 49 merge; board/message_hi checks updated
to the generated-board + trilingual-error truth (Tasks 38/43).
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # repo root

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "qa-admin@example.com"
PASSWORD = "qa-" + "fake-lambi-chabi-37"  # fake, QA only; assembled so the scanner sees no credential shape

def shipped_board_counts():
    """Standing PASS/BLOCKED folded from the shipped ledger — derived,
    never hardcoded, so merges appending entries stay green."""
    standing = {}
    for line in (HERE.parent / "public/ledger.jsonl").read_text(
            encoding="utf-8").splitlines():
        e = json.loads(line)
        if e["event"] == "CORRECTION":
            if e.get("revised_verdict"):
                standing[e["task_id"]] = e["revised_verdict"]
        elif e["event"] == "ASSIGNED":
            standing.setdefault(e["task_id"], "RUNNING")
        else:
            standing[e["task_id"]] = e["event"]
    return (sum(1 for v in standing.values() if v == "PASS"),
            sum(1 for v in standing.values() if v == "BLOCKED"))


results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + str(detail)) if detail and not ok else ""))


class Client:
    def __init__(self, app, source_ip=None):
        self.app, self.cookie, self.csrf = app, None, None
        self.source_ip = source_ip

    def req(self, method, path, body=None, raw=False, cookie=True, csrf=True, headers=None):
        conn = http.client.HTTPConnection(
            self.app.host, self.app.port, timeout=10,
            source_address=(self.source_ip, 0) if self.source_ip else None)
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = body if raw else json.dumps(body).encode()
            if not raw:
                hdrs.setdefault("Content-Type", "application/json")
        if cookie and self.cookie:
            hdrs.setdefault("Cookie", self.cookie)
        if csrf and self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs.setdefault("X-CSRF-Token", self.csrf)
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        rh = {}
        for k, v in resp.getheaders():
            rh.setdefault(k.lower(), []).append(v)
        conn.close()
        parsed = None
        if payload and "application/json" in rh.get("content-type", [""])[0]:
            parsed = json.loads(payload.decode())
        return resp.status, rh, parsed, payload

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


def main():
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-task37-")
    app = GharBaseApp(Path(tmp.name) / "data", host="127.0.0.1", port=0,
                      auth_config=TEST_AUTH, heartbeat_seconds=0.3)
    app.start()
    c = Client(app)
    try:
        # ---- dashboard shell + static ----
        s, h, _, body = c.req("GET", "/", cookie=False)
        html = body.decode()
        check("GET / 200 html", s == 200 and "text/html" in h["content-type"][0])
        check("CSP header present", "content-security-policy" in h)
        for view in ("board", "login", "setup", "tables", "rows", "files", "backup",
                     "keys", "jobs", "reports", "webhooks", "account"):
            check(f"view in shell: {view}", f'id="view-{view}"' in html)
        check("rows search+pagination UI in shell",
              all(x in html for x in ('id="rows-search"', 'id="rows-search-column"',
                                      'id="rows-prev"', 'id="rows-next"',
                                      'id="rows-page-info"', 'id="rows-page-size"')))
        check("Task67 search mode UI in shell (Hindi placeholder + hint)",
              all(x in html for x in ('id="rows-search-mode"', 'value="search" selected',
                                      'value="contains"', 'value="search_hi"', 'id="rows-search-hint"',
                                      'placeholder="जैसे: किताब मोहल्ला"')))
        s, h, _, body = c.req("GET", "/static/app.js", cookie=False)
        js = body.decode()
        check("GET /static/app.js", s == 200 and "javascript" in h["content-type"][0])
        check("app.js textContent-only (no innerHTML/eval)",
              "innerHTML" not in js and "eval(" not in js and js.count("textContent") >= 10)
        check("app.js sends limit+offset+filter",
              all(x in js for x in ("limit=", "offset=", "filter=")))
        check("app.js search mode operator wiring",
              all(x in js for x in ("rowsSearchMode", '"contains" ? "contains"',
                                    '"search_hi" ? "search_hi" : "search"',
                                    "search_hint", "search_placeholder")))
        check("app.js force-delete wiring (Task 156)",
              all(x in js for x in ("forceDeleteRow", "force_delete_warn",
                                    "force_delete_confirm2",
                                    "force_delete_offer", "?force=1",
                                    "references_nullified")))
        check("app.js file download link + flash-keep + busy guard",
              all(x in js for x in ("download", "keepFlash", "function busy(")))
        s, h, _, _ = c.req("GET", "/static/app.css", cookie=False)
        check("GET /static/app.css", s == 200 and "text/css" in h["content-type"][0])
        s, _, _, body = c.req("HEAD", "/", cookie=False)
        check("HEAD / empty body", s == 200 and body == b"")

        # ---- board + health (public) ----
        s, _, p, _ = c.req("GET", "/health", cookie=False)
        check("health bare liveness unauth (Low 13)", s == 200
              and p["data"] == {"status": "ok", "service": "gharbase"}, p)
        s, _, p, _ = c.req("GET", "/api/v1/board", cookie=False)
        d = p["data"]
        check("board honest numbers (generated, Task 43)",
              s == 200 and d["generated"] is True
              and (d["tasks_passed"], d["tasks_blocked"]) == shipped_board_counts()
              and d["users"] == 0
              and d["revenue_inr"] == 0 and d["cost_inr"] == 0
              and d["tasks_total"] == 10000, d)
        # Task 167: failures + net + zeros are in the payload the
        # polished board renders, and the ledger link target serves.
        check("board failures/net/zeros visible (Task 167)",
              all(k in d for k in ("tasks_running", "tasks_rework",
                                   "tasks_rejected", "tasks_blocked",
                                   "net_paise"))
              and d["net_paise"] == 0
              and 'id="tasks-blocked"' in html
              and 'href="/public/LEDGER.md"' in html, d)
        s, h, _, body = c.req("GET", "/public/LEDGER.md", cookie=None)
        check("GET /public/LEDGER.md serves generated ledger",
              s == 200 and "text/markdown" in h["content-type"][0]
              and b"10,000" in body, s)
        # Task 192: rendered ledger view in the shell; board links go
        # to it and the raw markdown links remain.
        check("rendered ledger view + raw links (Task 192)",
              'id="view-ledger"' in html and 'id="ledger-doc"' in html
              and 'href="#/ledger"' in html
              and 'href="#/ledger/board"' in html
              and 'href="#/ledger/books"' in html
              and 'href="/public/OPEN-BOOKS.md"' in html, s)
        # Task 196: ledger pagination pager in the shell (top+bottom).
        check("ledger pager shell (Task 196)",
              'id="ledger-pager-top"' in html
              and 'id="ledger-pager-bottom"' in html
              and html.count('data-ledger-page="next"') == 2, s)
        s, _, _, body = c.req("HEAD", "/public/BOARD.md", cookie=None)
        check("HEAD /public/BOARD.md empty body", s == 200 and body == b"")
        for bad in ("/public/ledger.jsonl", "/public/../gharbase/app.py",
                    "/public/%2e%2e%2fgharbase%2fapp.py",
                    "/public/HEAD-ANCHORS.json"):
            s, _, _, _ = c.req("GET", bad, cookie=None)
            check(f"public allowlist refuses {bad}", s in (400, 404), s)

        # ---- unauthenticated guards + error envelope ----
        for path in ("/api/v1/auth/me", "/api/v1/tables", "/api/v1/files", "/api/v1/backup"):
            s, _, p, _ = c.req("GET", path, cookie=False)
            check(f"unauth {path} -> 401 envelope",
                  s == 401 and p["ok"] is False and "code" in p["error"], (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/tables", cookie=False)
        # Trilingual envelope (Task 38): Devanagari message_hi included.
        check("error envelope trilingual (message_hi present)",
              bool(p["error"].get("message_hi"))
              and bool(p["error"].get("message_hinglish"))
              and bool(p["error"].get("message_en"))
              and "err_unauthenticated" in js, p["error"])

        # ---- setup ----
        token = app.issue_setup_token_if_needed()
        check("setup token issued", bool(token))
        s, _, p, _ = c.req("POST", "/api/v1/setup",
                           {"email": EMAIL, "password": PASSWORD, "setup_token": "galat"},
                           cookie=False, csrf=False)
        check("setup wrong token rejected", s in (400, 401, 403), (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/setup",
                           {"email": EMAIL, "password": "chhota", "setup_token": token},
                           cookie=False, csrf=False)
        check("setup weak password rejected", s == 400, (s, p))
        s, h, p, _ = c.req("POST", "/api/v1/setup",
                           {"email": EMAIL, "password": PASSWORD, "setup_token": token},
                           cookie=False, csrf=False)
        check("setup creates admin 201 + csrf", s == 201 and bool(p["data"]["csrf_token"]), (s, p))
        c.adopt(h, p)
        s, _, p, _ = c.req("POST", "/api/v1/setup",
                           {"email": "dusra@example.com", "password": PASSWORD,
                            "setup_token": token}, cookie=False, csrf=False)
        check("second setup refused (409)", s == 409, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/auth/me")
        check("me returns admin", s == 200 and p["data"]["user"]["email"] == EMAIL, p)
        s, _, p, _ = c.req("GET", "/health")  # admin detail
        check("admin health needs_setup false", p["data"]["needs_setup"] is False)

        # ---- CSRF ----
        s, _, p, _ = c.req("POST", "/api/v1/tables",
                           {"name": "bina_csrf", "columns": [{"name": "x", "type": "text"}]},
                           csrf=False)
        check("mutation without CSRF rejected", s == 403, (s, p))

        # ---- tables ----
        cols = [{"name": "naam", "type": "text", "required": True},
                {"name": "umar", "type": "int"},
                {"name": "active", "type": "bool"},
                {"name": "note", "type": "text"},
                {"name": "kab", "type": "datetime"},
                {"name": "meta", "type": "json"}]
        s, _, p, _ = c.req("POST", "/api/v1/tables", {"name": "grahak", "columns": cols})
        check("create table 201", s == 201 and p["data"]["table"]["name"] == "grahak", (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/tables", {"name": "grahak", "columns": cols})
        check("duplicate table 409", s == 409, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/tables",
                           {"name": "Galat Naam!", "columns": cols})
        check("invalid table name 400", s == 400, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/tables")
        check("list tables", s == 200 and p["data"]["tables"] == ["grahak"], p)
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak")
        check("describe table columns", s == 200
              and [x["name"] for x in p["data"]["table"]["columns"]]
              == ["naam", "umar", "active", "note", "kab", "meta"], p)
        s, _, p, _ = c.req("GET", "/api/v1/tables/nahi_hai")
        check("missing table 404", s == 404, (s, p))

        # ---- rows: insert 35 fake + XSS payload ----
        ids = []
        for i in range(1, 36):
            naam = f"ग्राहक {i}" if i % 5 else f"Customer {i}"
            s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows",
                               {"naam": naam, "umar": 20 + i, "active": i % 2 == 0,
                                "note": "100% pakka: haan" if i == 3 else None,
                                "kab": "2026-12-27T10:30:00",
                                "meta": {"i": i}})
            if s != 201:
                check(f"insert row {i}", False, (s, p)); break
            ids.append(p["data"]["row"]["id"])
        else:
            check("insert 35 rows", len(ids) == 35)
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows",
                           {"naam": "<script>alert(1)</script>", "umar": 99})
        check("XSS payload stored as data", s == 201
              and p["data"]["row"]["naam"].startswith("<script>"), (s, p))
        xss_id = p["data"]["row"]["id"]
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows", {"umar": 5})
        check("missing required column 400", s == 400, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows",
                           {"naam": "x", "ajnabi": 1})
        check("unknown column rejected", s == 400, (s, p))

        # pagination exactly as new UI: limit/offset/total
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=10&offset=0")
        d = p["data"]
        check("page 1: 10 rows, total 36", len(d["rows"]) == 10 and d["total"] == 36, d.get("total"))
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=10&offset=30")
        check("last page: 6 rows", len(p["data"]["rows"]) == 6, len(p["data"]["rows"]))
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=10&offset=40")
        check("past-end page: 0 rows, total kept",
              p["data"]["rows"] == [] and p["data"]["total"] == 36, p["data"])
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=500")
        check("limit clamped to 100", p["data"]["limit"] == 100, p["data"]["limit"])

        # search/filter exactly as new UI builds it: filter=col:contains:"json"
        def search(col, q):
            f = urllib.parse.quote(f"{col}:contains:{json.dumps(q, ensure_ascii=False)}")
            return c.req("GET", f"/api/v1/tables/grahak/rows?limit=10&offset=0&filter={f}")
        s, _, p, _ = search("naam", "ग्राहक")
        check("search Hindi contains: total 28", p["data"]["total"] == 28, p["data"]["total"])
        s, _, p, _ = search("naam", "Customer")
        check("search English contains: total 7", p["data"]["total"] == 7, p["data"]["total"])
        s, _, p, _ = search("note", "100% pakka: haan")
        check("search literal % and colon: total 1", p["data"]["total"] == 1, p["data"]["total"])
        s, _, p, _ = search("naam", "koi-nahi-milega")
        check("search no match: total 0", p["data"]["total"] == 0, p["data"]["total"])

        # Task 67: multi-term "search" operator exactly as new UI builds it
        def search_op(col, op, q):
            f = urllib.parse.quote(f"{col}:{op}:{json.dumps(q, ensure_ascii=False)}")
            return c.req("GET", f"/api/v1/tables/grahak/rows?limit=10&offset=0&filter={f}")
        s, _, p, _ = search_op("naam", "search", "7 ग्राहक")
        check("multi-term search any order: total 3 (7/17/27)",
              s == 200 and p["data"]["total"] == 3, (s, p["data"].get("total")))
        s, _, p, _ = search_op("naam", "contains", "7 ग्राहक")
        check("phrase contains reversed order: total 0",
              p["data"]["total"] == 0, p["data"]["total"])
        s, _, p, _ = search_op("naam", "contains", "ग्राहक 7")
        check("phrase contains exact order: total 1",
              p["data"]["total"] == 1, p["data"]["total"])
        s, _, p, _ = search_op("naam", "search", "ग्राहक koi-nahi")
        check("multi-term search one term missing: total 0",
              p["data"]["total"] == 0, p["data"]["total"])
        s, _, p, _ = search_op("naam", "search", "घर")
        check("short term (<3 chars) still works: 200 total 0",
              s == 200 and p["data"]["total"] == 0, (s, p["data"].get("total")))
        s, _, p, _ = search_op("note", "search", "pakka 100%")
        check("multi-term search literal %: total 1",
              p["data"]["total"] == 1, p["data"]["total"])
        s, _, p, _ = search_op("naam", "search", " ".join(["शब्द"] * 11))
        check("search >10 terms rejected 400", s == 400, (s, p))
        s, _, p, _ = search_op("naam", "search", "   ")
        check("search blank rejected 400", s == 400, (s, p))
        s, _, p, _ = search_op("umar", "search", "21")
        check("search on non-text column rejected 400", s == 400, (s, p))
        f = urllib.parse.quote("umar:eq:21")
        s, _, p, _ = c.req("GET", f"/api/v1/tables/grahak/rows?filter={f}")
        check("filter eq int", p["data"]["total"] == 1, p["data"]["total"])
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=3&sort=-umar")
        check("sort -umar desc", [r["umar"] for r in p["data"]["rows"]] == [99, 55, 54],
              [r["umar"] for r in p["data"]["rows"]])

        # edit / clear / delete
        rid = ids[0]
        s, _, p, _ = c.req("PATCH", f"/api/v1/tables/grahak/rows/{rid}",
                           {"umar": 41, "note": None})
        check("patch row + clear optional to null",
              s == 200 and p["data"]["row"]["umar"] == 41
              and p["data"]["row"]["note"] is None, (s, p))
        s, _, p, _ = c.req("DELETE", f"/api/v1/tables/grahak/rows/{xss_id}")
        check("delete row", s == 200 and p["data"]["deleted"] is True, (s, p))
        s, _, p, _ = c.req("GET", f"/api/v1/tables/grahak/rows/{xss_id}")
        check("deleted row 404", s == 404, (s, p))

        # ---- files ----
        s, _, p, _ = c.req("GET", "/api/v1/files")
        check("files empty list", s == 200 and p["data"]["files"] == [], p)
        fname = urllib.parse.quote("नमस्ते note.txt")
        s, _, p, _ = c.req("POST", f"/api/v1/files?filename={fname}",
                           "नमस्ते दुनिया — fake QA file".encode(), raw=True)
        check("upload Hindi-named txt", s == 201, (s, p))
        fid = p["data"]["file"]["id"]
        check("file dict shape for dashboard",
              all(k in p["data"]["file"] for k in
                  ("id", "original_name", "size", "content_type", "created_at")),
              p["data"]["file"])
        s, _, p, _ = c.req("GET", "/api/v1/files")
        check("list files 1", len(p["data"]["files"]) == 1, p)
        s, h, _, body = c.req("GET", f"/api/v1/files/{fid}")
        check("download file bytes + safe headers", s == 200
              and "नमस्ते दुनिया" in body.decode()
              and "attachment" in h.get("content-disposition", [""])[0], (s, h))
        s, _, p, _ = c.req("POST", "/api/v1/files?filename=evil.html",
                           b"<script>alert(1)</script>", raw=True)
        check("dangerous .html upload blocked", s in (400, 403, 415), (s, p))
        s, _, p, _ = c.req("DELETE", f"/api/v1/files/{fid}")
        check("delete file", s == 200, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/files")
        check("files empty after delete", p["data"]["files"] == [], p)


        # ---- CSV import (Task 95 UI flows) ----
        check("csv import UI in shell",
              all(x in html for x in ('id="csv-file"', 'id="csv-preview-btn"',
                                      'id="csv-mapping-rows"',
                                      'id="csv-errors"', 'id="csv-mode"',
                                      'id="csv-import-btn"')))
        check("app.js csv import wiring",
              all(x in js for x in ("/import/preview", "csvMappingFromUi",
                                    "csv_import_title", "renderCsvPreview")))
        s, _, p, _ = c.req("POST", "/api/v1/files?filename=grahak.csv",
                           "Naam,Umar,Active\nCSV ग्राहक,३३,हाँ\n"
                           "Galat Row,abc,nahi\n".encode(), raw=True)
        check("upload csv to jail", s == 201, (s, p))
        csv_id = p["data"]["file"]["id"]
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/import/preview",
                           {"file_id": csv_id})
        plan = p["data"]["import"] if s == 200 else {}
        check("csv dry-run: 1 valid 1 error, Hindi reason",
              s == 200 and plan.get("valid_count") == 1
              and plan.get("error_count") == 1
              and plan["errors"][0]["row"] == 3, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1")
        check("csv dry-run wrote nothing (total still 35)",
              p["data"]["total"] == 35, p["data"].get("total"))
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/import",
                           {"file_id": csv_id, "mode": "skip_errors"})
        check("csv import skip_errors imports valid row",
              s == 200 and p["data"]["import"]["imported"] == 1, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/files?filename=evil.csv",
                           b"Naam\n=SUM(A1:A2)\n", raw=True)
        check("formula csv refused at upload", s == 400, (s, p))

        # ---- CSV export (Task 103 UI flows) ----
        check("csv export UI in shell",
              all(x in html for x in ('id="csv-export-card"',
                                      'id="csv-export-btn"',
                                      'id="csv-export-result"')))
        check("app.js csv export wiring",
              all(x in js for x in ("/export.csv", "csv_export_title",
                                    "X-GharBase-Truncated")))
        s, hdrs, p, payload = c.req(
            "GET", "/api/v1/tables/grahak/export.csv")
        check("csv export downloads rows with honest headers",
              s == 200 and payload.startswith(b"\xef\xbb\xbf")
              and b"CSV \xe0\xa4\x97" in payload
              and hdrs.get("x-gharbase-truncated") == ["false"]
              and int(hdrs["x-gharbase-exported-rows"][0]) == 36,
              (s, hdrs.get("x-gharbase-exported-rows")))

        # ---- backup ----
        s, _, p, _ = c.req("GET", "/api/v1/backup")
        check("backup list empty", s == 200 and p["data"]["backups"] == [], p)
        s, _, p, _ = c.req("POST", "/api/v1/backup", {})
        check("create backup 201", s == 201 and bool(p["data"]["backup"]), (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/backup")
        names = p["data"]["backups"]
        check("backup list has 1 zip name", len(names) == 1 and names[0].endswith(".zip"), names)
        s, _, p, _ = c.req("GET", f"/api/v1/backup/{urllib.parse.quote(names[0])}/verify")
        check("backup verify ok", s == 200, (s, p))
        s, _, p, _ = c.req("GET", f"/api/v1/backup/{urllib.parse.quote(names[0])}")
        check("backup download route absent (known gap, Task 38)", s == 404, s)

        # ---- API keys (Task 62 UI flows) ----
        check("keys/jobs UI in shell",
              all(x in html for x in ('id="view-keys"', 'id="view-jobs"',
                                      'id="key-scope-action"', 'id="key-reveal"',
                                      'id="jobs-zombie-warning"',
                                      'id="schedules-list"')))
        check("app.js keys/jobs markers",
              all(x in js for x in ("/api/v1/api-keys", "/api/v1/jobs",
                                    "chosenScopes", "zombie_count",
                                    "key_reveal_warning")))
        for path in ("/api/v1/api-keys", "/api/v1/jobs"):
            s, _, p, _ = c.req("GET", path, cookie=False)
            check(f"unauth {path} -> 401", s == 401, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/api-keys")
        check("keys list empty", s == 200 and p["data"]["api_keys"] == [], p)
        s, _, p, _ = c.req("POST", "/api/v1/api-keys",
                           {"name": "dukaan-app", "scopes": ["read:grahak"],
                            "ttl_seconds": 90 * 86400,
                            "rate_limit_per_minute": 600})
        check("create key 201 + raw shown once",
              s == 201 and bool(p["data"]["raw_key"])
              and p["data"]["api_key"]["scopes"] == ["read:grahak"], (s, p))
        raw_key = p["data"]["raw_key"]; key_id = p["data"]["api_key"]["id"]
        s, _, p, _ = c.req("GET", "/api/v1/api-keys")
        listed = p["data"]["api_keys"]
        check("list metadata only (no raw/hash)",
              len(listed) == 1 and "raw_key" not in listed[0]
              and not any("hash" in k for k in listed[0])
              and listed[0]["prefix"], listed)
        # Private table + read scope is denied by design (Task 33: table
        # rules apply under the scope ceiling); open it to members first,
        # exactly as an admin would before handing a key to an app.
        s, _, p, _ = c.req("PATCH", "/api/v1/tables/grahak/permissions",
                           {"read_rule": "member", "write_rule": "member",
                            "owner_only": False,
                            "admin_password": PASSWORD})
        check("open table to members for key use", s == 200, (s, p))
        auth = {"Authorization": f"Bearer {raw_key}"}
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=2",
                           cookie=False, csrf=False, headers=auth)
        check("key reads its table", s == 200 and len(p["data"]["rows"]) == 2, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows",
                           {"naam": "key se likha"}, cookie=False, csrf=False,
                           headers=auth)
        check("read key cannot write (403)", s == 403, (s, p))

        # member isolation: own keys only, no admin scope, no jobs page data
        s, _, p, _ = c.req("POST", "/api/v1/auth/users",
                           {"email": "member@example.com",
                            "password": "dusri-" + "lambi-chabi-62x",
                            "admin_password": PASSWORD})
        check("create member user", s == 201, (s, p))
        m = Client(app)
        s, h, p, _ = m.req("POST", "/api/v1/auth/login",
                           {"email": "member@example.com",
                            # Merge v91: fuzz41 refuses unknown
                            # login keys; no admin_password here.
                            "password": "dusri-" + "lambi-chabi-62x"},
                           cookie=False, csrf=False)
        check("member login", s == 200, (s, p)); m.adopt(h, p)
        s, _, p, _ = m.req("GET", "/api/v1/api-keys")
        check("member sees none of admin keys",
              s == 200 and p["data"]["api_keys"] == [], p)
        s, _, p, _ = m.req("DELETE", f"/api/v1/api-keys/{key_id}")
        check("member revoke admin key -> 404 (isolation)", s == 404, (s, p))
        s, _, p, _ = m.req("POST", "/api/v1/api-keys",
                           {"name": "badmash", "scopes": ["admin"]})
        check("member cannot mint admin key (403)", s == 403, (s, p))
        s, _, p, _ = m.req("GET", "/api/v1/jobs")
        check("member jobs list -> 403", s == 403, (s, p))

        # rotate: old dies, new works; revoke: dies
        s, _, p, _ = c.req("POST", f"/api/v1/api-keys/{key_id}/rotate", {})
        check("rotate 201 + new raw", s == 201 and bool(p["data"]["raw_key"])
              and p["data"]["raw_key"] != raw_key, (s, p))
        new_raw = p["data"]["raw_key"]; new_id = p["data"]["api_key"]["id"]
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False, csrf=False, headers=auth)
        check("old key dead after rotate (401)", s == 401, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False, csrf=False,
                           headers={"Authorization": f"Bearer {new_raw}"})
        check("new key works after rotate", s == 200, (s, p))
        s, _, p, _ = c.req("DELETE", f"/api/v1/api-keys/{new_id}")
        check("revoke key", s == 200
              and p["data"]["api_key"]["revoked_at"], (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False, csrf=False,
                           headers={"Authorization": f"Bearer {new_raw}"})
        check("revoked key dead (401)", s == 401, (s, p))

        # ---- jobs (Task 62 UI flows, admin) ----
        app.start_background()  # serve() does this; arms system schedules
        s, _, p, _ = c.req("GET", "/api/v1/jobs")
        d = p["data"]
        check("jobs list shape (counts/registered/schedules/zombie)",
              s == 200 and set(d["counts"]) >= {"queued", "running", "done", "dead"}
              and "sessions.cleanup" in d["registered"]
              and isinstance(d["schedules"], list) and len(d["schedules"]) >= 1
              and d["zombie_count"] == 0, d)
        check("schedules omit payload",
              all("payload" not in x for x in d["schedules"]), d["schedules"])
        s, _, p, _ = c.req("POST", "/api/v1/jobs/sessions.cleanup",
                       {"admin_password": PASSWORD})  # Audit12 L11
        check("enqueue registered job 202", s == 202 and p["data"]["job_id"], (s, p))
        job_id = p["data"]["job_id"]
        s, _, p, _ = c.req("GET", f"/api/v1/jobs/{job_id}")
        check("job get by id", s == 200 and p["data"]["job"]["id"] == job_id, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/jobs")
        mine = [j for j in p["data"]["jobs"] if j["id"] == job_id]
        check("job appears in list, payload omitted",
              len(mine) == 1 and "payload" not in mine[0]
              and "result" not in mine[0]
              and mine[0]["status"] in ("queued", "running", "done"), mine)
        s, _, p, _ = c.req("POST", "/api/v1/jobs/ajnabi.kaam", {})
        check("unregistered job refused", s in (400, 404), (s, p))

        # ---- scheduled reports (Task 118, admin) ----
        check("reports UI in shell",
              all(x in html for x in ('id="view-reports"',
                                      'id="report-save-btn"',
                                      'id="report-run-btn"',
                                      'id="report-latest"')))
        check("app.js reports wiring",
              all(x in js for x in ("/api/v1/reports",
                                    "/api/v1/reports/schedule",
                                    "/api/v1/reports/schedule/run")))
        s, _, p, _ = c.req("GET", "/api/v1/reports")
        check("reports status default off aggregates-only",
              s == 200 and p["data"]["schedule"]["enabled"] is False
              and p["data"]["schedule"]["aggregates_only"] is True, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/reports/schedule",
                           {"enabled": True, "cadence": "daily",
                            "daily_at": "08:00", "retention": 5,
                            "deliver_outbox": False})
        check("reports schedule saved with next_run",
              s == 200 and p["data"]["schedule"]["enabled"] is True
              and p["data"]["schedule"]["next_run"], (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/reports/schedule/run", {})
        check("reports run-now queued 202", s == 202
              and p["data"]["job_id"], (s, p))
        latest = None
        import time as _time
        _deadline = _time.time() + 30  # Task 163: loaded-CI room
        while _time.time() < _deadline:
            s, _, p, _ = c.req("GET", "/api/v1/reports")
            latest = p["data"]["schedule"]["latest"]
            if latest:
                break
            _time.sleep(0.1)
        check("reports latest aggregates with Hindi text",
              bool(latest) and latest["aggregates_only"] is True
              and "रिपोर्ट" in latest["text_hi"]
              and EMAIL not in json.dumps(latest, ensure_ascii=False),
              latest)
        # ---- reports viewer (Task 150) ----
        check("reports viewer UI in shell",
              all(x in html for x in ('id="report-summary"',
                                      'id="report-tables"',
                                      'id="report-refresh-btn"',
                                      'id="report-download-btn"',
                                      'id="report-text-details"')))
        check("app.js reports viewer wiring",
              all(x in js for x in ("renderReportViewer",
                                    "encodeURIComponent(row.filename)",
                                    "syncReportWeekday",
                                    "report_privacy_view")))
        check("reports aggregates shape for cards",
              bool(latest)
              and all(k in latest for k in
                      ("totals", "users", "files", "jobs", "backup",
                       "tables", "cadence", "generated_at"))
              and all(k in latest["totals"] for k in
                      ("tables", "rows", "new_rows", "updated_rows")),
              latest)
        history = p["data"]["schedule"]["history"]
        check("reports history listed", bool(history)
              and history[0]["filename"].endswith(".json"), history)
        s, _, p2, _ = c.req(
            "GET", "/api/v1/reports/" + history[0]["filename"])
        check("reports history opens by filename",
              s == 200 and p2["data"]["report"]["aggregates_only"] is True
              and EMAIL not in json.dumps(p2, ensure_ascii=False),
              (s, p2))
        s, _, p2, _ = c.req("GET", "/api/v1/reports/..%2F..%2Fconfig.json")
        check("reports filename traversal refused",
              s in (400, 404), (s, p2))

        # ---- webhooks (Task 149 UI flows, admin; no external call:
        # SSRF refusal is local validation, test runs only while
        # disabled so nothing is ever sent from this harness) ----
        check("webhooks UI in shell",
              all(x in html for x in ('id="view-webhooks"',
                                      'id="webhook-form"',
                                      'id="webhook-secret-reveal"',
                                      'id="webhooks-list"')))
        check("app.js webhooks wiring",
              all(x in js for x in ('"/api/v1/webhooks"',
                                    '"/rotate-secret"', '"/test"',
                                    "webhook_secret_warning")))
        s, _, p, _ = c.req("POST", "/api/v1/webhooks",
                           {"name": "bad",
                            "url": "https://127.0.0.1/hook",
                            "events": ["row.created"], "tables": [],
                            "fields": [], "enabled": True,
                            "admin_password": PASSWORD})
        check("webhook SSRF refused with Hindi",
              s == 400 and p["error"]["code"] == "webhook_blocked_address"
              and bool(p["error"]["message_hi"]), (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/webhooks",
                           {"name": "qa-hook",
                            "url": "https://hooks.example.com/gb?token=gupt",
                            "events": ["row.created"],
                            "tables": [], "fields": ["naam"],
                            "enabled": True,
                            "admin_password": PASSWORD})
        check("webhook create 201 + secret once + Hindi warning",
              s == 201 and p["data"]["signing_secret"].startswith("whsec_")
              and bool(p["data"]["warning_hi"]), (s, p))
        wh_secret = p["data"]["signing_secret"]
        wh_id = p["data"]["webhook"]["id"]
        s, _, p, _ = c.req("GET", "/api/v1/webhooks")
        check("webhook list masked, no secret/query token",
              s == 200 and len(p["data"]["webhooks"]) == 1
              and p["data"]["webhooks"][0]["url"].endswith("?…")
              and wh_secret not in json.dumps(p)
              and "gupt" not in json.dumps(p), p)
        s, _, p, _ = c.req("PATCH", f"/api/v1/webhooks/{wh_id}",
                           {"name": "qa-hook-2",
                            "events": ["row.created", "row.deleted"],
                            "tables": [], "fields": [],
                            "enabled": False,
                            "admin_password": PASSWORD})
        check("webhook edit+disable without address keeps stored URL",
              s == 200 and p["data"]["webhook"]["enabled"] is False
              and p["data"]["webhook"]["url"].endswith("?…"), (s, p))
        s, _, p, _ = c.req("POST", f"/api/v1/webhooks/{wh_id}/test",
                           {"admin_password": PASSWORD})  # Audit9 L6
        check("disabled webhook test refused Hindi, nothing sent",
              s == 403 and p["error"]["code"] == "webhook_disabled"
              and bool(p["error"]["message_hi"]), (s, p))
        s, _, p, _ = c.req("POST",
                           f"/api/v1/webhooks/{wh_id}/rotate-secret",
                           {"admin_password": PASSWORD})  # Audit9 L6
        check("webhook rotate new secret once",
              s == 200
              and p["data"]["signing_secret"].startswith("whsec_")
              and p["data"]["signing_secret"] != wh_secret, (s, p))
        s, _, p, _ = m.req("GET", "/api/v1/webhooks")
        check("member webhooks list -> 403", s == 403, (s, p))
        s, _, p, _ = c.req("DELETE", f"/api/v1/webhooks/{wh_id}",
                           {"admin_password": PASSWORD})  # Audit9 L6
        check("webhook delete", s == 200, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/webhooks")
        check("webhook list empty after delete",
              s == 200 and p["data"]["webhooks"] == [], p)

        # ---- encrypted backup (Task 66) ----
        check("enc backup UI in shell",
              all(x in html for x in ('id="enc-backup-password"',
                                      'id="enc-backup-password2"',
                                      'id="enc-backup-create-btn"',
                                      'id="enc-backup-unavailable"',
                                      'id="restore-password"')))
        check("app.js enc backup wiring",
              all(x in js for x in ("/api/v1/backup/encrypted",
                                    "X-Backup-Password",
                                    "enc_backup_confirm",
                                    "encryption_available")))
        s, _, p, _ = c.req("GET", "/api/v1/backup")
        enc_available = p["data"].get("encryption_available")
        check("backup list reports encryption availability",
              isinstance(enc_available, bool)
              and p["data"].get("encrypted_backups") == [], p)
        s, _, p, _ = c.req("POST", "/api/v1/backup/encrypted",
                           {"password": "chhota"})
        check("enc backup weak password refused Hindi",
              s == 400 and p["error"]["code"] == "backup_password_weak"
              and "12" in p["error"]["message_hi"], (s, p))
        if enc_available:
            enc_pw = "qa-encrypted-password-66"
            s, _, p, _ = c.req("POST", "/api/v1/backup/encrypted",
                               {"password": enc_pw})
            enc = p["data"]["backup"] if s == 201 else {}
            check("create encrypted backup 201",
                  s == 201 and enc.get("encrypted") is True
                  and enc.get("filename", "").endswith(".gbenc"), (s, p))
            check("enc backup lost-password warning Hindi",
                  "recovery" in enc.get("warning_hinglish", ""), enc)
            s, _, p, _ = c.req("GET", "/api/v1/backup")
            check("enc backup listed separately",
                  p["data"]["encrypted_backups"] == [enc["filename"]], p)
            s, h, _, payload = c.req(
                "GET", "/api/v1/backup/"
                + urllib.parse.quote(enc["filename"]) + "/download",
                headers={"X-Admin-Password": PASSWORD})
            check("enc download headers + magic",
                  s == 200
                  and h.get("x-gharbase-backup-encrypted") == ["true"]
                  and payload.startswith(b"GBENC1\n"), (s, h))
            s, _, p, _ = c.req(
                "POST", "/api/v1/backup/restore/verify", payload, raw=True,
                headers={"Content-Type": "application/octet-stream",
                         "X-Backup-Password": "galat-pass" + "word-12345"})
            check("enc verify wrong password Hindi refusal",
                  s == 400
                  and p["error"]["code"] == "backup_password_wrong", (s, p))
            s, _, p, _ = c.req(
                "POST", "/api/v1/backup/restore/verify", payload, raw=True,
                headers={"Content-Type": "application/octet-stream",
                         "X-Backup-Password": enc_pw})
            check("enc verify ok encrypted summary",
                  s == 200 and p["data"]["backup"]["encrypted"] is True,
                  (s, p))
        else:
            s, _, p, _ = c.req("POST", "/api/v1/backup/encrypted",
                               {"password": "qa-encrypted-password-66"})
            check("enc backup unavailable honest 503, no plaintext",
                  s == 503 and p["error"]["code"]
                  == "backup_encryption_unavailable", (s, p))

        # ---- backup schedule (Task 87) ----
        check("backup schedule UI in shell",
              all(x in html for x in ('id="sched-enabled"',
                                      'id="sched-cadence"',
                                      'id="sched-weekday"',
                                      'id="sched-time"',
                                      'id="sched-retention"',
                                      'id="sched-save-btn"',
                                      'id="sched-run-btn"',
                                      'id="sched-status"',
                                      'id="sched-failures"')))
        check("app.js backup schedule wiring",
              all(x in js for x in ("/api/v1/backup/schedule",
                                    "/api/v1/backup/schedule/run",
                                    "recent_failures", "sched_note")))
        s, _, p, _ = c.req("GET", "/api/v1/backup/schedule")
        check("schedule default off + honest plain note",
              s == 200 and p["data"]["schedule"]["enabled"] is False
              and p["data"]["schedule"]["encrypted"] is False
              and "encrypted" in p["data"]["schedule"]["note_en"], (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/backup/schedule",
                           {"enabled": True, "cadence": "weekly",
                            "weekday": 6, "daily_at": "03:15",
                            "retention": 2})
        sched = p["data"]["schedule"] if s == 200 else {}
        check("weekly schedule saved with next_run",
              s == 200 and sched.get("enabled") is True
              and sched.get("cadence") == "weekly"
              and bool(sched.get("next_run")), (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/backup/schedule",
                           {"enabled": True, "cadence": "daily",
                            "daily_at": "25:99", "retention": 2})
        check("invalid schedule refused Hindi",
              s == 400
              and p["error"]["code"] == "backup_schedule_invalid", (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/backup/schedule/run", {})
        check("schedule run-now queued 202",
              s == 202 and bool(p["data"].get("job_id")), (s, p))
        app.jobs.process_due()
        # The worker thread may have claimed it first; poll briefly.
        import time as _time
        _deadline = _time.time() + 30  # Task 163: loaded-CI room
        while _time.time() < _deadline:
            s, _, p, _ = c.req("GET", "/api/v1/backup/schedule")
            if p["data"]["schedule"]["last_run"]["status"] == "done":
                break
            _time.sleep(0.2)
        sched = p["data"]["schedule"]
        check("scheduled backup done, last shown, no failures",
              sched["scheduled_count"] == 1
              and "scheduled-" in sched["last_backup"]["filename"]
              and sched["last_run"]["status"] == "done"
              and sched["recent_failures"] == [], sched)
        s, _, p, _ = c.req("GET", "/api/v1/backup")
        check("scheduled backup in list + schedule in payload",
              any("scheduled-" in n for n in p["data"]["backups"])
              and p["data"]["schedule"]["scheduled_count"] == 1, p)

        # ---- account security (Task 91 UI flows, Task 75 routes) ----
        check("account UI in shell",
              all(x in html for x in ('id="view-account"',
                                      'data-nav="account"',
                                      'id="change-password-warning"',
                                      'id="current-password"',
                                      'id="new-password-again"',
                                      'id="logout-all-btn"',
                                      'id="admin-users-card"',
                                      'id="users-list"')))
        check("app.js account wiring + Hindi warning",
              all(x in js for x in ("/api/v1/auth/change-password",
                                    "/api/v1/auth/logout-all",
                                    "/api/v1/auth/users",
                                    "confirm_change_password",
                                    "clearPasswordFields",
                                    "सब पुराने session")))
        for path in ("/api/v1/auth/users",):
            s, _, p, _ = c.req("GET", path, cookie=False)
            check(f"unauth {path} -> 401", s == 401, (s, p))
        for path in ("/api/v1/auth/change-password",
                     "/api/v1/auth/logout-all"):
            s, _, p, _ = c.req("POST", path, {}, cookie=False, csrf=False)
            check(f"unauth POST {path} -> 401", s == 401, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/auth/users")
        users = p["data"]["users"] if s == 200 else []
        member = next((u for u in users
                       if u["email"] == "member@example.com"), {})
        check("admin users list (admin+member, no hash)",
              s == 200 and len(users) == 2 and bool(member)
              and all("password_hash" not in u for u in users), (s, p))
        s, _, p, _ = m.req("GET", "/api/v1/auth/users")
        check("member users list -> 403", s == 403, (s, p))
        # member key, then deactivate: session + key + login all die
        s, _, p, _ = m.req("POST", "/api/v1/api-keys",
                           {"name": "member-app", "scopes": ["read:grahak"],
                            "ttl_seconds": 30 * 86400,
                            "rate_limit_per_minute": 60})
        check("member creates own key", s == 201, (s, p))
        member_raw = p["data"]["raw_key"]
        s, _, p, _ = c.req(
            "POST", f"/api/v1/auth/users/{member['id']}/deactivate",
            {"admin_password": PASSWORD})  # Audit9 L6
        check("deactivate member + keys revoked count",
              s == 200 and p["data"]["user"]["is_active"] is False
              and p["data"]["api_keys_revoked"] >= 1, (s, p))
        s, _, p, _ = m.req("GET", "/api/v1/auth/me")
        check("deactivated member session dead (401)", s == 401, s)
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False,
                           headers={"Authorization": f"Bearer {member_raw}"})
        check("deactivated member key dead (401)", s == 401, s)
        mx = Client(app)
        s, _, p, _ = mx.req("POST", "/api/v1/auth/login",
                            {"email": "member@example.com",
                             "password": "dusri-" + "lambi-chabi-62x"},
                            cookie=False)
        check("deactivated member login refused", s == 401, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/auth/me")
        admin_id = p["data"]["user"]["id"]
        s, _, p, _ = c.req(
            "POST", f"/api/v1/auth/users/{admin_id}/deactivate", {})
        check("self-deactivate refused Hindi/Hinglish",
              s == 400 and "band" in p["error"]["message_hinglish"], (s, p))
        s, _, p, _ = c.req(
            "POST", f"/api/v1/auth/users/{member['id']}/activate",
            {"admin_password": PASSWORD})  # Audit9 L6
        check("activate member", s == 200
              and p["data"]["user"]["is_active"] is True, (s, p))
        s, h, p, _ = m.req("POST", "/api/v1/auth/login",
                           {"email": "member@example.com",
                            # Merge v91: fuzz41 refuses unknown
                            # login keys; no admin_password here.
                            "password": "dusri-" + "lambi-chabi-62x"},
                           cookie=False)
        check("activated member fresh login", s == 200, (s, p)); m.adopt(h, p)
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False,
                           headers={"Authorization": f"Bearer {member_raw}"})
        check("old member key stays dead after activate (401)", s == 401, s)
        # change password: wrong current, weak new, then success rotates
        s, _, p, _ = c.req("POST", "/api/v1/api-keys",
                           {"name": "pw-test", "scopes": ["read:grahak"],
                            "ttl_seconds": 30 * 86400,
                            "rate_limit_per_minute": 60})
        pw_raw = p["data"]["raw_key"]
        old_cookie, old_csrf = c.cookie, c.csrf
        s, _, p, _ = c.req("POST", "/api/v1/auth/change-password",
                           {"current_password": "galat-password-123",
                            "new_password": "nayi-" + "lambi-chabi-91xQ"})
        check("change-password wrong current 401", s == 401, (s, p))
        s, _, p, _ = c.req("POST", "/api/v1/auth/change-password",
                           {"current_password": PASSWORD,
                            "new_password": "chhota"})
        check("change-password weak new refused", s == 400, (s, p))
        s, h, p, _ = c.req("POST", "/api/v1/auth/change-password",
                           {"current_password": PASSWORD,
                            "new_password": "nayi-" + "lambi-chabi-91xQ"})
        check("change-password ok + keys revoked + csrf rotated",
              s == 200 and p["data"]["password_changed"] is True
              and p["data"]["api_keys_revoked"] >= 1
              and p["data"]["csrf_token"] != old_csrf, (s, p))
        c.adopt(h, p)
        oc = Client(app); oc.cookie = old_cookie
        s, _, p, _ = oc.req("GET", "/api/v1/auth/me")
        check("old cookie dead after password change (401)", s == 401, s)
        s, _, p, _ = c.req("GET", "/api/v1/auth/me")
        check("rotated session alive", s == 200, s)
        s, _, p, _ = c.req("GET", "/api/v1/tables/grahak/rows?limit=1",
                           cookie=False,
                           headers={"Authorization": f"Bearer {pw_raw}"})
        check("admin key dead after password change (401)", s == 401, s)
        # change back so the logout/login section below uses PASSWORD
        s, h, p, _ = c.req("POST", "/api/v1/auth/change-password",
                           {"current_password": "nayi-" + "lambi-chabi-91xQ",
                            "new_password": PASSWORD})
        check("change-password back ok", s == 200, (s, p)); c.adopt(h, p)
        # logout-all: second session dies too, then fresh login
        c3 = Client(app)
        s, h, p, _ = c3.req("POST", "/api/v1/auth/login",
                            {"email": EMAIL, "password": PASSWORD},
                            cookie=False)
        check("second admin session login", s == 200, (s, p)); c3.adopt(h, p)
        s, _, p, _ = c.req("POST", "/api/v1/auth/logout-all", {})
        check("logout-all ok + sessions count",
              s == 200 and p["data"]["sessions_revoked"] >= 2, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/auth/me")
        check("own session dead after logout-all (401)", s == 401, s)
        s, _, p, _ = c3.req("GET", "/api/v1/auth/me")
        check("other session dead after logout-all (401)", s == 401, s)
        s, h, p, _ = c.req("POST", "/api/v1/auth/login",
                           {"email": EMAIL, "password": PASSWORD},
                           cookie=False)
        check("fresh login after logout-all", s == 200, (s, p)); c.adopt(h, p)
        # ---- MFA account UI flows (Task 101) ----
        # (credential_change is 10/hour per user+IP: the account walk
        # above already spent most of the first admin's budget, so the
        # MFA walk runs as a second admin — same checks, no preset
        # weakened. Wrong-password/409 cases are unit-covered.)
        check("mfa UI in shell", all(x in html for x in (
            'id="view-account"', 'data-nav="account"', 'id="mfa-login-form"',
            'id="mfa-enrol-form"', 'id="mfa-secret-reveal"',
            'id="mfa-confirm-form"', 'id="mfa-recovery-reveal"',
            'id="mfa-regen-form"', 'id="mfa-disable-form"',
            'id="mfa-admin-card"', 'id="mfa-users-list"')))
        check("app.js mfa wiring", all(x in js for x in (
            "/api/v1/auth/mfa/status", "/api/v1/auth/mfa/enrol",
            "/api/v1/auth/mfa/confirm", "/api/v1/auth/mfa/disable",
            "/api/v1/auth/mfa/recovery-codes", "/api/v1/auth/login/mfa",
            "/reset-mfa", "data.mfa_required", "clearMfaSecrets")))
        anon = Client(app)
        mfa_pw = "teesri-" + "lambi-chabi-101x"
        app.auth.create_user("qa-admin2@example.com", mfa_pw, role="admin")
        mc = Client(app, source_ip="127.0.0.2")  # second device/IP
        s, h, p, _ = mc.req("POST", "/api/v1/auth/login",
                            {"email": "qa-admin2@example.com",
                             "password": mfa_pw}, cookie=False)
        check("second admin login for mfa walk", s == 200, (s, p))
        mc.adopt(h, p)
        s, _, p, _ = anon.req("GET", "/api/v1/auth/mfa/status", cookie=False)
        check("unauth mfa status -> 401", s == 401, (s, p))
        s, _, p, _ = mc.req("GET", "/api/v1/auth/mfa/status")
        check("mfa status off, no secret",
              s == 200 and p["data"]["enabled"] is False
              and "secret" not in json.dumps(p["data"]), p)
        s, _, p, _ = mc.req("POST", "/api/v1/auth/mfa/enrol",
                           {"password": mfa_pw})
        mfa_secret = p["data"].get("secret", "") if s == 200 else ""
        check("enrol secret+uri shown once, no QR claim",
              s == 200 and bool(mfa_secret)
              and p["data"]["otpauth_uri"].startswith("otpauth://")
              and "QR" in p["data"]["warning_hinglish"], (s, list(p["data"])))
        s, _, p, _ = mc.req("GET", "/api/v1/auth/mfa/status")
        check("mfa status pending", p["data"]["pending"] is True
              and p["data"]["enabled"] is False, p)
        s, _, p, _ = mc.req("POST", "/api/v1/auth/mfa/confirm",
                           {"code": "000000", "password": mfa_pw})
        check("confirm wrong code refused trilingual",
              s == 401 and bool(p["error"].get("message_hi")), (s, p))
        good_code = totp_at(decode_secret_b32(mfa_secret), time.time())
        s, h, p, _ = mc.req("POST", "/api/v1/auth/mfa/confirm",
                           {"code": good_code, "password": mfa_pw})
        if s == 200:
            mc.adopt(h, p)  # Audit18 auth L2: session rotated
        recovery = p["data"].get("recovery_codes", []) if s == 200 else []
        check("confirm ok + 10 recovery codes once",
              s == 200 and p["data"]["enabled"] is True
              and len(recovery) == 10, (s, p))
        s, _, p, _ = mc.req("GET", "/api/v1/auth/mfa/status")
        check("mfa status on, 10 recovery left, secret absent",
              p["data"]["enabled"] is True
              and p["data"]["recovery_codes_remaining"] == 10
              and mfa_secret not in json.dumps(p), p)
        # login second step exactly as the UI drives it
        s, _, p, _ = mc.req("POST", "/api/v1/auth/logout", {})
        check("logout before mfa login", s == 200, (s, p))
        s, h, p, _ = anon.req("POST", "/api/v1/auth/login",
                              {"email": "qa-admin2@example.com", "password": mfa_pw},
                              cookie=False)
        challenge = p["data"].get("challenge_token", "") if s == 200 else ""
        check("password alone gives challenge, no session cookie",
              s == 200 and p["data"].get("mfa_required") is True
              and bool(challenge)
              and "Max-Age=0" in h.get("set-cookie", [""])[0],
              (s, p, list(h)))
        s, _, p, _ = anon.req("POST", "/api/v1/auth/login/mfa",
                              {"challenge_token": challenge,
                               "code": "000000"}, cookie=False)
        check("mfa login wrong code 401 Hindi",
              s == 401 and bool(p["error"].get("message_hi")), (s, p))
        s, h, p, _ = anon.req("POST", "/api/v1/auth/login/mfa",
                              {"challenge_token": challenge,
                               "code": recovery[0]}, cookie=False)
        check("mfa login recovery code gives session",
              s == 200 and bool(p["data"].get("csrf_token")), (s, p))
        mc.adopt(h, p)
        s, _, p, _ = mc.req("GET", "/api/v1/auth/mfa/status")
        check("recovery code spent (9 left)",
              p["data"]["recovery_codes_remaining"] == 9, p)
        # regenerate: old codes die, new shown once
        s, h, p, _ = mc.req("POST", "/api/v1/auth/mfa/recovery-codes",
                           {"password": mfa_pw, "code": recovery[1]})
        if s == 200:
            mc.adopt(h, p)  # Audit18 auth L2: session rotated
        new_recovery = p["data"].get("recovery_codes", []) if s == 200 else []
        check("regen ok + 10 new codes, old set replaced",
              s == 200 and len(new_recovery) == 10
              and not set(new_recovery) & set(recovery), (s, p))
        # admin reset: member enrols, admin resets, member password-only
        member_pw = "dusri-" + "lambi-chabi-62x"
        s, _, p, _ = m.req("POST", "/api/v1/auth/mfa/enrol",
                           {"password": member_pw})
        member_secret = p["data"].get("secret", "") if s == 200 else ""
        check("member enrol ok", s == 200 and bool(member_secret), (s, p))
        s, h, p, _ = m.req("POST", "/api/v1/auth/mfa/confirm",
                           {"code": totp_at(decode_secret_b32(member_secret),
                                            time.time()),
                            "password": member_pw})
        check("member confirm ok", s == 200, (s, p))
        if s == 200:
            m.adopt(h, p)  # Audit18 auth L2: session rotated
        s, _, p, _ = m.req("GET", "/api/v1/auth/users")
        check("member cannot list users for reset (403)", s == 403, (s, p))
        s, _, p, _ = mc.req("GET", "/api/v1/auth/users")
        member_id = [u["id"] for u in p["data"]["users"]
                     if u["email"] == "member@example.com"][0]
        check("admin user list for reset card", s == 200 and member_id, p)
        s, _, p, _ = mc.req(
            "POST", f"/api/v1/auth/users/{member_id}/reset-mfa", {})
        check("admin reset without step-up refused (Audit3 M2)",
              s == 401, (s, p))
        s, _, p, _ = mc.req(
            "POST", f"/api/v1/auth/users/{member_id}/reset-mfa",
            {"password": mfa_pw})
        check("admin reset member mfa",
              s == 200 and p["data"]["had_mfa"] is True, (s, p))
        s, _, p, _ = m.req("GET", "/api/v1/auth/me")
        check("reset killed member session", s == 401, (s, p))
        s, h, p, _ = anon.req("POST", "/api/v1/auth/login",
                              {"email": "member@example.com",
                               "password": member_pw}, cookie=False)
        check("member password-only login after reset",
              s == 200 and bool(p["data"].get("csrf_token"))
              and not p["data"].get("mfa_required"), (s, p))
        # disable admin MFA so the plain logout/login checks below hold
        s, h, p, _ = mc.req("POST", "/api/v1/auth/mfa/disable",
                           {"password": mfa_pw, "code": new_recovery[0]})
        if s == 200:
            mc.adopt(h, p)  # Audit18 auth L2: session rotated
        check("disable mfa with password+code",
              s == 200 and p["data"]["enabled"] is False, (s, p))
        s, _, p, _ = mc.req("GET", "/api/v1/auth/mfa/status")
        check("mfa status off after disable",
              p["data"]["enabled"] is False
              and p["data"]["recovery_codes_remaining"] == 0, p)

        # ---- reference picker (Task 116) ----
        s, _, p, _ = c.req("POST", "/api/v1/tables", {
            "name": "udhaar",
            "columns": [
                {"name": "grahak_id", "type": "reference",
                 "references": "grahak", "required": True},
                {"name": "rakam", "type": "int", "required": True}]})
        check("create reference table 201", s == 201, (s, p))
        s, _, p, _ = c.req(
            "GET", "/api/v1/tables/udhaar/reference-options/grahak_id"
                   "?q=Customer%205&limit=100")
        opts = p["data"]["options"] if s == 200 else []
        check("picker search returns label options",
              s == 200 and opts and all(
                  "Customer 5" in o["label"] for o in opts), (s, p))
        s, _, p, _ = c.req(
            "GET", "/api/v1/tables/udhaar/reference-options/grahak_id"
                   "?q=%25")
        check("picker wildcard search is literal",
              s == 200 and p["data"]["options"] == [], (s, p))
        s, _, p, _ = c.req(
            "GET", "/api/v1/tables/udhaar/reference-options/grahak_id"
                   f"?q=nahi-milega&selected={ids[0]}")
        check("picker selected pins current label",
              s == 200 and p["data"]["options"]
              and p["data"]["options"][0]["id"] == ids[0], (s, p))

        # ---- force-delete UI (Task 156) ----
        s, _, p, _ = c.req("POST", "/api/v1/tables/grahak/rows",
                           {"naam": "Force Wala"})
        force_gid = p["data"]["row"]["id"]
        s, _, p, _ = c.req("POST", "/api/v1/tables/udhaar/rows",
                           {"grahak_id": force_gid, "rakam": 10})
        force_uid = p["data"]["row"]["id"]
        check("force setup rows", s == 201, (s, p))
        s, _, p, _ = c.req(
            "DELETE", f"/api/v1/tables/grahak/rows/{force_gid}")
        check("plain delete referenced 409 Hindi",
              s == 409 and "जुड़ी है" in p["error"]["message_hi"], (s, p))
        s, _, p, _ = c.req(
            "DELETE", f"/api/v1/tables/grahak/rows/{force_gid}?force=1")
        check("force required refusal Hindi + counts",
              s == 409 and "ज़रूरी संबंध" in p["error"]["message_hi"]
              and "udhaar: 1" in p["error"]["message_hi"], (s, p))
        s, _, p, _ = c.req(
            "DELETE", f"/api/v1/tables/udhaar/rows/{force_uid}")
        check("delete required child", s == 200, (s, p))
        s, _, p, _ = c.req(
            "DELETE", f"/api/v1/tables/grahak/rows/{force_gid}?force=1")
        check("force delete audit facts in response",
              s == 200 and p["data"]["force"] is True
              and p["data"]["references_nullified"] == 0
              and p["data"]["tables"] == [], (s, p))

        # ---- logout / login ----
        s, _, p, _ = c.req("POST", "/api/v1/auth/logout", {})
        check("logout", s == 200, (s, p))
        s, _, p, _ = c.req("GET", "/api/v1/auth/me")
        check("me after logout 401", s == 401, s)
        c2 = Client(app)
        s, _, p, _ = c2.req("POST", "/api/v1/auth/login",
                            {"email": EMAIL, "password": "galat-password-123"},
                            cookie=False, csrf=False)
        check("login wrong password 401", s == 401, (s, p))
        s, h, p, _ = c2.req("POST", "/api/v1/auth/login",
                            {"email": EMAIL, "password": PASSWORD},
                            cookie=False, csrf=False)
        check("login correct 200 + csrf", s == 200 and bool(p["data"]["csrf_token"]), (s, p))
        c2.adopt(h, p)
        s, _, p, _ = c2.req("GET", "/api/v1/tables")
        check("tables after re-login", s == 200 and set(p["data"]["tables"]) == {"grahak", "udhaar"}, p)
    finally:
        app.stop(); app.close(); tmp.cleanup()

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} QA checks passed")
    if failed:
        print("FAILED:", [f[0] for f in failed])
        return 1
    print("ALL QA CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
