"""Go SDK conformance harness (Task 157).

Go is machine par maujood nahi hai (`go: command not found`),
isliye ye harness do cheez prove karta hai, aur teesri
imaandaari se nahi karta:

1. STATIC: Go source mein required API surface hai, har route
   string canonical server (gharbase/) mein asal mein hai,
   braces/parens balanced hain, go.mod mein koi dependency nahi,
   koi TODO/placeholder nahi.
2. LIVE SHAPE: Go client jo exact request shapes bhejta hai
   (cookie + X-CSRF-Token, filter=column:op:<JSON>, raw-body
   upload, SSE, MFA dusra kadam, search_hi) wohi shapes Python
   se canonical server par chalakar prove hote hain.
3. NAHI prove hota: Go code compile/run. Woh tab hoga jab Go
   toolchain wali machine milegi (`cd sdk/go && go vet ./... &&
   go test ./...`). Ye seema README mein bhi likhi hai.

Boss re-run: python3 sdk/go/conformance_check.py
Exit 0 sirf jab static + live dono pass hon. Fake data, localhost.
"""
import base64
import hashlib
import hmac
import http.client
import json
import re
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from gharbase.app import GharBaseApp  # noqa: E402

EMAIL = "malik@example.com"
PASSWORD = "-".join(["mera", "raaz", "157", "lamba"])  # fake, assembled

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"ok - {name}")
    else:
        failed += 1
        print(f"FAIL - {name} {detail}")


# ---------------------------------------------------------------- static
client_src = (HERE / "client.go").read_text(encoding="utf-8")
errors_src = (HERE / "errors.go").read_text(encoding="utf-8")
all_go = client_src + errors_src

REQUIRED_METHODS = [
    "Health", "SetupStatus", "Setup", "Login", "CompleteMFALogin",
    "Logout", "Me", "ListTables", "CreateTable", "DescribeTable",
    "SetTablePermissions", "ListRows", "IterRows", "GetRow",
    "InsertRow", "UpdateRow", "DeleteRow", "ReferenceOptions",
    "SearchHi", "PreviewCSVImport", "ImportCSV", "ImportCSVBytes",
    "ExportCSV", "ListWebhooks", "CreateWebhook", "GetWebhook",
    "UpdateWebhook", "DeleteWebhook", "RotateWebhookSecret",
    "TestWebhook", "UploadFile", "UploadFileFromPath", "ListFiles",
    "DownloadFile", "DownloadTo", "DeleteFile", "Subscribe",
    "SessionToken", "NewClient",
]
for m in REQUIRED_METHODS:
    check(f"static method {m}",
          re.search(rf"func (\(c \*Client\) )?{m}\(", client_src) is not None)

for typ in ["Error", "ValidationError", "AuthError",
            "MFARequiredError", "PermissionDeniedError",
            "NotFoundError", "ConflictError", "PayloadTooLargeError",
            "RateLimitError", "ServerError", "NetworkError",
            "ProtocolError", "Filter", "ListOptions", "Page",
            "Event", "Client", "LoginOptions", "CSVExport"]:
    check(f"static type {typ}", f"type {typ} " in all_go
          or f"type {typ} struct" in all_go)

# Har route string server code mein asal mein honi chahiye.
server_src = ""
for py in (REPO / "gharbase").glob("*.py"):
    server_src += py.read_text(encoding="utf-8")
routes = sorted(set(re.findall(r'"(/api/v1/[^"]*)"', client_src)))
check("static routes found", len(routes) >= 12, str(routes))
for route in routes:
    # Server router literal full-path nahi rakhta; route ke static
    # hisse (jaise auth/login, reference-options) server mein hone
    # chahiye. Asli saboot neeche live shape probe hai.
    static_parts = [seg for seg in route.split("+")[0].split("/")
                    if seg and seg not in ("api", "v1")]
    tail = [seg for seg in route.split("/")[-1:] if seg and "+" not in seg]
    parts = static_parts + tail
    check(f"static route {route}",
          all(part in server_src for part in parts), str(parts))

for name, src in [("client", client_src), ("errors", errors_src)]:
    # Raw count smoke check hai; Go strings/comments ke braces bhi
    # balanced likhe gaye hain. Compiler bina ye sirf smoke hai.
    check(f"static {name} braces balanced",
          src.count("{") == src.count("}"),
          f"{src.count('{')} vs {src.count('}')}")
    check(f"static {name} parens balanced",
          src.count("(") == src.count(")"))
check("static no TODO/placeholder",
      "TODO" not in all_go and "panic(" not in all_go)
check("static zero go deps",
      "require" not in (HERE / "go.mod").read_text())
import_blocks = re.findall(r"import \((.*?)\)", all_go, re.S)
imports = [imp for block in import_blocks
           for imp in re.findall(r'"([^"]+)"', block)]
check("static stdlib imports only",
      len(imports) >= 10
      and all("." not in imp.split("/")[0] for imp in imports),
      str(imports))
check("static go test file present",
      (HERE / "gharbase_test.go").exists()
      and "httptest" in (HERE / "gharbase_test.go").read_text())
check("static compile limit stated in README",
      "go vet" in (HERE / "README.md").read_text()
      and "prove" in (HERE / "README.md").read_text())
check("static redirect never followed (Audit4 H1)",
      "http.ErrUseLastResponse" in all_go
      and '"redirect_refused"' in all_go
      and "TestRedirectRefusedTwoOrigin"
      in (HERE / "gharbase_test.go").read_text())

# Audit4 M1-M6 static checks (behaviour tests Go test file mein).
readme_src = (HERE / "README.md").read_text(encoding="utf-8")
test_src = (HERE / "gharbase_test.go").read_text(encoding="utf-8")
for name, needle in [
    ("M1 ClearAPIKey", "func (c *Client) ClearAPIKey()"),
    ("M2 host cookie", "__Host-"),
    ("M2 no cookie from 3xx/error",
     "resp.StatusCode >= 300 && resp.StatusCode < 400"),
    ("M2 redirect off", "http.ErrUseLastResponse"),
    ("M3 base url validator", "validateBaseURL"),
    ("Audit22 M3 IDN host refusal", "Audit22 platform M3"),
    ("Audit24 L6 underscore host refusal",
     'strings.Contains(label, "_")'),
    ("M3 loopback only http", "isLoopbackHost"),
    ("M4 retry clamp", "clampRetry"),
    ("M5 timeout covers body", "Timeout bounds the response"),
    ("M6 body cap 16MiB", "maxBodyBytes = 16 * 1024 * 1024"),
    ("M6 sse cap 1MiB", "maxSseBytes  = 1024 * 1024"),
    ("M6 capped read", "readCapped"),
]:
    check(f"static audit4 {name}", needle in client_src)
check("static audit4 readme timeout-not-committed",
      "Timeout does not" in readme_src and "not-committed" in readme_src)
check("static audit4 tests present", "Audit4" in test_src)

# Audit4 L1/L2/L3/L5/L7/L8/L9 static regressions (Task 188).
check("audit4 L1 filter column regex",
      "tableNameRe.MatchString(f.Column)" in client_src)
check("audit4 L2 api key exact scope documented",
      "describe/permissions" in client_src
      and "admin-scoped key" in client_src)
check("audit4 L3 mfa Format/String redacted",
      "func (e *MFARequiredError) Format" in errors_src
      and "func (e *MFARequiredError) String" in errors_src
      and "ChallengeToken:[redacted]" in errors_src)
_setup_at = client_src.index("func (c *Client) Setup(")
check("audit4 L5 setup clears stale auth",
      client_src.index("c.clearAuthState()", _setup_at)
      < client_src.index('"/api/v1/setup"', _setup_at))
check("audit4 L7 repeating cursor guard",
      "seenCursors" in client_src
      and "dohraaya next_cursor" in client_src)
check("audit4 L8 filename sanitised",
      "safeFilename(match[1], filename)" in client_src)
check("audit4 L9 user map copy",
      "return copyUserMap(c.user)" in client_src)
check("audit4 L9 options resolve after apply",
      "pendingTimeout" in client_src
      and "pendingSessionToken" in client_src
      and "clone := *c.httpClient" in client_src)
check("audit4 L9 nil id rejected",
      'text == "<nil>"' in client_src)

# Audit10 L7 static regression (Task 339): IterRows page bound.
check("audit10 L7 IterRows MaxPages default 10000",
      "const DefaultMaxPages = 10000" in client_src
      and "MaxPages int" in client_src
      and "maxPages = DefaultMaxPages" in client_src)
check("audit10 L7 IterRows bound enforced + -1 opt-out",
      "pages >= maxPages" in client_src
      and "pagination page bound " in client_src
      and "MaxPages must be a positive int, 0 (default) or -1 (unbounded)"
      in client_src)

# ------------------------------------------------------------------ live
# Go client ke exact shapes: UA, Accept-Language hi, cookie jar,
# X-CSRF-Token mutation par, filter encoding, raw upload, SSE.
tmp = tempfile.mkdtemp(prefix="gb-go-conf-")
app = GharBaseApp(tmp, host="127.0.0.1", port=0, heartbeat_seconds=0.5)
token = app.issue_setup_token_if_needed()
app.start()
cookies = {}
csrf = None


def req(method, path, body=None, raw=None, headers=None, timeout=10):
    global csrf
    conn = http.client.HTTPConnection(app.host, app.port, timeout=timeout)
    hdrs = {"Accept": "application/json", "Accept-Language": "hi",
            "User-Agent": "GharBase-Go-SDK/0.1.0"}
    if cookies:
        hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if csrf:
        hdrs["X-CSRF-Token"] = csrf
    if headers:
        hdrs.update(headers)
    data = raw
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode()
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    payload = resp.read()
    for name, value in resp.getheaders():
        if name.lower() == "set-cookie":
            first = value.split(";")[0]
            k, _, v = first.partition("=")
            if v.strip():
                cookies[k.strip()] = v.strip()
            else:
                cookies.pop(k.strip(), None)
    conn.close()
    try:
        parsed = json.loads(payload)
    except (ValueError, UnicodeDecodeError):
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
        if parsed["data"].get("csrf_token"):
            csrf = parsed["data"]["csrf_token"]
    return resp.status, parsed, payload, dict(resp.getheaders())


def data_of(parsed):
    return parsed.get("data", {}) if isinstance(parsed, dict) else {}


try:
    status, parsed, _, _ = req("GET", "/api/v1/health")
    check("live health", status == 200 and parsed["ok"] is True)
    status, parsed, _, _ = req("GET", "/api/v1/setup/status")
    check("live setup status", data_of(parsed).get("needs_setup") is True)
    status, parsed, _, _ = req("POST", "/api/v1/setup", body={
        "email": EMAIL, "password": PASSWORD, "setup_token": token})
    check("live setup + cookie + csrf",
          status in (200, 201) and bool(cookies) and bool(csrf),
          f"status={status}")
    status, parsed, _, _ = req("GET", "/api/v1/auth/me")
    check("live me", data_of(parsed)["user"]["email"] == EMAIL)

    status, parsed, _, _ = req("POST", "/api/v1/tables", body={
        "name": "kitabein",
        "columns": [{"name": "title", "type": "text", "required": True},
                    {"name": "balance", "type": "int"}]})
    check("live create table", status in (200, 201), f"status={status}")
    req("PATCH", "/api/v1/tables/kitabein/permissions",
        body={"read_rule": "member", "write_rule": "member",
              "owner_only": False})
    status, parsed, _, _ = req("POST", "/api/v1/tables/kitabein/rows",
                               body={"title": "पुस्तक भंडार", "balance": 500})
    check("live insert hindi row", status in (200, 201))
    row_id = data_of(parsed)["row"]["id"]

    # Go Filter.encode() ka exact shape.
    filt = urllib.parse.quote('title:search_hi:"kitab"', safe="")
    status, parsed, _, _ = req(
        "GET", f"/api/v1/tables/kitabein/rows?offset=0&limit=50&filter={filt}")
    rows = data_of(parsed).get("rows", [])
    check("live search_hi kitab->पुस्तक", status == 200 and len(rows) == 1,
          f"status={status} rows={len(rows)}")
    filt = urllib.parse.quote("balance:gte:100", safe="")
    status, parsed, _, _ = req(
        "GET", f"/api/v1/tables/kitabein/rows?offset=0&limit=50&filter={filt}")
    check("live filter gte", len(data_of(parsed).get("rows", [])) == 1)
    status, parsed, _, _ = req("GET", f"/api/v1/tables/kitabein/rows/{row_id}")
    check("live get row", data_of(parsed)["row"]["id"] == row_id)

    # Raw-body upload (multipart nahi), Go UploadFile shape.
    status, parsed, _, _ = req(
        "POST", "/api/v1/files?filename=note.txt",
        raw="namaste duniya\n".encode(),
        headers={"Content-Type": "application/octet-stream"})
    file_id = data_of(parsed).get("file", {}).get("id")
    check("live raw upload", status in (200, 201) and bool(file_id),
          f"status={status}")
    status, _, payload, _ = req("GET", f"/api/v1/files/{file_id}")
    check("live download bytes", payload == b"namaste duniya\n")
    status, parsed, _, _ = req("GET", "/api/v1/files?offset=0&limit=50")
    check("live list files", len(data_of(parsed).get("files", [])) == 1)

    # CSV export headers Go ExportCSV padhta hai.
    status, _, payload, hdrs = req("GET", "/api/v1/tables/kitabein/export.csv")
    check("live export csv + headers",
          status == 200 and "पुस्तक" in payload.decode("utf-8-sig")
          and any(k.lower() == "x-gharbase-exported-rows" for k in hdrs))

    # SSE: subscribe shape, phir insert par row.created.
    events = []

    def listen():
        conn = http.client.HTTPConnection(app.host, app.port, timeout=10)
        hdrs = {"Accept": "text/event-stream",
                "Cookie": "; ".join(f"{k}={v}" for k, v in cookies.items())}
        conn.request("GET", "/api/v1/events?table=kitabein", headers=hdrs)
        resp = conn.getresponse()
        buf = b""
        try:
            while b"row.created" not in buf and len(buf) < 65536:
                chunk = resp.read1(4096)
                if not chunk:
                    break
                buf += chunk
        except Exception:
            pass
        events.append(buf)
        conn.close()

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    time.sleep(0.7)
    req("POST", "/api/v1/tables/kitabein/rows",
        body={"title": "दूसरी किताब", "balance": 10})
    t.join(timeout=10)
    check("live SSE row.created",
          bool(events) and b"row.created" in events[0])

    # Webhook: private URL refusal (koi external call nahi).
    status, parsed, _, _ = req("POST", "/api/v1/webhooks", body={
        "name": "test", "url": "https://127.0.0.1/hook"})
    check("live webhook private refused", status >= 400, f"status={status}")

    # MFA dusra kadam: enrol raw route se, login Go shape se.
    def totp(secret_b32, offset=0):
        raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
        counter = int(time.time() // 30) + offset
        digest = hmac.new(raw, struct.pack(">Q", counter),
                          hashlib.sha1).digest()
        start = digest[-1] & 0x0F
        value = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
        return f"{value % 1_000_000:06d}"

    status, parsed, _, _ = req("POST", "/api/v1/auth/mfa/enrol",
                               body={"password": PASSWORD})
    secret = data_of(parsed).get("secret") or data_of(parsed).get("totp_secret")
    check("live mfa enrol", bool(secret), f"status={status} keys={list(data_of(parsed))}")
    status, parsed, _, _ = req("POST", "/api/v1/auth/mfa/confirm",
                               body={"code": totp(secret), "password": PASSWORD})
    recovery = data_of(parsed).get("recovery_codes", [])
    check("live mfa confirm", data_of(parsed).get("enabled") is True
          and len(recovery) == 10)

    status, parsed, _, _ = req("POST", "/api/v1/auth/logout", body={})
    cookies.clear()
    csrf = None
    status, parsed, _, _ = req("POST", "/api/v1/auth/login",
                               body={"email": EMAIL, "password": PASSWORD})
    d = data_of(parsed)
    check("live mfa_required, no session",
          status == 200 and d.get("mfa_required") is True
          and bool(d.get("challenge_token")) and not cookies)
    challenge = d.get("challenge_token", "")
    status, parsed, _, _ = req("POST", "/api/v1/auth/login/mfa", body={
        "challenge_token": challenge, "code": "000000"
        if totp(secret) != "000000" else "111111"})
    check("live mfa wrong code 401", status == 401)
    # Confirm used the current counter; Audit7 L5 refuses
    # future-window codes, so wait for the next period.
    time.sleep(30 - (time.time() % 30) + 0.3)
    status, parsed, _, _ = req("POST", "/api/v1/auth/login/mfa", body={
        "challenge_token": challenge, "code": totp(secret)})
    check("live mfa complete + session",
          status == 200 and bool(cookies) and bool(csrf),
          f"status={status}")
    status, parsed, _, _ = req("GET", "/api/v1/auth/me")
    check("live me after mfa", data_of(parsed)["user"]["email"] == EMAIL)
    req("POST", "/api/v1/auth/logout", body={})
    cookies.clear()
    csrf = None
    status, parsed, _, _ = req("GET", "/api/v1/auth/me")
    check("live me after logout 401", status == 401)
finally:
    app.stop()
    app.close()

print(f"\n{passed} passed, {failed} failed")
print("LIMIT: Go compile/run NOT proven (no Go toolchain on this machine); "
      "static + live-shape only.")
sys.exit(1 if failed else 0)
