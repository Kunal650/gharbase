"""Ruby SDK conformance harness (Task 172).

Ruby is machine par maujood nahi hai (`ruby: command not found`),
isliye ye harness do cheez prove karta hai, aur teesri
imaandaari se nahi karta:

1. STATIC: Ruby source mein required API surface hai, har route
   string canonical server (gharbase/) mein asal mein hai,
   sirf stdlib require hain, gemspec mein koi dependency nahi,
   koi TODO/placeholder nahi, TLS verification on hai.
2. LIVE SHAPE: Ruby client jo exact request shapes bhejta hai
   (cookie + X-CSRF-Token, filter=column:op:<JSON>, raw-body
   upload, SSE, MFA dusra kadam, search_hi) wohi shapes Python
   se canonical server par chalakar prove hote hain.
3. NAHI prove hota: Ruby code run. Woh tab hoga jab Ruby wali
   machine milegi (`cd sdk/ruby && ruby -Ilib
   test/gharbase_test.rb`). Ye seema README mein bhi likhi hai.

Boss re-run: python3 sdk/ruby/conformance_check.py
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
PASSWORD = "-".join(["mera", "raaz", "172", "lamba"])  # fake, assembled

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
client_src = (HERE / "lib" / "gharbase" / "client.rb").read_text(encoding="utf-8")
errors_src = (HERE / "lib" / "gharbase" / "errors.rb").read_text(encoding="utf-8")
entry_src = (HERE / "lib" / "gharbase.rb").read_text(encoding="utf-8")
all_rb = client_src + errors_src + entry_src

REQUIRED_METHODS = [
    "health", "setup_status", "setup", "login", "complete_mfa_login",
    "logout", "me", "list_tables", "create_table", "describe_table",
    "set_table_permissions", "list_rows", "each_row", "get_row",
    "insert_row", "update_row", "delete_row", "reference_options",
    "search_hi", "preview_csv_import", "import_csv",
    "import_csv_bytes", "export_csv", "list_webhooks",
    "create_webhook", "get_webhook", "update_webhook",
    "delete_webhook", "rotate_webhook_secret", "test_webhook",
    "upload_file", "upload_file_from_path", "list_files",
    "download_file", "download_to", "delete_file", "subscribe",
    "session_token", "set_api_key", "clear_api_key",
    "set_session_token",
]
for m in REQUIRED_METHODS:
    check(f"static method {m}",
          re.search(rf"^\s*def {m}\b", client_src, re.M) is not None)

for typ in ["Error", "ValidationError", "AuthError",
            "MfaRequiredError", "PermissionDeniedError",
            "NotFoundError", "ConflictError", "PayloadTooLargeError",
            "RateLimitError", "ServerError", "NetworkError",
            "ProtocolError", "Client", "Event"]:
    check(f"static type {typ}",
          re.search(rf"class {typ}\b", all_rb) is not None
          or f"{typ} = Struct.new" in all_rb)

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
    static_parts = [seg for seg in route.split("#")[0].split("/")
                    if seg and seg not in ("api", "v1")]
    tail = [seg for seg in route.split("/")[-1:] if seg and "#" not in seg]
    parts = static_parts + tail
    check(f"static route {route}",
          all(part in server_src for part in parts), str(parts))

check("static no TODO/placeholder",
      "TODO" not in all_rb and "FIXME" not in all_rb)
requires = re.findall(r'^\s*require "([^"]+)"', all_rb, re.M)
check("static stdlib requires only",
      set(requires) <= {"json", "net/http", "openssl", "time", "uri"},
      str(requires))
# Audit4 M1-M6 parity (Task 190, mirroring Task 182).
for name, needle in [
        ("M1 api key cleared logout/mfa", "clear_api_key: true"),
        ("M2 cookie jar 2xx only", "status >= 200 && status < 300"),
        ("M2 host cookie rules", "@host_session_cookie"),
        ("M3 loopback http only", "loopback_host?"),
        ("M3 userinfo refused", "userinfo nahi chalega"),
        ("M4 sse retry clamp", "clamp_sse_retry"),
        ("M5 overall deadline", "deadline = monotonic + budget"),
        ("M6 response cap", "DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024"),
        ("M6 sse cap", "DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024")]:
    check(f"static {name}", needle in client_src)
gemspec = (HERE / "gharbase.gemspec").read_text(encoding="utf-8")
check("static zero gem deps",
      "add_dependency" not in gemspec
      and "add_runtime_dependency" not in gemspec)
check("static gemspec authors non-empty (gem build gate)",
      re.search(r'spec\.authors\s*=\s*\[\s*"[^"]+"', gemspec) is not None)
check("static TLS verify peer",
      "OpenSSL::SSL::VERIFY_PEER" in client_src
      and "VERIFY_NONE" not in client_src)
check("static redirect never followed (Audit4 H1)",
      "redirect_refused" in client_src
      and "test_redirect_refused_two_origin"
      in (HERE / "test" / "gharbase_test.rb").read_text())
check("static MFA no-bypass shape",
      "mfa_required" in client_src
      and "challenge_token" in client_src
      and "complete_mfa_login" in client_src)
check("static ruby test file present",
      (HERE / "test" / "gharbase_test.rb").exists()
      and "minitest" in (HERE / "test" / "gharbase_test.rb").read_text())
check("static example present",
      (HERE / "example" / "example.rb").exists())
readme = (HERE / "README.md").read_text(encoding="utf-8")
check("static run limit stated in README",
      "ruby -Ilib test/gharbase_test.rb" in readme
      and "prove" in readme)
check("static Hindi+English README",
      "Shuruaat" in readme and "English summary" in readme)

# Audit10 L7 static regression (Task 339): each_row page bound
# + repeating-cursor guard (previously missing in Ruby).
check("audit10 L7 each_row max_pages default 10000",
      "DEFAULT_MAX_PAGES = 10_000" in client_src
      and "max_pages: DEFAULT_MAX_PAGES" in client_src)
check("audit10 L7 each_row bound enforced + nil opt-out",
      "pages >= max_pages" in client_src
      and "pagination page bound exceeded (max_pages)" in client_src
      and "max_pages must be a positive Integer or nil" in client_src)
check("Audit22 M3 IDN host refusal",
      "Audit22 platform M3" in client_src
      and "xn--" in client_src)
check("Audit24 L6 underscore/empty-userinfo/port-0 refusal",
      'label.include?("_")' in client_src
      and "unless uri.userinfo.nil?" in client_src
      and "(1..65_535).cover?(port)" in client_src)
check("audit10 L7 each_row repeating cursor guard",
      "seen_cursors" in client_src
      and "dohraaya next_cursor" in client_src)

# ------------------------------------------------------------------ live
# Ruby client ke exact shapes: UA, Accept-Language hi, cookie jar,
# X-CSRF-Token mutation par, filter encoding, raw upload, SSE.
tmp = tempfile.mkdtemp(prefix="gb-ruby-conf-")
app = GharBaseApp(tmp, host="127.0.0.1", port=0, heartbeat_seconds=0.5)
token = app.issue_setup_token_if_needed()
app.start()
cookies = {}
csrf = None


def req(method, path, body=None, raw=None, headers=None, timeout=10):
    global csrf
    conn = http.client.HTTPConnection(app.host, app.port, timeout=timeout)
    hdrs = {"Accept": "application/json", "Accept-Language": "hi",
            "User-Agent": "GharBase-Ruby-SDK/0.1.0"}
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

    # Ruby list_rows filter ka exact shape.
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

    # Raw-body upload (multipart nahi), Ruby upload_file shape.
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

    # CSV export headers Ruby export_csv padhta hai.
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

    # MFA dusra kadam: enrol raw route se, login Ruby shape se.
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
print("LIMIT: Ruby run NOT proven (no Ruby on this machine); "
      "static + live-shape only.")
sys.exit(1 if failed else 0)
