"""Live conformance: Python SDK vs canonical GharBase server.

Env: GB_BASE, GB_SETUP_TOKEN, GB_EMAIL, GB_PASSWORD (fake data only).
Prints PASS/FAIL per check; exit 1 if any FAIL.
"""
import base64
import hashlib
import hmac
import os
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
from gharbase_sdk import (  # noqa: E402
    AuthError, ConflictError, GharBaseClient, MfaRequiredError,
    NotFoundError, ValidationError,
)

BASE = os.environ["GB_BASE"]
TOKEN = os.environ["GB_SETUP_TOKEN"]
EMAIL, PASSWORD = os.environ["GB_EMAIL"], os.environ["GB_PASSWORD"]

passed = failed = 0


def check(label, cond, extra=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"PASS {label}")
    else:
        failed += 1
        print(f"FAIL {label} {extra}")


def expect(label, exc_type, fn, *, status=None, code=None):
    try:
        fn()
    except exc_type as e:
        ok = (status is None or e.status == status) and \
             (code is None or e.code == code)
        check(label, ok, f"got {type(e).__name__} status={e.status} code={e.code}")
        return e
    except Exception as e:  # noqa: BLE001
        check(label, False, f"wrong exc {type(e).__name__}: {e}")
        return None
    check(label, False, "no exception")
    return None


gb = GharBaseClient(BASE)

# -- health / setup ----------------------------------------------------
h = gb.health()
check("health bare liveness", h == {"status": "ok", "service": "gharbase"}, str(h))
check("setup_status needs_setup", gb.setup_status()["needs_setup"] is True)
expect("setup wrong token rejected", Exception,
       lambda: gb.setup(EMAIL, PASSWORD, "galat-token"))
user = gb.setup(EMAIL, PASSWORD, TOKEN)
check("setup returns admin user", user["email"] == EMAIL and user["role"] == "admin", str(user))
check("setup_status now false", gb.setup_status()["needs_setup"] is False)
expect("setup again -> 409 conflict", ConflictError,
       lambda: GharBaseClient(BASE).setup(EMAIL, PASSWORD, TOKEN), status=409)
check("me after setup", gb.me()["email"] == EMAIL)

# -- logout / login / error Hindi --------------------------------------
gb.logout()
e = expect("me after logout -> AuthError 401", AuthError, gb.me,
           status=401, code="unauthenticated")
check("401 trilingual: hi Devanagari + hinglish + en (Task 38)",
      bool(e and e.message_hi and e.message_hinglish and e.message_en)
      and any("\u0900" <= ch <= "\u097f" for ch in e.message_hi),
      repr((e.message_hi, e.message_hinglish) if e else None))
check("401 str(exc) is Hindi-first (message_hi)",
      e is not None and str(e) == e.message_hi, repr(str(e) if e else None))
e = expect("login wrong password -> AuthError", AuthError,
           lambda: gb.login(EMAIL, "galat-rahasy-12345"),
           status=401, code="invalid_credentials")
check("wrong-pw hinglish Hindi", bool(e and "galat" in (e.message_hinglish or "")),
      repr(e.message_hinglish if e else None))
check("login ok returns user", gb.login(EMAIL, PASSWORD)["role"] == "admin")

# -- table admin + CRUD --------------------------------------------------
desc = gb.create_table("grahak", [
    {"name": "name", "type": "text", "required": True},
    {"name": "balance", "type": "int"},
    {"name": "phone", "type": "text", "unique": True},
])
check("create_table desc", desc["name"] == "grahak" and len(desc["columns"]) == 3, str(desc))
check("list_tables contains grahak", "grahak" in gb.list_tables())
check("describe_table", gb.describe_table("grahak")["read_rule"] == "admin")

r1 = gb.insert_row("grahak", {"name": "राम कुमार", "balance": 500, "phone": "9000000001"})
r2 = gb.insert_row("grahak", {"name": "Shyam", "balance": 150})
r3 = gb.insert_row("grahak", {"name": "Meena", "balance": 900, "phone": "9000000002"})
check("insert returns row with id", all(r.get("id") for r in (r1, r2, r3)), str(r1))
check("get_row", gb.get_row("grahak", r1["id"])["name"] == "राम कुमार")
upd = gb.update_row("grahak", r2["id"], {"balance": 200})
check("update_row", upd["balance"] == 200, str(upd))

page = gb.list_rows("grahak", limit=2, offset=0)
check("pagination page1", len(page["rows"]) == 2 and page["total"] == 3, str(page))
page2 = gb.list_rows("grahak", limit=2, offset=2)
check("pagination page2", len(page2["rows"]) == 1 and page2["total"] == 3)
check("iter_rows all", len(list(gb.iter_rows("grahak", page_size=2))) == 3)
srt = gb.list_rows("grahak", sort="-balance")
check("sort -balance", [r["balance"] for r in srt["rows"]] == [900, 500, 200], str(srt["rows"]))
f = gb.list_rows("grahak", filters=[("balance", "gte", 500)])
check("filter gte", f["total"] == 2, str(f))
f = gb.list_rows("grahak", filters=[("name", "contains", "राम")])
check("filter contains Hindi", f["total"] == 1 and f["rows"][0]["id"] == r1["id"])
f = gb.list_rows("grahak", filters=[("id", "in", [r1["id"], r3["id"]])])
check("filter in list", f["total"] == 2, str(f))
f = gb.list_rows("grahak", filters=[("phone", "is_null", True)])
check("filter is_null", f["total"] == 1 and f["rows"][0]["id"] == r2["id"])
f = gb.list_rows("grahak", filters=[("name", "eq", "Shyam")])
check("filter eq string typed", f["total"] == 1)

expect("get missing row -> NotFound 404", NotFoundError,
       lambda: gb.get_row("grahak", 99999), status=404, code="not_found")
expect("insert missing required -> Validation 400", ValidationError,
       lambda: gb.insert_row("grahak", {"balance": 1}), status=400)
expect("insert unknown column -> Validation 400", ValidationError,
       lambda: gb.insert_row("grahak", {"name": "X", "ajnabee": 1}), status=400)
expect("insert dup unique -> Conflict 409", ConflictError,
       lambda: gb.insert_row("grahak", {"name": "Dup", "phone": "9000000001"}),
       status=409)

# -- SSE -----------------------------------------------------------------
events = []
gen = gb.subscribe("grahak", timeout=10)


def collect():
    try:
        for ev in gen:
            events.append(ev)
            if len(events) >= 3:
                return
    except Exception as exc:  # noqa: BLE001
        events.append(exc)


t = threading.Thread(target=collect, daemon=True)
t.start()
time.sleep(0.7)  # let subscription establish
r4 = gb.insert_row("grahak", {"name": "SSE Wala", "balance": 1})
gb.update_row("grahak", r4["id"], {"balance": 2})
gb.delete_row("grahak", r4["id"])
t.join(timeout=10)
gen.close()
kinds = [getattr(e, "event", repr(e)) for e in events]
check("SSE row.created/updated/deleted",
      kinds == ["row.created", "row.updated", "row.deleted"], str(kinds))
check("SSE data shape {table,row}",
      bool(events) and events[0].data["table"] == "grahak"
      and events[0].data["row"]["name"] == "SSE Wala",
      str(getattr(events[0], "data", None)) if events else "none")
expect("subscribe without table -> client ValidationError", ValidationError,
       lambda: next(gb.subscribe(None)))
expect("subscribe missing table -> NotFound", NotFoundError,
       lambda: next(gb.subscribe("nahi_hai", timeout=5)), status=404)

# -- files ---------------------------------------------------------------
rec = gb.upload_file("Namaste dukaan\n".encode(), filename="note.txt")
check("upload returns file record",
      bool(rec.get("id")) and rec["original_name"] == "note.txt"
      and rec["size"] == len("Namaste dukaan\n".encode()), str(rec))
expect("upload bad extension client-side", ValidationError,
       lambda: gb.upload_file(b"MZ", filename="evil.exe"))
expect("upload magic mismatch -> server Validation 400", ValidationError,
       lambda: gb.upload_file(b"ye png nahi hai", filename="photo.png"),
       status=400)
listing = gb.list_files()
check("list_files contains upload",
      any(f["id"] == rec["id"] for f in listing["files"]), str(listing))
check("list_files total None (server gap)",
      listing["total"] is None and listing["limit"] == 50)
check("download bytes equal",
      gb.download_file(rec["id"]) == "Namaste dukaan\n".encode())
expect("download missing -> NotFound", NotFoundError,
       lambda: gb.download_file("nahi-hai"), status=404)
check("delete_file", gb.delete_file(rec["id"])["deleted"] is True)
expect("download after delete -> NotFound", NotFoundError,
       lambda: gb.download_file(rec["id"]), status=404)

# -- session resume + delete row -----------------------------------------
token = gb.session_token
check("session_token exposed", bool(token))
gb2 = GharBaseClient(BASE, session_token=token)
check("resumed me", gb2.me()["email"] == EMAIL)
gb3 = GharBaseClient(BASE, session_token=token)
check("resumed mutation (lazy CSRF)",
      gb3.update_row("grahak", r2["id"], {"balance": 250})["balance"] == 250)
check("delete_row", gb.delete_row("grahak", r3["id"])["deleted"] is True)
expect("get deleted row -> NotFound", NotFoundError,
       lambda: gb.get_row("grahak", r3["id"]), status=404)

# -- API key auth (Task 33 server + Task 41 SDK Bearer fix) ----------------
# Table permission rules still apply under a key's scope ceiling, and a
# fresh table is private: open it to members first (admin session).
gb.set_table_permissions("grahak", read_rule="member",
                         write_rule="member", owner_only=False,
                         admin_password=PASSWORD)  # Audit8 M1 widening
key_data = gb._request_json("POST", "/api/v1/api-keys",
                            body={"name": "conf-writer",
                                  "scopes": ["write:grahak"]})
raw_key = key_data["raw_key"]
check("api key created (raw shown once)", bool(raw_key))
key_gb = GharBaseClient(BASE, api_key=raw_key)
check("api key list rows (write implies read)",
      key_gb.list_rows("grahak")["total"] >= 1)
krow = key_gb.insert_row("grahak", {"name": "Key Wala", "balance": 7})
check("api key insert row", krow["name"] == "Key Wala", str(krow))
check("api key client health (key not sent off table routes)",
      key_gb.health()["status"] == "ok")
ro_data = gb._request_json("POST", "/api/v1/api-keys",
                           body={"name": "conf-reader",
                                 "scopes": ["read:grahak"]})
ro_gb = GharBaseClient(BASE, api_key=ro_data["raw_key"])
expect("read-only key insert -> scope_denied 403", Exception,
       lambda: ro_gb.insert_row("grahak", {"name": "Nahi"}),
       status=403, code="scope_denied")
wrong_key = "gb_live_" + "0" * 16 + ".wrong"
bad_gb = GharBaseClient(BASE, api_key=wrong_key)
expect("wrong key -> invalid_api_key 401", Exception,
       lambda: bad_gb.list_rows("grahak"),
       status=401, code="invalid_api_key")


# -- Task 132: reference options / search_hi / CSV / webhooks -------------
gb.create_table("udhaar", [
    {"name": "grahak_id", "type": "reference", "references": "grahak",
     "required": True},
    {"name": "rakam", "type": "int", "required": True},
])
u1 = gb.insert_row("udhaar", {"grahak_id": r1["id"], "rakam": 300})
check("reference insert", u1["grahak_id"] == r1["id"], str(u1))
opts = gb.reference_options("udhaar", "grahak_id", query="राम",
                            selected=r1["id"])
check("reference_options label+selected pin",
      bool(opts["options"]) and opts["options"][0]["id"] == r1["id"]
      and "राम" in opts["options"][0]["label"], str(opts))
expect("reference_options bad column -> NotFound", NotFoundError,
       lambda: gb.reference_options("udhaar", "rakam"), status=404)

pustak = gb.insert_row("grahak", {"name": "पुस्तक भंडार", "balance": 10})
hi = gb.search_hi("grahak", "name", "kitab")
check("search_hi kitab finds pustak",
      any(r["id"] == pustak["id"] for r in hi["rows"]), str(hi))
exact = gb.list_rows("grahak", filters=[("name", "search", "kitab")])
check("exact search kitab does not fold",
      all(r["id"] != pustak["id"] for r in exact["rows"]), str(exact))

csv_bytes = "name,balance\nCSV Wala,10\nGalat,abc\n".encode()
plan = gb.import_csv_file("grahak", csv_bytes, preview_only=True)
check("csv preview dry-run counts",
      plan["valid_count"] == 1 and plan["error_count"] == 1, str(plan))
check("csv preview wrote nothing",
      gb.list_rows("grahak", filters=[("name", "eq", "CSV Wala")])["total"] == 0)
done = gb.import_csv("grahak", plan["file_id"], mode="skip_errors")
check("csv import skip_errors", done["imported"] == 1, str(done))
out = gb.export_csv("grahak")
check("csv export body+headers",
      "CSV Wala" in out["text"] and out["truncated"] is False
      and out["exported_rows"] == out["total_rows"]
      and out["filename"] == "grahak.csv", str(out["filename"]))

# Webhook admin: create -> disable at once (no row writes while
# enabled, so no delivery is ever attempted to the example URL).
wh = gb.create_webhook("conf-hook", "https://example.com/hook",
                       events=["row.created"], tables=["grahak"],
                       fields=["name"], admin_password=PASSWORD)
wh_id = wh["webhook"]["id"]
check("webhook create secret once", bool(wh["signing_secret"]))
check("webhook list+counts",
      any(w["id"] == wh_id for w in gb.list_webhooks()["webhooks"]))
check("webhook disable", gb.update_webhook(wh_id, enabled=False)["enabled"] is False)
check("webhook get deliveries list",
      isinstance(gb.get_webhook(wh_id)["deliveries"], list))
rot = gb.rotate_webhook_secret(wh_id, admin_password=PASSWORD)
check("webhook rotate secret changes",
      bool(rot["signing_secret"])
      and rot["signing_secret"] != wh["signing_secret"])
check("webhook delete",
      gb.delete_webhook(wh_id, admin_password=PASSWORD)["deleted"] is True)
expect("webhook private url refused", Exception,
       lambda: gb.create_webhook("bura", "https://127.0.0.1/hook",
                                 admin_password=PASSWORD))

# -- MFA second step (Task 92 server + Task 102 SDK) ----------------------
# Enrol via raw routes (SDK deliberately has no enrol helper: secret
# handling stays in dashboard/API docs), then prove SDK login flows.
def totp_code(secret_b32, offset_periods=0):
    raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    counter = int(time.time() // 30) + offset_periods
    digest = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


enrol = gb._request_json("POST", "/api/v1/auth/mfa/enrol",
                         body={"password": PASSWORD})
secret = enrol["secret"]
confirmed = gb._request_json("POST", "/api/v1/auth/mfa/confirm",
                             body={"code": totp_code(secret), "password": PASSWORD})
recovery = confirmed["recovery_codes"]
check("mfa enrol+confirm, recovery codes shown once",
      confirmed["enabled"] is True and len(recovery) == 10)
gb.logout()

# Password only: typed challenge, NO session (me -> 401).
e = expect("mfa login password-only -> MfaRequiredError",
           MfaRequiredError, lambda: gb.login(EMAIL, PASSWORD),
           status=200, code="mfa_required")
check("mfa challenge carried, hindi message, no session token",
      bool(e and e.challenge_token and e.expires_at
           and e.message_hi and "authenticator" in e.message_hi)
      and gb.session_token is None and gb.user is None)
expect("me during pending mfa -> AuthError 401", AuthError, gb.me,
       status=401, code="unauthenticated")
challenge = e.challenge_token if e else ""
# Confirm used the current counter (replay-protected) and Audit7
# L5 refuses future-window codes, so wait for the next period and
# use its code in its own window (never a future code).
wrong_code = ("0" if totp_code(secret)[0] != "0" else "1") + totp_code(secret)[1:]
expect("mfa wrong code -> AuthError mfa_invalid", AuthError,
       lambda: gb.complete_mfa_login(challenge, wrong_code),
       status=401, code="mfa_invalid")
check("still no session after wrong code", gb.session_token is None)
time.sleep(30 - (time.time() % 30) + 0.3)
user = gb.complete_mfa_login(challenge, totp_code(secret))
check("mfa complete -> user + session", user["email"] == EMAIL
      and bool(gb.session_token))
check("me after mfa", gb.me()["email"] == EMAIL)
gb.logout()

# One-call with recovery code, then provider with another recovery code
# (TOTP counter cannot replay inside the same window).
user = gb.login(EMAIL, PASSWORD, mfa_code=recovery[0])
check("mfa login(mfa_code=recovery) one call", user["email"] == EMAIL
      and bool(gb.session_token))
gb.logout()
seen = {}
user = gb.login(EMAIL, PASSWORD,
                mfa_code_provider=lambda ch: seen.update(ch) or recovery[1])
check("mfa login(mfa_code_provider) one call", user["email"] == EMAIL
      and bool(seen.get("challenge_token")) and bool(gb.session_token))
gb.logout()
expect("me after final logout -> AuthError", AuthError, gb.me, status=401)

print(f"SUMMARY python passed={passed} failed={failed}")
sys.exit(1 if failed else 0)
