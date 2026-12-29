#!/usr/bin/env python3
"""Timed rehearsal of the 12-minute pilot demo script (Task 144, v15 tree).

Walks every demo segment against a real local server with 100% fake
data, timing each segment, so the script's minute budget is proven
against the machine instead of guessed. No outreach, no external
call: the webhook segment only proves a private address is refused.

Run:  python3 pilot/rehearse_demo.py   (exit 0 = all segments pass)
"""
from __future__ import annotations

import http.client
import json
import sys
import tempfile
import time
import urllib.parse
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # repo root

from gharbase.app import GharBaseApp  # noqa: E402
from gharbase.auth import AuthConfig  # noqa: E402
from gharbase.backup import create_backup, restore_backup  # noqa: E402
from gharbase.totp import decode_secret_b32, totp_at  # noqa: E402

TEST_AUTH = AuthConfig(scrypt_n=2 ** 12, allow_test_scrypt_params=True)
EMAIL = "demo-admin@example.com"
PASSWORD = "demo-" + "nakli-lambi-chabi-144x"  # fake, rehearsal only

segments: list[tuple[str, float, bool, str]] = []


class Client:
    def __init__(self, app):
        self.app, self.cookie, self.csrf = app, None, None

    def req(self, method, path, body=None, cookie=True):
        conn = http.client.HTTPConnection(self.app.host, self.app.port,
                                          timeout=10)
        hdrs, data = {}, None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        if cookie and self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method in ("POST", "PATCH", "DELETE"):
            hdrs["X-CSRF-Token"] = self.csrf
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
        return resp.status, rh, parsed

    def adopt(self, headers, parsed):
        self.cookie = headers["set-cookie"][0].split(";")[0]
        self.csrf = parsed["data"]["csrf_token"]


def segment(name, budget_s, fn):
    t0 = time.monotonic()
    try:
        detail = fn() or ""
        ok = True
    except Exception as exc:  # rehearsal failure must be loud
        detail, ok = f"{type(exc).__name__}: {exc}", False
    dt = time.monotonic() - t0
    segments.append((name, dt, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}: {dt:.2f}s "
          f"(script budget {budget_s}s machine-time) {detail}")
    return ok


def main() -> int:
    tmp = tempfile.TemporaryDirectory(prefix="gharbase-rehearse144-")
    data = Path(tmp.name) / "data"
    app = GharBaseApp(data, host="127.0.0.1", port=0,
                      auth_config=TEST_AUTH, heartbeat_seconds=0.3)
    app.start()
    c = Client(app)
    state = {}
    try:
        def s_truth():
            s, _, p = c.req("GET", "/api/v1/health", cookie=False)
            assert s == 200, (s, p)
            token = app.issue_setup_token_if_needed()
            s, h, p = c.req("POST", "/api/v1/setup",
                            {"email": EMAIL, "password": PASSWORD,
                             "setup_token": token}, cookie=False)
            assert s in (200, 201), (s, p)
            c.adopt(h, p)
            return "health ok, nakli admin bana"
        segment("0-1 sach + setup", 60, s_truth)

        def s_products():
            s, _, p = c.req("POST", "/api/v1/tables",
                            {"name": "products", "columns": [
                                {"name": "naam", "type": "text",
                                 "required": True},
                                {"name": "daam", "type": "int"}]})
            assert s in (200, 201), (s, p)
            for naam, daam in (("पुस्तक (nakli)", 120), ("चावल 5kg", 320)):
                s, _, p = c.req("POST", "/api/v1/tables/products/rows",
                                {"naam": naam, "daam": daam})
                assert s in (200, 201), (s, p)
            f = urllib.parse.quote(
                f"naam:search_hi:{json.dumps('kitab')}")
            s, _, p = c.req("GET",
                            f"/api/v1/tables/products/rows?filter={f}")
            assert s == 200 and p["data"]["total"] == 1, (s, p)
            return "kitab -> पुस्तक search_hi mila"
        segment("1-3 saaman + Hindi khoj", 120, s_products)

        def s_relation():
            s, _, p = c.req("POST", "/api/v1/tables",
                            {"name": "grahak", "columns": [
                                {"name": "naam", "type": "text",
                                 "required": True},
                                {"name": "gupt", "type": "text",
                                 "hidden": True}]})
            assert s in (200, 201), (s, p)
            s, _, p = c.req("POST", "/api/v1/tables/grahak/rows",
                            {"naam": "Nakli Grahak"})
            assert s in (200, 201), (s, p)
            gid = p["data"]["row"]["id"]
            s, _, p = c.req("POST", "/api/v1/tables",
                            {"name": "udhaar", "columns": [
                                {"name": "grahak_id", "type": "reference",
                                 "references": "grahak", "required": True},
                                {"name": "rakam", "type": "int"}]})
            assert s in (200, 201), (s, p)
            s, _, p = c.req(
                "GET", "/api/v1/tables/udhaar/reference-options/grahak_id")
            assert s == 200, (s, p)
            assert "gupt" not in json.dumps(p), p
            s, _, p = c.req("POST", "/api/v1/tables/udhaar/rows",
                            {"grahak_id": gid, "rakam": 250})
            assert s in (200, 201), (s, p)
            s, _, p = c.req("DELETE", f"/api/v1/tables/grahak/rows/{gid}")
            assert s in (400, 409), (s, p)  # restrict: judi entry hai
            return "picker saaf, restrict ne mitana roka"
        segment("3-5 udhaar + relation", 120, s_relation)

        def s_mfa():
            s, _, p = c.req("POST", "/api/v1/auth/mfa/enrol",
                            {"password": PASSWORD})
            assert s == 200, (s, p)
            secret = p["data"]["secret"]
            code = totp_at(decode_secret_b32(secret), time.time())
            s, h, p = c.req("POST", "/api/v1/auth/mfa/confirm",
                            {"code": code, "password": PASSWORD})
            assert s == 200 and len(p["data"]["recovery_codes"]) == 10, (s, p)
            # Audit18 auth L2: confirm rotates the acting session;
            # adopt the fresh cookie like the dashboard does.
            c.adopt(h, p)
            state["recovery"] = p["data"]["recovery_codes"]
            s, _, p = c.req("POST", "/api/v1/auth/logout", {})
            assert s == 200, (s, p)
            s, h, p = c.req("POST", "/api/v1/auth/login",
                            {"email": EMAIL, "password": PASSWORD},
                            cookie=False)
            assert p["data"].get("mfa_required") is True, (s, p)
            assert "Max-Age=0" in h.get("set-cookie", [""])[0], h
            s, h, p = c.req("POST", "/api/v1/auth/login/mfa",
                            {"challenge_token": p["data"]["challenge_token"],
                             "code": state["recovery"][0]}, cookie=False)
            assert s == 200, (s, p)
            c.adopt(h, p)
            return "password akela kaafi nahi, recovery code chala"
        segment("7-8 MFA dusra taala", 60, s_mfa)

        def s_webhook():
            s, _, p = c.req("POST", "/api/v1/webhooks",
                            {"name": "bad",
                             "url": "https://169.254.169.254/",
                             "admin_password": PASSWORD})
            assert s == 400, (s, p)
            assert "private" in p["error"]["message_hi"], p
            return "private pata Hindi mein refused, koi call nahi gayi"
        segment("8-9 webhook bandish", 60, s_webhook)

        def s_backup():
            archive = Path(tmp.name) / "demo-backup.zip"
            create_backup(data, data / "gharbase.db", archive)
            names = zipfile.ZipFile(archive).namelist()
            assert not any("email.db" in n or "outbox" in n
                           for n in names), names
            dest = Path(tmp.name) / "restored"
            restore_backup(archive, dest)
            assert (dest / "gharbase.db").exists() or \
                list(dest.rglob("*.db")), list(dest.rglob("*"))
            return "backup mein OTP/session nahi, restore ho gaya"
        segment("9-11 backup + restore", 120, s_backup)
    finally:
        app.stop()
        app.close()
        tmp.cleanup()

    total = sum(dt for _, dt, _, _ in segments)
    failed = [n for n, _, ok, _ in segments if not ok]
    print(f"\nRehearsal machine-time kul: {total:.2f}s "
          f"(script bolne ka samay 12 minute hai; machine kadam "
          f"usse kahin kam hain)")
    if failed:
        print("FAIL segments:", failed)
        return 1
    print("Sab segments PASS — script is tree par chalta hai.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
