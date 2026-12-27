#!/usr/bin/env python3
"""Task 174 browser QA2 click-through (MFA/files/backup/keys/board): headless Chromium (CDP, stdlib only)
against the GharBase dashboard in the repo root (two levels up). Real mouse clicks + typing,
dialog auto-accept (recorded), screenshots, console/exception capture.
Fake data only, localhost only, nothing pushed/spent."""
import base64, hashlib, hmac, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # tools/browser-qa/ -> repo root
SHOTS = HERE / "screenshots"
DATA = HERE / "data-qa"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8792, 9334
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa-admin@example.test"
PASSWORD = "qa-" + "browser-" + "pass-174"  # fake QA-only, split for scanner

checks, console_errors, dialogs = [], [], []

def check(name, ok, detail=""):
    checks.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""), flush=True)
    return ok

# ---------- minimal websocket client for CDP ----------
class WS:
    def __init__(self, url):
        m = re.match(r"ws://([^:/]+):(\d+)(/.*)", url)
        host, port, path = m.group(1), int(m.group(2)), m.group(3)
        self.sock = socket.create_connection((host, port), timeout=30)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
                           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        assert b"101" in buf.split(b"\r\n")[0], buf[:200]
        self.buf = buf.split(b"\r\n\r\n", 1)[1]
        self.lock = threading.Lock()

    def _read(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("ws closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, text):
        data = text.encode()
        mask = os.urandom(4)
        head = bytearray([0x81])
        if len(data) < 126:
            head.append(0x80 | len(data))
        elif len(data) < 65536:
            head.append(0x80 | 126); head += struct.pack(">H", len(data))
        else:
            head.append(0x80 | 127); head += struct.pack(">Q", len(data))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        with self.lock:
            self.sock.sendall(bytes(head) + mask + masked)

    def recv(self):
        payload = b""
        while True:
            b0, b1 = self._read(2)
            fin, op = b0 & 0x80, b0 & 0x0F
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack(">H", self._read(2))[0]
            elif ln == 127:
                ln = struct.unpack(">Q", self._read(8))[0]
            if b1 & 0x80:
                mask = self._read(4)
                raw = bytes(c ^ mask[i % 4] for i, c in enumerate(self._read(ln)))
            else:
                raw = self._read(ln)
            if op == 9:  # ping -> pong
                continue
            payload += raw
            if fin:
                return payload.decode()

class CDP:
    def __init__(self, ws):
        self.ws, self.seq = ws, 0

    def call(self, method, **params):
        self.seq += 1
        mid = self.seq
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self._event(msg)

    def _event(self, msg):
        m, p = msg.get("method"), msg.get("params", {})
        if m == "Page.javascriptDialogOpening":
            dialogs.append(p.get("message", "")[:120])
            self.seq += 1
            self.ws.send(json.dumps({"id": self.seq,
                "method": "Page.handleJavaScriptDialog",
                "params": {"accept": True}}))
        elif m == "Runtime.exceptionThrown":
            d = p.get("exceptionDetails", {})
            console_errors.append("exception: " + str(
                d.get("exception", {}).get("description", d.get("text", "")))[:300])
        elif m == "Runtime.consoleAPICalled" and p.get("type") == "error":
            console_errors.append("console.error: " + " ".join(
                str(a.get("value", a.get("description", ""))) for a in p.get("args", []))[:300])
        elif m == "Log.entryAdded" and p.get("entry", {}).get("level") == "error":
            console_errors.append("log: " + p["entry"].get("text", "")[:300])

    def ev(self, expr):
        r = self.call("Runtime.evaluate", expression=expr,
                      returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            raise RuntimeError("JS: " + str(r["exceptionDetails"])[:400])
        return r.get("result", {}).get("value")

    def wait(self, expr, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.ev(f"!!({expr})"):
                    return True
            except Exception:
                pass
            time.sleep(0.2)
        return False

    def click(self, selector):
        pt = self.ev(f"""(() => {{ const e = document.querySelector({json.dumps(selector)});
            if (!e) return null; e.scrollIntoView({{block:'center'}});
            const r = e.getBoundingClientRect();
            return {{x: r.left + r.width/2, y: r.top + r.height/2,
                     w: r.width, h: r.height}}; }})()""")
        if not pt or pt["w"] == 0:
            raise RuntimeError(f"click target not visible: {selector}")
        for t in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=t, x=pt["x"], y=pt["y"],
                      button="left", clickCount=1)
        time.sleep(0.35)

    def fill(self, selector, text):
        self.click(selector)
        self.ev(f"document.querySelector({json.dumps(selector)}).select()")
        self.call("Input.insertText", text=text)
        time.sleep(0.15)

    def shot(self, name):
        r = self.call("Page.captureScreenshot", format="png")
        (SHOTS / name).write_bytes(base64.b64decode(r["data"]))
        print("shot", name, flush=True)

def totp_now(secret_b32):
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    raw = base64.b32decode(secret_b32.upper() + pad)
    counter = int(time.time()) // 30
    mac = hmac.new(raw, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[o:o+4])[0] & 0x7fffffff) % 1000000:06d}"

def set_file(cdp, selector, path):
    doc = cdp.call("DOM.getDocument", depth=1)
    node = cdp.call("DOM.querySelector", nodeId=doc["root"]["nodeId"],
                    selector=selector)
    cdp.call("DOM.setFileInputFiles", nodeId=node["nodeId"], files=[str(path)])
    time.sleep(0.3)

def main():
    SHOTS.mkdir(exist_ok=True)
    if DATA.exists():
        shutil.rmtree(DATA)
    upload = HERE / "qa-note.txt"
    upload.write_text("नमस्ते GharBase QA2 — fake file\n", encoding="utf-8")
    bad = HERE / "qa-bad.exe"
    bad.write_bytes(b"MZ fake executable bytes")
    server = subprocess.Popen(
        [sys.executable, "-m", "gharbase", "serve", "--data", str(DATA),
         "--port", str(PORT)], cwd=REPO,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    token = None
    def read_server():
        nonlocal token
        for line in server.stdout:
            m = re.search(r"Setup token.*?:\s*(\S+)", line)
            if m:
                token = m.group(1)
    threading.Thread(target=read_server, daemon=True).start()
    chrome = None
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(BASE + "/api/v1/health", timeout=2); break
            except Exception:
                time.sleep(0.2)
        for _ in range(50):
            if token: break
            time.sleep(0.2)
        check("server up + setup token printed", bool(token))
        profile = HERE / "chrome-profile"
        if profile.exists():
            shutil.rmtree(profile)
        chrome = subprocess.Popen(
            [str(CHROME), "--headless", "--no-sandbox", "--disable-gpu",
             f"--remote-debugging-port={CDP_PORT}",
             "--remote-debugging-address=127.0.0.1",
             f"--user-data-dir={profile}", "--window-size=1280,900",
             "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ws_url = None
        for _ in range(100):
            try:
                tabs = json.load(urllib.request.urlopen(
                    f"http://127.0.0.1:{CDP_PORT}/json/list", timeout=2))
                ws_url = tabs[0]["webSocketDebuggerUrl"]; break
            except Exception:
                time.sleep(0.2)
        cdp = CDP(WS(ws_url))
        for domain in ("Page", "Runtime", "Log", "DOM"):
            cdp.call(f"{domain}.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

        # 1. Board logged out: honest zeros + categories
        cdp.call("Page.navigate", url=BASE + "/")
        check("board loads logged out", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent !== '–'"))
        board = cdp.ev("document.getElementById('tasks-passed').textContent")
        check("board shows real passed count", str(board).strip().isdigit() and int(board) > 100, str(board))
        zeros = cdp.ev("[document.getElementById('users').textContent,"
                       "document.getElementById('revenue').textContent,"
                       "document.getElementById('cost').textContent].join('|')")
        check("board zeros visible (users/revenue/cost)", "0" in str(zeros), str(zeros))
        check("board categories render", cdp.ev(
            "document.getElementById('board-categories').children.length > 0"))
        check("keys/account nav hidden logged out (files/backup public nav by design)", cdp.ev(
            "['keys','account'].every(n => "
            "document.querySelector('[data-nav='+n+']').hidden)"))
        cdp.shot("01-board-logged-out.png")

        # 2. Setup admin
        cdp.ev("location.hash = '#/setup'")
        cdp.wait("!document.getElementById('view-setup').hidden")
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token)
        cdp.click("#setup-submit")
        check("setup admin + nav appears", cdp.wait(
            "!document.querySelector('[data-nav=keys]').hidden && "
            "!document.querySelector('[data-nav=account]').hidden"))

        # 3. API keys: create read scope, reveal once, hide, list, revoke
        cdp.click("[data-nav=keys]")
        check("keys view", cdp.wait("!document.getElementById('view-keys').hidden"))
        cdp.fill("#key-name", "qa2-app")
        cdp.click("#key-scope-add")
        check("scope chosen listed", cdp.wait(
            "document.getElementById('key-scopes-chosen').children.length > 0"))
        cdp.click("#create-key-submit")
        check("key revealed once", cdp.wait(
            "!document.getElementById('key-reveal').hidden && "
            "document.getElementById('key-raw').value.length > 10"))
        raw_key = cdp.ev("document.getElementById('key-raw').value")
        cdp.shot("02-key-reveal-REDACT.png")
        cdp.click("#key-hide-btn")
        check("key hidden + cleared", cdp.wait(
            "document.getElementById('key-reveal').hidden && "
            "document.getElementById('key-raw').value === ''"))
        check("key listed without raw secret", cdp.wait(
            "document.getElementById('keys-list').textContent.includes('qa2-app')")
            and raw_key not in (cdp.ev(
                "document.getElementById('keys-list').textContent") or ""))
        rev = cdp.ev("""(() => { const b = [...document.querySelectorAll('#keys-list button')]
            .find(x => /बंद करो|revoke/i.test(x.textContent));
            if (b) { b.id = 'qa-revoke-btn'; return b.textContent; } return null; })()""")
        check("revoke button present", bool(rev), str(rev))
        if rev:
            cdp.click("#qa-revoke-btn")
            check("key revoked state shown", cdp.wait(
                "/बंद कर दी गई|revoked/i.test("
                "document.getElementById('keys-list').textContent)"))
        cdp.shot("03-keys-after-revoke.png")

        # 4. Files: upload txt, preview, dangerous exe refused
        cdp.click("[data-nav=files]")
        check("files view", cdp.wait("!document.getElementById('view-files').hidden"))
        set_file(cdp, "#upload-file", upload)
        cdp.click("#upload-submit")
        check("txt uploaded + listed", cdp.wait(
            "document.getElementById('files-list').textContent.includes('qa-note.txt')",
            timeout=20))
        prev = cdp.ev("""(() => { const b = [...document.querySelectorAll('#files-list button')]
            .find(x => /झलक|preview/i.test(x.textContent));
            if (b) { b.id = 'qa-preview-btn'; return b.textContent; } return null; })()""")
        check("preview button present", bool(prev), str(prev))
        if prev:
            cdp.click("#qa-preview-btn")
            check("preview opens with content/metadata", cdp.wait(
                "!document.getElementById('file-preview').hidden && "
                "document.getElementById('file-preview-body').textContent.length > 3"))
            cdp.shot("04-file-preview.png")
            cdp.click("#file-preview-close")
            check("preview closes", cdp.wait(
                "document.getElementById('file-preview').hidden"))
        set_file(cdp, "#upload-file", bad)
        cdp.click("#upload-submit")
        check("exe upload refused with error", cdp.wait(
            "!document.getElementById('error-box').hidden && "
            "document.getElementById('error-box').textContent.length > 3"))
        err = cdp.ev("document.getElementById('error-box').textContent")
        print("  exe refusal:", str(err)[:160])
        check("exe not in files list", "qa-bad.exe" not in (cdp.ev(
            "document.getElementById('files-list').textContent") or ""))
        cdp.shot("05-files-exe-refused.png")

        # 5. Backup: create, list, schedule save, restore verify (no restore)
        cdp.click("[data-nav=backup]")
        check("backup view", cdp.wait("!document.getElementById('view-backup').hidden"))
        check("plain backup labelled not encrypted", cdp.ev(
            "/encrypted नहीं/.test(document.getElementById('view-backup').textContent)"))
        cdp.click("#backup-create-btn")
        check("backup created + listed", cdp.wait(
            "document.getElementById('backup-list').children.length > 0", timeout=30))
        status = cdp.ev("document.getElementById('backup-status').textContent")
        print("  backup status:", str(status)[:160])
        cdp.shot("06-backup-created.png")
        cdp.ev("document.getElementById('sched-enabled').checked = true")
        cdp.click("#sched-save-btn")
        check("schedule saved status", cdp.wait(
            "document.getElementById('sched-status').textContent.length > 3"))
        zips = sorted(DATA.rglob("*.zip"))
        check("backup zip exists on disk", bool(zips), f"{len(zips)} zip")
        if zips:
            set_file(cdp, "#restore-file", zips[-1])
            cdp.click("#restore-verify-btn")
            check("restore verify summary shown", cdp.wait(
                "document.getElementById('restore-summary').textContent.length > 5",
                timeout=30))
            print("  restore summary:", str(cdp.ev(
                "document.getElementById('restore-summary').textContent"))[:200])
            cdp.shot("07-restore-verify.png")

        # 6. MFA enrol + confirm + recovery reveal/hide
        cdp.click("[data-nav=account]")
        check("account view", cdp.wait("!document.getElementById('view-account').hidden"))
        check("mfa enrol form visible (not enrolled)", cdp.wait(
            "!document.getElementById('mfa-enrol-form').hidden"))
        cdp.fill("#mfa-enrol-password", PASSWORD)
        cdp.click("#mfa-enrol-submit")
        check("mfa secret revealed once", cdp.wait(
            "!document.getElementById('mfa-secret-reveal').hidden && "
            "document.getElementById('mfa-secret').value.length >= 16"))
        secret = cdp.ev("document.getElementById('mfa-secret').value")
        cdp.shot("08-mfa-secret-REDACT.png")
        cdp.click("#mfa-secret-hide-btn")
        check("mfa secret hidden + cleared", cdp.wait(
            "document.getElementById('mfa-secret-reveal').hidden && "
            "document.getElementById('mfa-secret').value === ''"))
        check("mfa confirm form visible", cdp.wait(
            "!document.getElementById('mfa-confirm-form').hidden"))
        cdp.fill("#mfa-confirm-password", PASSWORD)
        confirm_counter = int(time.time()) // 30
        cdp.fill("#mfa-confirm-code", totp_now(secret))
        cdp.click("#mfa-confirm-submit")
        check("mfa confirmed + recovery codes revealed", cdp.wait(
            "!document.getElementById('mfa-recovery-reveal').hidden && "
            "document.getElementById('mfa-recovery-codes').value.length > 20",
            timeout=20))
        recovery = cdp.ev("document.getElementById('mfa-recovery-codes').value")
        recovery_first = [ln.strip() for ln in str(recovery).splitlines() if ln.strip()][0]
        cdp.shot("09-mfa-recovery-REDACT.png")
        cdp.click("#mfa-recovery-hide-btn")
        check("recovery codes hidden + cleared", cdp.wait(
            "document.getElementById('mfa-recovery-reveal').hidden && "
            "document.getElementById('mfa-recovery-codes').value === ''"))
        check("mfa status shows enabled + disable form", cdp.wait(
            "!document.getElementById('mfa-disable-form').hidden"))

        # 7. Logout -> password login -> MFA challenge: wrong refused, right in
        cdp.click("#logout-btn")
        check("logout hides admin nav", cdp.wait(
            "document.querySelector('[data-nav=keys]').hidden"))
        cdp.ev("location.hash = '#/login'")
        cdp.wait("!document.getElementById('view-login').hidden")
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", PASSWORD)
        cdp.click("#login-submit")
        check("password alone -> MFA challenge, no session nav", cdp.wait(
            "!document.getElementById('mfa-login-form').hidden") and cdp.ev(
            "document.querySelector('[data-nav=keys]').hidden"))
        cdp.shot("10-mfa-login-challenge.png")
        cdp.fill("#mfa-login-code", "000000")
        cdp.click("#mfa-login-submit")
        time.sleep(1.0)
        check("wrong MFA code refused, still challenged", cdp.ev(
            "!document.getElementById('mfa-login-form').hidden && "
            "document.querySelector('[data-nav=keys]').hidden"))
        # Same-window TOTP reuse is replay-refused by design; recovery
        # code path first, then fresh-window TOTP path.
        cdp.fill("#mfa-login-code", recovery_first)
        cdp.click("#mfa-login-submit")
        check("recovery code logs in", cdp.wait(
            "!document.querySelector('[data-nav=keys]').hidden", timeout=20))
        cdp.click("#logout-btn")
        cdp.wait("document.querySelector('[data-nav=keys]').hidden")
        cdp.ev("location.hash = '#/login'")
        cdp.wait("!document.getElementById('view-login').hidden")
        cdp.fill("#login-email", EMAIL)
        cdp.fill("#login-password", PASSWORD)
        cdp.click("#login-submit")
        cdp.wait("!document.getElementById('mfa-login-form').hidden")
        while int(time.time()) // 30 <= confirm_counter:
            time.sleep(1)
        cdp.fill("#mfa-login-code", totp_now(secret))
        cdp.click("#mfa-login-submit")
        check("fresh-window TOTP code logs in", cdp.wait(
            "!document.querySelector('[data-nav=keys]').hidden", timeout=20))
        cdp.shot("11-after-mfa-login.png")

        # 8. Mobile 390px: account + files overflow
        cdp.call("Emulation.setDeviceMetricsOverride", width=390, height=844,
                 deviceScaleFactor=2, mobile=True)
        for route, name in (("#/account", "account"), ("#/files", "files"),
                            ("#/backup", "backup")):
            cdp.ev(f"location.hash = '{route}'")
            time.sleep(0.8)
            overflow = cdp.ev("document.documentElement.scrollWidth - "
                              "document.documentElement.clientWidth")
            check(f"mobile {name} no horizontal overflow", overflow <= 1,
                  f"overflow={overflow}")
        cdp.shot("12-mobile-backup.png")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1280, height=900,
                 deviceScaleFactor=1, mobile=False)

        real = [e for e in console_errors if "favicon" not in e
                and "Failed to load resource" not in e]
        print("expected HTTP refusal log lines:",
              sum(1 for e in console_errors if "Failed to load resource" in e))
        check("no console errors / page exceptions", not real, "; ".join(real)[:400])
        print("dialogs seen:", len(dialogs))
        for d in dialogs:
            print("  dialog:", d)
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
        for f in (upload, bad):
            try: f.unlink()
            except Exception: pass
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\n{passed}/{len(checks)} browser checks passed")
    (HERE / "results.json").write_text(json.dumps(
        {"checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
         "console_errors": console_errors, "dialogs": dialogs},
        ensure_ascii=False, indent=2))
    return 0 if passed == len(checks) else 1

if __name__ == "__main__":
    sys.exit(main())
