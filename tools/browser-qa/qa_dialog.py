#!/usr/bin/env python3
"""Task 271 dialog QA, headless Chromium.

CDP, stdlib only, against ./repo. Phase A = pristine canonical v29
(board 212; masked step-up dialog ABSENT -- Task 259 not merged
yet, native unmasked prompt recorded). Phase B = v29 + Task 259
ask/clear secret helpers, three-way merged in (merge preview for v30):
masked dialog end-to-end (setup admin -> self MFA-reset step-up ->
cancel/escape/wrong-password -> logout clears planted secrets).
Real mouse clicks + typing,
screenshots, console/exception capture. Fake data, localhost only,
nothing pushed/spent."""
import base64, json, os, re, shutil, socket, struct, subprocess
import sys, threading, time, urllib.request
from pathlib import Path

PHASE = sys.argv[1] if len(sys.argv) > 1 else "a"
HERE = Path(__file__).resolve().parent
REPO = HERE / "repo"
SHOTS = HERE / "screenshots"
DATA = HERE / f"data-qa-{PHASE}"
CHROME = Path.home() / ".cache/ms-playwright/chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell"
PORT, CDP_PORT = 8796, 9338
BASE = f"http://127.0.0.1:{PORT}"
EMAIL = "qa271-admin@example.test"
PASSWORD = "-".join(['Qa5!Fake', 'Str0ng', '987'])  # fake QA-only

checks, console_errors, dialogs = [], [], []
prompt_texts = []  # queued answers for native window.prompt (phase A)

def check(name, ok, detail=""):
    checks.append((name, bool(ok), str(detail)[:300]))
    print(("PASS " if ok else "FAIL ") + name + (f" — {detail}" if detail else ""), flush=True)
    return ok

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
            if op == 9:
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
            params = {"accept": True}
            if p.get("type") == "prompt" and prompt_texts:
                params["promptText"] = prompt_texts.pop(0)
            self.ws.send(json.dumps({"id": self.seq,
                "method": "Page.handleJavaScriptDialog",
                "params": params}))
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

def dlg_state(cdp):
    return cdp.ev("""(() => { const d = document.querySelector('dialog');
      if (!d) return null; const i = d.querySelector('input');
      return {open: d.open, type: i && i.type,
        autocomplete: i && i.autocomplete,
        aria: i && i.getAttribute('aria-label'),
        label: d.querySelector('p') && d.querySelector('p').textContent,
        focused: document.activeElement === i,
        buttons: [...d.querySelectorAll('button')].map(b=>b.textContent).join('|')};
    })()""")

def click_reset(cdp):
    return cdp.ev("""(() => { const b = [...document.querySelectorAll(
        '#mfa-users-list button')][0];
      if (!b) return false; b.scrollIntoView({block:'center'}); b.click();
      return true; })()""")

def main():
    SHOTS.mkdir(exist_ok=True)
    if DATA.exists():
        shutil.rmtree(DATA)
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
        up = False
        for _ in range(100):
            try:
                urllib.request.urlopen(BASE + "/api/v1/health", timeout=2)
                up = True; break
            except Exception:
                time.sleep(0.2)
        for _ in range(50):
            if token: break
            time.sleep(0.2)
        check(f"[{PHASE}] server up + setup token printed", up and bool(token))
        profile = HERE / f"chrome-profile-{PHASE}"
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
        cdp.call("Page.navigate", url=BASE + "/")
        check(f"[{PHASE}] board loads logged out, passed=212", cdp.wait(
            "!document.getElementById('view-board').hidden && "
            "document.getElementById('tasks-passed').textContent.trim()==='212'"))
        # Setup admin via UI
        cdp.ev("location.hash = '#/setup'")
        check(f"[{PHASE}] setup view opens", cdp.wait(
            "!document.getElementById('view-setup').hidden"))
        cdp.fill("#setup-email", EMAIL)
        cdp.fill("#setup-password", PASSWORD)
        cdp.fill("#setup-token", token)
        cdp.click("#setup-submit")
        check(f"[{PHASE}] setup creates admin + logs in", cdp.wait(
            "!document.getElementById('logout-btn').hidden && "
            f"document.getElementById('user-label').textContent.includes({json.dumps(EMAIL)})"))
        if PHASE == "b":
            check("[b] setup password+token fields cleared after submit (259 L3)",
                  cdp.ev("document.getElementById('setup-password').value==='' && "
                         "document.getElementById('setup-token').value===''"))
        # Account page, MFA users list with self reset button
        cdp.click("[data-nav=account]")
        check(f"[{PHASE}] account view + self in MFA users list", cdp.wait(
            "!document.getElementById('view-account').hidden && "
            "document.querySelectorAll('#mfa-users-list button').length>=1 && "
            f"document.getElementById('mfa-users-list').textContent.includes({json.dumps(EMAIL)})",
            timeout=20))
        cdp.shot(f"{PHASE}1-account.png")

        if PHASE == "a":
            # Pristine v29: native window.prompt (UNMASKED), no <dialog>.
            prompt_texts.extend(["galat-password-271", "000000"])
            before = len(dialogs)
            check("[a] reset button clicked", click_reset(cdp))
            check("[a] native confirm+prompt+prompt dialogs fired (unmasked prompt in v29)",
                  cdp.wait("true") and _wait_dialogs(before + 3),
                  " | ".join(dialogs[before:])[:240])
            check("[a] no <dialog> element / askSecret absent in pristine v29",
                  cdp.ev("!document.querySelector('dialog')"))
            check("[a] wrong step-up refused, still logged in", cdp.wait(
                "!document.getElementById('logout-btn').hidden", timeout=10))
            time.sleep(0.8)
            # Finding (both phases): 401 step-up refusal is treated as
            # session-gone -> bounced to #/login though session is alive.
            check("[a] refusal bounces to login view (401=session-gone UX, recorded)",
                  cdp.ev("location.hash.includes('login')"),
                  cdp.ev("location.hash"))
            cdp.ev("location.hash = '#/account'")
            check("[a] session actually alive: account reloads without re-login",
                  cdp.wait("!document.getElementById('view-account').hidden && "
                           "document.querySelectorAll('#mfa-users-list button')"
                           ".length>=1", timeout=15))
        else:
            # Merge preview v29+259: masked <dialog>.
            # 1) Cancel path
            check("[b] reset clicked (cancel path)", click_reset(cdp))
            check("[b] masked dialog opens", cdp.wait(
                "!!document.querySelector('dialog[open] input[type=password]')"))
            st = dlg_state(cdp)
            check("[b] input type=password + autocomplete current-password",
                  st and st["type"] == "password" and
                  st["autocomplete"] == "current-password", st)
            check("[b] Hindi label + aria-label = admin password prompt",
                  st and "admin password" in (st["label"] or "") and
                  st["aria"] == st["label"], st)
            check("[b] input focused on open", st and st["focused"], st)
            check("[b] OK + Hindi cancel buttons", st and
                  st["buttons"].startswith("OK|"), st)
            cdp.shot("b2-dialog-open.png")
            cdp.fill("dialog input", "kuch-bhi-271")
            check("[b] typed value present but masked (type stays password)",
                  cdp.ev("document.querySelector('dialog input').value.length>0 && "
                         "document.querySelector('dialog input').type==='password'"))
            cdp.ev("[...document.querySelectorAll('dialog button')]"
                   ".find(b=>b.type==='button').click()")
            check("[b] cancel removes dialog from DOM (value gone with it)",
                  cdp.wait("!document.querySelector('dialog')"))
            check("[b] cancel = no reset, still logged in on account",
                  cdp.ev("!document.getElementById('logout-btn').hidden && "
                         "!document.getElementById('view-account').hidden"))
            # 2) Escape path
            click_reset(cdp)
            check("[b] dialog reopens (escape path)", cdp.wait(
                "!!document.querySelector('dialog[open]')"))
            cdp.call("Input.dispatchKeyEvent", type="keyDown", key="Escape",
                     code="Escape", windowsVirtualKeyCode=27)
            cdp.call("Input.dispatchKeyEvent", type="keyUp", key="Escape",
                     code="Escape", windowsVirtualKeyCode=27)
            check("[b] Escape removes dialog, no reset",
                  cdp.wait("!document.querySelector('dialog')") and
                  cdp.ev("!document.getElementById('logout-btn').hidden"))
            # 3) Wrong password + code -> server refusal, dialog chain works
            click_reset(cdp)
            check("[b] dialog opens (wrong-password path)", cdp.wait(
                "!!document.querySelector('dialog[open] input')"))
            cdp.fill("dialog input", "galat-password-271")
            cdp.ev("document.querySelector('dialog button[type=submit]').click()")
            check("[b] second masked dialog asks own MFA code (self reset)",
                  cdp.wait("!!document.querySelector('dialog[open] input') && "
                           "document.querySelector('dialog p').textContent"
                           ".length>0 && !document.querySelector('dialog p')"
                           ".textContent.includes('admin password')"))
            st2 = dlg_state(cdp)
            check("[b] code input also masked type=password",
                  st2 and st2["type"] == "password", st2)
            cdp.shot("b3-code-dialog.png")
            cdp.fill("dialog input", "000000")
            cdp.ev("document.querySelector('dialog button[type=submit]').click()")
            check("[b] dialogs removed after submit", cdp.wait(
                "!document.querySelector('dialog')"))
            time.sleep(1.0)
            check("[b] wrong step-up refused; 401 bounces to login (same UX as phase A)",
                  cdp.ev("location.hash.includes('login')"),
                  cdp.ev("location.hash"))
            cdp.ev("location.hash = '#/account'")
            check("[b] session actually alive: account reloads without re-login",
                  cdp.wait("!document.getElementById('view-account').hidden && "
                           "document.querySelectorAll('#mfa-users-list button')"
                           ".length>=1", timeout=15))
            check("[b] typed password not anywhere in DOM text",
                  cdp.ev("!document.body.innerText.includes('galat-password-271')"))
            # 4) clearAllSecrets on logout: plant revealed secrets, logout
            cdp.ev("""(() => { const k=document.getElementById('key-raw');
              k.value='PLANTED-KEY-271';
              document.getElementById('key-reveal').hidden=false;
              const w=document.getElementById('webhook-secret-raw');
              if (w) { w.value='PLANTED-WH-271';
                document.getElementById('webhook-secret-reveal').hidden=false; }
              document.getElementById('login-password').value='PLANTED-LP-271';
              return true; })()""")
            cdp.click("#logout-btn")
            check("[b] logout clears planted key/webhook/login secrets + hides reveals",
                  cdp.wait("document.getElementById('key-raw').value==='' && "
                           "document.getElementById('key-reveal').hidden && "
                           "document.getElementById('login-password').value==='' && "
                           "(!document.getElementById('webhook-secret-raw') || "
                           " document.getElementById('webhook-secret-raw').value==='')",
                           timeout=15))
            check("[b] logged out after clear", cdp.wait(
                "document.getElementById('logout-btn').hidden"))
            cdp.shot("b4-logged-out.png")
            # mobile dialog overflow: log back in, open dialog at 390px
            cdp.ev("location.hash = '#/login'")
            cdp.wait("!document.getElementById('view-login').hidden || "
                     "!!document.getElementById('login-email')")
            cdp.fill("#login-email", EMAIL)
            cdp.fill("#login-password", PASSWORD)
            cdp.click("#login-submit")
            check("[b] re-login works after logout-clear", cdp.wait(
                "!document.getElementById('logout-btn').hidden", timeout=15))
            cdp.call("Emulation.setDeviceMetricsOverride", width=390,
                     height=844, deviceScaleFactor=2, mobile=True)
            cdp.ev("location.hash = '#/account'")
            cdp.wait("document.querySelectorAll('#mfa-users-list button').length>=1",
                     timeout=20)
            click_reset(cdp)
            check("[b] mobile dialog opens, no h-overflow", cdp.wait(
                "!!document.querySelector('dialog[open]')") and cdp.ev(
                "document.documentElement.scrollWidth <= 391"))
            cdp.shot("b5-mobile-dialog.png")
            cdp.ev("[...document.querySelectorAll('dialog button')]"
                   ".find(b=>b.type==='button').click()")
            cdp.wait("!document.querySelector('dialog')")

        real = [e for e in console_errors if "Failed to load resource" not in e]
        check(f"[{PHASE}] no console errors/exceptions", len(real) == 0,
              "; ".join(real)[:300])
    finally:
        if chrome:
            chrome.terminate()
        server.terminate()
        for p in (DATA, HERE / f"chrome-profile-{PHASE}"):
            if p.exists():
                shutil.rmtree(p, ignore_errors=True)
    passed = sum(1 for _, ok, _ in checks if ok)
    print(f"\nPhase {PHASE}: {passed}/{len(checks)} checks passed")
    (HERE / f"results-{PHASE}.json").write_text(json.dumps(
        {"phase": PHASE, "passed": passed, "total": len(checks),
         "checks": [{"name": n, "ok": ok, "detail": d} for n, ok, d in checks],
         "console_errors": console_errors, "dialogs": dialogs},
        ensure_ascii=False, indent=1), encoding="utf-8")
    sys.exit(0 if passed == len(checks) else 1)

def _wait_dialogs(n, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if len(dialogs) >= n:
            return True
        time.sleep(0.2)
    return len(dialogs) >= n

if __name__ == "__main__":
    main()
